#requires -Version 5.1
#requires -Modules ActiveDirectory

<##
.SYNOPSIS
  Creates a disabled Active Directory user from a small Windows Forms GUI,
  with optional Microsoft Entra Connect delta sync.

.NOTES
  Organization settings are managed in the GUI and saved to a local JSON file.
  The operator's current Windows credentials are used; no credentials are stored.
  Review README.md before deployment.
##>

[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path -Path $env:LOCALAPPDATA -ChildPath 'ADUserProvisioning\ADUserProvisioning.config.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Read-ToolConfig {
    param([Parameter(Mandatory)][string]$Path)

    if (Test-Path -LiteralPath $Path -PathType Leaf) {
        $cfg = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    }
    else {
        $cfg = [pscustomobject]@{}
    }
    $defaults = @{
        OrganizationName = 'Your Organization'
        NetBIOSDomain = ''
        TargetOU = ''
        TargetOULabel = 'New User OU'
        DomainController = ''
        EmailDomains = @()
        SyncServer = ''
        AuditLogPath = ''
    }
    foreach ($name in $defaults.Keys) {
        if ($null -eq $cfg.PSObject.Properties[$name]) {
            $cfg | Add-Member -NotePropertyName $name -NotePropertyValue $defaults[$name]
        }
    }
    foreach ($optionalName in 'DomainController', 'SyncServer', 'AuditLogPath') {
        if ([string]$cfg.$optionalName -match '^REPLACE_') { $cfg.$optionalName = '' }
    }
    return $cfg
}

function Get-ValidatedToolConfig {
    param([Parameter(Mandatory)]$Config)

    $cfg = [pscustomobject]@{
        OrganizationName = [string]$Config.OrganizationName
        NetBIOSDomain = [string]$Config.NetBIOSDomain
        TargetOU = [string]$Config.TargetOU
        TargetOULabel = [string]$Config.TargetOULabel
        DomainController = [string]$Config.DomainController
        EmailDomains = $Config.EmailDomains
        SyncServer = [string]$Config.SyncServer
        AuditLogPath = [string]$Config.AuditLogPath
    }
    foreach ($name in 'OrganizationName', 'NetBIOSDomain', 'TargetOU') {
        if ([string]::IsNullOrWhiteSpace([string]$cfg.$name)) { throw "Enter $name in the Configuration tab." }
    }
    if ($cfg.NetBIOSDomain -match '^REPLACE_' -or $cfg.TargetOU -match '^REPLACE_') {
        throw 'Replace the example values with your organization settings in the Configuration tab.'
    }
    $domains = @($cfg.EmailDomains -split '[,;\s]+' | ForEach-Object { ([string]$_).Trim().TrimStart('@') } |
        Where-Object { $_ -match '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$' } | Select-Object -Unique)
    if ($domains.Count -eq 0) { throw 'Enter one or more valid email domains in the Configuration tab.' }
    $cfg.EmailDomains = $domains
    if ([string]::IsNullOrWhiteSpace($cfg.TargetOULabel)) { $cfg.TargetOULabel = 'Configured target OU' }
    return $cfg
}

function Save-ToolConfig {
    param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$Path)
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    $Config | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $Path -Encoding UTF8
}

function ConvertTo-AccountBase {
    param([Parameter(Mandatory)][string]$FirstName, [Parameter(Mandatory)][string]$LastName)

    $raw = ($FirstName.Trim().Substring(0, 1) + $LastName.Trim()).Normalize([Text.NormalizationForm]::FormD)
    $builder = [Text.StringBuilder]::new()
    foreach ($character in $raw.ToCharArray()) {
        $category = [Globalization.CharUnicodeInfo]::GetUnicodeCategory($character)
        if ($category -eq [Globalization.UnicodeCategory]::NonSpacingMark) { continue }
        if ([string]$character -match '^[A-Za-z0-9]$') {
            [void]$builder.Append($character)
        }
    }
    return $builder.ToString().ToLowerInvariant()
}

function ConvertTo-LdapFilterValue {
    param([Parameter(Mandatory)][string]$Value)
    $Value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace([string][char]0, '\00')
}

function Find-ExistingUserConflict {
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$Upn,
        [Parameter(Mandatory)][string]$EmployeeId,
        [AllowNull()][string]$Server
    )
    $sam = ConvertTo-LdapFilterValue $SamAccountName
    $upnValue = ConvertTo-LdapFilterValue $Upn
    $employee = ConvertTo-LdapFilterValue $EmployeeId
    $ldap = "(|(sAMAccountName=$sam)(userPrincipalName=$upnValue)(mail=$upnValue)(employeeID=$employee))"
    $query = @{
        LDAPFilter = $ldap
        Properties = @('employeeID', 'mail', 'userPrincipalName', 'SamAccountName', 'DistinguishedName')
        ErrorAction = 'Stop'
    }
    if (-not [string]::IsNullOrWhiteSpace($Server)) { $query.Server = $Server }
    @(Get-ADUser @query)
}

function Write-AuditEntry {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][hashtable]$Entry)
    $parent = Split-Path -Parent $Path
    if ($parent -and -not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    $Entry | ConvertTo-Json -Compress | Add-Content -LiteralPath $Path -Encoding UTF8
}

function Invoke-SyncServerCommand {
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)][scriptblock]$ScriptBlock)
    $shortName = ($ComputerName -split '\.')[0]
    if ($ComputerName -ieq 'localhost' -or $shortName -ieq $env:COMPUTERNAME) {
        & $ScriptBlock
    }
    else {
        Invoke-Command -ComputerName $ComputerName -ScriptBlock $ScriptBlock -ErrorAction Stop
    }
}

function Get-DirectoryQueryParameters {
    $parameters = @{ ErrorAction = 'Stop' }
    if (-not [string]::IsNullOrWhiteSpace([string]$script:ToolConfig.DomainController)) {
        $parameters.Server = [string]$script:ToolConfig.DomainController
    }
    return $parameters
}

function Test-ProvisioningEnvironment {
    param([Parameter(Mandatory)][string]$EmailDomain)

    $adParams = Get-DirectoryQueryParameters
    $domain = Get-ADDomain @adParams
    $forest = Get-ADForest @adParams
    $null = Get-ADOrganizationalUnit -Identity ([string]$script:ToolConfig.TargetOU) @adParams
    if ($domain.NetBIOSName -ine [string]$script:ToolConfig.NetBIOSDomain) {
        throw "Configured NetBIOSDomain '$($script:ToolConfig.NetBIOSDomain)' does not match the connected AD domain '$($domain.NetBIOSName)'."
    }

    $allowedSuffixes = @($forest.RootDomain) + @($forest.UPNSuffixes)
    if ($allowedSuffixes -notcontains $EmailDomain) {
        throw "Email suffix '$EmailDomain' is not configured as a UPN suffix in the AD forest. Add it to Active Directory Domains and Trusts or select an approved suffix before creating users."
    }

    $syncStatus = $null
    if (-not [string]::IsNullOrWhiteSpace([string]$script:ToolConfig.SyncServer)) {
        $syncStatus = Invoke-SyncServerCommand -ComputerName ([string]$script:ToolConfig.SyncServer) -ScriptBlock {
            Import-Module ADSync -ErrorAction Stop
            $active = @(Get-ADSyncConnectorRunStatus -ErrorAction Stop)
            $scheduler = Get-ADSyncScheduler -ErrorAction Stop
            [pscustomobject]@{
                Busy = ($active.Count -gt 0)
                ActiveConnectors = @($active | ForEach-Object { [string]$_ })
                SchedulerEnabled = [bool]$scheduler.SyncCycleEnabled
                NextCycleUtc = $scheduler.NextSyncCycleStartTimeInUTC
            }
        }
    }

    $messages = @(
        "AD connection: OK ($($domain.DNSRoot))"
        "Target OU: OK ($($script:ToolConfig.TargetOU))"
        "UPN suffix: OK ($EmailDomain)"
        if ($syncStatus) { "Entra Connect Sync server: OK ($($script:ToolConfig.SyncServer))" }
        else { 'Entra Connect Sync: not configured; account creation will not request a delta sync.' }
    )
    $messages += 'Write permission check: not simulated; New-ADUser enforces delegated rights.'
    if ($syncStatus -and -not $syncStatus.SchedulerEnabled) { $messages += 'Warning: Entra Connect scheduled sync is disabled.' }
    if ($syncStatus -and $syncStatus.Busy) {
        $messages += "Warning: sync engine is currently busy: $($syncStatus.ActiveConnectors -join ', ')."
    }
    elseif ($syncStatus) { $messages += 'Sync engine: idle' }
    if ($syncStatus -and $syncStatus.NextCycleUtc) { $messages += "Next scheduled sync (UTC): $($syncStatus.NextCycleUtc)" }
    [pscustomobject]@{ Messages = $messages; SyncStatus = $syncStatus }
}

function Get-AccountConflicts {
    param(
        [Parameter(Mandatory)][string]$SamAccountName,
        [Parameter(Mandatory)][string]$Upn,
        [Parameter(Mandatory)][string]$EmployeeId,
        [Parameter(Mandatory)][string]$DisplayName
    )
    $server = [string]$script:ToolConfig.DomainController
    $matches = @(Find-ExistingUserConflict -SamAccountName $SamAccountName -Upn $Upn -EmployeeId $EmployeeId -Server $server)
    $cn = ConvertTo-LdapFilterValue $DisplayName
    $query = @{
        LDAPFilter = "(cn=$cn)"
        SearchBase = [string]$script:ToolConfig.TargetOU
        Properties = @('employeeID', 'mail', 'userPrincipalName', 'SamAccountName', 'DistinguishedName')
        ErrorAction = 'Stop'
    }
    if (-not [string]::IsNullOrWhiteSpace($server)) { $query.Server = $server }
    $matches += @(Get-ADUser @query)
    @($matches | Sort-Object DistinguishedName -Unique)
}

function Get-SyncEngineStatus {
    param([Parameter(Mandatory)][string]$ComputerName)
    Invoke-SyncServerCommand -ComputerName $ComputerName -ScriptBlock {
        Import-Module ADSync -ErrorAction Stop
        $active = @(Get-ADSyncConnectorRunStatus -ErrorAction Stop)
        [pscustomobject]@{
            Busy = ($active.Count -gt 0)
            Connectors = @($active | ForEach-Object { [string]$_ })
        }
    }
}

function Invoke-DeltaSyncAndMonitor {
    param([Parameter(Mandatory)][string]$ComputerName, [Parameter(Mandatory)]$StatusLabel)

    Invoke-SyncServerCommand -ComputerName $ComputerName -ScriptBlock {
        Import-Module ADSync -ErrorAction Stop
        Start-ADSyncSyncCycle -PolicyType Delta -ErrorAction Stop | Out-Null
    } | Out-Null

    $StatusLabel.Text = 'Delta sync request accepted. Waiting for the sync engine to start…'
    [System.Windows.Forms.Application]::DoEvents()
    $observedBusy = $false
    $connectors = @()
    for ($attempt = 1; $attempt -le 45; $attempt++) {
        Start-Sleep -Seconds 2
        $StatusLabel.Text = "Waiting for sync engine to start… ($attempt/45)"
        [System.Windows.Forms.Application]::DoEvents()
        $engineStatus = Get-SyncEngineStatus -ComputerName $ComputerName
        if ($engineStatus.Busy) { $connectors = @($engineStatus.Connectors); $observedBusy = $true; break }
    }
    if (-not $observedBusy) {
        return [pscustomobject]@{ State = 'NotObserved'; Detail = 'The sync request was accepted, but the tool did not observe a connector run begin within 90 seconds.' }
    }

    for ($attempt = 1; $attempt -le 60; $attempt++) {
        Start-Sleep -Seconds 2
        $StatusLabel.Text = "Sync engine active: $($connectors -join ', '). Waiting for it to return idle… ($attempt/60)"
        [System.Windows.Forms.Application]::DoEvents()
        $engineStatus = Get-SyncEngineStatus -ComputerName $ComputerName
        $connectors = @($engineStatus.Connectors)
        if (-not $engineStatus.Busy) {
            return [pscustomobject]@{ State = 'IdleAfterRun'; Detail = 'The sync engine was active, then returned to idle. Confirm the user appears in Microsoft 365; idle status does not report whether the export succeeded.' }
        }
    }
    [pscustomobject]@{ State = 'StillRunning'; Detail = "The sync engine is still active: $($connectors -join ', '). Check Entra Connect run history before retrying." }
}

try {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $script:ToolConfig = Read-ToolConfig -Path $ConfigPath
    Import-Module ActiveDirectory -ErrorAction Stop
}
catch {
    [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'User Provisioning Setup Error', 'OK', 'Error') | Out-Null
    exit 1
}

[System.Windows.Forms.Application]::EnableVisualStyles()
$form = [System.Windows.Forms.Form]::new()
$form.Text = "$($script:ToolConfig.OrganizationName) AD User Provisioning"
$form.StartPosition = 'CenterScreen'
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $true
$form.ClientSize = [System.Drawing.Size]::new(670, 660)
$form.Font = [System.Drawing.Font]::new('Segoe UI', 10)

$tabs = [System.Windows.Forms.TabControl]::new()
$tabs.Location = [System.Drawing.Point]::new(10, 10)
$tabs.Size = [System.Drawing.Size]::new(650, 625)
$provisionTab = [System.Windows.Forms.TabPage]::new('Provision User')
$configTab = [System.Windows.Forms.TabPage]::new('Configuration')
[void]$tabs.TabPages.Add($provisionTab)
[void]$tabs.TabPages.Add($configTab)
$form.Controls.Add($tabs)

$header = [System.Windows.Forms.Label]::new()
$header.Text = 'Create a disabled Active Directory account'
$header.Font = [System.Drawing.Font]::new('Segoe UI', 15, [System.Drawing.FontStyle]::Bold)
$header.Location = [System.Drawing.Point]::new(22, 18)
$header.Size = [System.Drawing.Size]::new(560, 34)
$provisionTab.Controls.Add($header)

$note = [System.Windows.Forms.Label]::new()
$note.Text = "The account will be created in $($script:ToolConfig.TargetOULabel). Entra Connect sync is optional."
$note.Location = [System.Drawing.Point]::new(24, 55)
$note.Size = [System.Drawing.Size]::new(560, 24)
$note.ForeColor = [System.Drawing.Color]::FromArgb(70, 70, 70)
$provisionTab.Controls.Add($note)

function Add-FieldLabel {
    param([string]$Text, [int]$Y)
    $label = [System.Windows.Forms.Label]::new()
    $label.Text = $Text
    $label.Location = [System.Drawing.Point]::new(26, $Y + 4)
    $label.Size = [System.Drawing.Size]::new(165, 24)
    $provisionTab.Controls.Add($label)
}

function Add-TextBox {
    param([int]$Y, [bool]$ReadOnly = $false, [bool]$Password = $false)
    $box = [System.Windows.Forms.TextBox]::new()
    $box.Location = [System.Drawing.Point]::new(198, $Y)
    $box.Size = [System.Drawing.Size]::new(370, 28)
    $box.ReadOnly = $ReadOnly
    if ($ReadOnly) { $box.BackColor = [System.Drawing.Color]::FromArgb(232, 232, 232) }
    if ($Password) { $box.UseSystemPasswordChar = $true }
    $provisionTab.Controls.Add($box)
    return $box
}

$ys = 98
Add-FieldLabel 'First name *' $ys
$firstBox = Add-TextBox $ys
$ys += 42
Add-FieldLabel 'Last name *' $ys
$lastBox = Add-TextBox $ys
$ys += 42
Add-FieldLabel 'Email domain *' $ys
$domainBox = [System.Windows.Forms.ComboBox]::new()
$domainBox.Location = [System.Drawing.Point]::new(198, $ys)
$domainBox.Size = [System.Drawing.Size]::new(370, 28)
$domainBox.DropDownStyle = [System.Windows.Forms.ComboBoxStyle]::DropDownList
[void]$domainBox.Items.AddRange([object[]]@($script:ToolConfig.EmailDomains))
if ($domainBox.Items.Count -gt 0) { $domainBox.SelectedIndex = 0 }
$provisionTab.Controls.Add($domainBox)
$ys += 42
Add-FieldLabel 'Employee ID *' $ys
$employeeBox = Add-TextBox $ys
$ys += 42
Add-FieldLabel 'Windows login' $ys
$loginBox = Add-TextBox $ys -ReadOnly $true
$ys += 42
Add-FieldLabel 'Email / UPN' $ys
$emailBox = Add-TextBox $ys -ReadOnly $true
$ys += 42
Add-FieldLabel 'Temporary password *' $ys
$passwordBox = Add-TextBox $ys -Password $true
$ys += 42
Add-FieldLabel 'Confirm password *' $ys
$confirmBox = Add-TextBox $ys -Password $true

$statusLabel = [System.Windows.Forms.Label]::new()
$statusLabel.Location = [System.Drawing.Point]::new(25, 438)
$statusLabel.Size = [System.Drawing.Size]::new(555, 60)
$statusLabel.ForeColor = [System.Drawing.Color]::FromArgb(55, 55, 55)
$statusLabel.Text = 'Open Configuration to enter and save this organization''s AD settings.'
$provisionTab.Controls.Add($statusLabel)

$setupButton = [System.Windows.Forms.Button]::new()
$setupButton.Text = 'Validate Setup'
$setupButton.Location = [System.Drawing.Point]::new(24, 515)
$setupButton.Size = [System.Drawing.Size]::new(140, 32)
$provisionTab.Controls.Add($setupButton)

$checkButton = [System.Windows.Forms.Button]::new()
$checkButton.Text = 'Check Only'
$checkButton.Location = [System.Drawing.Point]::new(176, 515)
$checkButton.Size = [System.Drawing.Size]::new(130, 32)
$provisionTab.Controls.Add($checkButton)

$createButton = [System.Windows.Forms.Button]::new()
$createButton.Text = 'Create User'
$createButton.Location = [System.Drawing.Point]::new(324, 515)
$createButton.Size = [System.Drawing.Size]::new(250, 32)
$createButton.BackColor = [System.Drawing.Color]::FromArgb(0, 120, 212)
$createButton.ForeColor = [System.Drawing.Color]::White
$createButton.FlatStyle = [System.Windows.Forms.FlatStyle]::Flat
$provisionTab.Controls.Add($createButton)
$form.AcceptButton = $createButton
$setupButton.Enabled = $false
$checkButton.Enabled = $false
$createButton.Enabled = $false

function Add-ConfigField {
    param([string]$Label, [int]$Y, [string]$Value = '')
    $labelControl = [System.Windows.Forms.Label]::new()
    $labelControl.Text = $Label
    $labelControl.Location = [System.Drawing.Point]::new(22, $Y + 4)
    $labelControl.Size = [System.Drawing.Size]::new(190, 24)
    $configTab.Controls.Add($labelControl)
    $input = [System.Windows.Forms.TextBox]::new()
    $input.Location = [System.Drawing.Point]::new(220, $Y)
    $input.Size = [System.Drawing.Size]::new(385, 27)
    $input.Text = $Value
    $configTab.Controls.Add($input)
    return $input
}

$configInfo = [System.Windows.Forms.Label]::new()
$configInfo.Text = 'Settings are saved locally on this computer. Separate organizations should use separate config files or installations.'
$configInfo.Location = [System.Drawing.Point]::new(22, 18)
$configInfo.Size = [System.Drawing.Size]::new(590, 42)
$configInfo.ForeColor = [System.Drawing.Color]::FromArgb(70, 70, 70)
$configTab.Controls.Add($configInfo)
$configY = 72
$organizationNameBox = Add-ConfigField 'Organization name *' $configY ([string]$script:ToolConfig.OrganizationName); $configY += 40
$netbiosDomainBox = Add-ConfigField 'NetBIOS domain *' $configY ([string]$script:ToolConfig.NetBIOSDomain); $configY += 40
$targetOUBox = Add-ConfigField 'Target OU distinguished name *' $configY ([string]$script:ToolConfig.TargetOU); $configY += 40
$targetOULabelBox = Add-ConfigField 'Target OU display label' $configY ([string]$script:ToolConfig.TargetOULabel); $configY += 40
$domainControllerBox = Add-ConfigField 'Domain controller (optional)' $configY ([string]$script:ToolConfig.DomainController); $configY += 40
$emailDomainsBox = Add-ConfigField 'Email domains * (comma separated)' $configY ((@($script:ToolConfig.EmailDomains) -join ', ')); $configY += 40
$syncServerBox = Add-ConfigField 'Entra Connect server (optional)' $configY ([string]$script:ToolConfig.SyncServer); $configY += 40
$auditLogPathBox = Add-ConfigField 'Audit log path (optional)' $configY ([string]$script:ToolConfig.AuditLogPath)
$saveConfigButton = [System.Windows.Forms.Button]::new()
$saveConfigButton.Text = 'Save Configuration'
$saveConfigButton.Location = [System.Drawing.Point]::new(220, 416)
$saveConfigButton.Size = [System.Drawing.Size]::new(180, 34)
$configTab.Controls.Add($saveConfigButton)
$configStatus = [System.Windows.Forms.Label]::new()
$configStatus.Location = [System.Drawing.Point]::new(22, 462)
$configStatus.Size = [System.Drawing.Size]::new(590, 58)
$configTab.Controls.Add($configStatus)
$script:ConfigDirty = $false
$markConfigDirty = {
    $script:ConfigDirty = $true
    $setupButton.Enabled = $false
    $checkButton.Enabled = $false
    $createButton.Enabled = $false
    $configStatus.Text = 'Unsaved changes. Save Configuration before provisioning.'
}
foreach ($configInput in @($organizationNameBox, $netbiosDomainBox, $targetOUBox, $targetOULabelBox, $domainControllerBox, $emailDomainsBox, $syncServerBox, $auditLogPathBox)) {
    $configInput.Add_TextChanged($markConfigDirty)
}

$saveConfigButton.Add_Click({
    try {
        $candidate = [pscustomobject]@{
            OrganizationName = $organizationNameBox.Text.Trim()
            NetBIOSDomain = $netbiosDomainBox.Text.Trim()
            TargetOU = $targetOUBox.Text.Trim()
            TargetOULabel = $targetOULabelBox.Text.Trim()
            DomainController = $domainControllerBox.Text.Trim()
            EmailDomains = $emailDomainsBox.Text.Trim()
            SyncServer = $syncServerBox.Text.Trim()
            AuditLogPath = $auditLogPathBox.Text.Trim()
        }
        $validated = Get-ValidatedToolConfig -Config $candidate
        Save-ToolConfig -Config $validated -Path $ConfigPath
        $script:ToolConfig = $validated
        $script:ConfigDirty = $false
        $form.Text = "$($validated.OrganizationName) AD User Provisioning"
        $note.Text = "The account will be created in $($validated.TargetOULabel). Entra Connect sync is optional."
        $domainBox.Items.Clear()
        [void]$domainBox.Items.AddRange([object[]]$validated.EmailDomains)
        if ($domainBox.Items.Count -gt 0) { $domainBox.SelectedIndex = 0 }
        $createButton.Text = if ([string]::IsNullOrWhiteSpace([string]$validated.SyncServer)) { 'Create User' } else { 'Create User + Delta Sync' }
        $statusLabel.Text = 'Configuration saved. Validate Setup before creating accounts.'
        $configStatus.Text = "Saved locally to: $ConfigPath`r`nValidate Setup to verify AD connectivity and settings."
        $setupButton.Enabled = $true
        $checkButton.Enabled = $true
        $createButton.Enabled = $true
        & $refreshPreview
    }
    catch {
        $configStatus.Text = $_.Exception.Message
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Configuration Not Saved', 'OK', 'Warning') | Out-Null
    }
})

try {
    $loadedConfig = Get-ValidatedToolConfig -Config $script:ToolConfig
    $script:ToolConfig = $loadedConfig
    $domainBox.Items.Clear()
    [void]$domainBox.Items.AddRange([object[]]$loadedConfig.EmailDomains)
    $domainBox.SelectedIndex = 0
    $createButton.Text = if ([string]::IsNullOrWhiteSpace([string]$loadedConfig.SyncServer)) { 'Create User' } else { 'Create User + Delta Sync' }
    $setupButton.Enabled = $true
    $checkButton.Enabled = $true
    $createButton.Enabled = $true
    $script:ConfigDirty = $false
    $configStatus.Text = "Configuration loaded from: $ConfigPath"
}
catch {
    $configStatus.Text = 'Set the organization-specific values above, then choose Save Configuration.'
}

$script:RefreshingName = $false
$refreshPreview = {
    if ($script:RefreshingName) { return }
    $script:RefreshingName = $true
    try {
        $first = $firstBox.Text.Trim()
        $last = $lastBox.Text.Trim()
        if ($first.Length -gt 0 -and $last.Length -gt 0) {
            $base = ConvertTo-AccountBase -FirstName $first -LastName $last
            if ($base.Length -gt 0) {
                $loginBox.Text = "$($script:ToolConfig.NetBIOSDomain)\$base"
                if ($domainBox.SelectedItem) { $emailBox.Text = "$base@$($domainBox.SelectedItem)" }
            }
            else {
                $loginBox.Clear(); $emailBox.Clear()
            }
        }
        else {
            $loginBox.Clear(); $emailBox.Clear()
        }
    }
    finally { $script:RefreshingName = $false }
}
$firstBox.Add_TextChanged($refreshPreview)
$lastBox.Add_TextChanged($refreshPreview)
$domainBox.Add_SelectedIndexChanged($refreshPreview)
if ($setupButton.Enabled) { & $refreshPreview }

function Get-AccountFormValues {
    $first = $firstBox.Text.Trim()
    $last = $lastBox.Text.Trim()
    $employeeId = $employeeBox.Text.Trim()
    $domain = [string]$domainBox.SelectedItem
    if ([string]::IsNullOrWhiteSpace($first) -or [string]::IsNullOrWhiteSpace($last) -or
        [string]::IsNullOrWhiteSpace($employeeId) -or [string]::IsNullOrWhiteSpace($domain)) {
        throw 'Enter first name, last name, employee ID, and email domain.'
    }
    $accountBase = ConvertTo-AccountBase -FirstName $first -LastName $last
    if ($accountBase.Length -eq 0) { throw 'The name did not produce a valid login name. Review the spelling and supported characters.' }
    if ($accountBase.Length -gt 20) {
        throw "The generated login '$accountBase' is $($accountBase.Length) characters. Traditional AD login names have a 20-character limit. Contact an administrator for a naming exception."
    }
    [pscustomobject]@{
        FirstName = $first
        LastName = $last
        EmployeeId = $employeeId
        Domain = $domain
        SamAccountName = $accountBase
        Email = "$accountBase@$domain"
        DisplayName = "$first $last"
    }
}

$setupButton.Add_Click({
    $setupButton.Enabled = $false
    $checkButton.Enabled = $false
    $createButton.Enabled = $false
    $form.UseWaitCursor = $true
    $statusLabel.Text = 'Checking Active Directory, target OU, UPN suffix, and optional sync configuration.'
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $environment = Test-ProvisioningEnvironment -EmailDomain ([string]$domainBox.SelectedItem)
        $statusLabel.Text = 'Environment check passed. ' + ($environment.Messages -join ' | ')
        [System.Windows.Forms.MessageBox]::Show(($environment.Messages -join "`r`n"), 'Setup Validation', 'OK', 'Information') | Out-Null
    }
    catch {
        $statusLabel.Text = 'Environment check failed. Correct the setup issue before creating an account.'
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Setup Validation Failed', 'OK', 'Error') | Out-Null
    }
    finally {
        $setupButton.Enabled = $true
        $checkButton.Enabled = $true
        $createButton.Enabled = $true
        $form.UseWaitCursor = $false
    }
})

$checkButton.Add_Click({
    $setupButton.Enabled = $false
    $checkButton.Enabled = $false
    $createButton.Enabled = $false
    $form.UseWaitCursor = $true
    $statusLabel.Text = 'Validating setup and checking the proposed user against Active Directory…'
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $values = Get-AccountFormValues
        $environment = Test-ProvisioningEnvironment -EmailDomain $values.Domain
        $conflicts = @(Get-AccountConflicts -SamAccountName $values.SamAccountName -Upn $values.Email -EmployeeId $values.EmployeeId -DisplayName $values.DisplayName)
        $preview = @(
            "Name: $($values.DisplayName)",
            "Employee ID: $($values.EmployeeId)",
            "Windows login: $($script:ToolConfig.NetBIOSDomain)\$($values.SamAccountName)",
            "Email / UPN: $($values.Email)",
            'Account status: Disabled',
            "Target OU: $($script:ToolConfig.TargetOU)",
            '',
            ($environment.Messages -join "`r`n")
        )
        if ($conflicts.Count -gt 0) {
            $details = $conflicts | ForEach-Object { "- $($_.SamAccountName) | employeeID=$($_.employeeID) | UPN=$($_.userPrincipalName) | $($_.DistinguishedName)" }
            $preview += @('', 'CONFLICTS FOUND — no account can be created:', ($details -join "`r`n"))
            $statusLabel.Text = 'Check complete: a conflict was found. No directory changes were made.'
            [System.Windows.Forms.MessageBox]::Show(($preview -join "`r`n"), 'Check Only — Conflict Found', 'OK', 'Warning') | Out-Null
        }
        else {
            $preview += @('', 'No conflicts found. This was a read-only check; no account was created.')
            $statusLabel.Text = 'Check complete: no conflicts found. No directory changes were made.'
            [System.Windows.Forms.MessageBox]::Show(($preview -join "`r`n"), 'Check Only — Ready to Create', 'OK', 'Information') | Out-Null
        }
    }
    catch {
        $statusLabel.Text = 'Check did not complete. No account was created.'
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Check Only Failed', 'OK', 'Error') | Out-Null
    }
    finally {
        $setupButton.Enabled = $true
        $checkButton.Enabled = $true
        $createButton.Enabled = $true
        $form.UseWaitCursor = $false
    }
})

$createButton.Add_Click({
    $password = $passwordBox.Text
    $confirm = $confirmBox.Text
    if ($password.Length -eq 0 -or $confirm.Length -eq 0 -or $password -cne $confirm) {
        [System.Windows.Forms.MessageBox]::Show('Enter the same temporary password in both password fields.', 'Password Required', 'OK', 'Warning') | Out-Null
        return
    }
    try { $values = Get-AccountFormValues }
    catch {
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Invalid Account Details', 'OK', 'Warning') | Out-Null
        return
    }
    $first = $values.FirstName
    $last = $values.LastName
    $employeeId = $values.EmployeeId
    $email = $values.Email
    $sam = $values.SamAccountName
    $displayName = $values.DisplayName
    $server = [string]$script:ToolConfig.DomainController
    if ([string]::IsNullOrWhiteSpace($server)) { $server = $null }
    $targetOU = [string]$script:ToolConfig.TargetOU

    $setupButton.Enabled = $false
    $checkButton.Enabled = $false
    $createButton.Enabled = $false
    $form.UseWaitCursor = $true
    $statusLabel.Text = 'Running setup validation and checking for account conflicts.'
    [System.Windows.Forms.Application]::DoEvents()
    try {
        $environment = Test-ProvisioningEnvironment -EmailDomain $values.Domain
        $preflightConflicts = @(Get-AccountConflicts -SamAccountName $sam -Upn $email -EmployeeId $employeeId -DisplayName $displayName)
        if ($preflightConflicts.Count -gt 0) {
            $details = $preflightConflicts | ForEach-Object { "- $($_.SamAccountName) | employeeID=$($_.employeeID) | UPN=$($_.userPrincipalName) | $($_.DistinguishedName)" }
            throw "A conflicting AD user already exists:`r`n$($details -join "`r`n")`r`nNo account was created. Resolve the conflict before retrying."
        }
    }
    catch {
        $statusLabel.Text = 'Preflight failed. No directory changes were made.'
        [System.Windows.Forms.MessageBox]::Show($_.Exception.Message, 'Preflight Failed', 'OK', 'Error') | Out-Null
        $setupButton.Enabled = $true
        $checkButton.Enabled = $true
        $createButton.Enabled = $true
        $form.UseWaitCursor = $false
        $passwordBox.Clear(); $confirmBox.Clear()
        return
    }

    $confirmText = @"
Name: $first $last
Employee ID: $employeeId
Windows login: $($script:ToolConfig.NetBIOSDomain)\$sam
Email / UPN: $email
Target OU: $targetOU
Account status: Disabled
Password: Technician supplied; user must change it at first sign-in
Environment validation: Passed
Conflict check: No existing login, email/UPN, employee ID, or target-OU name conflict

$(if ([string]::IsNullOrWhiteSpace([string]$script:ToolConfig.SyncServer)) { 'Create this account?' } else { 'Create this account and request a delta sync?' })
"@
    if ([System.Windows.Forms.MessageBox]::Show($confirmText, 'Confirm User Creation', 'YesNo', 'Question') -ne [System.Windows.Forms.DialogResult]::Yes) {
        $setupButton.Enabled = $true
        $checkButton.Enabled = $true
        $createButton.Enabled = $true
        $form.UseWaitCursor = $false
        $passwordBox.Clear(); $confirmBox.Clear()
        $statusLabel.Text = 'Cancelled. No directory changes were made.'
        return
    }

    $createButton.Enabled = $false
    $form.UseWaitCursor = $true
    $statusLabel.Text = 'Checking for conflicts and creating the disabled AD account…'
    [System.Windows.Forms.Application]::DoEvents()
    $created = $false
    $operation = 'Create'
    $auditPath = [string]$script:ToolConfig.AuditLogPath
    if ([string]::IsNullOrWhiteSpace($auditPath)) { $auditPath = Join-Path $env:LOCALAPPDATA 'ADUserProvisioning\logs\provisioning.jsonl' }
    $auditWarning = $null
    try {
        $matches = @(Get-AccountConflicts -SamAccountName $sam -Upn $email -EmployeeId $employeeId -DisplayName $displayName)
        if ($matches.Count -gt 0) {
            $lines = $matches | ForEach-Object {
                "- $($_.SamAccountName) | employeeID=$($_.employeeID) | UPN=$($_.userPrincipalName) | $($_.DistinguishedName)"
            }
            throw "A conflicting AD user already exists:`r`n$($lines -join "`r`n")`r`nNo account was created. Resolve the conflict before retrying."
        }
        $securePassword = ConvertTo-SecureString -String $password -AsPlainText -Force
        $displayName = "$first $last"
        $newUserArgs = @{
            Name = $displayName
            DisplayName = $displayName
            GivenName = $first
            Surname = $last
            SamAccountName = $sam
            UserPrincipalName = $email
            EmailAddress = $email
            EmployeeID = $employeeId
            Path = $targetOU
            AccountPassword = $securePassword
            Enabled = $false
            ChangePasswordAtLogon = $true
            PassThru = $true
            ErrorAction = 'Stop'
        }
        if ($server) { $newUserArgs.Server = $server }
        $newUser = New-ADUser @newUserArgs
        $created = $true

        $operation = 'Post-create verification'
        $statusLabel.Text = 'User created. Verifying employee ID, email, UPN, disabled state, and password-change flag.'
        [System.Windows.Forms.Application]::DoEvents()
        $verifyArgs = @{
            Identity = $newUser.DistinguishedName
            Properties = @('employeeID', 'mail', 'userPrincipalName', 'Enabled', 'pwdLastSet')
            ErrorAction = 'Stop'
        }
        if ($server) { $verifyArgs.Server = $server }
        $verifiedUser = Get-ADUser @verifyArgs
        $verificationProblems = @()
        if ($verifiedUser.employeeID -cne $employeeId) { $verificationProblems += 'employeeID does not match the submitted value' }
        if ($verifiedUser.mail -ine $email) { $verificationProblems += 'mail does not match the generated email' }
        if ($verifiedUser.userPrincipalName -ine $email) { $verificationProblems += 'UPN does not match the generated email' }
        if ($verifiedUser.Enabled) { $verificationProblems += 'account is unexpectedly enabled' }
        if ([long]$verifiedUser.pwdLastSet -ne 0) { $verificationProblems += 'password-change-at-next-logon flag was not set' }
        if ($verificationProblems.Count -gt 0) {
            throw "Post-create verification failed: $($verificationProblems -join '; '). The account exists disabled, and sync was not started."
        }

        try {
            Write-AuditEntry -Path $auditPath -Entry @{
                Timestamp = (Get-Date).ToString('o')
                Operator = [Security.Principal.WindowsIdentity]::GetCurrent().Name
                Action = 'CreatedDisabledUser'
                SamAccountName = $sam
                UserPrincipalName = $email
                EmployeeID = $employeeId
                DistinguishedName = $newUser.DistinguishedName
                Result = 'Success'
            }
        }
        catch { $auditWarning = "Audit log write failed: $($_.Exception.Message)" }

        if (-not [string]::IsNullOrWhiteSpace([string]$script:ToolConfig.SyncServer)) {
            $operation = 'Delta sync'
            $statusLabel.Text = 'Verified. Requesting delta sync and monitoring connector activity.'
            [System.Windows.Forms.Application]::DoEvents()
            $syncResult = Invoke-DeltaSyncAndMonitor -ComputerName ([string]$script:ToolConfig.SyncServer) -StatusLabel $statusLabel
            $syncAction = 'DeltaSyncRequested'
        }
        else {
            $syncResult = [pscustomobject]@{
                State = 'NotConfigured'
                Detail = 'No Entra Connect Sync server is configured. The AD account was created, but no cloud sync was requested.'
            }
            $syncAction = 'DeltaSyncSkipped'
        }
        try {
            Write-AuditEntry -Path $auditPath -Entry @{
                Timestamp = (Get-Date).ToString('o')
                Operator = [Security.Principal.WindowsIdentity]::GetCurrent().Name
                Action = $syncAction
                SamAccountName = $sam
                EmployeeID = $employeeId
                SyncServer = [string]$script:ToolConfig.SyncServer
                Result = $syncResult.State
                Detail = $syncResult.Detail
            }
        }
        catch { $auditWarning = "Audit log write failed: $($_.Exception.Message)" }
        $statusLabel.Text = "AD account created and verified. Sync status: $($syncResult.State). Complete any required identity, licensing, and activation steps in your organization's admin tools."
        $successMessage = "The disabled account was created and verified.`r`n`r`nLogin: $($script:ToolConfig.NetBIOSDomain)\$sam`r`nEmail / UPN: $email`r`nEmployee ID: $employeeId`r`n`r`nSync: $($syncResult.Detail)`r`n`r`nComplete any required identity, licensing, and activation steps in your organization's admin tools. The account remains disabled until activated."
        if ($auditWarning) { $successMessage += "`r`n`r`nWARNING: $auditWarning" }
        [System.Windows.Forms.MessageBox]::Show($successMessage, 'Provisioning Complete', 'OK', 'Information') | Out-Null
        $passwordBox.Clear(); $confirmBox.Clear()
        $employeeBox.Clear()
    }
    catch {
        if (-not $created) { $statusLabel.Text = 'No account was created. Correct the issue and try again.' }
        elseif ($operation -eq 'Post-create verification') { $statusLabel.Text = 'Account was created disabled, but verification failed; sync was not started.' }
        else { $statusLabel.Text = 'Account was created disabled; delta sync failed or could not be confirmed.' }
        $message = $_.Exception.Message
        if ($created) {
            if ($operation -eq 'Post-create verification') {
                $message = "The AD account was created disabled, but post-create verification failed.`r`n`r`n$($message)`r`n`r`nLogin: $($script:ToolConfig.NetBIOSDomain)\$sam`r`nEmail / UPN: $email`r`n`r`nThe account remains disabled and sync was not started. Inspect the account in AD before continuing."
            }
            else {
                $message = "The AD account was created disabled, but the delta sync request failed or could not be confirmed.`r`n`r`n$($message)`r`n`r`nLogin: $($script:ToolConfig.NetBIOSDomain)\$sam`r`nEmail / UPN: $email`r`n`r`nThe account remains disabled. Retry the sync from the Entra Connect Sync server or contact an administrator."
            }
        }
        [System.Windows.Forms.MessageBox]::Show($message, "$operation Failed", 'OK', 'Error') | Out-Null
    }
    finally {
        $passwordBox.Clear(); $confirmBox.Clear()
        $form.UseWaitCursor = $false
        $setupButton.Enabled = $true
        $checkButton.Enabled = $true
        $createButton.Enabled = $true
        $password = $null; $confirm = $null; $securePassword = $null
    }
})

[void]$form.ShowDialog()



