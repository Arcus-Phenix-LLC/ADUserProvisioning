# Active Directory User Provisioning GUI

A Windows PowerShell 5.1 tool for creating disabled Active Directory accounts. Organization settings are entered in the GUI's **Configuration** tab and saved locally by the app. No one needs to edit a JSON file by hand.

## First run

1. Run `UserProvisioningGUI.ps1` on a Windows computer with the Active Directory PowerShell module and access to the organization's domain.
2. Open **Configuration** and enter the organization's settings:
   - Organization name for the window title.
   - NetBIOS domain name shown in `DOMAIN\\login`.
   - Target OU distinguished name and a friendly display label.
   - One or more approved email domains, separated by commas.
   - Optional domain controller hostname. Leave blank to use normal AD discovery.
   - Optional Entra Connect Sync server hostname. Leave blank for AD-only provisioning.
   - Optional audit log path. Leave blank to use the current Windows user's local application data folder.
3. Select **Save Configuration**, then **Validate Setup** on the Provision User tab.
4. Use **Check Only** to preview the account and check for conflicts before selecting **Create User**.

The app stores settings in the current Windows user's local application data folder. The settings file is generated and managed by the GUI, not intended for manual editing, and is excluded from source control. Use a separate installation or the `-ConfigPath` parameter for a separate organizational profile. Do not share the local settings file publicly; it identifies directory infrastructure.

## Provisioning behavior

- Creates a disabled account in the configured OU.
- Generates the Windows login from first initial + last name. John Smith becomes `jsmith`, shown as `DOMAIN\\jsmith`.
- Builds email and UPN as `login@selected-domain`; writes the same value to `mail` and `userPrincipalName`.
- Requires a unique employee ID and checks for conflicts in login, email/UPN, employee ID, and target-OU common name. Existing accounts are never edited.
- Requires a technician-entered temporary password, masked in the GUI and not written to audit logs. The account is set to require a password change at first sign-in.
- Reads the account back and verifies the employee ID, email, UPN, disabled state, and password-change flag.
- If a sync server is configured, requests `Start-ADSyncSyncCycle -PolicyType Delta` and observes connector activity. It does not assign licenses or enable accounts.

## Requirements and permissions

- Windows PowerShell 5.1, RSAT Active Directory PowerShell module, and network access to a domain controller.
- The operator must have delegated rights to create users and write required attributes in the target OU. Avoid Domain Admin for routine provisioning.
- For optional Entra Connect sync, the operator also needs permitted PowerShell remoting and rights to invoke the ADSync module on the sync server.
- Restrict write access to the script and read access to generated configuration and audit logs to approved operators and administrators.

## Important notes

- Confirm the selected email suffix is configured as a UPN suffix in the AD forest, and verify that email-based UPN sign-in matches your policy.
- Login collisions or unsupported generated names stop for manual review. The tool does not add suffixes or allow editing the generated login.
- If account creation succeeds but sync fails, the AD account remains disabled. Resolve the sync issue and retry it separately.
- An idle sync engine does not prove that cloud export succeeded. Confirm the account in your identity tenant, then complete licensing and activation through your organization's process.
- Validate in a non-production OU before operational use. Review and adapt the script to local policies.
