# Accounts and administration

Account and server settings that are not part of a workflow tab. Return to [Start Here](#doc/index).

## Everyone

- The **sun/moon** button switches between light and dark themes; the choice is saved with your account.
- **Account settings → Change password** needs your current password and a different new password of at least 12
  characters. Your other browser sessions must sign in again.
- The WebUI login is separate from your APIC, switch, and Nexus Dashboard accounts. Saved device credentials are
  encrypted and private to your account.

## Administrators

- **User accounts** creates operator or administrator accounts and resets another local user's password. A reset
  signs that user out everywhere but keeps their role and saved credentials.
- **Corporate sign-in (OIDC)** maps Microsoft Entra groups to the Administrator and Operator roles. Local password
  sign-in stays available for recovery.
- **Check for software updates** compares the installed release with the latest published one and shows its release
  notes. When the server supports it, **Install** stops the application for a few minutes, backs up code, state, and
  the encryption key, installs the release, and restarts. Finish running jobs first. Otherwise the page shows the
  `cisco-dc-update` command to run from the server.

## Operators

Operators run all the workflows and manage the APIC and Nexus Dashboard inventories. They cannot create users, reset
other users' passwords, or change sign-in or update settings.
