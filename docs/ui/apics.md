# APICs

The **APICs** tab is the inventory of Cisco APICs that the ACI upgrade pages work against. Add your APICs here
before using [ACI / APIC Checks](#doc/upgrades-apic-checks) or
[ACI / Switch Validations](#doc/upgrades-switch-validations). Return to [Start Here](#doc/index).

## What it does

It stores each APIC's name, address, and TLS setting, plus the account the WebUI uses to sign in to it. Nothing is
sent to the APIC while you edit this tab.

## Set up

1. Set the shared **DNS Domain**. It is used only when a switch has neither an in-band nor an out-of-band address
   and its name is not already fully qualified. Leave it blank to use the server's DNS search domains.
2. Expand **Shared APIC credentials**, enter the **Login domain** (default `local`), username, and password once,
   and save. This is your default account for every APIC.
3. Click **Add APIC**, enter a display name and the APIC IP or FQDN, and save. TLS certificate verification is on by
   default; turn it off only for a trusted self-signed lab APIC.
4. To use a different account on one APIC, enable **Override shared credentials** in its editor. Disable the
   override to go back to the shared account.

## Good to know

- The APIC list is shared by all signed-in operators, but each person's saved credentials are separate and
  encrypted.
- Remote login domains are sent as `apic:<domain>\<username>`; local usernames stay plain.
- Passwords are never shown again. Leave a password field blank to keep the saved one.
- Changing an APIC's address or TLS setting removes its server-specific saved credentials.
