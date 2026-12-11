# Inventory: Credentials

All of your saved logins live under **Inventory > Credentials**: defaults for each kind of device, the login domains,
and any additional named logins. Return to [Start Here](#doc/index).

## How logins are chosen

Credentials are encrypted and **private to your WebUI account**; other users of the platform have their own.
When a device is used, the login comes from, in order:

1. The **credential set** picked on the device (Inventory > Switches, Firewalls or Console Servers), if any.
2. Otherwise the **default for its category**:
   - **ACI switches** use the **APIC account** they came from (or the APIC default). Their SSH login is the plain
     username, or `apic#<domain>\<username>` when the APIC login domain is not the default.
   - **Other switches** use the **Switches** default.
   - **Firewalls** use the **Firewalls** default, and **console servers** the **Console servers** default.

## Fallback logins

If the first login is rejected (for example TACACS is down), the **Terminal** tries a **fallback** login before giving
up. A device uses the **fallback credential set** picked on it, otherwise the **fallback username and password** saved
in its category's defaults (Switches, Firewalls and Console servers). ACI switches use the Switches fallback. The
fallback is skipped when it is the same as the first login.

## Defaults and login domains

Open the section for each category and save a username and password (leave a password blank later to keep it):

| Section | What to enter |
| --- | --- |
| APIC defaults and login domain | The APIC account. Leave **Use the default login domain** checked to log in as `<username>`; uncheck it and enter the domain to log in as `apic:<domain>\<username>` to the API and `apic#<domain>\<username>` over SSH. |
| Nexus Dashboard defaults and login domain | The Nexus Dashboard account, its login domain, and the rescue-user password used when SSH to switches is relayed through ND. |
| Console servers defaults | The login for OpenGear and Cisco terminal servers, plus an optional fallback login. |
| Firewalls defaults | The firewall login, plus an optional enable (privileged) password and fallback login. |
| Switches (NX-OS and other) defaults | The login for NX-OS and other non-ACI switches, plus an optional enable password and fallback login (also used by ACI switches). |

A single APIC or Nexus Dashboard can still use its own account: enable **Override shared credentials** in its editor
under Inventory > APICs or Nexus Dashboards.

## Additional credential sets

Under **Additional credential sets** click **Add credential set**, give it a name (for example `lab` or
`firewall-admin`), a username, a password and optionally an enable password. Then pick that name in the **Credentials**
field of any switch, firewall or console server. Names are shared by everyone, but each user stores their own username and
password for a name, so a device that names a set you have not created shows an error until you add it.

## Good to know

- Passwords are never shown again. Leave the password fields blank when editing to keep the saved values.
- **Forget defaults** removes a saved default for your account only.
