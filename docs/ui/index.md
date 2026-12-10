# Cisco DC Operations: Start Here

Cisco DC Operations is a WebUI for the day-to-day work around Cisco ACI fabrics (APIC) and Cisco Nexus
Dashboard (ND) managed NX-OS fabrics: checking a fabric before and after an upgrade, staging NX-OS images,
and a few routine ND operations. Read this page first; it explains what to set up before anything else works.

## Before you start: add your inventories

Every Operation and every Upgrade workflow talks to a controller that you register once. **Do this first.**

1. **Using ACI (APIC)?** Open the **APICs** tab, set the shared DNS domain, add each APIC (name, address,
   TLS verification) and save the shared APIC credentials. See [APICs](#doc/apics).
2. **Using Nexus Dashboard?** Open the **Nexus Dashboards** tab, add each Nexus Dashboard and save the shared
   credentials (and the rescue-user password if you want ND to relay SSH to switches). Then fill in the
   **Switch platforms** table so upgrade staging knows which switches need Cloud Scale and which need Silicon One
   images. See [Nexus Dashboards](#doc/nexus-dashboards).
3. Only then open **Operations** or **Upgrades**. Their selectors list the APICs and Nexus Dashboards you added,
   and they reuse the saved credentials, so you never retype passwords on those pages.

Credentials are stored encrypted and are private to your WebUI account. The WebUI login is separate from your
APIC, switch, and Nexus Dashboard accounts.

## Which page do I use?

| I want to... | Go to |
| --- | --- |
| Run Cisco's pre-upgrade validation script on an APIC | [ACI / APIC Checks](#doc/upgrades-apic-checks) |
| Capture switch state before an ACI upgrade and compare it afterwards | [ACI / Switch Validations](#doc/upgrades-switch-validations) |
| Stage NX-OS images on Nexus Dashboard update groups | [NX-OS / Upgrade Staging](#doc/upgrades-staging) |
| Copy NX-OS images to switch bootflash directly | [NX-OS / Bootflash](#doc/upgrades-bootflash) |
| Edit interface descriptions through Nexus Dashboard | [Interface Descriptions](#doc/operations-interface-descriptions) |
| Push software telemetry configuration to switches | [Push Telemetry](#doc/operations-push-telemetry) |
| Manage users, corporate sign-in, and software updates | [Accounts and administration](#doc/administration) |

## All documents

- [APICs](#doc/apics): the APIC inventory and credentials.
- [Nexus Dashboards](#doc/nexus-dashboards): the dashboard inventory, credentials, and the Switch platforms table.
- **Operations**
  - [Nexus Dashboard - Interface Descriptions](#doc/operations-interface-descriptions)
  - [Nexus Dashboard - Push Telemetry](#doc/operations-push-telemetry)
- **Upgrades**
  - [ACI / APIC Checks](#doc/upgrades-apic-checks)
  - [ACI / Switch Validations](#doc/upgrades-switch-validations)
  - [NX-OS / Bootflash](#doc/upgrades-bootflash)
  - [NX-OS / Upgrade Staging](#doc/upgrades-staging)
- [Accounts and administration](#doc/administration)

## Good to know

- Nothing here upgrades a switch for you. Upgrade staging copies images and prepares ND update groups; ACI
  validations only read state. Each page says exactly what it changes.
- Jobs keep running if the browser disconnects, and logs can be downloaded when a job finishes.
- Tabs are alphabetical, and **Documentation** is the page you see when you sign in.
