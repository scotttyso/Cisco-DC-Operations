# Cisco DC Operations: Start Here

Cisco DC Operations is a WebUI for the day-to-day work around Cisco ACI fabrics (APIC) and Cisco Nexus
Dashboard (ND) managed NX-OS fabrics: checking a fabric before and after an upgrade, staging NX-OS images,
and a few routine ND operations. Read this page first; it explains what to set up before anything else works.

## Before you start: set up the Inventory

Every Operation and Upgrade talks to a controller or device that you register once, under the **Inventory** tab.
**Do this first.** The Inventory menu has one page for each:

1. **Using ACI (APIC)?** Open **Inventory > APICs**, set the shared DNS domain and add each APIC (name, address, TLS
   verification). See [APICs](#doc/apics).
2. **Using Nexus Dashboard?** Open **Inventory > Nexus Dashboards** and add each Nexus Dashboard. Then fill in the
   **Switch platforms** table so upgrade staging knows which switches need Cloud Scale and which need Silicon One
   images. See [Nexus Dashboards](#doc/nexus-dashboards).
3. **Save your logins** under **Inventory > Credentials**: the defaults for APICs and Nexus Dashboards (with their login
   domains), console servers, firewalls and switches, plus any additional credential sets. See
   [Credentials](#doc/inventory-credentials).
4. **Build the device lists** you will use from Terminal: [Switches](#doc/inventory-switches) (pulled from the APICs
   and Nexus Dashboards, added by hand, or uploaded), [Firewalls](#doc/inventory-firewalls) and
   [Console Servers](#doc/inventory-console-servers) with their console connections.
5. Open **Terminal** to log in to those devices from the browser ([Terminal](#doc/terminal)).
6. Only then open **Operations** or **Upgrades**. Their selectors list the controllers you added, and they reuse the
   saved credentials, so you never retype passwords on those pages.

Credentials are stored encrypted and are private to your WebUI account. The WebUI login is separate from your APIC,
switch, firewall and Nexus Dashboard accounts. The device inventories themselves are shared by all users.

## Which page do I use?

| I want to... | Go to |
| --- | --- |
| Run Cisco's pre-upgrade validation script on an APIC | [ACI / APIC Checks](#doc/upgrades-apic-checks) |
| Capture switch state before an ACI upgrade and compare it afterwards | [ACI / Switch Validations](#doc/upgrades-switch-validations) |
| Stage NX-OS images on Nexus Dashboard update groups | [NX-OS / Upgrade Staging](#doc/upgrades-staging) |
| Copy NX-OS images to switch bootflash directly | [NX-OS / Bootflash](#doc/upgrades-bootflash) |
| Edit interface descriptions through Nexus Dashboard | [Interface Descriptions](#doc/operations-interface-descriptions) |
| Push software telemetry configuration to switches | [Push Telemetry](#doc/operations-push-telemetry) |
| Save logins and defaults for every kind of device | [Credentials](#doc/inventory-credentials) |
| Keep lists of switches, firewalls and console servers | [Switches](#doc/inventory-switches), [Firewalls](#doc/inventory-firewalls), [Console Servers](#doc/inventory-console-servers) |
| Open sessions on switches, firewalls and console ports, or run commands on many devices | [Terminal](#doc/terminal) |
| Manage users, corporate sign-in, and software updates | [Accounts and administration](#doc/administration) |

## All documents

- **Inventory**
  - [APICs](#doc/apics): the APIC inventory.
  - [Nexus Dashboards](#doc/nexus-dashboards): the dashboard inventory and the Switch platforms table.
  - [Credentials](#doc/inventory-credentials): defaults, login domains and credential sets.
  - [Switches](#doc/inventory-switches), [Firewalls](#doc/inventory-firewalls) and
    [Console Servers](#doc/inventory-console-servers): the device lists and console connections.
- **Terminal**
  - [Terminal](#doc/terminal): interactive and manual sessions, run commands on many devices, logs.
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
- Tabs are alphabetical (**Documentation**, **Inventory**, **Operations**, **Terminal**, **Upgrades**), and **Documentation** is the page you see when you sign in.
