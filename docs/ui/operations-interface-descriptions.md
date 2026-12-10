# Operations: Nexus Dashboard - Interface Descriptions

Edit physical interface descriptions on switches managed by Nexus Dashboard. It does not run upgrade checks or
start an upgrade. Add your dashboard first ([Nexus Dashboards](#doc/nexus-dashboards)). Return to
[Start Here](#doc/index).

## What it does

It reads a switch's interfaces from Nexus Dashboard, lets you edit descriptions, shows a preview, and then writes
only the description back. Policies, modes, VLANs, vPC and port-channel settings are kept as they were.

## Steps

1. Open **Operations**, choose **Nexus Dashboard - Interface Descriptions**, pick the **Nexus Dashboard appliance**,
   and click **Connect dashboard**.
2. Choose a **Fabric** and a **Switch**, then **Load interfaces**. Physical Ethernet ports, including breakout
   ports, appear with their description, policy, and mode.
3. Filter the table (**Text** or **Regex**; `1/1[4-5]$` matches only `Ethernet1/14` and `Ethernet1/15`).
4. Type a **New description** on each row and tick the row's checkbox. The trash icon clears a description; the undo
   icon discards a pending edit.
5. Click **Preview changes**. It re-reads each selected port and shows old and new text; nothing is sent yet.
6. Click **Apply descriptions** and confirm. Each port ends as **UPDATED**, **VERIFY_REQUIRED**, **CONFLICT** (it
   changed since the preview and was skipped), or **ERROR**.

## Good to know

- Ports without an assigned policy or with an unknown mode are greyed out; the **Unavailable reason** column says why.
- Updates are not atomic and have no automatic rollback. Try one non-critical port first.
- The tool sends no separate deploy action. Check Nexus Dashboard for pending changes and follow your normal
  deployment process.
- A report of each run is saved privately for your account.
