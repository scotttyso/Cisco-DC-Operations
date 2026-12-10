# Upgrades: ACI / Switch Validations

Captures read-only state from every active leaf and spine **before** an ACI upgrade (PRE) and compares it with state
captured **after** (POST). Add your APIC first ([APICs](#doc/apics)). Return to [Start Here](#doc/index).

## What it does

It asks the APIC for the active leaf and spine nodes, logs in to each switch over SSH (directly, or relayed
through Nexus Dashboard), runs a list of `show` commands, and saves the output as a snapshot. A POST capture is
compared with a chosen PRE snapshot, so you can see what changed after upgrading a group of nodes. It never changes
switch configuration.

## Default commands

Every command is a read-only `show` command run on the switch. Edit the lists under **Commands by role** (only
`show` commands are accepted). A POST capture reuses the commands recorded in its PRE baseline so the two stay
comparable.

| Command | Runs on | What it does | How PRE and POST are compared |
| --- | --- | --- | --- |
| `show interface brief` | Leaf, spine | Lists the status of every interface (up, down, and why). | Per physical Ethernet port: any status change is reported with the port and direction. |
| `show environment` | Leaf, spine | Reports power supplies, fans, and module power and temperature status. | Power supplies and fans by model and status; counters and readings are ignored. |
| `show module` | Leaf, spine | Lists the supervisor, line cards and fabric modules with their model and status. | Each module's ports, type, model and status; active/standby supervisor roles are treated as equal. |
| `show lldp neighbor` | Leaf, spine | Lists LLDP neighbors by local port, so you can see what each link connects to. | Text comparison of the neighbor table. |
| `show isis adjacency vrf all` | Leaf, spine | Lists the IS-IS (fabric underlay) adjacencies: neighbor system ID, state and interface. | Neighbor, state and base interface; hold timers and other counters are ignored. |
| `show vpc` | Leaf | Shows the vPC peer status, the peer link, and each vPC's state, consistency and active VLANs. | Each vPC is matched by its physical member ports, so a changed port-channel or vPC number is not a difference. Status, consistency, reason and active VLANs are compared. |
| `show port-channel summary` | Leaf | Lists each port-channel with its member ports and their flags. | Channels are matched by their physical members, ignoring the group and Po numbers. Member flags, type, protocol and membership changes are reported. |
| `show endpoint summary` | Leaf | Summarizes the endpoints (MAC and IP) learned on the leaf. | Text comparison of the summary. |
| `show mac address-table dynamic \| egrep -v tun` | Leaf | Lists the MAC addresses learned on local (non-tunnel) ports. | Each MAC and its port; a `poN` port is resolved to its member ports using that capture's `show port-channel summary`, so renumbering is not a difference. A MAC that moved, appeared or disappeared is reported. Differences print the port-channel with its members. |

Any other `show` command you add is compared as a whitespace-trimmed, order-sensitive text diff. `show vpc` and
`show mac address-table` need `show port-channel summary` in the same list to match port-channels; without it the
comparison falls back to the raw port-channel name.

## Steps

1. Open **Upgrades** and choose **ACI / Switch Validations**. Select the **APIC / Fabric**.
2. Choose **PRE baseline**, the roles to capture (**Leaf and spine**, **Leaf only**, **Spine only**), and which node
   IDs (all, odd, even, or a list). Odd/even lets you upgrade in two waves and check each.
3. Choose **Direct SSH** or **SSH via Nexus Dashboard** (select a dashboard; save its rescue-user password first).
4. Expand **Capture settings** for parallel switches and timeouts, then click **Run ACI checks**.
5. After upgrading nodes, choose **POST comparison**, pick the PRE baseline, and run again.

## Reading the results

- **REVIEW:** PRE and POST differ. Port-channel numbers that changed across a reboot are matched by their physical
  member ports, so renumbering alone is not reported; a MAC that moved port, appeared or disappeared is.
- **ERROR:** the capture or parsing failed, so that check is not verified.
- **NO_BASELINE:** there is no usable PRE data to compare with.
- **MATCH:** output matches PRE. This is not a full health verdict.
- **CAPTURED:** a PRE baseline was saved.

POST reports default to **Needs investigation**. **Inspect result** shows PRE, POST, and the difference;
**Download report** saves everything. The leaf summary lists the switches to investigate.

## Good to know

- **Cancel ACI checks** stops queued switches; in-flight SSH operations finish or time out first.
- Timeouts are retried on a fresh session within **Maximum reconnects per command** and **per switch**.
- Turn on **Record SSH diagnostics** (password-redacted) on one node when troubleshooting login or prompt issues.
- Reports are private to your account. Existing reports are re-evaluated with the current comparison logic when opened.
