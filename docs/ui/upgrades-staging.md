# Upgrades: NX-OS / Upgrade Staging

Builds Nexus Dashboard **update groups** for NX-OS switches, attaches the pre/post upgrade checks, and asks Nexus
Dashboard to **stage** the chosen NX-OS images. It does **not** start the NX-OS upgrade. Return to
[Start Here](#doc/index).

## Before you start

- Add your dashboard and credentials on [Nexus Dashboards](#doc/nexus-dashboards).
- Fill in the **Switch platforms** table there (Cloud Scale or Silicon One per model). Switches whose model is not in
  the table cannot be selected.
- Upload the NX-OS images to Nexus Dashboard. Only images that are **Present** or **Verified** are offered.

## What it does

It reads the switch inventory (model and running software version), the available images, and the existing update
groups from Nexus Dashboard. You choose the groups and, for every model and running version, the image to move to.
It then creates or reuses the update groups, attaches report checks, sets how switches in each group are upgraded,
and requests staging.

## Steps

1. Open **Upgrades** and choose **NX-OS / Upgrade Staging**. Pick the **Nexus Dashboard appliance** and click
   **Connect dashboard**.
2. Choose how to group switches:
   - **Named update groups:** pick a **Fabric**, tick its switches, type an **Update group name**, and click
     **Add update group**. Pick another fabric to add more groups.
   - **Per-switch groups:** pick a **Fabric**, tick switches, and click **Add switches**. Each switch gets its own
     group named after it. Pick another fabric to add more.
   - **Existing update groups:** tick groups already in Nexus Dashboard and optionally add switches of the same
     family. Current members are kept and cannot be removed.
3. Under **Upgrade image for each switch model and running software version**, choose an image (or **Do not upgrade**)
   for every pair. Only images that match the model's platform family are listed.
4. Set **Parallel update groups**, **Switch execution within each group**, the optional **pre-update report**, and
   **Apply staging changes**.
5. Click **Run staging**. With **Apply staging changes** off it only plans: the log lists the final groups, images,
   and checks. Turn it on, run again, and confirm to create the groups and request staging.

## Checks attached to each update group

Staging attaches report checks to every update group so that Nexus Dashboard runs them on each switch **before** and
**after** the upgrade (the group uses the advanced pre and post reports) and you can compare the results. The script
copies Nexus Dashboard's built-in checks into its own `nxos_` custom checks (for example `nxos_vPC_state`) so the
built-in checks are never changed, and gives each a **120-second** delay after the update. If a check already exists
with different contents, staging stops rather than overwriting it. The commands below are the defaults; the first
list comes from Nexus Dashboard's own check definitions.

| Check | Command | What it verifies | Applies to |
| --- | --- | --- | --- |
| `nxos_Diag_module` | `show diagnostic result module all` | No module reports FAILURE, ABORT, INCOMPLETE or ErrorDisabled diagnostic results. | All |
| `nxos_All_filesystem_free_space` | `show system internal flash` | Every filesystem is at or below 85% used. | All |
| `nxos_General_log_messages` | `show logging logfile \| egrep -i "%[A-Z_]+-[12]-" \| last 500` | Recent severity 1 and 2 log messages. | All |
| `nxos_NVRAM_log_messages` | `show logging nvram \| egrep -i "%[A-Z_]+-[123]-" \| last 500` | Recent severity 1, 2 and 3 messages saved in NVRAM. | All |
| `nxos_Management_console` | `show line console` | The console register bits are RTS, DTR and DSR. | All |
| `nxos_Module_status` | `show module` | All modules are online and pass diagnostics. | All |
| `nxos_Modules_health_and_backup_power` | `show environment` | Modules are in the ok state with backup power. | All |
| `nxos_Interface_status` | `show interface status` | The status of every interface, to compare before and after. | All |
| `nxos_Dual_supervisor_redundancy` | `show system redundancy status` | Dual-supervisor redundancy is in place. | N9K-C9508 only |
| `nxos_BGP_state` | `show bgp sessions vrf all` | BGP neighbors are Established. | All |
| `nxos_BGP_stability` | `show bgp all summary vrf all` | BGP neighbors have been up for at least 12 hours (stable). | All |
| `nxos_OSPF_state` | `show ip ospf neighbor vrf all` | OSPF neighbors are in FULL or FULL/DR state. | All |
| `nxos_OSPF_stability` | `show ip ospf neighbor vrf all` | OSPF interfaces and process uptime are stable (12 hours). | All |
| `nxos_HSRP_mgo_state_active` | `show hsrp mgo brief` | The HSRP MGO state is Active. | All |
| `nxos_HSRP_mgo_state_standby` | `show hsrp mgo brief` | The HSRP MGO state is Standby. | All |
| `nxos_vPC_state` | `show vpc` | The vPC status is Up. | vPC switches only |
| `nxos_vPC_sticky_bit` | `show system internal vpcm info global \| include ignore-case sticky` | The vPC sticky bit is False. | vPC switches only |
| `nxos_vPC_secondary_role` | `show vpc role` | The vPC role is secondary. | vPC switches only |

The script also adds three checks that have no pass or fail rule. They capture output so you can compare it before and
after in Nexus Dashboard:

| Check | Command | What it captures |
| --- | --- | --- |
| `nxos_Running_config` | `show running-config` | The full running configuration. |
| `nxos_Default_route` | `show ip route 0.0.0.0 vrf all` | The default route in every VRF. |
| `nxos_mac_address` | `show mac address dynamic \| sort` | The dynamically learned MAC addresses. |

Checks that apply to a switch are chosen automatically: vPC checks only go to vPC switches, and the redundancy check
only to N9K-C9508. That is why the page splits a group that mixes vPC and standalone switches (or 9508s and other
models): every member of a group must have the same set of checks.

## Rules the page enforces

- **Cloud Scale and Silicon One switches never share an update group**, and each menu offers only `nxos64-s1.*` images
  for Silicon One models and all other images for Cloud Scale models.
- Members of a group must share a fabric and an image. Groups that need different report checks (vPC versus
  standalone, 9508 versus other models) are split automatically (`-vpc`, `-9508` suffixes).
- A group cannot move switches out of another existing group.
- With **Parallel** execution, a group that holds both peers of a vPC pair is refused, because both would upgrade at
  once. Put each peer in a different group, or choose **Serial**.

## Parallel versus serial

- **Parallel update groups** is how many groups this application submits to Nexus Dashboard at the same time.
- **Switch execution within each group** is how Nexus Dashboard upgrades the switches inside one group:
  **Parallel** upgrades them together (faster); **Serial** one after another.

Nexus Dashboard completion is not monitored here. Watch progress in Nexus Dashboard.

## Good to know

- Staging copies images and prepares groups; start the upgrade from Nexus Dashboard when you are ready.
- Failures name the affected groups. Other groups may already be staged, and there is no automatic rollback.
- Reconnect after changing the Switch platforms table or adding switches.
