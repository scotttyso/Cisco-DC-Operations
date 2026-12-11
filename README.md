# Cisco DC Operations

An authenticated NiceGUI workspace for ACI pre/post diagnostics, Nexus Dashboard
image staging, NX-OS bootflash preparation, and separate interface-description
operations through Nexus Dashboard. The original three interface-only
CLI modules remain available unchanged in operation; their workflow is documented
under **Legacy Interface-only CLI** below.

## WebUI Setup

Python 3.10+ is required. NX-OS bootflash staging needs Linux and OpenSSH clients.

```bash
cd ~/scotttyso/Cisco-DC-Operations
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python automation_ui.py --create-user operator
python automation_ui.py
```

Enter the WebUI password directly at the terminal prompts (12+ characters).
Open `http://127.0.0.1:8088/`, using VS Code port forwarding for a remote host.
The WebUI account is separate from your APIC/leaf/ND automation account.
Use HTTPS for access beyond local development; see
[automation-appliance/README.md](automation-appliance/README.md).

For customer deployment on a physical Ubuntu 26.04 server, follow
[docs/deploy_ubuntu_baremetal.md](docs/deploy_ubuntu_baremetal.md). Bare-metal uses
HTTPS on port 443 by default, or 8443 when sharing an existing Nginx listener. The
standalone VM uses HTTPS on port 443. HTTP on localhost:8088 is an internal proxy
hop only. The HTTP development URL above is not the customer deployment.

See [docs/releasing.md](docs/releasing.md) for versioned releases and the
administrator WebUI update-check/CLI-install workflow.

For existing bare-metal installations, follow
[Updating and Rolling Back](docs/deploy_ubuntu_baremetal.md#updating-and-rolling-back)
for the `cisco-dc-update` administrator script, bootstrap on older releases,
source-bundle downloads, backups, installation, and validation.

### Navigation

Top-level tabs are alphabetical: **Documentation**, **Inventory**, **Operations**, **Terminal**, and **Upgrades**.
**Documentation** is the page shown after sign-in: its Start Here guide explains that the inventories must be set
up before Operations and Upgrades work, and links to a guide for every tab and workflow (the Markdown sources are in
[docs/ui/](docs/ui/)). **Inventory** has its own menu: **APICs**, **Console Servers**, **Credentials**, **Firewalls**,
**Nexus Dashboards** and **Switches**. APICs and Nexus Dashboards used to be separate tabs; their shared credentials
moved to **Inventory > Credentials**, which also holds the defaults for console servers, firewalls and switches and
additional named credential sets (private to each user). The device inventories (switches, firewalls, console servers
and the devices cabled to each console port) are shared by all users and can be filled by hand, from a CSV or Excel
upload, or (switches) pulled from an APIC or Nexus Dashboard. **Terminal** opens interactive or manual login sessions (with optional logging and idle keepalive) on switches,
firewalls, terminal servers and console ports, or runs a list of commands on many devices and saves the output to your
own per-user folder; failed console logins offer to clear the line. Under **Upgrades**, the **Upgrade workflow** dropdown
selects **ACI / APIC Checks**, **ACI / Switch Validations**, **NX-OS / Bootflash**, or
**NX-OS / Upgrade Staging**. Forms keep their state while switching workflows.
The separate **Operations** dropdown continues to select day-to-day tools.

### Theme and Accounts

The sun/moon control switches light/dark themes. Signed-in theme preferences are
saved per account and restored after sign-in or restart.

The **Account settings** button in the header provides **Change password** for
every user. A change requires the current password, a different new password of
at least 12 characters, and confirmation. Saved device credentials are preserved.
Other browser/device sessions must sign in again on their next protected action.

Administrators also have **User accounts**, where they can create operator or
administrator accounts and **Reset password** for another local WebUI account.
A reset requires a different password of at least 12 characters and confirmation,
but not the user's current password. It preserves their role, preferences, and
saved device credentials, and invalidates all their existing sessions.
Corporate OIDC passwords must be changed through the identity provider.
Operators can run automation and manage APIC inventory, but cannot create users
or reset other users' passwords. Duplicate usernames are rejected, not overwritten.
Create the initial administrator with the local `--create-user` command shown
above. That command can also reset an existing account's password without
changing its role. It invalidates existing sessions for that account.

Existing databases migrate automatically: the first-created existing account
becomes an administrator and other existing accounts become operators. All
sessions created before this upgrade must sign in again. No device credentials
or snapshots are removed by this migration.

### APIC Inventory and Credentials

1. Sign in and open **Inventory > APICs**. Set the shared **DNS Domain**, then add each APIC's display name, IP/FQDN, and certificate
   verification setting for each fabric. HTTPS certificate verification is on
   by default. Disable it explicitly only for a trusted self-signed lab APIC.
2. Under **Inventory > Credentials > APIC defaults and login domain**, enter the Login domain and username/password once, and save.
  This is your default account for all APICs. Each WebUI user has separate,
  encrypted defaults; passwords are never shared between WebUI accounts.
3. **Login domain** defaults to `local`. To use a different domain or
  account on one APIC, enable **Override shared credentials** and save that
  server's account. Disable the override to inherit the shared account again.
4. On **Upgrades / ACI / Switch Validations** (or **ACI / APIC Checks**), select the APIC. The workflow reads the shared
  account or its explicit override; no duplicate password input is required.
  Saved passwords remain blank in editors; blank password fields preserve an
  existing account on an unchanged target. Changed usernames require passwords.

Existing per-server accounts remain server overrides. Setting a new shared
default does not silently replace those accounts; disable the relevant override
to inherit the default. Changing a profile address or TLS setting
invalidates its server-specific saved credentials, not the user's shared default.
Each APIC credential set has a **Use the default login domain** checkbox (checked by default; older saved
`local` domains count as default). Default logins send just `<username>`. For another domain, the APIC REST login
uses `apic:<domain>\<username>` and SSH to the APIC and its switches uses `apic#<domain>\<username>` (one
backslash on the wire; the doubled backslash typed in a shell is only escaping). The same SSH login is used for
ACI / Switch Validations captures and ACI / APIC Checks. Login domain is part of the shared credentials or that user's
explicit server override, not a separate global profile setting.

The APIC inventory is shared by all authenticated operators. Each account's
saved credentials, snapshots, and job directories are separate. All WebUI
accounts are trusted automation operators, not read-only viewers.

The **DNS Domain** is one shared setting for all APICs/fabrics and all WebUI users,
not a per-APIC field or hard-coded Python value. It is used only
when a switch has neither an in-band nor an OOB address and its name is not already fully qualified.
Leave it blank to use the server's DNS search domains. A single unique domain in
older per-APIC settings migrates automatically. Conflicting old values produce a
warning on **Inventory > APICs** instead of choosing one; save the correct shared DNS Domain.
IP addresses and fully qualified names are never modified.

### ACI SSH Through Nexus Dashboard

ACI capture offers **Direct SSH** or **SSH via Nexus Dashboard**. The latter uses:

```text
automation server --HTTPS--> APIC (discovery)
automation server --SSH/rescue-user--> Nexus Dashboard --SSH/APIC account--> leaf or spine
```

Only CLI SSH uses the jump. APIC discovery and all ND API requests remain direct
HTTPS from the automation server. Select a saved **SSH jump dashboard** and save
its rescue-user password under **Inventory > Credentials** before running captures.
ND must already allow rescue-user SSH and outbound SSH to the switches. No SSH
service, fabric configuration, or appliance permissions are enabled by this tool.

The jump path requires Linux/OpenSSH and uses the existing bootflash SSH prompt
and authentication helpers, including host-key acceptance and legacy-crypto
fallback behavior. Review these policies for production. It opens one ND SSH
session per captured switch and serializes unproven logins until one succeeds;
an initial authentication rejection stops further attempts in that run.
Passwords are not put in SSH command arguments, global environment variables,
snapshots, or session logs. Commands remain guarded read-only commands; only temporary
CLI paging/width settings are sent for capture. Both hops are closed afterward.
The jump path has mock coverage but has not been certified against live ND/ACI.

### ACI / APIC Checks

**Upgrades / ACI / APIC Checks** runs Cisco's open-source
[ACI Pre-Upgrade Validation Script](https://github.com/datacenter/ACI-Pre-Upgrade-Validation-Script)
against a saved APIC. The script only works on an APIC (it queries the local API with `icurl`),
so the page copies the bundled copy in `aci-scripts/` to `/data/techsupport` on the APIC over
SFTP, runs it over SSH with a pseudo-terminal, answers its username/password prompts so the
password never appears on a command line, streams the output, downloads the result bundle, and
removes the files it copied. Choose the target version from the APIC's firmware repository (**Load
versions from APIC**) or type one; **API checks only** skips the checks that SSH to nodes.
The script's Python dependencies (`six`, `pexpect`) are in `requirements.txt`. `DC_ACI_SCRIPTS_DIR`
can override the bundled directory.

The bundled script version is recorded in `aci-scripts/PUV_VERSION`. The release workflow runs
`automation-appliance/scripts/update_puv_script.py --check` and **fails if upstream has published a
newer release**, so each release ships the latest script. To update, run
`python automation-appliance/scripts/update_puv_script.py`, review the diff, run the tests, and commit.
The script is Apache-2.0 licensed; its license is bundled and noted in `NOTICE.txt`.

### ACI Diagnostics

The expanded workflow discovers active **leaf and spine** switches and captures
commands through one SSH connection per switch. These defaults run on both roles:

```text
show interface brief
show environment
show module
show lldp neighbor
show isis adjacency vrf all
```

These defaults run on leaf switches only:

```text
show vpc
show port-channel summary
show endpoint summary
show mac address-table dynamic | egrep -v tun
```

**Commands by role** contains separate leaf/spine lists, one command per line.
Additional guarded `show` commands can be entered and saved per APIC using
**Save role commands**. Only the two exact previously supported queries
`moquery -c isisAdjEp -o json` and
`moquery -c epmMacEp -f 'epm.MacEp.flags*"local"' -o json` remain allowed
in addition to guarded `show` commands. Other non-show commands, redirection, chaining, and arbitrary
pipelines are rejected. The known leaf-only command families cannot be assigned
to spines. Custom show commands may be expensive or expose sensitive data; test
on one switch and review command support before running them fabric-wide.
Saved command lists automatically replace those MAC/IS-IS queries with the
original show commands for new PRE captures because moquery can time out on
customer switches. POST captures retain the commands from their PRE baseline,
including queries, so older baselines remain comparable. Capture a new PRE to
avoid rerunning queries recorded in an existing baseline.

**Cancel ACI checks** stops queued switches and subsequent commands. In-flight
APIC/SSH operations finish or reach their configured timeout before connections
are closed. The run controls remain disabled during cleanup; a cancelled run
does not save a completed snapshot.
On an SSH command timeout, capture closes the connection before any further
command. **Maximum reconnects per command** (default 1) caps retries of that
command; **Maximum reconnects per switch** (default 3) caps all reconnects across
the run for that switch, excluding the initial login. A failed command is retried
on a fresh session without rerunning earlier successful commands. If its retry
limit is reached, it remains an error and the next command is attempted on a
fresh session only if the switch budget permits. That fresh connection also
counts against the switch limit. A switch limit of 0 restores stop-on-timeout
behavior; a command limit of 0 skips timed-out commands without retrying them.
Remaining checks are **Not attempted** when the switch budget runs out. A
reconnect/login failure stops further commands rather than repeatedly trying
credentials. Direct and ND-jump SSH use these limits; cancellation stops retries.
Capture logs and optional diagnostics record retries, and command results retain
timeout history even after a successful retry. Other switches continue normally.

For SSH/prompt troubleshooting, enable **Capture settings → Record SSH diagnostics
(password-redacted)** before running a capture (preferably for one node).
The setting is off by default and affects only that run. **Inspect result**
then provides an **SSH diagnostics** tab and **Download SSH diagnostics** button.
The download includes the complete per-switch transcript, login username,
target, connection method, detected base prompt/pattern, command errors, and a
`repr` of the received tail to reveal carriage returns/ANSI/control characters.
Netmiko's timeout error supplies the actual expected pattern, while its received
session transcript preserves partial output even when `send_command` times out.
Direct and ND-jump SSH captures are supported; authentication failures also
retain available diagnostics. PRE and POST transcripts are labeled separately.
Passwords are redacted, and raw transcripts are buffered in memory rather than
written to a separate unredacted log file. Transcripts are saved in shared ACI
snapshots and included in downloaded JSON reports, so treat them as sensitive
operational data. Normal shared-capture retention/deletion applies. Older
captures cannot provide a transcript retroactively; rerun with diagnostics
enabled. Cancelled runs do not persist transcripts.

Each new PRE snapshot records its role-command lists. POST reuses those recorded
lists even if the saved configuration has since changed. Existing snapshots
without role metadata are treated as leaf-only; capture a new PRE including
spines before comparing spine results. The legacy interface-only CLI remains
leaf-only and does not use WebUI profiles or role-command settings.

Each entry is one complete command. Arbitrary pipelines and chaining remain
blocked; only the exact MAC-table pipeline shown above is permitted.
Unsupported commands are retained as errors for review;
ACI release/platform syntax has not been verified against live hardware here.

1. Select **PRE baseline**, **Leaf and spine**, and **All node IDs**, then run the checks before upgrading.
  Discovery queries active switches through APIC and collects `topSystem.inbMgmtAddr`
  and `topSystem.oobMgmtAddr`. SSH selects the in-band IP first, then OOB IP when
  no in-band address is configured, then the switch name and shared DNS Domain.
  This priority applies to direct SSH and ND jump connections. It selects the
  first configured address; connection failures do not trigger retries on other
  addresses. POST reuses the addresses saved in PRE; older PRE snapshots without
  an in-band address keep their OOB/hostname fallback. Capture a new PRE to use
  newly collected in-band addresses. The legacy interface-only CLI is unchanged.
2. Resolve all capture errors before the upgrade. Each PRE run creates a new
   immutable JSON snapshot; previous baselines are not overwritten.
3. Select **POST comparison**, the appropriate PRE snapshot, and odd/even/all or
  specific node IDs, plus the desired role. POST uses the baseline switch list without rediscovering APIC.
4. Review results, inspect individual command output/differences, and download
  the full JSON report. Capture history survives restart and includes provenance.
  ACI capture history is shared with every WebUI user, including older captures
  from per-user storage; treat its raw device output as visible to all operators.
  Administrators can delete shared ACI captures older than a chosen number of
  days. PRE baselines referenced by newer retained POST captures are preserved;
  other job and operation reports remain per-user.

PRE captures appear in the **Pre** output tab and open there by default; the
**Post** tab is populated only by a POST capture. This also applies when viewing
older saved PRE snapshots, without rerunning any device commands.

Interface results compare normalized physical-port up/down status, including
missing ports. `show environment` compares supply/module/fan identity, model, and
status; output watts, draw, capacity, and total-power values are ignored.
`show module` compares only the first module inventory/status table: module IDs,
port counts, module types, models, and statuses. Supervisor Module and System
Controller `active`/`standby` role swaps are ignored; other status changes still
require review. All later tables, including software/hardware versions and serial
numbers, are ignored in the comparison. Full raw output remains available.
This applies to both fixed 1-RU switches and modular chassis.
The default MAC show command compares unique MAC-address/port pairs, ignoring
VLANs, flags, age, type, Secure/NTFY columns, duplicate pairs, and row ordering.
The default IS-IS show command compares neighbor system IDs, states, and base
interfaces: `Ethernet1/1.74` and `Ethernet1/1.99` both map to `Ethernet1/1`.
Only the suffix after the dot is ignored; physical-interface changes require review.
Previously captured MAC `moquery` output compares `addr` and `dn`, ignoring records whose `ifId` contains
`tunnel` (case-insensitive). Other attributes and record ordering are ignored.
The MAC query response `No Mos found` is a successful empty table: it matches
another empty table, while changes to or from a populated table require review.
Its command label includes **(show mac add dyn)** for recognition.
The IS-IS `moquery` compares neighbor `sysId` (or `name` if unavailable) and
`operSt`, including duplicate-neighbor counts. Timestamps, interface/DN changes,
and other attributes are ignored. Invalid JSON or incomplete output where
`totalCount` does not match `imdata` is not treated as a match; full raw output
is retained for investigation. Legacy `show isis adjacency vrf all` baselines
use the same System ID, State, and base-interface comparison.
`show port-channel summary` matches channels by their physical member interfaces,
ignoring group/channel IDs and row/member ordering. Member flags, channel flags,
type, protocol, and membership changes still require review.
`show vpc` uses each capture's `show port-channel summary` to match vPCs by
physical members, ignoring vPC IDs and port-channel renumbering. Status,
consistency, reason (including wrapped lines), and active VLANs are compared;
global/peer-link output is also retained in the comparison. An unavailable or
ambiguous physical-member mapping is an **ERROR**, not a guessed match.
`show mac address-table dynamic | egrep -v tun` likewise resolves `poN` ports to
their physical members using each capture's `show port-channel summary`, so
port-channel renumbering after a reboot is not reported as a MAC move. If a
capture has no usable port-channel summary, the raw `poN` name is compared.
Differences print the port-channel with its members, e.g. `po4 (Ethernet1/29, Ethernet1/30)`;
this is display only and never affects the match.
Include both commands in custom leaf command lists for this comparison.
Other commands use whitespace-trimmed,
order-sensitive text diffs. **REVIEW** means output changed, not necessarily that
the device is unhealthy. **ERROR** and **NO_BASELINE** never count as a match.
There is no automatic health verdict for the extra commands. The viewer limits
individual command text to 60,000 characters; downloaded reports retain full data.

### Large-Fabric Investigation View

Each snapshot has a **switch-level** summary, such as **Investigate 3 of 300 switches**,
with separate leaf/spine counts. Several changed/failed commands on one switch
count as one affected switch. **Switches to investigate** lists node IDs, names, roles, changed-check
counts, capture errors, missing baselines, and contextual reasons. Select a leaf
and choose **View switch findings** to narrow its command findings.

Each report also provides **All-switch outputs** command links. Open a command
once to see every switch's **Difference**, **Pre**, or **Post** output together,
ordered by node ID and labeled with switch name, role, and result. These views
include every switch in the report regardless of the findings filters; the
existing individual **Inspect result** view remains available.
Long individual and aggregate report dialogs scroll vertically within the viewport.
The output tabs scroll independently while the dialog heading and tab controls
remain visible. This layout applies when opening both new and previously saved reports.

POST reports default to **Result = Needs investigation**, showing only `REVIEW`,
`ERROR`, and `NO_BASELINE` findings. Choose **REVIEW - changed output** for an
exact result filter, rather than a text search. Result, Role, Switch, Command, and search
filters combine; the result explanation changes with the selected state.
The leaf summary always covers the whole selected snapshot, regardless of filters.

- **REVIEW:** PRE and POST differ. Interface changes are shown with port and
  direction; other text changes may reflect expected counters or operational churn.
- **ERROR:** Capture/parsing failed; the affected check is not verified.
- **NO_BASELINE:** No usable PRE data exists; POST alone cannot establish a match.
- **MATCH:** Interface states or command text match PRE, not a full health verdict.
- **CAPTURED:** A PRE baseline was recorded; no POST comparison has happened.

The overview tables carry compact findings rather than full raw outputs. Use
**Inspect result** for PRE/POST/difference text. Downloads include all results and
the complete leaf summary, not just the filtered rows. Capture logs are collapsed
by default. The tests cover a synthetic fabric of 300 leaves (2,700 checks).

PRE validates credentials with APIC. POST serializes SSH until the first successful
capture; an initial authentication rejection stops further unproven logins in that
job. The new bundle has bounded connect/read timeouts and does not retry failures
automatically; rerun the affected nodes after investigation. Legacy CLI retries
are unchanged. Authentication protection is per job, not a cross-job lockout guard.

### NX-OS Upgrade Workflows

- **NX-OS / Upgrade Staging** invokes `nd_stage_nexus_updates.py`. Select a saved dashboard and click
  **Connect dashboard**, as in Push Telemetry. The WebUI reads the switch inventory
  (`/api/v1/manage/inventory/switches`: model and running software version), the available
  images (`/api/v1/manage/fabricSoftware/images`), and the existing update groups. No YAML needs
  to be entered. Then choose how to group switches:
  - **Named update groups:** pick a **Fabric**, tick its switches, type an **Update group name**,
    and click **Add update group**. Pick another fabric to add more groups; remove icons discard one.
  - **Per-switch groups:** pick a **Fabric**, tick its switches, and click **Add switches**. Each switch
    gets its own group named from the switch name (and serial suffix). Pick another fabric to add
    more switches.
  - **Existing update groups:** tick the groups to reuse and optionally add switches from the same
    fabric (see below).

  **Cloud Scale vs Silicon One:** ND does not say which NX-OS image family (`nxos64-cs` or
  `nxos64-s1`) a model needs, so **Inventory > Nexus Dashboards** has a **Switch platforms** table. Choose a
  dashboard and click **Pull models from inventory** to list every model in ND inventory; new models
  default to **Cloud Scale**, so switch Silicon One models (for example `N9364E-SG2-O`) to
  **Silicon One**. You can also type a model you plan to deploy. Existing choices are never changed by
  a later pull. NX-OS / Upgrade Staging reads this table when you connect: switches whose model is not in
  the table cannot be selected, a named or existing update group cannot mix the two families, and each
  menu only lists images of the model's family. Images named `nxos64-s1.*` are Silicon One; all other
  N9K images (including `nxos64-cs.*` and `nxos.9.*`) are Cloud Scale. The script re-checks this from
  the `platform_families` section the UI sends.

  For every distinct **switch model and running software version** among the selected switches, a menu
  lists the matching Present/Verified N9K NX-OS images found in ND (newest first) plus **Do not upgrade**. Choose one
  for each before running. All switches in a group must resolve to the same image, so put switches that
  need different images in different groups. ND does not report which image suits which model, so
  confirm each choice (for example `nxos64-cs` versus `nxos64-s1` images) against Cisco's release notes.
  Login/domain/TLS settings come from Nexus Dashboards. The default is plan-only. Applying
  creates/reuses update groups, attaches checks, and requests staging; it does not
  start the NX-OS install.

**Parallel update groups** defaults to **10** concurrent API submission workflows
(range 1-10; use 1 for sequential submission). Each workflow configures one group,
verifies its checks, optionally requests a pre-report, then requests staging.
Custom checks are prepared once before the parallel work. Each workflow has an
isolated authenticated HTTP session. Failures identify the affected groups and
make the job fail; other groups may already have been staged. There is no automatic
rollback. This limits concurrent submissions, **not** actively running ND jobs;
the script does not wait for ND completion or start NX-OS installation. Confirm
suitable capacity for your ND appliance. CLI YAML accepts `parallel_groups: 10`;
`--parallel-groups 1` overrides YAML.

**Switch execution within each group** is a separate setting that is written to each ND
update group's `execution` field. The UI default is **Parallel** (the group's switches
upgrade together, which saves time); **Serial** upgrades them one at a time and is the
script's default for CLI use (`execution: serial|parallel` in YAML, `--execution` on the
command line). With Parallel the job refuses any group containing both peers of a vPC pair,
because both would reload at once; place each peer in a different group or use Serial.

In **Existing update groups**, the groups and their switch members are loaded from the
dashboard when you click **Connect dashboard**. Groups are identified by fabric and name,
including matching names in different fabrics. Select the groups to reuse and optionally pick
**Additional switches** from the same fabric. All current members are retained. Changing
dashboards clears the selection. Membership is re-fetched during planning and immediately
before applying; changes require reconnecting. Additions must share the
fabric, target image, upgrade eligibility, and checks. Existing groups are never
automatically split, and switches in another group are not silently moved.
ND's `None` placeholder represents unassigned switches, not an existing update
group. Those switches can be added without triggering the cross-group move guard.
CLI configurations can use `existing_groups` instead of `update_groups` or
`switches.hosts`; see the commented example in
[the ND input sheet](examples/nexus_dashboard/nxos_update_groups.example.yaml).

The WebUI sends the chosen images to the script as an `image_selections` list (model, running
version, image filename), which replaces the script's `upgrade_rules` and `image_mappings`.
Models and versions are matched exactly as ND reports them (for example `N9K-C9336C-FX2` and
`10.6(3)`). A switch whose model/version has no image, or **Do not upgrade**, is skipped, but a
group mixing upgraded and skipped switches is rejected. A chosen image must still be a
Present/Verified N9K NX-OS image in ND. Standalone CLI configs can keep using the original
`upgrade_rules` (first matching rule wins; model patterns are case-insensitive shell-style
patterns; only N9K devices are eligible; quote versions) with optional `image_mappings`, or use
`image_selections`, but not both. For legacy I-train images use the complete dotted target
release, for example `target_version: "7.0.3.I7.10"` and `"7.0.3.I7.10": nxos.7.0.3.I7.10.bin`.
Verify the supported upgrade path for the specific model before running.

Named mode generates `update_groups` (members are ND serial numbers) rather than `switches.hosts`; inactive-mode
fields are ignored. Names must be unique and contain 1-48 letters, digits,
underscores, or hyphens. Empty groups and repeated switch selectors across groups
are rejected before launching the job. ND inventory resolution also rejects the
same physical switch selected through different aliases in multiple groups.
Each group must share a fabric and target image. If members require different
checks, the planner automatically splits vPC from standalone switches and 9508
from other models where needed. Standalone/non-9508 members retain the original
name; vPC subgroups get `-vpc`, and 9508 subgroups get `-9508` when model checks
differ within that topology. A subgroup can receive both suffixes.
Homogeneous groups keep their names. Generated names stay within 48 characters;
long names are shortened with a stable hash, and collisions with other input or
generated names are disambiguated. The console plan lists the final names and
members before any writes. Existing-group membership and custom-check safeguards
remain enforced: existing groups are not automatically detached, renamed, or
deleted, so switches already assigned to an old mixed group may need manual
reassignment in ND.

See [examples/nexus_dashboard/nxos_update_groups.example.yaml](examples/nexus_dashboard/nxos_update_groups.example.yaml)
for the generated input structure. In the UI, use saved dashboard credentials;
the example's login settings are only for standalone CLI use. The default remains
plan-only; applying named groups requires confirmation and stages images without
starting an NX-OS installation.
- **NX-OS / Bootflash** invokes `nxos_bootflash_stage.py` with the YAML input sheet.
  The example addresses/catalog are placeholders: replace them with your approved
  switches and upgrade paths. The automation username overrides switches.username.
  Supply switch and SCP passwords separately. When not connecting directly, select
  a saved ND SSH jump dashboard; its rescue password comes from the shared ND
  account or dashboard override, not this form. The default is dry-run. Applying can **delete old images** and
  copy new ones, using the source script's existing rules. No upgrade is started.

Both upgrade workflows require confirmation before applying changes. Use the cancel action to
terminate a running NX-OS job; cancellation does not undo completed device changes.
Saved ND credentials use shared defaults with server overrides; bootflash switch
and SCP credentials remain one separate bundle per WebUI account. Console logs
can be downloaded after a job finishes.

Both staging implementations are bundled in this repository's `nxos-scripts/`
directory. No sibling checkout is required. `DC_NXOS_SCRIPTS_DIR` can optionally
override that directory. The ND integration uses the `nxos_` custom-check
namespace and requires an explicitly supplied ND address. It creates
`nxos_mac_address` with `show mac address dynamic | sort`; an existing
`mac_address` definition is not required. Existing default or previous-prefix
checks are not renamed or deleted. All selected custom checks use a 120-second
post-update delay.
YAML may not contain passwords, vault paths, or custom SSH options. The existing
bootflash script's host-key acceptance and legacy crypto fallback remain in effect;
review those policies before using it in production.

### Nexus Dashboards and Operations

The **Operation** menu under **Operations** selects the tool to run. Its first
entry is **Nexus Dashboard - Interface Descriptions**, independent of ACI PRE/POST captures.
It does not create a baseline, run upgrade checks, or start an upgrade.

Additional tools are registered in the UI's `OPERATION_CATALOG`, each with its own
menu label and panel builder; operation-specific forms stay under their selected tool.

#### Nexus Dashboard - Push Telemetry

Select **Operations / Nexus Dashboard - Push Telemetry** to preview and push
software telemetry configuration from ND to a list of switches.

1. Select an appliance configured on **Inventory > Nexus Dashboards**. Its saved shared or
   overridden API credentials and **Rescue-user password** are used for ND.
   Choose **Direct SSH** or **SSH via Nexus Dashboard**, using the same selector
   as ACI Checks. **SSH via Nexus Dashboard** is selected by default, using the ND
   rescue-user SSH hop. Select **Direct SSH** to connect from the application server directly
   to switches for both interface discovery and telemetry push. Direct mode
   does not require the rescue-user password; the selected dashboard and its
   API credentials are still required to fetch inventory and templates.
2. Click **Connect dashboard**, choose a **Fabric**, and select one or more
   switches using the table checkboxes. Enter the switch **Switch username** and
   **Switch password**; these are separate from the ND API credentials.
   Click **Save switch credentials** to save them
   immediately, without running a preview. **Remember encrypted switch credentials**
   saves the password when you preview, not when you toggle the switch.
   **Use saved switch credentials** reuses it only when the saved username matches
   the switch username; the page shows the saved username.
   **Save selection** saves the selected switches, username, and optional source
   overrides separately from the password. After connecting, **Load saved selection**
   restores them for review, including previously saved YAML selections whose
   switches all belong to one fabric. Selections spanning multiple fabrics must
   be selected one fabric at a time. Both saved selections and credentials are
   encrypted and private to your WebUI account.
3. **Preview telemetry** reads each switch's `sourceVrfName` and `sourceInterfaceName`
   from the paged `/api/v1/manage/inventory/switches` (`additionalData`), falling back to
   `/api/v1/manage/fabrics/<fabric>` `telemetrySourceVrf` (a missing value or `mgmt` means
   `management`) when the inventory has no value. It then reads each switch's
   `/api/v1/analyze/telemetry/switchesConfig?fabricName=<fabric>&switchId=<serial>`.
   Only a valid `softwareConfiguration` is used; flow telemetry is not included.
   The template's `hardware profile dme load-interval <integer>` command is supported
   and preserved alongside its feature and telemetry configuration.
   A `management` VRF leaves the ND template unchanged.
   For `default` (as returned in inband fabrics) and `inband`, the source interface is
   taken from a user override, else the inventory `sourceInterfaceName`, else discovered
   over SSH using the selected route and the switch username and
   password. Discovery requires the switch's ND management IP to
   match exactly one interface in `show ip interface brief vrf all` (or its IPv6
   equivalent); the fabric-level `telemetrySourceInterface` is not assumed to be
   correct for every switch.
4. Review the per-switch interface and expandable configuration previews.
   To override discovery or resolve a missing/ambiguous match, expand
   **Optional source-interface overrides**, enter an interface for the selected
   switch, and preview again.
   For inband only, the `source-interface` inside
   `telemetry / destination-profile` is replaced. Other template content remains
   unchanged. An unsupported VRF or missing source-interface blocks preview.
5. Expand **Push settings** for the same controls as ACI **Capture settings**:
   **Parallel switches** defaults to **20**, adjustable from **1 to 32**;
   **SSH connection timeout (seconds)** defaults to **20**; and
   **Per-command timeout (seconds)** defaults to **90**.
   Set parallel switches to **1** for sequential pushes. Each concurrent switch
   uses its own SSH session and log, including when using the ND rescue-user hop.
   SSH timeouts also apply to preview interface discovery; preview remains sequential.
   The ND rescue-user hop runs switch SSH with `-B bond0` to bind the ND-to-switch
   connection to `bond0`, including legacy-SSH retries. This does not change the
   application-to-ND connection, direct switch SSH, or ACI Checks routing.
   Startup-config saves allow at least **300 seconds**, or the configured per-command
   timeout if larger.
   Enable **Record SSH diagnostics (password-redacted)** to capture login stages,
   the switch SSH command, prompts, received output, and an escaped transcript tail.
   This is off by default and covers both preview interface discovery and push,
   including login failures. Each switch's **SSH diagnostics** expansion appears
   immediately after its configuration log, labeled `<switch-name> | <serial> | SSH diagnostics`.
   Expand it to view or download diagnostics. Both switch and rescue-user passwords are
   redacted, but device and network details can remain; review before sharing.
   Preview diagnostics are saved in private `telemetry/<run-id>/preview-ssh.json`
   files under your account's run directory. Push diagnostics are included in the
   switch logs and JSON push report. No diagnostics are produced for a preview
   that does not require switch SSH, and earlier runs cannot be diagnosed retroactively.
6. **Push telemetry** requires confirmation and applies the reviewed configuration
   to running-config via the selected SSH route, then runs
   `copy running-config startup-config` after each successful switch push.
   **This saves the entire running configuration, including unrelated unsaved changes.**
   A switch is marked **PUSHED** only after the CLI confirms the save completed.
   Changing the switch selection, username, source overrides, dashboard
   settings, or the SSH route invalidates preview. On a CLI error,
   no new switches are started; switches already in progress finish their
   configuration and save. Switches that have not started are marked
   **NOT_ATTEMPTED**. A failed switch may have partial changes.
   A connection/login failure before configuration starts explicitly reports that
   no telemetry configuration was sent.
   A save failure is reported as **FAILED**, even though telemetry may already be
   applied to running-config; no new switches are started.
7. Watch the live log for each command and its response, prefixed with its switch
   name when concurrent output is interleaved. After the push, expand
   **Per-switch configuration logs** to review and download each switch's complete
   timestamped command/output transcript, including startup-config save output
   and any errors. Logs also record connection failures and skipped switches.
   The password-redacted log files and JSON report are stored under your private
   `runs/<account-hash>/telemetry/<run-id>/` directory in the application data directory.
   Each log has permissions `0600`; the run directory has permissions `0700`.
   Download the per-user JSON push report and preview again before retrying.

**PUSHED** means the CLI accepted the commands and confirmed the startup-config save,
not that ND received telemetry. No automatic rollback is performed. SSH host-key and legacy
crypto behavior follows the existing ND jump workflow. Validate on a noncritical
switch first; this workflow has automated mock coverage, not live ND/NX-OS certification.

#### Nexus Dashboard - Interface Descriptions

1. On **Nexus Dashboards**, add the appliance display name, HTTPS address,
  and TLS verification setting. **Shared Nexus Dashboard
  credentials** stores your default **Login domain**, username, password, and **Rescue-user password**
  for all ND appliances. Add/Edit can enable **Override shared credentials** on a
  single appliance. API and rescue passwords are different fields; the login
  domain applies to the API account, while SSH uses the fixed `rescue-user` name.
  Profiles are shared by operators, but credential defaults/overrides are private
  to each signed-in WebUI account.
2. Open **Operations**, choose **Nexus Dashboard - Interface Descriptions** from
  **Operation**, select **Nexus Dashboard appliance**, and choose **Connect dashboard**.
  The saved default or override account is used; no duplicate password form is
  needed. ND session tokens stay server-side. Changing a dashboard target/TLS setting removes saved
  profile credentials and requires reconnection.
3. Select **Fabric** and **Switch** from discovered lists, then **Load interfaces**.
  Physical Ethernet ports, including breakout ports, are listed with their current
  description, policy, and mode. Filter the table and select the required ports.
  Repeated collection records are grouped into one row per port. Conflicting
  displayed values show an **ND data note** and require a fresh interface preview;
  discovery never chooses one conflicting configuration as the update source.
4. Enter a separate value in each interface row's **New description** field.
  Select the checkbox for each edited port to include it in preview. The per-row
  trash icon explicitly clears a description; the undo icon discards that port's
  pending edit. Emptying a typed field cancels its edit rather than clearing ND.
  Unselected edits remain pending and are not applied.
5. **Preview changes** GETs each selected, edited interface's current settings and shows old
  and new descriptions. Preview never sends PUT. **Apply descriptions** requires
  confirmation naming the dashboard, fabric, switch serial, and change count.
6. Review each result and download the operation report. Test a single noncritical
  interface before using this against a live dashboard.

The filter has **Text** and **Regex** modes. Regex searches interface names, so
`1/1[4-5]` matches ports 14 and 15 and any matching breakout children; use
`1/1[4-5]$` to match only `Ethernet1/14` and `Ethernet1/15`. Invalid patterns show an
error and invalidate any existing preview. Filters and pagination preserve per-port
edits and selections; the edit count reports selected edits hidden by a filter.
Changing a row or its selection requires a new preview before applying.

Ports without an assigned policy, or with an unknown/empty mode, remain visible
but are grayed out. Their selection checkbox, description field, clear action,
and undo action are disabled; **Unavailable reason** explains why. Conflicting
policy/mode values in ND collection records also make a port unavailable.
The table-header bulk-select action selects only available filtered interfaces.

Policy and mode are rechecked on the fresh GETs used for preview and apply.
If either becomes unavailable after loading the list, the update is blocked and
no PUT is sent for that port. An unknown mode is never replaced with a guessed
access/trunk configuration.

The API adapter uses the existing ND login and switch inventory endpoints, then:

```text
GET /api/v1/manage/fabrics/<fabric>/switches/<serial>/interfaces
GET /api/v1/manage/fabrics/<fabric>/switches/<serial>/interfaces/<encoded-interface>
PUT /api/v1/manage/fabrics/<fabric>/switches/<serial>/interfaces/<encoded-interface>
```

Interface path components are encoded, including `Ethernet1%2F15%2F1`. Each PUT
contains the existing `interfaceName`, `interfaceType`, `switchId`, and a deep copy
of `configData`; only `configData.networkOS.policy.description` is changed.
VLANs, vPC membership, port-channel/LACP settings, mode, and admin state are retained.
Unrecognized GET payloads, identity mismatches, and non-Ethernet interfaces are
rejected rather than filled with guessed settings.

Apply re-GETs each interface before writing. Changes since preview produce
**CONFLICT** and skip that port. Unchanged descriptions require no PUT. A post-PUT
GET verifies ND's stored settings, producing **UPDATED** or **VERIFY_REQUIRED**.
**ERROR** indicates a failed operation; other selected ports may still succeed.
GET/PUT is not an atomic transaction, so avoid concurrent edits to the same ports.

The tool sends no separate deploy action and does not verify the switch running
configuration. Whether a PUT deploys automatically depends on your ND version and
workflow; inspect ND's pending changes and follow your approved deployment process.
API behavior has been tested with mocks, not certified against a live ND release.
Descriptions have no guessed platform length limit; ND validates release-specific
limits. Multi-interface updates have no automatic rollback. Do not blindly retry
after an uncertain network failure; reload current settings first.

Operation reports are private files under the signed-in user's `runs/.../operations`
directory and include targets, timestamps, old/new descriptions, and per-port
outcomes, not passwords/tokens. `IN_PROGRESS` after a process failure means the
result is uncertain. Completed reports are finalized by the worker even if the
browser disconnects. ND staging, Operations, and SSH-jump selectors share dashboard
inventory and the signed-in user's shared/override ND credentials. Bootflash's
switch/SCP credentials remain separate from ND API and rescue-user credentials.

### Storage and Security

- Default state: `~/.local/share/cisco-dc-automation` (`DC_AUTOMATION_DATA`).
- Default master key: `~/.config/cisco-dc-automation/vault.key`
  (`DC_AUTOMATION_KEY_FILE`). A new key is created with mode 0600 on first use.
- APIC inventory and password hashes live in a private SQLite database. Automation
  credentials use authenticated Fernet encryption; they are never included in APIC
  inventory, command arguments, or NiceGUI session storage. Password inputs are
  cleared after save/start. WebUI passwords use salted PBKDF2-SHA256 hashes.
- A secret manager can inject a Fernet key as `DC_AUTOMATION_KEY`. The server needs
  the same key after restart. Back up the state and key separately; do not commit
  either. A replacement key cannot decrypt existing saved credentials.
- Encryption protects data at rest, not a compromised application/service account
  or root. NX-OS credentials exist in that job's child-process environment while
  it runs; local administrators can inspect them. The master key environment
  variable is explicitly excluded from child jobs.
- Captured console output is redacted. The unmodified bootflash script writes raw
  received session output into its private job directory; these logs are scrubbed
  at completion. Do not assume arbitrary device output is secret-free, especially
  if a process is killed before cleanup. Reports/logs contain sensitive network
  data. Set an appropriate retention/backup policy; no automatic purge is enabled.
- WebUI sessions expire after eight hours, with login throttling. Use
  `--secure-cookies` behind HTTPS. Do not expose the development HTTP server to an
  untrusted network. User creation is admin-only in the UI; bootstrap/recovery
  resets remain available through the local `--create-user` operation.

### Standalone Appliance

This repository owns its complete Rocky Linux Packer appliance build, guest
provisioning, first-boot setup, HTTPS configuration, OVA/qcow2 export tooling,
and OpenShift deployment examples. It packages an allowlisted set of source files
from this checkout; no other application repository is cloned or needed.
See [automation-appliance/README.md](automation-appliance/README.md) for build and
deployment instructions. VM images and private build variables are not committed.

### Tests

```bash
.venv/bin/python -m unittest test_upgrade_checks test_nd_telemetry -v
```

Tests use synthetic credentials and mocked devices, plus a real local subprocess
for environment/redaction checks. They do not certify live APIC/ACI/ND operation.

---

## Legacy Interface-only CLI

These scripts take a snapshot of every leaf's physical port status (up/down) **before** the
upgrade and compare it **after** each upgrade group (odd / even node IDs). Only the problems are
shown: leaves that are not reachable and ports whose status changed.

> **Read-only.** The scripts query the APIC (GET only) and send a single `show interface brief`
> to each leaf. Nothing is configured, cleared or saved on any device.

---

## 1. What's in the folder

| File | Purpose |
|---|---|
| `aci_leaf_ifstatus_pre.py` | Run **once, before the upgrade**. Discovers all active leaves from the APIC and captures port status. |
| `aci_leaf_ifstatus_post.py` | Run **after each upgrade group**. Compares current port status to the pre capture. |
| `aci_ifstatus_common.py` | Shared code used by both scripts (do not run directly). |
| `<leaf>_ifstatus_pre.csv` | Created by pre: one per leaf, the port-status baseline. |
| `ifstatus_pre_manifest.csv` | Created by pre: leaf list (node ID, name, OOB IP), APIC and capture time. Post uses this. |
| `aci_leaf_ifstatus_pre.log` | Created by pre: run log. |

---

## 2. Prerequisites

- **Python 3.10+** and the `netmiko` library (everything else is built into Python):
  ```powershell
  cd "<path>\_Python_Scripts"
  python -m venv .venv
  .\.venv\Scripts\Activate.ps1
  pip install "netmiko>=4.0"
  ```
- **Network access** from your PC to:
  - the APIC on **HTTPS (443)** – pre script only
  - every leaf's **OOB management IP on SSH (22)** – both scripts
- **Credentials**: your `username` account. The same username/password is used for the APIC and
  for the leaves; you are prompted once per run. The password is never stored.

---

## 3. Upgrade-day workflow

```mermaid
flowchart TD
    A[Before upgrade: run PRE against the APIC] --> B[Upgrade ODD node IDs]
    B --> C[Run POST - option 1 ODD]
    C -->|Exceptions| D[Fix leaves/ports]
    D --> E[Run POST - option 3 specific nodes]
    E -->|Still exceptions| D
    C -->|All match| F[Upgrade EVEN node IDs]
    E -->|All match| F
    F --> G[Run POST - option 2 EVEN]
    G -->|Exceptions| H[Fix leaves/ports]
    H --> I[Run POST - option 3 specific nodes]
    I -->|Still exceptions| H
    G -->|All match| J[Done]
    I -->|All match| J
```

### Step 1 – PRE capture (before any leaf is upgraded)

```powershell
cd "<path>\_Python_Scripts\aci_leaf_ifstatus"
python aci_leaf_ifstatus_pre.py --apic <APIC_IP>
```
You will be prompted for username and password.

What happens:
1. Logs in to the APIC and lists every leaf with **fabric state = active** (node ID, name, OOB IP).
2. SSHes to each leaf (20 in parallel) and runs `show interface brief`.
3. Writes `<leaf>_ifstatus_pre.csv` per leaf and `ifstatus_pre_manifest.csv`.

At the end, check for any **`NO BASELINE`** lines. Those leaves could not be captured and will not
be verified by the post script. Fix access and re-run pre **before** starting the upgrade.

> **Warning:** Do **not** re-run the pre script once the upgrade has started. It overwrites the
> baseline with the current (possibly broken) state.

### Step 2 – Upgrade the ODD node IDs

Proceed with the upgrade per the change plan.

### Step 3 – POST check of the ODD group

```powershell
python aci_leaf_ifstatus_post.py
```
```
Baseline: APIC 10.x.x.x, captured 2026-10-09 14:02:11, 212 leaves
Check which leaves?  1) ODD node IDs   2) EVEN node IDs   3) Specific node ID(s)  : 1
106 odd leaves: node 101 .. 311
Username: <username>
Password for <username>:
```
**Always confirm the `Baseline:` line shows the APIC/fabric you are working on.**

### Step 4 – Fix and re-check only the affected nodes

After fixing the issues, re-check just those nodes instead of the whole group:
```
Check which leaves?  ... : 3
Node ID(s), comma or space separated (e.g. 101 or 101,103): 103 117
```

### Step 5 – Upgrade EVEN, then POST with option 2

Only move on to the even group once the odd group reports
`ALL ODD LEAVES ONLINE AND PORT STATUS MATCHES PRE.`

---

## 4. Reading the POST report

Only exceptions are printed. Example:

```
==============================================================================
 ODD leaves: 106 checked in 95s   103 match   2 with port changes   1 not checked
==============================================================================

Leaves NOT verified (offline / unreachable / no baseline):
  node 105   leaf105            UNREACHABLE   10.x.x.x: NetmikoTimeoutException

node 103  leaf103  -- 3 port change(s), 2 went down
  Port        Pre         Post        Post reason
  ----------  ----------  ----------  --------------------
  eth1/1      up          down        link-not-connected
  eth1/2      down        up          none
  eth1/49     up          (missing)

All ports match pre on node(s): 101, 107, 109, ...

ACTION REQUIRED: review the leaves/ports listed above.
```

| What you see | Meaning / what to do |
|---|---|
| `up → down` (red) | Port was up before, down now. **Investigate**: check the reason column (e.g. `link-not-connected`, `sfp-missing`, `err-disabled`). |
| `down → up` (yellow) | Port came up that was down before. Usually harmless, but confirm it's expected. |
| `(missing)` | Port exists in only one capture (e.g. breakout change, module not detected). Investigate. |
| `UNREACHABLE` | No SSH after all retries. Leaf is probably still rebooting or offline. Wait, then re-run with option 3. |
| `AUTH_FAIL` | Login rejected. Check password; after a reboot AAA may briefly reject logins. `not attempted: password rejected by another leaf` means the run stopped logging in after the first rejection (see **Retries** below). |
| `NO_BASELINE` | The leaf failed during pre (manifest capture status not `OK`) or its pre CSV is missing. It cannot be compared. |
| `CAPTURE_FAIL` | Connected but the command output could not be read/parsed. Re-run with option 3. |

Status is normalised to **up** or **down**. Anything that isn't `up` counts as `down`, so a port
that was admin-down before and is still admin-down is **not** reported.

---

## 5. Options

| Option | Script | Default | Description |
|---|---|---|---|
| `--apic IP` | pre | prompt | APIC IP or hostname. |
| `--group odd\|even` | post | prompt | Skip the menu. |
| `--username NAME` | both | prompt / `$ACI_USERNAME` | Login username. |
| `--workers N` | both | 20 | Leaves processed in parallel. |
| `--retries N` | both | 2 | Extra SSH attempts per leaf after a failure (`0` = off). |
| `--retry-delay S` | both | 15 | Seconds between attempts. |
| `--connect-timeout S` | both | 20 | SSH connect timeout. |
| `--read-timeout S` | both | 90 | Time to wait for command output. |
| `--verify-tls` | pre | off | Verify the APIC certificate (off because our APICs use self-signed certs). |

**Retries:** connection/timeout errors are always retried. In **pre**, login failures are retried
too (the APIC already validated the password). In **post**, leaves are logged in to one at a time
until one accepts the password, then the run goes parallel. If the first login attempt is rejected,
no further leaves are tried and all remaining leaves show `AUTH_FAIL`. Once the password is proven,
login failures on other leaves are retried (AAA can briefly reject logins after a reboot). This
avoids locking your account if the password was mistyped.

---

## 6. Good to know

- **One fabric at a time.** Files are written next to the scripts and every pre run overwrites
  the manifest. If you start on another fabric, the post script compares against the last fabric
  captured. Check the `Baseline:` line.
- **All physical ports** are captured (`eth1/1-54`, `eth1/1-108`, breakouts like `eth1/1/1`).
  Port-channels, SVIs, loopbacks and mgmt0 are ignored.
- **Inactive leaves** (decommissioned, maintenance, inactive) are not discovered by pre and
  are therefore not checked.
- Leaves are reached **directly from your PC** via their OOB IP (from the APIC), not through the
  APIC. Without an OOB address, the legacy CLI resolves the leaf name using the host's DNS search domains.
- The post script writes **no files**. Copy the terminal output into the change record if needed.
