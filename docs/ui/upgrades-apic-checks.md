# Upgrades: ACI / APIC Checks

Runs Cisco's open-source **ACI Pre-Upgrade Validation Script** against an APIC so you can find problems before an
ACI fabric upgrade. Add your APIC first ([APICs](#doc/apics)). Return to [Start Here](#doc/index).

## What it does

The script (see <https://github.com/datacenter/ACI-Pre-Upgrade-Validation-Script>, bundled here at the version shown
on the page) runs many read-only checks of the fabric against a target APIC version: cluster health, firmware,
known defects, configuration that breaks upgrades, and more. Each check ends as **PASS**, **FAIL**,
**MANUAL CHECK REQUIRED**, **ERROR**, or **N/A**, with a recommended action for anything that fails.

The script only runs on an APIC. This page therefore copies it to `/data/techsupport` on the selected APIC, runs
it over SSH, streams the output into the page, downloads the result bundle, and removes the files it copied.
The script only reads fabric state; it does not change the fabric.

## What the script checks

The bundled script (v4.3.1) runs **117 checks** in four groups. Many apply only to certain current or target
releases or to certain hardware; a check that does not apply ends as **N/A**. Checks that need the target version
end as **MANUAL CHECK REQUIRED** when no target version is available. Everything is read-only. 109 checks query the
APIC API only. The 8 marked **Needs SSH** also log in to the APICs over SSH or run commands on the APIC; **API checks
only** skips exactly those.

Each check ends in one of these results:

| Result | Meaning |
| --- | --- |
| PASS | The condition was not found. |
| FAIL - OUTAGE WARNING!! | Upgrading with this condition can cause an outage. Fix it first. |
| FAIL - UPGRADE FAILURE!! | Upgrading with this condition can make the upgrade fail. Fix it first. |
| MANUAL CHECK REQUIRED | The script cannot decide; follow the recommended action and confirm yourself. |
| POST UPGRADE CHECK REQUIRED | Re-check this item after the upgrade. |
| N/A | The check does not apply to this fabric or version. |
| ERROR !! | The check itself failed (for example a query returned nothing). Investigate before trusting the result. |

The tables below list each check and what it looks at. For the fault codes, example output, and what to do about each
finding, see Cisco's [validation reference](https://datacenter.github.io/ACI-Pre-Upgrade-Validation-Script/validations/).

### General checks

Overall fabric and upgrade readiness.

| Check | What it does | Needs SSH |
| --- | --- | --- |
| Target version compatibility | Confirms the target release is a supported upgrade path from the current release (queries `compatRsUpgRel`). |  |
| Supported hardware compatibility | Finds deprecated hardware in the fabric that the target release does not support. |  |
| Remote Leaf Compatibility | Checks the requirements for remote leaf switches on the target release. |  |
| APIC CIMC Compatibility | Checks each APIC's CIMC firmware against the minimum recommended for its model on the target release. |  |
| CIMC Upgrade Order (CSCwo74485) | Reports MANUAL CHECK REQUIRED when the order of the CIMC and APIC upgrades must be reviewed (CSCwo74485). |  |
| APIC Cluster Status | Confirms the APIC cluster is Fully Fit. |  |
| Switch Fabric Membership Status | Confirms every ACI switch is in the Active state. |  |
| APIC Upgrade in Mixed-Version Fabric | Compares the current APIC release with every active leaf and spine and fails if a switch runs a different release. |  |
| NTP Status | Confirms every APIC and switch is synchronized to NTP. |  |
| Firmware/Maintenance Groups when crossing 4.0 Release | When upgrading across 4.0, checks that firmware and maintenance groups were consolidated into switch update groups. |  |
| Features that need to be Disabled prior to Upgrade | Finds features that must be disabled before an upgrade, such as running App Center apps and locked config zones. |  |
| Switch Upgrade Group Guidelines | Checks that the switch update groups follow the ACI Upgrade Guide guidelines. |  |
| Mini ACI Upgrade to 6.0(2)+ | Flags virtual (Mini ACI) APICs that must be redeployed to reach 6.0(2) or later. |  |
| Post Upgrade Callback Integrity | Compares object counts of existing and newly created classes to find an incomplete post-upgrade data conversion. |  |
| 32 and 64-Bit Firmware Image for Switches | For targets 6.0(2) or later, checks that both the 32-bit and 64-bit switch images are in the APIC. |  |
| Fabric Link Redundancy | Finds leaves connected to a single spine (or tier-2 leaves to a single tier-1 leaf), which lose traffic when that link's switch upgrades. |  |
| APIC downgrade compatibility when crossing 6.2 release | Warns about the architecture change that limits downgrades once a fabric is on 6.2(1) or later. |  |
| svccore excessive data check | Finds an excessive number of `svccoreCtrlr` or `svccoreNode` objects that make the APIC GUI hang. |  |
| APIC Target version image and MD5 hash | Verifies the target APIC image in the firmware repository has the same MD5 hash on every APIC, so a corrupted transfer does not fail the upgrade. | Yes |
| APIC Database Size | Checks that the APIC database shards are within the expected size, since database conversion time drives upgrade duration. | Yes |
| APIC OOB Connectivity check | Checks each APIC can reach its peer APICs over OOB; from 6.0(2) an unreachable peer silently fails to start its upgrade (CSCwu91693). | Yes |

### Fault checks

Active faults known to cause upgrade problems. The fault codes are part of the check names.

| Check | What it does | Needs SSH |
| --- | --- | --- |
| APIC Disk Space Usage (F1527, F1528, F1529 equipment-full) | Finds APIC disk space faults; a full APIC disk can make the upgrade fail. |  |
| Switch Node /bootflash usage | Finds switch `/bootflash` usage faults that can make a switch upgrade fail. |  |
| Switch SSD Health (F3073, F3074 equipment-flash-warning) | Finds leaf and spine flash SSD lifetime faults (80% and 90% of endurance used). |  |
| Config On APIC Connected Port (F0467 port-configured-for-apic) | Finds EPG or policy deployed on a port where an APIC is connected. |  |
| L3 Port Config (F0467 port-configured-as-l2) | Finds ports that have L3 policy deployed while the port is configured as L2. |  |
| L2 Port Config (F0467 port-configured-as-l3) | Finds ports that have L2 policy deployed while the port is configured as L3. |  |
| L3Out Subnets (F0467 prefix-entry-already-in-use) | Finds L3Out subnets that conflict with a prefix that is already in use. |  |
| Encap Already In Use (F0467 encap-already-in-use) | Finds VLAN encapsulations that are deployed more than once on the same leaf. |  |
| Access (Untagged) Port Config (F0467 native-or-untagged-encap-failure) | Finds ports with conflicting access (untagged or native) encapsulations that older releases accepted. |  |
| BD Subnets (F1425 subnet-overlap) | Finds bridge domain subnets that overlap another subnet in the same VRF. |  |
| BD Subnets (F0469 duplicate-subnets-within-ctx) | Finds the same IP address or subnet deployed more than once within a VRF. |  |
| VMM Domain Controller Status | Finds VMM controllers that are offline. |  |
| VMM Domain LLDP/CDP Adjacency Status | Finds VMM domain LLDP/CDP adjacency failures that appear with on-demand or immediate resolution. |  |
| Different infra VLAN via LLDP (F0454 infra-vlan-mismatch) | Finds ports receiving LLDP from another fabric with a different infra VLAN; disable LLDP on back-to-back inter-fabric links. |  |
| HW Programming Failure (F3544 L3Out Prefixes, F3545 Contracts, actrl-resource-unavailable) | Finds switches that failed to program L3Out prefixes or contracts into hardware. |  |
| Scalability (faults related to Capacity Dashboard) | Finds threshold-crossed faults from the Capacity Dashboard (`eqptcapacityEntity`). |  |
| Fabric Port Status (F1394 ethpm-if-port-down-fabric) | Finds fabric ports that are admin up but operationally down after having been up. |  |
| Equipment Disk Limits | Finds switch or APIC partitions whose usage has crossed a threshold. |  |
| APIC VMM inventory sync fault (F0132) | Finds VMM controllers whose inventory sync is only partial. |  |
| APIC Storage Inode Usage (F4388, F4389, F4390 equipment-full) | Finds APIC inode usage faults; running out of inodes can make the upgrade fail. |  |
| Switch RTC Battery Voltage (F2421 equipment-diags-failed) | Finds switches reporting a low real-time-clock battery voltage. |  |
| Certificate Expiration Check | Finds ACI certificates (keyrings, trust points, SAML, factory) that are expiring or expired. |  |
| Standby APIC Disk Space Usage | Checks disk usage on standby APICs, which are not monitored for faults. | Yes |
| APIC SSD Health | Finds APIC SSD wearout faults (little media life remaining). | Yes |

### Configuration checks

Configuration that breaks or behaves differently across an upgrade.

| Check | What it does | Needs SSH |
| --- | --- | --- |
| VPC-paired Leaf switches | Lists vPC-paired leaves so you can confirm data-plane redundancy while each node is upgraded (MANUAL CHECK REQUIRED). |  |
| Overlapping VLAN Pools | Finds VLAN blocks that overlap across different VLAN pools used by the same EPG, which can cause forwarding problems. |  |
| L3Out MTU | Checks L3Out interface MTU values, which must match the connected routers. |  |
| BGP Peer Profile at node level without Loopback | Finds BGP peer profiles set at node level without a loopback, which must be fixed before upgrading to 4.1(2) or later. |  |
| L3Out Route Map import/export direction | Finds route map (route profile) direction mistakes that must be fixed before upgrading to 4.1(1) or later. |  |
| L3Out Route Map Match Rule with missing-target | Finds combinable route maps with a match rule in the `missing-target` state, which must be fixed before 5.2(8) or 6.0(2) and later. |  |
| L3Out Loopback IP Overlap With L3Out Interfaces | Finds L3Out loopback IPs that overlap an L3Out interface subnet on the same leaf and VRF, where only one is deployed. |  |
| Intersight Device Connector upgrade status | Checks that an Intersight Device Connector upgrade is not in progress, which could fail when an APIC upgrade starts. |  |
| ISIS Redistribution metric for MPod/MSite | Finds an ISIS redistribution metric (`isisDomPol`) that is not below 63, which can disrupt traffic when spines upgrade in Multi-Pod and Multi-Site fabrics. |  |
| POD PTEP Overlap with External Routable TEP Pool | Finds a Multi-Pod data-plane TEP that conflicts with an address from an external routable TEP pool. |  |
| BGP route target type for GOLF over L2EVPN | Finds GOLF explicit route targets that must use the `route-target` community type before upgrading to 4.2 or later. |  |
| APIC Container Bridge IP Overlap with APIC TEP | Finds an App Center container bridge subnet (default 172.17.0.1/16) that overlaps the APIC TEP pool. |  |
| Per-Leaf Fabric Uplink Limit | Finds leaves over the per-leaf fabric uplink limit that is enforced from release 6.0. |  |
| OoB Mgmt Security | Checks the OoB management EPG's contracts and subnets, since APIC access (ICMP, SSH, HTTPS) can otherwise be blocked after an upgrade. |  |
| EECDH SSL Cipher | Finds the EECDH SSL cipher disabled in the Pod Management Access policy. |  |
| BD and EPG Subnet Scope Consistency | Finds BD and EPG subnets whose Private, Public or Shared scopes are inconsistent. |  |
| Unsupported FEC Configuration For N9K-C93180YC-EX | Finds N9K-C93180YC-EX ports configured with an unsupported FEC mode (CONS16-RS-FEC or IEEE-RS-FEC). |  |
| CloudSec Encryption Deprecated | Finds CloudSec encryption in use, which is deprecated from 6.0(6). |  |
| Out-of-Service Ports | Finds operationally up ports that policy marks out of service (`fabricRsOosPath`, blacklist usage). |  |
| HTTPS Request Throttle Rate | Finds an HTTPS request throttle above the maximum supported from 6.1(2): 40 requests per second (2400 per minute). |  |
| Global AES Encryption | Checks Global AES Encryption is enabled so a backup taken before the upgrade includes encrypted passwords. |  |
| Service Graph BD Forceful Routing | Finds service-graph bridge domains that route on IP headers from 6.0(2), even for bridged traffic. |  |
| AVE End-of-Life | Finds Cisco ACI Virtual Edge (AVE) domains, which are end of support for 6.0 and later. |  |
| Shared Services with vzAny Consumers | Finds shared-service contracts with vzAny as consumer, whose policy TCAM use can grow after an upgrade (rule expansion). |  |
| Shared Services Providers with Preferred Group enabled | Finds preferred-group members that provide shared-service contracts, which are exposed to CSCvm63145 and CSCvv51121. |  |
| Atomic Counter Configuration | Finds atomic counter policies: they are deprecated from 6.1(2), the TEP-to-TEP scale limit is 1600, and endpoint-to-endpoint policies need manual review before rollback. |  |

### Known defect checks

Conditions affected by specific Cisco bugs (CSC IDs) for the current and target releases.

| Check | What it does | Needs SSH |
| --- | --- | --- |
| EP Announce Compatibility | CSCvi76161: finds leaves on pre-12.2(4p) or 12.3(1) releases that are upgrading to 13.2(2) or later and may send an unexpected EP announce. |  |
| Eventmgr DB size defect susceptibility | CSCvn20175 / CSCvt07565: finds a large eventmgr database that can make the APIC upgrade stall or run very long. |  |
| Contract Port 22 Defect | CSCvz65560: finds contracts using TCP port 22 that can be disabled or mis-programmed when upgrading to 5.0 or later. |  |
| telemetryStatsServerP Object | Finds `telemetryStatsServerP` objects with an APIC collector location, which are removed from 5.2(3). |  |
| Link Level Flow Control | CSCvo27498: finds vPC pairs whose member ports can go down after the first leaf upgrades to 15.2(7f), because of incorrect flow-control signaling. |  |
| Internal VLAN Pool | Finds VLAN blocks used for front-panel ports that must be set to external (on the wire) before upgrading to 4.2(6) or later. |  |
| FabricDomain Name | CSCwf80352: finds fabric names containing `#` or `;`, which stop switches joining after an upgrade to 6.0(2). |  |
| Spine SUP HW Revision | FN74050: finds spine SUP-A+ and SUP-B+ part numbers affected by the field notice. |  |
| SUP-A/A+ High Memory Usage | Finds N9K-SUP-A and SUP-A+ supervisors that will run with constantly high memory from 6.0(3). |  |
| fvUplinkOrderCont with blank active uplinks definition | CSCvr96408: finds `fvUplinkOrderCont` objects created with an empty `active` value. |  |
| CoS 3 with Dynamic Packet Prioritization | CSCwf05073: finds the configuration where ACI assigns CoS 3 to traffic leaving front ports. |  |
| N9K-C93108TC-FX3P/FX3H Interface Down | CSCwh81430: finds N9K-C93108TC-FX3P and FX3H switches whose RJ45 ports may not come up. |  |
| Invalid fabricPathEp Targets | CSCwh68103: finds `fabricPathEp` objects created with invalid DN formats. |  |
| LLDP Custom Interface Description Defect | CSCwf00416: finds custom interface descriptions that can override the port topology DN. |  |
| Route-map Community Match Defect | CSCwb08081: finds route maps with a community match but no prefix-list match, where the set clause may not apply. |  |
| L3out /32 Static Route and BD Subnet Overlap | CSCwb91766: finds L3Out /32 static routes overlapping BD subnets in a VRF, which reach the RIB but not the FIB. |  |
| FC/FCOE support removed for -EX platforms | Finds -EX leaf switches running FC/FCoE when the target release removes support for them. |  |
| vzAny-to-vzAny Service Graph when crossing 5.0 release | Finds vzAny-to-vzAny contracts with a service graph, which can see a short disruption when upgrading across 5.0. |  |
| Nexus 950X FM or LC Might Fail to boot after reload | Finds Nexus 950X fabric or line modules with a degrading clock signal component that may not boot after a reload. |  |
| Stale Decomissioned Spine | CSCwf58763: finds `fabricRsDecommissionNode` objects that remove spine nodes from leaves after an upgrade. |  |
| N9K-C9408 Platform Model | CSCwk77800: finds N9K-C9408 chassis that report the supervisor PID `N9K-C9400-SW-GX2A`. |  |
| PBR High Scale | CSCwi66348: finds leaves with a high PBR scale that can take very long to bootstrap after an upgrade. |  |
| Standby SUP Image Sync | CSCwa44220: finds modular chassis whose standby supervisor cannot install switch images larger than 2 GB. |  |
| ISIS DTEPs Byte Size | CSCwp15375: finds an ISIS database large enough that dumping it with a `show` command crashes the switch. |  |
| Policydist configpushShardCont crash | Finds stale Policydist transaction-tracking objects that can crash the process. |  |
| Auto Firmware Update on Switch Discovery | CSCwe83941: finds Auto Firmware Update on Switch Discovery enabled, which can cause problems for newly added switches on certain releases. |  |
| Rogue EP Exception List missing on switches | CSCwp64296: finds Rogue/COOP exception-list entries that can be lost when spines upgrade to 6.0(3) or later. |  |
| N9K-C9408 with more than 5 N9K-X9400-16W LEMs | CSCws82819: finds N9K-C9408 switches with more than five N9K-X9400-16W LEMs that boot-loop on affected 16.x releases. |  |
| Inband Management Policy Misconfiguration | CSCwh80837: finds `mgmtRsInBStNode` policies that are modified on switches during an APIC upgrade from 6.0(4c). |  |
| BGP Timer Policy Already Existing (F0467 bgpProt-policy-already-existing) | CSCwt78235: finds F0467 faults with `bgpProt-policy-already-existing`. |  |
| WRED with Affected FM Models | CSCwt50713: finds WRED enabled with specific fabric module models, where a spine can crash on affected 6.1(x) and 6.2(x) releases. |  |
| N9K-C93180YC-FX3 Switch Memory Less Than 32GB | Finds N9K-C93180YC-FX3 switches with less than 32 GB of memory, the minimum for ACI mode (CSCwm42741). |  |
| Stale dbgacEpgSummaryTask Objects | CSCwt69100: finds a stale `dbgacEpgSummaryTask` object that can crash policymgr on all APICs. |  |
| InfraVLAN Overlap in Access Policy VLAN Pools | CSCwt58626: finds the infra VLAN overlapping an access-policy VLAN pool (fault F4701) for target releases 6.1(3f) to 6.2(1g). |  |
| Port Tracking Minimal Uplink Zero | CSCwp91797: finds port tracking with `minLink` set to zero, where vPC member ports can stay down after a reload. |  |
| Host Interface Policy Set to Auto | Finds interface speed policies set to auto instead of `Inherit`, where links may not come up after an upgrade. |  |
| FX3 Breakout Port Transceiver and Fec mode Compatibility Check | CSCww67193: finds YC-FX3 and TC-FX3 leaves with breakout on ports 49-52 and an incompatible transceiver or FEC mode. |  |
| vnsRsCIfAtt Deprecation Check | CSCwr51759: finds L4-L7 device cluster interfaces missing their concrete interface attachment after upgrading to 6.0(3d) or later. |  |
| Service EP Flag without PBR | CSCwi17652: finds service devices without PBR that have `service-ep` enabled. |  |
| APIC Connected Port VLAN Override (CSCwn64461) | CSCwn64461: finds user VLAN configuration overriding the infra VLAN on a leaf port connected to an APIC. |  |
| NX-OS IPN Multicast RPF Defect (CSCwt59437) | CSCwt59437: finds NX-OS IPN devices on releases where multicast RPF can point at a local loopback. |  |
| vzAny Service Graph on Stretched VRF | CSCwn95571: finds vzAny service graphs on stretched VRFs that fail a new multisite validation from 6.1(4). |  |
| App Center deprecation when crossing 6.1(2) | Finds App Center apps that cannot be hosted after crossing 6.1(2), where the APIC app infrastructure is removed. |  |
| Observer Database Size | CSCvw45531: finds Observer DME database files that have grown very large. | Yes |
| Multi-Pod Modular Spine Bootscript File | CSCwr66848: finds Multi-Pod modular spines missing `/bootflash/bootscript`, which breaks inter-pod traffic after upgrading to 6.1(4h). | Yes |
| APIC CA Cert Validation | CSCvy35257: finds APICs with a corrupted CA certificate after a backup was imported without AES encryption. | Yes |

## Steps

1. Open **Upgrades** and choose **ACI / APIC Checks**.
2. Select the **APIC / Fabric**. Its saved credentials are used for the SSH session and for the script's own login.
3. Click **Load versions from APIC** to list the APIC images in its firmware repository, then choose the **Target APIC
   version**. You can also type a version such as `6.1(3f)`.
4. Optionally turn on **API checks only** to skip the checks that log in to the nodes over SSH, and adjust the
   **Script timeout**.
5. Click **Run APIC checks** and confirm. The output streams into the log; **Cancel** stops the run.
6. When it finishes, read the summary counts and the log. Use **Download log** and **Download result bundle**; the
   bundle is what Cisco TAC asks for when you open a case about a flagged check.

## Reading the results

Fix every check marked **FAIL** or **ERROR**, and review **MANUAL CHECK REQUIRED** items, before upgrading. Each
check is documented at <https://datacenter.github.io/ACI-Pre-Upgrade-Validation-Script/>.

## Good to know

- The APIC account needs admin-level access to the APIC shell and SFTP. Without API-only, the script also uses it to
  reach the nodes over SSH.
- Run it again after fixing issues; the results are a point-in-time view.
- The bundled script is refreshed when this application publishes a new release.
