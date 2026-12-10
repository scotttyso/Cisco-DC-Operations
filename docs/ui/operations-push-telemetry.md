# Operations: Nexus Dashboard - Push Telemetry

Preview Nexus Dashboard's software telemetry configuration and push it to selected switches. Add your dashboard
first ([Nexus Dashboards](#doc/nexus-dashboards)). Return to [Start Here](#doc/index).

## What it does

For each selected switch it reads the telemetry template from Nexus Dashboard, works out the source interface, shows
you the exact configuration, and, after you confirm, applies it to the switch and saves the configuration.
Flow telemetry is not included, and Nexus Dashboard's reception of the data is not verified.

## Steps

1. Open **Operations**, choose **Nexus Dashboard - Push Telemetry**, pick the **Nexus Dashboard appliance**, and
   click **Connect dashboard**.
2. Choose a **Fabric** and tick the switches. Enter the **Switch username** and **Switch password** (separate from the
   Nexus Dashboard account). Optionally save the credentials or the selection for next time.
3. Choose **SSH via Nexus Dashboard** (uses the rescue-user relay) or **Direct SSH** (this server connects to switches).
4. Click **Preview telemetry**. Review each switch's source interface and configuration. For in-band VRFs the
   source interface comes from an override, then inventory, then SSH discovery. Use **Optional source-interface
   overrides** when discovery cannot decide.
5. Expand **Push settings** if needed (parallel switches, timeouts, optional password-redacted SSH diagnostics).
6. Click **Push telemetry** and confirm. Watch the live log, then review and download each switch's log.

## Good to know

- **Pushing saves the entire running configuration to startup-config on each switch, including unrelated unsaved
  changes.**
- A switch shows **PUSHED** only after the save is confirmed. If a switch fails, switches not yet started are skipped
  (**NOT_ATTEMPTED**). There is no automatic rollback.
- Changing the selection, username, overrides, dashboard, or SSH route clears the preview.
- Try one non-critical switch first.
