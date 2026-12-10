# Upgrades: NX-OS / Bootflash

Copies NX-OS images directly to the bootflash of switches over SSH and SCP, using an input sheet you provide. It does
not use update groups and does not start an upgrade. For Nexus Dashboard staging use
[NX-OS / Upgrade Staging](#doc/upgrades-staging) instead. Return to [Start Here](#doc/index).

## What it does

For each switch in the sheet, the script removes images it no longer needs and copies the image required for the
configured upgrade path from your SCP server. It runs `nxos_bootflash_stage.py`, bundled with this application.
The default is a **dry run** that only reports what it would do.

## Steps

1. Open **Upgrades** and choose **NX-OS / Bootflash**.
2. Edit the **Bootflash YAML configuration**: the switches, the SCP server, the available images, and the upgrade
   paths. The example values are placeholders; replace them with your approved switches and images. Do not put
   passwords in the YAML.
3. Leave **Connect directly to switches** on, or turn it off and pick a Nexus Dashboard to relay SSH through its
   rescue-user shell (the rescue password comes from the saved dashboard credentials).
4. Enter the **Automation username** and the switch and **SCP server** passwords.
5. Run with **Apply staging changes** off first to review the dry run. Then turn it on, run again, and confirm.

## Good to know

- Applying can **delete old images** from bootflash as well as copy new ones.
- **Cancel job** stops the process but does not undo copies or deletions that already happened.
- The console log can be downloaded when the job ends. Passwords are redacted from logs.
