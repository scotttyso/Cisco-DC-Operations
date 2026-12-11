# Inventory: Switches

The switch inventory is the list of switches you can reach from the **Terminal** tab. It can be filled from your APICs
and Nexus Dashboards, one at a time, or from a spreadsheet. Return to [Start Here](#doc/index).

## Table columns

| Column | Meaning |
| --- | --- |
| Name | The switch name (unique). |
| IP Address | The management address used to log in. |
| Vendor, Model, Serial Number | Hardware details. |
| OS | `ACI`, `NX-OS`, `IOS-XE`, `IOS` or `Other`. This decides how the login works: ACI switches use the APIC account with the `apic#<domain>\<user>` format when a login domain is set; the others use the switch credentials ([Credentials](#doc/inventory-credentials)). |
| Fabric | The fabric the switch belongs to. |
| Source | Where the row came from: an APIC, a Nexus Dashboard, `Upload` or `Manual`. |
| Credentials | A credential set chosen for this switch, or `(default)`. |
| Fallback credentials | A credential set to try if the first login is rejected (for example when TACACS is down); empty uses the Switches fallback saved in Credentials, if any. |

## Pull from an APIC or Nexus Dashboard

1. Add the controller under **Inventory > APICs** or **Nexus Dashboards** and save its credentials.
2. On **Inventory > Switches** choose it under **Pull from APIC or Nexus Dashboard** and click **Pull inventory**.
3. The active leaves and spines (APIC) or every managed switch (Nexus Dashboard) are added with name, management
   address, vendor, model, serial number, fabric and OS (`ACI` or `NX-OS`).

Pulling again updates the address, model and OS of switches already there (matched by serial number) and keeps the
credential set and notes you chose. Nothing is deleted, so remove retired switches yourself. If two fabrics have a
switch with the same name, the second is saved as `<name> (<fabric>)`.

## Add a switch or upload a spreadsheet

- **Add switch** opens a form. **Edit** (the pencil) changes the selected row and **Remove** (the trash can) deletes the
  selected rows.
- **Upload spreadsheet** accepts a `.csv` or `.xlsx` file whose first row holds the column headers. Download the **CSV
  template** or **Excel template** for the columns (Name, IP Address, Vendor, Model, Serial Number, OS, Fabric,
  Credentials, Fallback Credentials, Notes). Rows that fail validation are listed with their row number and skipped; the rest are imported.
  Existing switches are updated by serial number or name.
