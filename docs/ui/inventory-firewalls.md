# Inventory: Firewalls

The firewall inventory lists the firewalls you can open from the **Terminal** tab. There is no controller integration yet,
so you add them yourself. Return to [Start Here](#doc/index).

## Table columns

Name, IP Address, Vendor, Model, Serial Number, OS (for example `ASA`, `FTD`, `PAN-OS`, `FortiOS`, `Junos`; you can type
another) and **Credentials** (a credential set, or `(default)` for the Firewalls default in
[Credentials](#doc/inventory-credentials)) and **Fallback credentials** (tried if the first login is rejected).

## Add firewalls

- **Add firewall** opens a form; **Edit** changes the selected row; **Remove** deletes the selected rows.
- **Upload spreadsheet** accepts a `.csv` or `.xlsx` file whose first row holds the column headers. Download the CSV or
  Excel template for the columns (Name, IP Address, Vendor, Model, Serial Number, OS, Credentials, Fallback Credentials, Notes). Rows that fail
  validation are listed with their row number and skipped; the rest are imported and existing firewalls are updated by
  serial number or name.

Firewalls use the Firewalls default credentials, including an optional enable (privileged) password, unless you pick a
credential set on the firewall.
