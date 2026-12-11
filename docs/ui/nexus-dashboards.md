# Nexus Dashboards

**Inventory > Nexus Dashboards** holds the Nexus Dashboard (ND) inventory and the **Switch platforms** table. Set both
up before using **Operations** or [NX-OS / Upgrade Staging](#doc/upgrades-staging). Return to
[Start Here](#doc/index).

## Nexus Dashboard inventory

1. Under **Inventory > Credentials > Nexus Dashboard defaults and login domain** (see
   [Credentials](#doc/inventory-credentials)) save your **Login domain**, username, password, and
   **Rescue-user password**. The API password and the rescue-user password are different fields. The rescue-user
   password is only needed when SSH to switches is relayed through ND.
2. Click **Add Nexus Dashboard**, enter a display name and its HTTPS address, choose whether to verify its
   certificate, and save. Use **Override shared credentials** for a dashboard that needs a different account.

The inventory is shared by operators; credentials are private to each WebUI account. Changing a dashboard's
address or TLS setting removes its saved credentials.

## Switch platforms (Cloud Scale / Silicon One)

Nexus Dashboard does not say whether a switch needs a Cloud Scale (`nxos64-cs`) or a Silicon One (`nxos64-s1`)
NX-OS image. This table records that per switch model, and
[NX-OS / Upgrade Staging](#doc/upgrades-staging) uses it to keep the two families in separate update groups and to
offer only matching images.

1. Choose a dashboard under **Nexus Dashboard to read models from** and click **Pull models from inventory**.
   Every model in its inventory is added as **Cloud Scale**. Models already in the table keep their setting.
2. **Review the pulled models and switch Silicon One models (for example `N9364E-SG2-O`) to Silicon One.**
3. To prepare for hardware you have not deployed yet, type its model under **Add a model**, choose a family, and
   click **Add model**.
4. Use the toggle on a row to change a model's family (it saves immediately) and the trash icon to remove a model.

Models that are not in the table cannot be selected on the staging page, so pull again after new switches are added
to Nexus Dashboard.
