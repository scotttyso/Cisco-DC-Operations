import ast
import asyncio
import contextlib
import importlib.util
import inspect
import hashlib
import io
import json
import os
import re
import sqlite3
import threading
import subprocess
import sys
import tempfile
import tarfile
import time
import unittest
import zipfile
import yaml
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from types import SimpleNamespace

from secure_profiles import ProfileStore, normalize_apic, profile_credential_values
import aci_ifstatus_common as common
from oidc_auth import OIDCLoginError, create_oidc_client, role_from_claims, validate_oidc_config
import release_updates
from release_updates import RELEASES_API, install_instructions, latest_release, release_details
from aci_checks import (capture_snapshot, compare_snapshots, delete_old_snapshots, filter_results,
                        load_snapshots, save_snapshot, select_leaves, snapshot_results, summarize_results)
from nxos_jobs import NXJob, nd_switch_selection, reject_plaintext_passwords, validate_bootflash_config
from nd_interfaces import InterfaceDescriptions, description_payload, filter_interface_rows, interface_path


class JumpConnectionTests(unittest.TestCase):
    @patch("aci_jump.jump_helpers")
    def test_jump_uses_rescue_user_and_never_places_passwords_in_commands(self, helpers):
        from unittest.mock import MagicMock
        from aci_jump import NexusDashboardSSH
        session = MagicMock()
        session._capture_prompt.side_effect = ["rescue@nd $", "leaf101#"]
        session.cmd.return_value = "output"
        helpers.return_value = {"SwitchStager": MagicMock(return_value=session), "StageError": RuntimeError,
                                "ND_GENERIC_PROMPT": r"[$#>]", "SWITCH_GENERIC_PROMPT": r"leaf101#",
                                "LEGACY_ERR_RE": common.re.compile("invalid key length"), "LEGACY_SSH_OPTIONS": []}
        connection = NexusDashboardSSH("leaf101.corp.test", "apic:TACACS\\netops", "switch-secret",
                                       {"host": "nd.corp.test", "password": "rescue-secret"}, 20)
        self.assertIn("rescue-user", session._spawn.call_args.args[0])
        command = session.child.sendline.call_args.args[0]
        self.assertIn("leaf101.corp.test", command)
        self.assertNotIn("-B", command)
        self.assertNotIn("switch-secret", command)
        self.assertNotIn("rescue-secret", command)
        self.assertEqual(session._authenticate.call_args_list[0].args[0], "rescue-secret")
        self.assertEqual(session._authenticate.call_args_list[1].args[0], "switch-secret")
        self.assertEqual(connection.send_command("show module", read_timeout=90), "output")
        import pexpect
        session.cmd.side_effect = pexpect.TIMEOUT("timeout")
        with self.assertRaises(common.ReadTimeout):
            connection.send_command("show module", read_timeout=90)
        session.cmd.side_effect = None
        with self.assertRaises(RuntimeError):
            connection.send_command("reload", read_timeout=90)
        connection.disconnect()
        session.disconnect.assert_called_once()

    @patch("aci_checks.capture_leaf_commands")
    @patch("aci_checks.ApicClient")
    def test_jump_applies_only_to_ssh_and_auth_rejection_stops_further_nodes(self, client_type, capture):
        from netmiko.exceptions import NetmikoAuthenticationException
        client_type.return_value.get_class.side_effect = [[
            {"id": str(node), "name": f"leaf{node}", "role": "leaf"} for node in range(101, 105)], []]
        capture.side_effect = NetmikoAuthenticationException("ND rejected SSH credentials")
        profile = {"id": "fabric", "address": "apic.corp.test", "verify_tls": True, "domain": "TACACS"}
        jump = {"host": "nd.corp.test", "password": "rescue-secret"}
        snapshot = capture_snapshot(profile, "netops", "switch-secret", jump=jump)
        client_type.assert_called_once_with("apic.corp.test", verify_tls=True)
        client_type.return_value.login.assert_called_once_with("apic:TACACS\\netops", "switch-secret")
        capture.assert_called_once()
        self.assertEqual(capture.call_args.args[1], "apic#TACACS\\netops")
        self.assertEqual(capture.call_args.kwargs["jump"], jump)
        self.assertEqual(snapshot["ssh_connection"], "nexus_dashboard")
        self.assertNotIn("rescue-secret", str(snapshot))

    def test_inventory_credentials_preserve_blanks_but_not_changed_targets(self):
        existing = {"username": "netops", "password": "api-secret", "rescue_password": "rescue-secret"}
        self.assertEqual(profile_credential_values(existing, "netops", ""), existing)
        self.assertEqual(profile_credential_values(existing, "netops", "", target_changed=True), {})
        self.assertEqual(profile_credential_values(existing, "netops", "", "new-rescue")["rescue_password"], "new-rescue")
        with self.assertRaises(ValueError):
            profile_credential_values(existing, "other-user", "")


class ApicLoginDomainUITests(unittest.TestCase):
    def build(self, existing, kind="apic"):
        import automation_ui as web
        from nicegui import ui
        from nicegui.client import Client
        stack = contextlib.ExitStack()
        stack.enter_context(Client(ui.page("/_domain_test")))
        stack.enter_context(patch.object(web, "owner", return_value="operator"))
        store = stack.enter_context(patch.object(web, "STORE", create=True))
        store.credential_scope.return_value = "scope"
        store.credentials.return_value = existing
        store.shared_credentials.return_value = {}
        with ui.column():
            credentials = web.InventoryCredentials(kind)
        return stack, credentials

    def test_apic_credentials_offer_a_default_domain_checkbox(self):
        stack, credentials = self.build({})
        with stack:
            self.assertTrue(credentials.use_default_domain.value)
            credentials.username.value, credentials.password.value = "netops", "synthetic-secret"
            self.assertEqual(credentials.values()["domain"], "local")
            credentials.use_default_domain.value = False
            with self.assertRaisesRegex(ValueError, "Enter the login domain"):
                credentials.values()
            credentials.domain.value = "TACACS"
            self.assertEqual(credentials.values()["domain"], "TACACS")
        stack, credentials = self.build({"username": "netops", "password": "x", "domain": "TACACS"})
        with stack:
            self.assertFalse(credentials.use_default_domain.value)
            self.assertEqual(credentials.domain.value, "TACACS")
        stack, credentials = self.build({"username": "netops", "password": "x", "domain": "local"})
        with stack:
            self.assertTrue(credentials.use_default_domain.value)
        stack, credentials = self.build({}, kind="dashboard")
        with stack:
            self.assertIsNone(credentials.use_default_domain)


class AccountUITests(unittest.IsolatedAsyncioTestCase):
    async def test_admin_reset_ui_validates_clears_secrets_and_revokes_target_sessions(self):
        import automation_ui as web
        from nicegui import ui
        from nicegui.client import Client

        async def click(button):
            handler = next(listener.handler for listener in button._event_listeners.values()
                           if listener.type == "click")
            await inspect.getclosurevars(handler).nonlocals["callback"]()

        async def io_bound(function, *args):
            if function.__name__ == "reset_password":
                self.assertEqual(new.value, "")
                self.assertEqual(confirmation.value, "")
                self.assertFalse(button.enabled)
            return function(*args)

        with tempfile.TemporaryDirectory() as directory, Client(ui.page("/_account_reset_test")) as client:
            store = ProfileStore(Path(directory) / "data", Path(directory) / "vault.key")
            store.add_user("admin", "admin-web-password")
            store.create_user("admin", "engineer", "engineer-password")
            admin_storage = {"username": "admin", "auth_version": store.user("admin")["auth_version"],
                             "authenticated_at": web.time.time()}
            storage = dict(admin_storage)
            with patch.object(web, "STORE", store, create=True), \
                    patch.object(web, "app", SimpleNamespace(storage=SimpleNamespace(user=storage))), \
                    patch.object(web.run, "io_bound", side_effect=io_bound), \
                    patch.object(web, "notify_error") as error, \
                    patch.object(ui, "notify") as notify, \
                    patch.object(ui.navigate, "to") as navigate:
                with ui.column() as container:
                    web.users_dialog()
                elements = list(client.elements.values())
                target = next(item for item in elements if item._props.get("label") == "User account")
                new = next(item for item in elements if item._props.get("label") == "New password")
                confirmation = next(item for item in elements if item._props.get("label") == "Confirm new password")
                button = next(item for item in elements if item._props.get("label") == "Reset password")
                self.assertEqual(target.options, ["engineer"])
                next(item for item in elements if item._props.get("label") == "New username").value = "new-user"
                for label in ("Initial password", "Confirm initial password"):
                    next(item for item in elements if item._props.get("label") == label).value = "new-user-password"
                await click(next(item for item in elements if item._props.get("label") == "Create user"))
                self.assertEqual(target.options, ["engineer", "new-user"])
                notify.reset_mock()
                await click(button)
                self.assertIn("Select a user", str(error.call_args.args[0]))
                target.value = "engineer"
                new.value, confirmation.value = "replacement-password", "mismatch"
                await click(button)
                self.assertIn("do not match", str(error.call_args.args[0]))
                self.assertTrue(button.enabled)
                self.assertTrue(store.authenticate("engineer", "engineer-password"))
                storage["auth_version"] = -1
                new.value = confirmation.value = "replacement-password"
                await click(button)
                self.assertIn("Session expired", str(error.call_args.args[0]))
                self.assertTrue(store.authenticate("engineer", "engineer-password"))
                storage.update(admin_storage)
                error.reset_mock()
                new.value = confirmation.value = "replacement-password"
                await click(button)
                error.assert_not_called()
                notify.assert_called_once()
                self.assertTrue(store.authenticate("engineer", "replacement-password"))
                self.assertEqual(storage, admin_storage)
                self.assertTrue(button.enabled)
                storage.update(username="engineer", auth_version=0)
                with self.assertRaisesRegex(ValueError, "Session expired"):
                    web.owner()
                navigate.assert_called_with("/login")
                container.delete()


class ACIReportUITests(unittest.TestCase):
    def test_individual_inspection_offers_ssh_diagnostics_preview_and_full_download(self):
        import automation_ui as web
        from nicegui import ui
        from nicegui.client import Client
        transcript = "SSH transcript\n" + "received output\n" * 5000
        snapshot = {"id": "diagnostic-pre", "phase": "pre", "captured_at": "2026-11-05", "group": "all",
                    "apic_id": "fabric", "apic": "192.0.2.1",
                    "role_commands": {"leaf": ["show vpc"], "spine": ["show module"]},
                    "nodes": [{"leaf": {"node_id": "101", "name": "leaf101"}, "error": "",
                               "ssh_diagnostics": {"session_log": transcript},
                               "commands": {"show vpc": {"status": "ERROR", "output": "ReadTimeout"}}}]}
        with Client(ui.page("/_aci_ssh_diagnostics_test")) as client, \
                patch.object(web, "owner", return_value="admin"), \
                patch.object(web, "STORE", create=True) as store, \
                patch.object(web, "load_snapshots", return_value=[snapshot]), \
                patch.object(web, "dashboard_picker", side_effect=lambda label: ui.select({}, label=label)), \
                patch.object(ui.download, "content") as download:
            store.apics.return_value = [{"id": "fabric", "address": "192.0.2.1"}]
            store.user.return_value = {"role": "operator"}
            web.aci_panel(ui.select({"fabric": "Fabric"}, value="fabric"))
            checkbox = next(item for item in client.elements.values()
                            if getattr(item, "text", "") == "Record SSH diagnostics (password-redacted)")
            self.assertFalse(checkbox.value)
            history = next(item for item in client.elements.values() if item._props.get("label") == "Snapshot")
            history.value = snapshot["id"]
            table = next(item for item in client.elements.values() if isinstance(item, ui.table) and item.row_key == "id")
            table.selected = table.rows[:1]
            def click(label):
                button = next(item for item in client.elements.values() if item._props.get("label") == label)
                handler = next(listener.handler for listener in button._event_listeners.values() if listener.type == "click")
                inspect.getclosurevars(handler).nonlocals["callback"]()
            click("Inspect result")
            self.assertTrue(any(item._props.get("name") == "SSH diagnostics" for item in client.elements.values()
                                if isinstance(item, ui.tab)))
            click("Download SSH diagnostics")
            self.assertIn(transcript, download.call_args.args[0])
            self.assertEqual(download.call_args.kwargs["filename"], "aci-diagnostic-pre-node-101-ssh.txt")

    def test_long_individual_report_scrolls_and_query_labels_are_display_only(self):
        import automation_ui as web
        from nicegui import ui
        from nicegui.client import Client
        commands = ["show vpc", common.MAC_QUERY, common.ISIS_QUERY]
        snapshot = {"id": "long-pre", "phase": "pre", "captured_at": "2026-11-05", "group": "all",
                    "apic_id": "fabric", "apic": "192.0.2.1",
                    "role_commands": {"leaf": commands, "spine": [common.ISIS_QUERY]},
                    "nodes": [{"leaf": {"node_id": "101", "name": "leaf101"}, "error": "",
                               "commands": {command: {"status": "OK", "output": "long output\n" * 6000}
                                            for command in commands}}]}
        with Client(ui.page("/_aci_long_report_test")) as client, \
                patch.object(web, "owner", return_value="admin"), \
                patch.object(web, "STORE", create=True) as store, \
                patch.object(web, "load_snapshots", return_value=[snapshot]), \
                patch.object(web, "dashboard_picker", side_effect=lambda label: ui.select({}, label=label)):
            store.apics.return_value = [{"id": "fabric", "address": "192.0.2.1"}]
            store.user.return_value = {"role": "operator"}
            web.aci_panel(ui.select({"fabric": "Fabric"}, value="fabric"))
            history = next(item for item in client.elements.values() if item._props.get("label") == "Snapshot")
            history.value = snapshot["id"]
            table = next(item for item in client.elements.values() if isinstance(item, ui.table) and item.row_key == "id")
            query_row = next(row for row in table.rows if row["command"] == common.MAC_QUERY)
            self.assertEqual(query_row["command_label"], common.MAC_QUERY + " (show mac add dyn)")
            self.assertEqual(next(column for column in table.columns if column["name"] == "command")["field"],
                             "command_label")
            picker = next(item for item in client.elements.values() if item._props.get("label") == "Command")
            self.assertEqual(picker.options[common.MAC_QUERY], query_row["command_label"])
            table.selected = [next(row for row in table.rows if row["command"] == "show vpc")]
            button = next(item for item in client.elements.values() if item._props.get("label") == "Inspect result")
            handler = next(listener.handler for listener in button._event_listeners.values() if listener.type == "click")
            inspect.getclosurevars(handler).nonlocals["callback"]()
            card = next(item for item in client.elements.values() if isinstance(item, ui.card) and "report-dialog" in item._classes)
            self.assertIsNotNone(card)
            rule = web.CSS.split(".report-dialog {", 1)[1].split("}", 1)[0]
            self.assertIn("max-height:92vh", rule)
            self.assertIn("overflow-y:auto", rule)
            panels_rule = web.CSS.split(".report-dialog > .q-tab-panels {", 1)[1].split("}", 1)[0]
            self.assertIn("min-height:0", panels_rule)
            self.assertIn("overflow-y:auto", panels_rule)
            self.assertIn("flex:1 1 auto", panels_rule)
            expected = ("long output\n" * 6000)[:60000].strip()
            self.assertTrue(any(item.content == expected for item in client.elements.values()
                                if isinstance(item, ui.code)))

    def test_aggregate_dialog_includes_all_switches_and_keeps_pre_post_and_differences(self):
        import automation_ui as web
        from nicegui import ui
        from nicegui.client import Client
        rows = [{"command": "show module", "node_id": str(node), "name": f"switch{node}",
                 "role": "leaf", "state": state, "pre": f"pre-{node}", "post": f"post-{node}",
                 "detail": f"diff-{node}" if state != "MATCH" else ""}
                for node, state in ((201, "REVIEW"), (101, "MATCH"), (202, "ERROR"))]
        rows.append({**rows[0], "command": "show vpc", "pre": "not-this-command"})
        with Client(ui.page("/_aci_aggregate_test")) as client, \
                patch.object(web, "owner", return_value="admin"):
            web.aci_command_outputs_dialog(rows, "show module", "post")
            elements = list(client.elements.values())
            headings = [item.text for item in elements if isinstance(item, ui.label)]
            self.assertIn("show module | All 3 switches", headings)
            node_headings = [text for text in headings if text.startswith("Node")]
            self.assertTrue(node_headings[0].startswith("Node 101"))
            contents = [item.content for item in elements if isinstance(item, ui.code)]
            for node in (101, 201, 202):
                self.assertIn(f"pre-{node}", contents)
                self.assertIn(f"post-{node}", contents)
            self.assertIn("diff-201", contents)
            self.assertIn("diff-202", contents)
            self.assertIn("No differences", contents)
            self.assertNotIn("not-this-command", contents)
            panels = next(item for item in elements if isinstance(item, ui.tab_panels))
            self.assertEqual(panels.value, "Difference")
        with Client(ui.page("/_aci_aggregate_pre_test")) as client, \
                patch.object(web, "owner", return_value="admin"):
            web.aci_command_outputs_dialog([{**rows[0], "pre": "x" * 60001, "post": "", "detail": "",
                                             "state": "CAPTURED"}], "show module", "pre")
            elements = list(client.elements.values())
            panels = next(item for item in elements if isinstance(item, ui.tab_panels))
            self.assertEqual(panels.value, "Pre")
            contents = [item.content for item in elements if isinstance(item, ui.code)]
            self.assertIn("x" * 60000, contents)
            self.assertIn("No output", contents)
        with Client(ui.page("/_aci_aggregate_empty_test")), \
                patch.object(web, "owner", return_value="admin"), patch.object(ui, "notify") as notify:
            web.aci_command_outputs_dialog([], "show module", "pre")
            notify.assert_called_once()

    def test_report_command_links_open_aggregate_without_replacing_individual_inspection(self):
        import automation_ui as web
        from nicegui import ui
        from nicegui.client import Client
        snapshot = {"id": "pre-example", "phase": "pre", "captured_at": "2026-11-05", "group": "all",
                    "apic_id": "fabric", "apic": "192.0.2.1",
                    "role_commands": {"leaf": ["show module"], "spine": ["show module"]},
                    "nodes": [{"leaf": {"node_id": str(node), "name": f"switch{node}"}, "error": "",
                               "commands": {"show module": {"status": "OK", "output": f"output-{node}"}}}
                              for node in (101, 102)]}
        with Client(ui.page("/_aci_report_links_test")) as client, \
                patch.object(web, "owner", return_value="admin"), \
                patch.object(web, "STORE", create=True) as store, \
                patch.object(web, "load_snapshots", return_value=[snapshot]), \
                patch.object(web, "dashboard_picker", side_effect=lambda label: ui.select({}, label=label)), \
                patch.object(web, "aci_command_outputs_dialog") as aggregate:
            store.apics.return_value = [{"id": "fabric", "address": "192.0.2.1"}]
            store.user.return_value = {"role": "operator"}
            apic = ui.select({"fabric": "Fabric"}, value="fabric")
            web.aci_panel(apic)
            history = next(item for item in client.elements.values() if item._props.get("label") == "Snapshot")
            history.value = snapshot["id"]
            next(item for item in client.elements.values() if item._props.get("label") == "Result").value = "attention"
            buttons = [item for item in client.elements.values() if isinstance(item, ui.button)]
            self.assertTrue(any(item._props.get("label") == "Inspect result" for item in buttons))
            button = next(item for item in buttons if item._props.get("label") == "show module")
            handler = next(listener.handler for listener in button._event_listeners.values() if listener.type == "click")
            inspect.getclosurevars(handler).nonlocals["callback"]()
            aggregate.assert_called_once()
            outputs, command, phase = aggregate.call_args.args
            self.assertEqual(len(outputs), 2)
            self.assertEqual((command, phase), ("show module", "pre"))
            apic.value = None
            self.assertFalse(any(item._props.get("label") == "show module"
                                 for item in client.elements.values() if isinstance(item, ui.button)))


class ACICancelUITests(unittest.IsolatedAsyncioTestCase):
    async def test_cancel_button_stops_capture_without_saving_and_restores_controls(self):
        import automation_ui as web
        from nicegui import ui
        from nicegui.client import Client
        started = threading.Event()
        def cancelled_capture(*args, **kwargs):
            self.assertTrue(kwargs["ssh_diagnostics"])
            self.assertEqual(kwargs["reconnects_per_command"], 2)
            self.assertEqual(kwargs["reconnects_per_switch"], 5)
            started.set()
            if not kwargs["cancel_event"].wait(5):
                raise AssertionError("Cancel button did not signal capture")
            common.check_capture_cancelled(kwargs["cancel_event"])

        async def io_bound(function, *args):
            return await asyncio.to_thread(function, *args)

        def callback(button):
            handler = next(listener.handler for listener in button._event_listeners.values() if listener.type == "click")
            return inspect.getclosurevars(handler).nonlocals["callback"]

        with Client(ui.page("/_aci_cancel_test")) as client, \
                patch.object(web, "owner", return_value="admin"), \
                patch.object(web, "STORE", create=True) as store, \
                patch.object(web, "load_snapshots", return_value=[]), \
                patch.object(web, "dashboard_picker", side_effect=lambda label: ui.select({}, label=label)), \
                patch.object(web, "saved_credentials", return_value={"username": "user", "password": "synthetic", "domain": "local"}), \
                patch.object(web.run, "io_bound", side_effect=io_bound), \
                patch.object(web, "capture_snapshot", side_effect=cancelled_capture), \
                patch.object(web, "save_snapshot") as save, \
                patch.object(web, "notify_error") as error, \
                patch.object(ui, "notify") as notify:
            store.apics.return_value = [{"id": "fabric", "address": "192.0.2.1", "verify_tls": True}]
            store.user.return_value = {"role": "operator"}
            store.dns_domain.return_value = ""
            apic = ui.select({"fabric": "Fabric"}, value="fabric")
            web.aci_panel(apic)
            checkbox = next(item for item in client.elements.values()
                            if getattr(item, "text", "") == "Record SSH diagnostics (password-redacted)")
            self.assertFalse(checkbox.value)
            checkbox.value = True
            next(item for item in client.elements.values()
                 if item._props.get("label") == "Maximum reconnects per command").value = 2
            next(item for item in client.elements.values()
                 if item._props.get("label") == "Maximum reconnects per switch").value = 5
            start = next(item for item in client.elements.values() if item._props.get("label") == "Run ACI checks")
            cancel = next(item for item in client.elements.values() if item._props.get("label") == "Cancel ACI checks")
            self.assertFalse(cancel.enabled)
            running = asyncio.create_task(callback(start)())
            self.assertTrue(await asyncio.to_thread(started.wait, 2))
            self.assertFalse(start.enabled)
            self.assertFalse(apic.enabled)
            self.assertTrue(cancel.enabled)
            callback(cancel)()
            self.assertFalse(cancel.enabled)
            await asyncio.wait_for(running, 6)
            save.assert_not_called()
            error.assert_not_called()
            notify.assert_called_once_with("ACI capture cancelled; no snapshot saved", type="warning")
            self.assertTrue(start.enabled)
            self.assertTrue(apic.enabled)
            self.assertFalse(cancel.enabled)


class NavigationTests(unittest.TestCase):
    def test_alphabetical_tabs_and_grouped_upgrade_workflows(self):
        import automation_ui
        tree = ast.parse(inspect.getsource(automation_ui.workspace))
        labels = [node.args[0].value for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                  and isinstance(node.func.value, ast.Name) and node.func.value.id == "ui"
                  and node.func.attr == "tab" and node.args]
        self.assertEqual(labels, ["Documentation", "Inventory", "Operations", "Terminal", "Upgrades"])
        self.assertEqual(labels, sorted(labels, key=str.casefold))
        self.assertEqual({entry[0] for entry in automation_ui.UPGRADE_CATALOG.values()},
                         {"ACI / APIC Checks", "ACI / Switch Validations", "NX-OS / Upgrade Staging", "NX-OS / Bootflash"})
        self.assertTrue(all(callable(entry[1]) for entry in automation_ui.UPGRADE_CATALOG.values()))


class InterfaceDescriptionTests(unittest.TestCase):
    def test_description_editor_uses_stable_component_not_dynamic_slots(self):
        import automation_ui
        from nicegui import ui
        from nicegui.client import Client
        from interface_description_table import InterfaceDescriptionTable
        tree = ast.parse(inspect.getsource(automation_ui.interface_description_panel))
        assignment = next(node for node in ast.walk(tree) if isinstance(node, ast.Assign)
                          and any(isinstance(target, ast.Name) and target.id == "interfaces" for target in node.targets))
        self.assertEqual(assignment.value.func.value.func.id, "InterfaceDescriptionTable")
        with Client(ui.page("/_description_component_test")):
            with ui.column() as container:
                table = InterfaceDescriptionTable(rows=[], row_key="interface", selection="multiple", pagination=15)
            self.assertEqual(table.selection, "multiple")
            self.assertNotIn("body-cell-proposed", table.slots)
            container.delete()

    def test_unconfigured_ports_remain_visible_but_are_not_editable(self):
        import copy
        records = [self.original]
        for index, mode in enumerate(("unknown", "", "  ", None, " UNKNOWN "), start=20):
            record = copy.deepcopy(self.original)
            record["interfaceName"] = f"Ethernet1/{index}"
            record["configData"]["mode"] = mode
            records.append(record)
        for index, policy in enumerate(("", "unknown", None), start=30):
            record = copy.deepcopy(self.original)
            record["interfaceName"] = f"Ethernet1/{index}"
            record["configData"]["networkOS"]["policy"]["policyType"] = policy
            records.append(record)
        records.append({"interfaceName": "Ethernet1/40", "switchId": "SERIAL1", "interfaceType": "ethernet"})
        service = self.service()
        service.client.request.return_value = {"items": records}
        rows = service.interfaces("Fabric", "SERIAL1")
        self.assertEqual(len(rows), len(records))
        self.assertEqual([row["interface"] for row in rows if row["editable"]], ["Ethernet1/15/1"])
        self.assertTrue(all(row["blocked_reason"] for row in rows if not row["editable"]))

    def test_policy_and_mode_are_rechecked_before_preview_and_put(self):
        import copy
        service = self.service()
        service.client.request.return_value = self.original
        plans = service.preview("Fabric", "SERIAL1", {"Ethernet1/15/1": "New description"})
        for mode, policy in (("unknown", "vpcMember"), ("", "vpcMember"), ("  ", "vpcMember"),
                             (None, "vpcMember"), ("trunk", ""), ("trunk", "unknown"), ("trunk", None)):
            record = copy.deepcopy(self.original)
            record["configData"]["mode"] = mode
            record["configData"]["networkOS"]["policy"]["policyType"] = policy
            service.client.request.reset_mock()
            service.client.request.return_value = record
            with self.subTest(mode=mode, policy=policy), self.assertRaises(ValueError):
                service.preview("Fabric", "SERIAL1", {"Ethernet1/15/1": "New description"})
            self.assertEqual(service.apply(plans)[0]["state"], "ERROR")
            self.assertFalse(any(call.args[0] == "PUT" for call in service.client.request.call_args_list))

    def test_conflicting_policy_or_mode_disables_port_without_hiding_it(self):
        import copy
        other = copy.deepcopy(self.original)
        other["configData"]["mode"] = "unknown"
        service = self.service()
        service.client.request.return_value = [self.original, other]
        rows = service.interfaces("Fabric", "SERIAL1")
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["editable"])
        self.assertIn("disagree", rows[0]["blocked_reason"])

    def test_regex_filter_supports_ranges_anchors_and_invalid_patterns(self):
        rows = [{"interface": name, "description": "GPU uplink"} for name in
                ("Ethernet1/13", "Ethernet1/14", "Ethernet1/15", "Ethernet1/15/1", "Ethernet1/16")]
        self.assertEqual([row["interface"] for row in filter_interface_rows(rows, r"1/1[4-5]", regex=True)],
                         ["Ethernet1/14", "Ethernet1/15", "Ethernet1/15/1"])
        self.assertEqual([row["interface"] for row in filter_interface_rows(rows, r"1/1[4-5]$", regex=True)],
                         ["Ethernet1/14", "Ethernet1/15"])
        self.assertEqual(len(filter_interface_rows(rows, "gpu")), 5)
        self.assertEqual(filter_interface_rows(rows, ""), rows)
        self.assertEqual(filter_interface_rows(rows, "no matches", regex=True), [])
        with self.assertRaises(ValueError):
            filter_interface_rows(rows, "1/[", regex=True)
        self.assertEqual(len(rows), 5)

    def test_column_filter_supports_mode_text_and_regex_matches(self):
        rows = [
            {"interface": "Ethernet1/1", "mode": "trunk"},
            {"interface": "Ethernet1/2", "mode": "unknown"},
            {"interface": "Ethernet1/3", "mode": ""},
            {"interface": "Ethernet1/4", "mode": "Multiple values; preview required"},
        ]
        self.assertEqual([row["interface"] for row in filter_interface_rows(rows, "TRUNK", field="mode")],
                         ["Ethernet1/1"])
        self.assertEqual([row["interface"] for row in filter_interface_rows(rows, "^tr", field="mode", operator="regex")],
                         ["Ethernet1/1"])
        self.assertEqual([row["interface"] for row in filter_interface_rows(rows, "^tr", field="mode", operator="not_regex")],
                         ["Ethernet1/2", "Ethernet1/3", "Ethernet1/4"])
        self.assertEqual([row["interface"] for row in filter_interface_rows(rows, "unknown", field="mode", operator="regex")],
                         ["Ethernet1/2"])
        self.assertEqual([row["interface"] for row in filter_interface_rows(rows, "unknown", field="mode", operator="not_regex")],
                         ["Ethernet1/1", "Ethernet1/3", "Ethernet1/4"])

    def setUp(self):
        self.original = {"interfaceName": "Ethernet1/15/1", "interfaceType": "ethernet", "switchId": "SERIAL1",
                         "configData": {"mode": "trunk", "networkOS": {"networkOSType": "nx-os", "policy": {
                             "policyType": "vpcMember", "primaryInterface": "vPC1151", "portChannelId": "port-channel1151",
                             "portChannelMode": "active", "allowedVlans": "1517-1518", "cdp": True,
                             "lacpPortPriority": 32768, "lacpRate": "normal", "description": "Old description",
                             "debounceTimer": 100, "fec": "auto", "adminState": True}}}}

    def service(self):
        from unittest.mock import MagicMock
        service = InterfaceDescriptions.__new__(InterfaceDescriptions)
        service.client = MagicMock()
        return service

    def test_breakout_url_and_description_only_payload(self):
        import copy
        updated = description_payload(self.original, "SERIAL1", "Ethernet1/15/1", "New description")
        expected = copy.deepcopy(self.original)
        expected["configData"]["networkOS"]["policy"]["description"] = "New description"
        self.assertEqual(updated, expected)
        self.assertEqual(self.original["configData"]["networkOS"]["policy"]["description"], "Old description")
        self.assertEqual(interface_path("Fabric A", "SERIAL1", "Ethernet1/15/1"),
                         "/manage/fabrics/Fabric%20A/switches/SERIAL1/interfaces/Ethernet1%2F15%2F1")

    def test_preview_keeps_distinct_descriptions_for_each_interface(self):
        first = {**self.original, "interfaceName": "Ethernet1/14"}
        second = {**self.original, "interfaceName": "Ethernet1/15"}
        service = self.service()
        service.client.request.side_effect = [first, second]
        plans = service.preview("Fabric", "SERIAL1", {"Ethernet1/14": "Server A", "Ethernet1/15": "Server B"})
        self.assertEqual([(plan["interface"], plan["new"]) for plan in plans],
                         [("Ethernet1/14", "Server A"), ("Ethernet1/15", "Server B")])
        self.assertEqual([call.args[0] for call in service.client.request.call_args_list], ["GET", "GET"])

    def test_schema_and_description_fail_closed(self):
        for value in ("bad\nvalue", "bad\rvalue", "bad\x00value"):
            with self.assertRaises(ValueError):
                description_payload(self.original, "SERIAL1", "Ethernet1/15/1", value)
        with self.assertRaises(ValueError):
            description_payload(self.original, "OTHER", "Ethernet1/15/1", "New")
        with self.assertRaises(ValueError):
            description_payload({**self.original, "configData": {}}, "SERIAL1", "Ethernet1/15/1", "New")
        with self.assertRaises(ValueError):
            description_payload([self.original, self.original], "SERIAL1", "Ethernet1/15/1", "New")

    def test_apply_refetches_preserves_settings_and_verifies(self):
        service = self.service()
        service.client.request.return_value = self.original
        plans = service.preview("Fabric", "SERIAL1", {"Ethernet1/15/1": "New description"})
        updated = description_payload(self.original, "SERIAL1", "Ethernet1/15/1", "New description")
        service.client.request.reset_mock()
        service.client.request.side_effect = [self.original, None, updated]
        results = service.apply(plans)
        self.assertEqual(results[0]["state"], "UPDATED")
        self.assertEqual([call.args[0] for call in service.client.request.call_args_list], ["GET", "PUT", "GET"])
        self.assertEqual(service.client.request.call_args_list[1].args[2], updated)

    def test_concurrent_change_is_not_overwritten(self):
        service = self.service()
        service.client.request.return_value = self.original
        plans = service.preview("Fabric", "SERIAL1", {"Ethernet1/15/1": "New description"})
        changed = description_payload(self.original, "SERIAL1", "Ethernet1/15/1", "Changed elsewhere")
        service.client.request.reset_mock()
        service.client.request.return_value = changed
        self.assertEqual(service.apply(plans)[0]["state"], "CONFLICT")
        self.assertEqual([call.args[0] for call in service.client.request.call_args_list], ["GET"])

    def test_unchanged_description_does_not_put(self):
        service = self.service()
        service.client.request.return_value = self.original
        plans = service.preview("Fabric", "SERIAL1", {"Ethernet1/15/1": "Old description"})
        service.client.request.reset_mock()
        self.assertEqual(service.apply(plans)[0]["state"], "UNCHANGED")
        self.assertEqual([call.args[0] for call in service.client.request.call_args_list], ["GET"])

    def test_verification_mismatch_and_per_port_failure_are_reported(self):
        service = self.service()
        service.client.request.return_value = self.original
        plans = service.preview("Fabric", "SERIAL1", {"Ethernet1/15/1": "New description"})
        service.client.request.side_effect = [self.original, None, self.original]
        self.assertEqual(service.apply(plans)[0]["state"], "VERIFY_REQUIRED")
        service.client.request.side_effect = [RuntimeError("ND denied access"), self.original, None,
                                               description_payload(self.original, "SERIAL1", "Ethernet1/15/1", "New description")]
        results = service.apply(plans + plans)
        self.assertEqual([row["state"] for row in results], ["ERROR", "UPDATED"])

    def test_interface_collection_is_filtered_and_sorted(self):
        service = self.service()
        service.client.request.return_value = {"items": [self.original,
            {**self.original, "interfaceName": "Ethernet1/2"},
            {**self.original, "interfaceName": "port-channel1151", "interfaceType": "portChannel"},
            {**self.original, "interfaceName": "Ethernet1/1", "switchId": "OTHER"}]}
        rows = service.interfaces("Fabric", "SERIAL1")
        self.assertEqual([row["interface"] for row in rows], ["Ethernet1/2", "Ethernet1/15/1"])

    def test_collection_duplicates_and_nested_summaries_list_each_port_once(self):
        service = self.service()
        service.client.request.return_value = {"items": [self.original, self.original,
            {"interfaceName": "Ethernet1/15/1"},
            {**self.original, "interfaceName": "Ethernet1/2"}]}
        rows = service.interfaces("Fabric", "SERIAL1")
        self.assertEqual([row["interface"] for row in rows], ["Ethernet1/2", "Ethernet1/15/1"])
        self.assertEqual(rows[1]["description"], "Old description")
        self.assertEqual(rows[1]["policy"], "vpcMember")
        self.assertEqual(rows[1]["notice"], "")
        self.assertEqual([call.args[0] for call in service.client.request.call_args_list], ["GET"])

    def test_conflicting_collection_values_require_preview_but_do_not_hide_ports(self):
        service = self.service()
        other = description_payload(self.original, "SERIAL1", "Ethernet1/15/1", "Different description")
        service.client.request.return_value = {"items": [self.original, other]}
        rows = service.interfaces("Fabric", "SERIAL1")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["description"], "Multiple values; preview required")
        self.assertIn("description", rows[0]["notice"])
        self.assertEqual(rows[0]["mode"], "trunk")
        with self.assertRaises(ValueError):
            service.preview("Fabric", "SERIAL1", {"Ethernet1/15/1": "New description"})
        self.assertFalse(any(call.args[0] == "PUT" for call in service.client.request.call_args_list))


def appliance_module(name, relative_path):
    path = Path(__file__).resolve().parent / "automation-appliance" / relative_path
    specification = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    return module


class ApplianceTests(unittest.TestCase):
    def test_unpacked_application_runs_without_any_sibling_checkout(self):
        packaging = appliance_module("dc_package_isolated", "scripts/package_source.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "application"
            archive_path = root / "application.tar.gz"
            packaging.package_source(archive_path)
            with tarfile.open(archive_path) as archive:
                for member in archive.getmembers():
                    destination = source / member.name
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(archive.extractfile(member).read())
            code = """import runpy, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from nxos_jobs import NXJob
from interface_description_table import InterfaceDescriptionTable
from nd_telemetry import TelemetryPush
root = Path(sys.argv[1])
job = NXJob('nd', root / 'job', {}, {'password': 'synthetic'})
assert job.script.parent == root / 'nxos-scripts'
settings = runpy.run_path(str(job.script))
assert settings['CUSTOM_CHECK_PREFIX'] == 'nxos_'
arguments = settings['parse_args'](['--nd-url', 'https://nd.example.com'])
assert arguments.nd_url == 'https://nd.example.com'
"""
            environment = os.environ.copy()
            environment.pop("DC_NXOS_SCRIPTS_DIR", None)
            subprocess.run([sys.executable, "-c", code, str(source)], cwd=root,
                           env=environment, capture_output=True, text=True, check=True)

    def test_openshift_examples_match_efi_appliance_and_have_no_embedded_passwords(self):
        directory = Path(__file__).resolve().parent / "automation-appliance" / "openshift"
        documents = {path.name: yaml.safe_load(path.read_text()) for path in directory.glob("*.yaml")}
        vm = documents["virtualmachine.yaml"]
        self.assertFalse(vm["spec"]["template"]["spec"]["domain"]["firmware"]["bootloader"]["efi"]["secureBoot"])
        user_data = documents["cloudinit-secret.yaml"]["stringData"]["userdata"]
        self.assertNotIn("PASSWORD", user_data)
        self.assertIn("/etc/cisco-dc-automation/appliance.env", user_data)

    def test_source_archive_contains_only_independent_deployable_files(self):
        packaging = appliance_module("dc_package_source", "scripts/package_source.py")
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "source.tar.gz"
            packaging.package_source(destination)
            with tarfile.open(destination) as archive:
                names = archive.getnames()
                self.assertEqual(set(names), set(packaging.SOURCE_FILES))
                self.assertIn("nxos-scripts/nd_stage_nexus_updates.py", names)
                self.assertIn("automation-appliance/update.py", names)
                self.assertIn("nd_telemetry.py", names)
                self.assertTrue({"oidc_auth.py", "release_updates.py", "VERSION"}.issubset(names))
                self.assertFalse(any(".venv" in name or "vault.key" in name or ".pkrvars" in name for name in names))

    def test_ova_has_local_identity_valid_hashes_and_ordered_members(self):
        artifacts = appliance_module("dc_build_artifacts", "scripts/build_artifacts.py")
        with tempfile.TemporaryDirectory() as directory:
            export = Path(directory) / "dc-appliance"
            export.mkdir()
            disk = export / "disk.vmdk"
            disk.write_bytes(b"synthetic-disk")
            ovf = export / "dc-appliance.ovf"
            ovf.write_text(f'<ovf:Envelope xmlns:ovf="{artifacts.OVF}"><ovf:References>'
                           '<ovf:File ovf:id="disk" ovf:href="disk.vmdk"/></ovf:References>'
                           '<ovf:VirtualSystem ovf:id="dc"><ovf:VirtualHardwareSection/>'
                           '</ovf:VirtualSystem></ovf:Envelope>')
            archive_path = artifacts.build_artifacts(export, "1.0.0", skip_qcow2=True)
            with tarfile.open(archive_path) as archive:
                self.assertEqual(archive.getnames(), ["dc-appliance.ovf", "dc-appliance.mf", "disk.vmdk"])
            text = ovf.read_text()
            self.assertIn("Cisco DC Operations Appliance", text)
            self.assertIn("com.vmware.guestInfo", text)
            self.assertIn(artifacts.sha256(disk), ovf.with_suffix(".mf").read_text())

    def test_firstboot_validation_and_secret_handoff_are_local(self):
        configuration = appliance_module("dc_firstboot", "files/cisco-dc-config.py")
        config = configuration.validate({"HOSTNAME": "upgrade.example.com", "IP_SOURCE": "STATIC",
                                         "IP_ADDRESS": "192.0.2.10", "PREFIX": "24", "GATEWAY": "192.0.2.1"})
        self.assertEqual(str(config["interface"]), "192.0.2.10/24")
        with self.assertRaises(ValueError):
            configuration.validate({"IP_SOURCE": "STATIC", "IP_ADDRESS": "192.0.2.10", "GATEWAY": "198.51.100.1"})
        build = {"APP_DIR": "/opt/cisco-dc-automation", "APP_USER": "cisco-dc-automation",
                 "APP_STATE_DIR": "/var/lib/cisco-dc-automation", "APP_KEY_FILE": "/var/lib/cisco-dc-automation-key/vault.key"}
        with patch.object(configuration, "run") as run:
            configuration.set_ui_admin(build, "operator", "synthetic-password")
        self.assertNotIn("synthetic-password", " ".join(run.call_args.args))
        self.assertEqual(run.call_args.kwargs["input"], "operator\nsynthetic-password")


class UpdaterTests(unittest.TestCase):
    def setUp(self):
        self.updater = appliance_module("dc_updater", "update.py")

    def test_installer_keeps_dependencies_readable_under_private_updater_umask(self):
        script = (Path(__file__).parent / "automation-appliance/install.sh").read_text()
        mask = next(line for line in script.splitlines() if line.startswith("umask "))
        repair = next(line for line in script.splitlines() if line.startswith("chmod -R "))
        self.assertLess(script.index(mask), script.index('python3 -m venv'))
        self.assertGreater(script.index(repair), script.index('-m pip install'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            app = root / "app"
            venv = app / ".venv"
            subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv)],
                           check=True, umask=0o077)
            packages = next((venv / "lib").glob("python*/site-packages"))
            self.assertEqual(packages.stat().st_mode & 0o777, 0o700)
            private_package = packages / "authlib/integrations"
            private_package.mkdir(parents=True, mode=0o700)
            module = private_package / "__init__.py"
            module.write_text("")
            module.chmod(0o600)
            state = app / "state"
            state.mkdir(mode=0o700)
            key = state / "vault.key"
            key.write_text("synthetic")
            key.chmod(0o600)
            environment = {**os.environ, "APP_DIR": str(app)}
            subprocess.run(["bash", "-eu", "-c", mask + "\n" + repair],
                           env=environment, check=True, umask=0o077)
            self.assertEqual(packages.stat().st_mode & 0o777, 0o755)
            self.assertEqual(private_package.stat().st_mode & 0o777, 0o755)
            self.assertEqual(module.stat().st_mode & 0o777, 0o644)
            self.assertEqual(state.stat().st_mode & 0o777, 0o700)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            fresh = app / "fresh"
            subprocess.run(["bash", "-eu", "-c",
                            mask + '\n"$PYTHON" -m venv --without-pip "$FRESH"'],
                           env={**environment, "PYTHON": sys.executable, "FRESH": str(fresh)},
                           check=True, umask=0o077)
            self.assertEqual(next((fresh / "lib").glob("python*/site-packages")).stat().st_mode & 0o777,
                             0o755)

    def test_webui_update_request_is_validated_and_always_consumed(self):
        with tempfile.TemporaryDirectory() as directory:
            request = Path(directory) / "update-request"
            with patch.object(release_updates, "REQUEST_FILE", request):
                release_updates.request_update("v1.2.3", "admin")
                with self.assertRaisesRegex(ValueError, "already"):
                    release_updates.request_update("v1.2.4", "admin")
                with self.assertRaises(ValueError):
                    release_updates.request_update("main", "admin")
            self.assertEqual([path.name for path in Path(directory).iterdir()], ["update-request"])
            self.assertEqual(self.updater.take_request(request), "v1.2.3")
            self.assertFalse(request.exists())
            for content in ('{"version": "main"}', '{"version": ["v1.2.3"]}', "not json", "x" * 5000):
                with self.subTest(content=content[:20]):
                    request.write_text(content)
                    with self.assertRaises(ValueError):
                        self.updater.take_request(request)
                    self.assertFalse(request.exists())
            target = Path(directory) / "target"
            target.write_text('{"version": "v1.2.3"}')
            request.symlink_to(target)
            with self.assertRaises(OSError):
                self.updater.take_request(request)
            self.assertFalse(request.is_symlink())

    def test_bundled_source_extracts_and_checksums_are_verified(self):
        packaging = appliance_module("dc_package_update", "scripts/package_source.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "source.tar.gz"
            packaging.package_source(archive)
            digest = hashlib.sha256(archive.read_bytes()).hexdigest()
            checksum = root / "source.tar.gz.sha256"
            checksum.write_text(f"{digest}  {archive.name}\n")
            self.updater.verify_checksum(archive, checksum)
            version = (Path(__file__).parent / "VERSION").read_text().strip()
            self.assertEqual(self.updater.extract_source(archive, root / "source", version), version)
            self.assertEqual((root / "source/automation-appliance/install.sh").stat().st_mode & 0o777, 0o600)
            with self.assertRaisesRegex(ValueError, "does not match"):
                self.updater.extract_source(archive, root / "wrong-version", "v999.0.0")
            for text in (f"{'0' * 64}  {archive.name}\n", f"{digest}  ../other.tar.gz\n",
                         f"{digest}  {archive.name}\n{digest}  {archive.name}\n", "bad\n"):
                checksum.write_text(text)
                with self.subTest(text=text), self.assertRaises(ValueError):
                    self.updater.verify_checksum(archive, checksum)

    def test_unsafe_archives_are_rejected_before_extraction(self):
        members = []
        for name in ("../escape", "/tmp/escape", "folder/../../escape", "folder\\escape"):
            members.append(tarfile.TarInfo(name))
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.CHRTYPE, tarfile.FIFOTYPE):
            member = tarfile.TarInfo("unsafe")
            member.type = kind
            member.linkname = "/etc/passwd"
            members.append(member)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for index, member in enumerate(members):
                archive = root / f"unsafe-{index}.tar.gz"
                with tarfile.open(archive, "w:gz") as bundle:
                    bundle.addfile(member)
                target = root / f"source-{index}"
                with self.subTest(name=member.name, kind=member.type), self.assertRaises(ValueError):
                    self.updater.extract_source(archive, target, None)
                self.assertFalse(target.exists())
            for entries in (["duplicate", "duplicate"], ["VERSION"]):
                archive = root / "incomplete.tar.gz"
                with tarfile.open(archive, "w:gz") as bundle:
                    for name in entries:
                        bundle.addfile(tarfile.TarInfo(name))
                with self.assertRaises(ValueError):
                    self.updater.extract_source(archive, root / "invalid", None)

    def test_local_bundle_is_copied_and_verified_without_network(self):
        packaging = appliance_module("dc_package_local_update", "scripts/package_source.py")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive = root / "source.tar.gz"
            packaging.package_source(archive)
            checksum = root / "approved.sha256"
            checksum.write_text(f"{hashlib.sha256(archive.read_bytes()).hexdigest()}  {archive.name}\n")
            work = root / "work"
            work.mkdir()
            args = self.updater.parse_args(["--archive", str(archive), "--checksum", str(checksum)])
            with patch.object(self.updater, "run") as run:
                source, version = self.updater.prepare_source(args, work)
            run.assert_not_called()
            self.assertEqual(source, work / "source")
            self.assertEqual(version, (Path(__file__).parent / "VERSION").read_text().strip())

    def test_downloads_are_versioned_https_and_verified_before_extraction(self):
        args = self.updater.parse_args(["--version", "v1.2.3"])
        with tempfile.TemporaryDirectory() as directory, \
                patch.object(self.updater, "run") as run, \
                patch.object(self.updater, "verify_checksum") as verify, \
                patch.object(self.updater, "extract_source", return_value="v1.2.3") as extract:
            self.updater.prepare_source(args, Path(directory))
            self.assertEqual(run.call_count, 2)
            for call in run.call_args_list:
                self.assertIn("--fail", call.args)
                self.assertIn("--proto-redir", call.args)
                self.assertIn("=https", call.args)
                self.assertTrue(call.args[-1].startswith(
                    "https://github.com/scotttyso/Cisco-DC-Operations/releases/download/v1.2.3/"))
            verify.assert_called_once()
            extract.assert_called_once()
        with patch.object(self.updater, "run"), \
                patch.object(self.updater, "verify_checksum", side_effect=ValueError("bad checksum")), \
                patch.object(self.updater, "extract_source") as extract:
            with self.assertRaisesRegex(ValueError, "bad checksum"):
                self.updater.prepare_source(args, Path("/unused"))
            extract.assert_not_called()

    def test_success_orders_stop_backups_install_validation_and_start(self):
        events = []
        with patch.object(self.updater, "run", side_effect=lambda *args, **kwargs: events.append(args)), \
                patch.object(self.updater, "make_backups", side_effect=lambda path: events.append(("backup",))), \
                patch.object(self.updater, "wait_ready", side_effect=lambda: events.append(("health",))):
            self.updater.install_update(Path("/source"), Path("/backups"))
        self.assertEqual(events[0], ("systemctl", "stop", self.updater.SERVICE))
        self.assertEqual(events[1], ("backup",))
        self.assertEqual(events[2], ("bash", "/source/automation-appliance/install.sh"))
        self.assertIn("-m", events[3])
        self.assertIn("check", events[3])
        self.assertEqual(events[4][:4], ("runuser", "-u", "cisco-dc-automation", "--"))
        self.assertEqual(events[-2], ("systemctl", "start", self.updater.SERVICE))
        self.assertEqual(events[-1], ("health",))

    def test_failures_leave_service_stopped_without_automatic_rollback(self):
        for stage in ("backup", "install", "import", "health"):
            with self.subTest(stage=stage):
                events = []

                def run(*args, **kwargs):
                    events.append(args)
                    if ((stage == "install" and args[0] == "bash")
                            or (stage == "import" and "-c" in args)):
                        raise subprocess.CalledProcessError(1, args)

                with patch.object(self.updater, "run", side_effect=run), \
                        patch.object(self.updater, "make_backups",
                                     side_effect=RuntimeError("backup failed") if stage == "backup" else None), \
                        patch.object(self.updater, "wait_ready",
                                     side_effect=RuntimeError("health failed") if stage == "health" else None):
                    with self.assertRaises((RuntimeError, subprocess.CalledProcessError)):
                        self.updater.install_update(Path("/source"), Path("/backups"))
                self.assertEqual(events[-1], ("systemctl", "stop", self.updater.SERVICE))
                if stage == "backup":
                    self.assertFalse(any(args[0] == "bash" for args in events))
                self.assertFalse(any("restore" in " ".join(args) for args in events))

    def test_health_requires_active_service_and_http_200(self):
        response = MagicMock(status=200)
        response.geturl.return_value = "http://127.0.0.1:8088/login"
        with patch.object(self.updater, "run") as run, \
                patch.object(self.updater, "build_opener") as build:
            request = build.return_value.open
            request.return_value.__enter__.return_value = response
            self.updater.wait_ready()
            run.assert_called_once_with("systemctl", "is-active", "--quiet", self.updater.SERVICE)
            request.assert_called_once_with("http://127.0.0.1:8088/login", timeout=3)
            self.assertEqual(build.call_args.args[0].proxies, {})
        with patch.object(self.updater, "run"), \
                patch.object(self.updater, "build_opener") as build, \
                patch.object(self.updater.time, "sleep"), \
                patch.object(self.updater.time, "monotonic", side_effect=[0, 0, 61]):
            build.return_value.open.side_effect = OSError("connection refused")
            with self.assertRaisesRegex(RuntimeError, "connection refused"):
                self.updater.wait_ready()

    def test_requires_explicit_source_and_root(self):
        for args in ([], ["--version", "main"], ["--version", "v1.2.3", "--archive", "a"],
                     ["--version", "v1.2.3", "--checksum", "a"]):
            with self.subTest(args=args), patch("sys.stderr"), self.assertRaises(SystemExit):
                self.updater.parse_args(args)
        with patch.object(self.updater.os, "geteuid", return_value=1000), \
                patch.object(self.updater, "preflight") as preflight:
            self.assertEqual(self.updater.main(["--version", "v1.2.3"]), 1)
            preflight.assert_not_called()

    def test_preflight_rejects_custom_state_key_and_backend_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("app", "state", "key"):
                (root / name).mkdir()
            (root / "key/vault.key").write_text("synthetic")
            env = root / "service.env"
            environment = {}

            def show(*args, **kwargs):
                if "--property=Environment" in args:
                    return environment.get("environment", "")
                if "--property=EnvironmentFiles" in args:
                    return environment.get("files", "")
                if "--property=WorkingDirectory" in args:
                    return str(root / "app")
                if "--property=ExecStart" in args:
                    return environment.get("command",
                        f"{{ argv[]={root}/app/.venv/bin/python {root}/app/automation_ui.py "
                        "--host 127.0.0.1 --port 8088 ; }")
                self.fail(f"Unexpected command: {args}")

            with patch.object(self.updater, "APP", root / "app"), \
                    patch.object(self.updater, "STATE", root / "state"), \
                    patch.object(self.updater, "KEY", root / "key"), \
                    patch.object(self.updater, "ENV_FILE", env), \
                    patch.object(self.updater, "run", side_effect=show):
                self.updater.preflight()
                for name in ("DC_AUTOMATION_DATA", "DC_AUTOMATION_KEY_FILE", "DC_NXOS_SCRIPTS_DIR"):
                    environment["environment"] = f"{name}=/custom"
                    with self.subTest(name=name), self.assertRaisesRegex(ValueError, "Custom"):
                        self.updater.preflight()
                environment.clear()
                env.write_text("DC_AUTOMATION_DATA=/custom\n")
                with self.assertRaisesRegex(ValueError, "Custom"):
                    self.updater.preflight()
                env.unlink()
                environment["files"] = "/custom.env (ignore_errors=no)"
                with self.assertRaisesRegex(ValueError, "EnvironmentFiles"):
                    self.updater.preflight()
                environment.clear()
                environment["command"] = f"{root}/app/automation_ui.py --host 0.0.0.0 --port 9999"
                with self.assertRaisesRegex(ValueError, "standard backend"):
                    self.updater.preflight()

    def test_backup_failure_for_insufficient_space_precedes_any_archive_write(self):
        with patch.object(self.updater, "run", return_value="1000 /path") as run, \
                patch.object(self.updater.shutil, "disk_usage",
                             return_value=SimpleNamespace(free=1000)):
            with self.assertRaisesRegex(RuntimeError, "Insufficient"):
                self.updater.make_backups(Path("/backups"))
            self.assertTrue(all(call.args[0] == "du" for call in run.call_args_list))

    def test_backups_preserve_code_state_and_key_in_separate_private_archives(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("app", "state", "key", "backups"):
                (root / name).mkdir()
            for name in ("app", "state", "key"):
                (root / name / "fixture").write_text(f"synthetic-{name}")
            (root / "app/python-link").symlink_to("/usr/bin/python3")
            with patch.object(self.updater, "APP", root / "app"), \
                    patch.object(self.updater, "STATE", root / "state"), \
                    patch.object(self.updater, "KEY", root / "key"), \
                    patch.object(Path, "exists", return_value=False):
                self.updater.make_backups(root / "backups")
            for filename, folder in (("application", "app"), ("state", "state"), ("vault-key", "key")):
                path = root / f"backups/{filename}.tar.gz"
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                with tarfile.open(path) as archive:
                    self.assertEqual(archive.extractfile(f"{folder}/fixture").read(),
                                     f"synthetic-{folder}".encode())
                    if folder == "app":
                        self.assertTrue(archive.getmember("app/python-link").issym())

    def test_main_requires_confirmation_and_preserves_recovery_directory(self):
        real_open = os.open
        real_stat = os.fstat
        real_mkdtemp = tempfile.mkdtemp
        for answer in ("cancel", "UPDATE"):
            with self.subTest(answer=answer), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "VERSION").write_text("v0.1.0")
                lock_fd = None

                def open_file(path, *args, **kwargs):
                    nonlocal lock_fd
                    if path == "/run/lock/cisco-dc-update.lock":
                        lock_fd = real_open(root / "lock", *args, **kwargs)
                        return lock_fd
                    return real_open(path, *args, **kwargs)

                def file_stat(fd):
                    if fd == lock_fd:
                        return SimpleNamespace(st_uid=0, st_mode=0o100600)
                    return real_stat(fd)

                def temporary_directory(suffix=None, prefix=None, dir=None):
                    return real_mkdtemp(suffix=suffix, prefix=prefix, dir=root)

                with patch.object(self.updater, "APP", root), \
                        patch.object(self.updater.os, "geteuid", return_value=0), \
                        patch.object(self.updater.os, "umask"), \
                        patch.object(self.updater.os, "open", side_effect=open_file), \
                        patch.object(self.updater.os, "fstat", side_effect=file_stat), \
                        patch.object(self.updater.tempfile, "mkdtemp", side_effect=temporary_directory), \
                        patch.dict(os.environ), \
                        patch.object(self.updater, "preflight") as preflight, \
                        patch.object(self.updater, "prepare_source", return_value=(root / "source", "v0.1.1")), \
                        patch.object(self.updater, "install_update") as install, \
                        patch("builtins.input", return_value=answer):
                    self.assertEqual(self.updater.main(["--version", "v0.1.1"]), 0)
                    preflight.assert_called_once()
                    if answer == "UPDATE":
                        install.assert_called_once()
                        self.assertTrue(install.call_args.args[1].is_dir())
                        self.assertEqual(install.call_args.args[1].stat().st_mode & 0o777, 0o700)
                    else:
                        install.assert_not_called()


class NXJobTests(unittest.TestCase):
    def test_parallel_submission_reaches_ten_with_isolated_sessions_and_reports_partial_failure(self):
        import threading
        import requests
        helpers, checks, images, switch = self.split_fixture()
        client = object.__new__(helpers["NexusDashboard"])
        client.url = "https://nd.example.test"
        client.request_timeout = 60
        client.session = requests.Session()
        client.session.verify = False
        client.session.cookies.set("AuthCookie", "synthetic")
        barrier = threading.Barrier(10, timeout=5)
        lock = threading.Lock()
        sessions, calls = [], []
        active = peak = 0

        def apply(worker, plan, selected_checks, additions, pre_report, execution="serial"):
            nonlocal active, peak
            with lock:
                sessions.append(worker.session)
                calls.append(plan.group_name)
                active += 1
                peak = max(peak, active)
            self.assertIsNot(worker.session, client.session)
            self.assertEqual(worker.session.cookies.get("AuthCookie"), "synthetic")
            self.assertFalse(worker.session.verify)
            worker.session.cookies.set("worker", plan.group_name)
            worker.session.close = MagicMock()
            try:
                barrier.wait()
                if plan.group_name == "g0":
                    raise RuntimeError("synthetic failure")
            finally:
                with lock:
                    active -= 1

        plans = [helpers["make_plan"](f"g{i}", [switch(str(i))], checks, images) for i in range(20)]
        additions = {(plan.fabric, plan.group_name): plan.serials for plan in plans}
        with patch.dict(helpers["submit_plans"].__globals__, {"apply_plan": apply}), \
                self.assertRaisesRegex(RuntimeError, "other groups may have been staged.*g0"):
            helpers["submit_plans"](client, plans, checks, additions, False, 10, {})
        self.assertEqual(peak, 10)
        self.assertEqual(len(calls), 20)
        self.assertEqual(len({id(session) for session in sessions}), 20)
        self.assertNotIn("worker", client.session.cookies)
        for session in sessions:
            session.close.assert_called_once()
        barrier = threading.Barrier(1, timeout=5)
        sessions, calls = [], []
        active = peak = 0
        with patch.dict(helpers["submit_plans"].__globals__, {"apply_plan": apply}), \
                self.assertRaisesRegex(RuntimeError, "other groups may have been staged.*g0"):
            helpers["submit_plans"](client, plans, checks, additions, False, 1, {})
        self.assertEqual(peak, 1)
        self.assertEqual(len(calls), 20)
        for session in sessions:
            session.close.assert_called_once()
        client.session.close()

    def test_parallel_setting_validation_and_existing_selection_schema(self):
        from nxos_jobs import nd_switch_selection
        helpers, _, _, _ = self.split_fixture()
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "input.yaml"
            for value in (0, 11, True, 1.5, "10"):
                config.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"},
                                                 "parallel_groups": value}))
                with self.subTest(value=value), self.assertRaises(SystemExit):
                    helpers["parse_args"](["--config", str(config)])
            config.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"},
                                             "parallel_groups": 1}))
            self.assertEqual(helpers["parse_args"](["--config", str(config)]).parallel_groups, 1)
            self.assertEqual(helpers["parse_args"](["--config", str(config), "--parallel-groups", "10"]).parallel_groups, 10)
            groups = [{"fabric": fabric, "name": "same", "members": [fabric + "-s"], "hosts": "new, new"}
                      for fabric in ("F1", "F2")]
            selection = nd_switch_selection("existing", groups=groups)
            self.assertEqual(selection["existing_groups"][0]["add_hosts"], ["new"])
            config.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"}, **selection}))
            self.assertEqual(len(helpers["parse_args"](["--config", str(config)]).existing_groups), 2)
            with self.assertRaisesRegex(ValueError, "at least one existing"):
                nd_switch_selection("existing")

    def test_existing_group_membership_is_preserved_and_revalidated(self):
        helpers, checks, images, switch = self.split_fixture()
        switches = [switch("s"), switch("new"), switch("other", fabric="F2")]
        record = {"updateGroupName": "leaf", "updateGroupSwitches": ["s"]}
        entry = {"fabric": "F1", "name": "leaf", "members": ["s"], "add_hosts": ["new", "s"]}
        client = MagicMock()
        client.request.return_value = [
            record, {"updateGroupName": "None", "updateGroupSwitches": ["new"]},
            {"updateGroupName": None, "updateGroupSwitches": ["new"]},
        ]
        inventory_groups = helpers["load_existing_groups"](client, switches)
        self.assertEqual(inventory_groups, [
            {"fabric": fabric, "name": "leaf", "members": ["s"]} for fabric in ("F1", "F2")])
        self.assertEqual([call.args[1] for call in client.request.call_args_list],
                         [helpers["fabric_path"](fabric, "updateGroups") for fabric in ("F1", "F2")])
        client.request.return_value = record
        groups, snapshots = helpers["resolve_existing_groups"](client, switches, [entry])
        self.assertEqual([item.serial for item in groups[0][1]], ["s", "new"])
        self.assertEqual(snapshots, {("F1", "leaf"): ["s"]})
        with self.assertRaisesRegex(ValueError, "Membership changed"):
            helpers["resolve_existing_groups"](client, switches, [{**entry, "members": []}])
        with self.assertRaisesRegex(ValueError, "must belong to F1"):
            helpers["resolve_existing_groups"](client, switches, [{**entry, "add_hosts": ["other"]}])
        with self.assertRaisesRegex(ValueError, "invalid switch membership"):
            helpers["group_member_ids"]({"updateGroupSwitches": [{"serial": "s"}]})
        plan = helpers["make_plan"](*groups[0], checks, images)
        client.fork.return_value.request.return_value = {**record, "updateGroupSwitches": ["s", "late"]}
        apply = MagicMock()
        with patch.dict(helpers["submit_plans"].__globals__, {"apply_plan": apply}), \
                self.assertRaisesRegex(RuntimeError, "submissions failed"):
            helpers["submit_plans"](client, [plan], checks, {("F1", "leaf"): ["new"]}, False, 1, snapshots)
        apply.assert_not_called()
        client.fork.return_value.session.close.assert_called_once()

    def test_existing_groups_cli_preserves_members_and_refuses_moves_or_splitting(self):
        helpers, checks, images, switch = self.split_fixture()
        for apply, conflict, mixed, stale in ((False, False, False, False), (True, False, False, False),
                                             (True, True, False, False), (True, False, True, False),
                                             (True, False, False, True)):
            with self.subTest(apply=apply, conflict=conflict, mixed=mixed, stale=stale), tempfile.TemporaryDirectory() as directory:
                config = Path(directory) / "input.yaml"
                selection = {"fabric": "F1", "name": "leaf", "members": ["s"], "add_hosts": ["new"]}
                config.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"},
                                                 "existing_groups": [selection]}))
                record = {"updateGroupName": "leaf", "updateGroupSwitches": ["s"]}
                reads = 0

                def request(method, path, payload=None):
                    nonlocal reads
                    self.assertEqual(method, "GET")
                    if path == helpers["INVENTORY"]:
                        return []
                    if path == helpers["IMAGES"]:
                        return images
                    if path == helpers["group_path"]("F1", "leaf"):
                        reads += 1
                        return {**record, "updateGroupSwitches": ["s", "late"]} if stale and reads > 1 else record
                    return [
                        record, {"updateGroupName": "None", "updateGroupSwitches": ["new"]},
                        {"updateGroupName": None, "updateGroupSwitches": ["new"]},
                    ] + ([{"updateGroupName": "other", "updateGroupSwitches": ["new"]}] if conflict else [])

                client = MagicMock()
                client.request.side_effect = request
                client.fork.return_value = client
                apply_plan = MagicMock()
                ensure = MagicMock(return_value=checks)
                argv = ["script", "--config", str(config)] + (["--apply"] if apply else [])
                with patch.object(sys, "argv", argv), patch.dict(os.environ, {"NEXUS_PASSWORD": "synthetic"}), \
                        patch.dict(helpers["main"].__globals__, {
                            "NexusDashboard": MagicMock(return_value=client),
                            "load_switches": MagicMock(return_value=[switch("s"), switch("new", vpc=mixed)]),
                            "load_check_catalog": MagicMock(return_value=({}, checks)),
                            "ensure_check_catalog": ensure, "apply_plan": apply_plan,
                        }):
                    self.assertEqual(helpers["main"](), 1 if conflict or mixed or stale else 0)
                if apply and not (conflict or mixed or stale):
                    self.assertEqual(apply_plan.call_args.args[1].serials, ["s", "new"])
                    self.assertEqual(apply_plan.call_args.args[3], ["new"])
                else:
                    apply_plan.assert_not_called()
                if not apply or conflict or mixed:
                    ensure.assert_not_called()

    def split_fixture(self):
        from nd_interfaces import nd_helpers
        helpers = nd_helpers()
        checks = [{"reportCheckName": "nxos_Interface_status", "cliCommand": "show interface"},
                  {"reportCheckName": "nxos_vPC_state", "cliCommand": "show vpc"},
                  {"reportCheckName": "nxos_Dual_supervisor_redundancy", "cliCommand": "show module"}]
        images = [{"imageName": "nxos64-cs.10.6.4.M.bin", "releaseVersion": "10.6.4",
                   "platform": "n9k", "imagePresent": "Verified", "imageSubType": "nx-os"}]

        def switch(serial, vpc=False, chassis=False, fabric="F1", version="10.3(8)"):
            return helpers["Switch"](serial, serial, "", "N9K-C9508" if chassis else "N9K-C93240YC-FX2",
                                     version, "n9k", "peer" if vpc else "", "primary" if vpc else "", fabric)
        return helpers, checks, images, switch

    def test_mixed_groups_split_with_correct_names_and_checks(self):
        helpers, checks, images, switch = self.split_fixture()
        name = "DCM-Access-OOB-Grp1-Odd"
        members = [switch("s"), switch("v", True), switch("s9508", False, True), switch("v9508", True, True)]
        result = helpers["split_update_groups"]([(name, members)], checks, images)
        self.assertEqual({group: [s.serial for s in hosts] for group, hosts in result}, {
            name: ["s"], name + "-vpc": ["v"], name + "-9508": ["s9508"],
            name + "-vpc-9508": ["v9508"],
        })
        for group, hosts in result:
            plan = helpers["make_plan"](group, hosts, checks, images)
            self.assertEqual("nxos_vPC_state" in plan.check_names, hosts[0].is_vpc)
            self.assertEqual("nxos_Dual_supervisor_redundancy" in plan.check_names,
                             "9508" in hosts[0].model)
        homogeneous = [("same", [switch("v1", True), switch("v2", True)])]
        self.assertEqual(helpers["split_update_groups"](homogeneous, checks, images), homogeneous)
        # vPC/standalone does not require splitting when the selected checks are identical.
        original = [(name, members)]
        self.assertEqual(helpers["split_update_groups"](original, checks[:1], images), original)

    def test_split_names_stay_short_unique_and_deterministic(self):
        helpers, checks, images, switch = self.split_fixture()
        groups = [
            ("x" * 47 + "a", [switch("s1"), switch("v1", True)]),
            ("x" * 47 + "b", [switch("s2"), switch("v2", True)]),
            ("group", [switch("s3"), switch("v3", True)]),
            ("group-vpc", [switch("s4")]),
        ]
        first = helpers["split_update_groups"](groups, checks, images)
        self.assertEqual(first, helpers["split_update_groups"](groups, checks, images))
        names = [name for name, _ in first]
        self.assertEqual(len(names), len(set(names)))
        self.assertTrue(all(helpers["GROUP_NAME_RE"].fullmatch(name) for name in names))
        self.assertTrue(all(name.endswith("-vpc") for name, members in first if members[0].is_vpc))
        self.assertEqual(sorted(s.serial for _, members in first for s in members),
                         sorted(s.serial for _, members in groups for s in members))

    def test_split_preserves_fabric_image_and_upgrade_rule_rejections(self):
        helpers, checks, images, switch = self.split_fixture()
        for other, expected in (
            (switch("v", True, fabric="F2"), "spans fabrics"),
            (switch("v", True, version="10.6(3)"), "outside"),
            (switch("v", True, version="9.3(8)"), "different images"),
        ):
            catalog = images + [{"imageName": "nxos.9.3.16.bin", "releaseVersion": "9.3.16",
                                 "platform": "n9k", "imagePresent": "Present", "imageSubType": "nx-os"}]
            with self.subTest(expected=expected), self.assertRaisesRegex(ValueError, expected):
                helpers["split_update_groups"]([("mixed", [switch("s"), other])], checks, catalog)

    def test_split_groups_reach_plan_apply_and_existing_membership_guards(self):
        helpers, checks, images, switch = self.split_fixture()
        globals_ = helpers["main"].__globals__
        members = [switch("s"), switch("v", True)]
        for apply, conflict in ((False, False), (True, False), (True, True)):
            with self.subTest(apply=apply, conflict=conflict), tempfile.TemporaryDirectory() as directory:
                config = Path(directory) / "input.yaml"
                config.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"},
                                                 "update_groups": {"mixed": {"hosts": ["s", "v"]}}}))

                def request(method, path, payload=None):
                    self.assertEqual(method, "GET")
                    if path == helpers["INVENTORY"]:
                        return []
                    if path == helpers["IMAGES"]:
                        return images
                    if conflict:
                        return [{"updateGroupName": "mixed-vpc", "updateGroupSwitches": ["stranger"]}]
                    return [{"updateGroupName": "mixed-vpc", "updateGroupSwitches": ["v"]}]

                client = MagicMock()
                client.request.side_effect = request
                apply_plan = MagicMock()
                argv = ["script", "--config", str(config)] + (["--apply"] if apply else [])
                with patch.object(sys, "argv", argv), \
                        patch.dict(os.environ, {"NEXUS_PASSWORD": "synthetic"}), \
                        patch.dict(globals_, {
                            "NexusDashboard": MagicMock(return_value=client),
                            "load_switches": MagicMock(return_value=members),
                            "load_check_catalog": MagicMock(return_value=({}, checks)),
                            "ensure_check_catalog": MagicMock(return_value=checks),
                            "apply_plan": apply_plan,
                        }):
                    self.assertEqual(helpers["main"](), 1 if conflict else 0)
                if apply and not conflict:
                    applied = {call.args[1].group_name: call for call in apply_plan.call_args_list}
                    self.assertEqual(set(applied), {"mixed", "mixed-vpc"})
                    self.assertEqual(applied["mixed"].args[3], ["s"])
                    self.assertEqual(applied["mixed-vpc"].args[3], [])
                    self.assertEqual(applied["mixed"].args[1].serials, ["s"])
                    self.assertEqual(applied["mixed-vpc"].args[1].serials, ["v"])
                else:
                    apply_plan.assert_not_called()

    def test_image_selector_accepts_verified_and_present_images_from_nd(self):
        from nd_interfaces import nd_helpers
        helpers = nd_helpers()
        switch = helpers["Switch"]("S1", "dcmepbmsw001", "", "N9K-C93180YC-EX",
                                    "9.3(8)", "n9k", "", "", "F1")
        for version, filename, status in (
            ("9.3.16", "nxos.9.3.16.bin", "Verified"),
            ("10.3.10", "nxos64-cs.10.3.10.M.bin", "Present"),
            ("10.6.4", "nxos64-cs.10.6.4.M.bin", "Present"),
        ):
            for version_field in ("releaseVersion", "imageVersion", None):
                image = {"imageName": filename, "platform": "n9k",
                         "imagePresent": status, "imageSubType": "nx-os"}
                if version_field:
                    image[version_field] = version
                with self.subTest(version=version, version_field=version_field):
                    self.assertEqual(helpers["select_image"]({"images": [image]}, switch, version), filename)

    def test_image_mapping_disambiguates_without_bypassing_catalog_checks(self):
        from nd_interfaces import nd_helpers
        helpers = nd_helpers()
        switch = helpers["Switch"]("S1", "leaf", "", "N9K-C93180YC-FX",
                                    "10.3(8)", "n9k", "", "", "F1")
        image = {"imageName": "nxos64-cs.10.6.4.M.bin", "platform": "n9k",
                 "releaseVersion": "10.6.4", "imagePresent": "Verified", "imageSubType": "nx-os"}
        other = dict(image, imageName="nxos64-cs.10.6.4.other.bin")
        with self.assertRaisesRegex(ValueError, "Expected one uploaded"):
            helpers["select_image"]([image, other], switch, "10.6.4")
        plan = helpers["make_plan"]("leaf", [switch], [], [image, other],
                                    image_mappings={"10.6.4": image["imageName"]})
        self.assertEqual(plan.image_name, image["imageName"])
        for overrides in (
            {"platform": "n7k"}, {"releaseVersion": "9.3.16"},
            {"imagePresent": "Missing"}, {"imagePresent": "Downloading"},
            {"imageSubType": "kickStart"}, {"imageName": other["imageName"]},
        ):
            with self.subTest(overrides=overrides), self.assertRaisesRegex(ValueError, "Requested image"):
                helpers["select_image"]([dict(image, **overrides)], switch, "10.6.4", image["imageName"])
        with self.assertRaisesRegex(ValueError, "status=missing"):
            helpers["select_image"]([dict(image, imagePresent="Missing")], switch, "10.6.4")
        self.assertEqual(helpers["select_image"]([image, image], switch, "10.6.4"), image["imageName"])

    def test_image_mapping_cli_validation(self):
        from nd_interfaces import nd_helpers
        helpers = nd_helpers()
        document = {"image_mappings": {"9.3.16": "nxos.9.3.16.bin"}}
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "input.yaml"
            config.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"}, **document}))
            args = helpers["parse_args"](["--config", str(config)])
            self.assertEqual(args.image_mappings, document["image_mappings"])
            args = helpers["parse_args"](["--nd-url", "nd.example.test"])
            self.assertEqual(args.image_mappings, {})
        for invalid in (None, [], {10.6: "nxos.bin"}, {"bad": "nxos.bin"},
                        {"10.6.4": None}, {"10.6.4": ""}, {"10.6.4": "../nxos.bin"},
                        {"10.6.4": "/tmp/nxos.bin"}, {"10.6.4": "nxos.bin;cmd"},
                        {"10.6.4": "nxos.txt"}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                helpers["load_image_mappings"](invalid)

    def test_image_mappings_reach_both_cli_plan_and_apply_planning(self):
        from nd_interfaces import nd_helpers
        helpers = nd_helpers()
        main = helpers["main"]
        # runpy's function globals, rather than the returned dictionary, drive main.
        globals_ = main.__globals__
        mapping = {"9.3.16": "nxos.9.3.16.bin"}
        checks = [{"reportCheckName": "nxos_mac_address", "cliCommand": "show mac address dynamic | sort"}]

        def request(method, path, payload=None):
            self.assertEqual(method, "GET")
            if path == helpers["INVENTORY"]:
                return {"switches": [{"serialNumber": "S1", "hostname": "leaf", "model": "N9K-C93180YC-EX",
                                      "softwareVersion": "9.3(8)", "fabricName": "F1", "fabricType": "classicLan"}]}
            if path == helpers["IMAGES"]:
                return [{"imageName": filename, "releaseVersion": "9.3.16", "platform": "n9k",
                         "imageSubType": "nx-os", "imagePresent": "Verified"}
                        for filename in ("nxos.9.3.16.bin", "nxos.9.3.16.other.bin")]
            return []

        for apply in (False, True):
            with self.subTest(apply=apply), tempfile.TemporaryDirectory() as directory:
                config = Path(directory) / "input.yaml"
                config.write_text(yaml.safe_dump({
                    "nexus_dashboard": {"host": "nd.example.test"}, "switches": {"hosts": ["leaf"]},
                    "image_mappings": mapping,
                }))
                client = MagicMock()
                client.request.side_effect = request
                planner = MagicMock(wraps=helpers["make_plan"])
                apply_plan = MagicMock()
                argv = ["nd_stage_nexus_updates.py", "--config", str(config)] + (["--apply"] if apply else [])
                with patch.object(sys, "argv", argv), \
                        patch.dict(os.environ, {"NEXUS_PASSWORD": "synthetic"}), \
                        patch.dict(globals_, {
                            "NexusDashboard": MagicMock(return_value=client),
                            "load_check_catalog": MagicMock(return_value=({}, checks)),
                            "ensure_check_catalog": MagicMock(return_value=checks),
                            "make_plan": planner, "apply_plan": apply_plan,
                        }):
                    self.assertEqual(main(), 0)
                self.assertEqual(planner.call_count, 2 if apply else 1)
                self.assertTrue(all(call.args[-1] == mapping for call in planner.call_args_list))
                if apply:
                    self.assertEqual(apply_plan.call_args.args[1].image_name, "nxos.9.3.16.bin")
                else:
                    apply_plan.assert_not_called()

    def test_bundled_mac_check_is_created_without_existing_definition(self):
        import copy
        from nd_interfaces import nd_helpers
        helpers = nd_helpers()
        # Include every old source except mac_address to reproduce the reported ND catalog.
        sources = [
            {"reportCheckName": name, "checkType": "basic", "cliCommand": "show module",
             "postUpdateDelay": 0, "advancedChecks": [{"checkMustContains": ["preserve"]}]}
            for name in (*helpers["REQUESTED_CHECK_NAMES"], "mac_address")
            if name != "mac_address"
        ]
        original = copy.deepcopy(sources)
        catalog = {item["reportCheckName"]: item for item in sources}

        def request(method, path, payload=None):
            if method == "GET" and path == helpers["REPORT_CHECKS"]:
                return {"updateChecks": copy.deepcopy(list(catalog.values()))}
            if method == "GET":
                return copy.deepcopy(catalog[path.rsplit("/", 1)[-1]])
            if method == "POST":
                for check in payload["updateChecks"]:
                    catalog[check["reportCheckName"]] = copy.deepcopy(check)
                return {}
            if method == "PUT":
                catalog[payload["reportCheckName"]] = copy.deepcopy(payload)
                return {}
            self.fail(f"Unexpected ND call: {method} {path}")

        client = MagicMock()
        client.request.side_effect = request
        current, checks = helpers["load_check_catalog"](client)
        self.assertEqual(len(checks), 21)
        self.assertTrue(all(check["reportCheckName"].startswith("nxos_") for check in checks))
        mac = next(check for check in checks if check["reportCheckName"] == "nxos_mac_address")
        self.assertEqual(mac["cliCommand"], "show mac address dynamic | sort")
        self.assertEqual(mac["advancedChecks"], [])
        self.assertEqual(mac["postUpdateDelay"], 120)
        self.assertEqual(mac["checkType"], "custom")
        client.request.assert_called_once_with("GET", helpers["REPORT_CHECKS"])
        helpers["ensure_check_catalog"](client, current, checks)
        self.assertEqual([catalog[check["reportCheckName"]] for check in original], original)
        self.assertEqual(catalog["nxos_mac_address"], mac)
        self.assertTrue(all(catalog[check["reportCheckName"]]["postUpdateDelay"] == 120 for check in checks))
        for check in checks:
            catalog[check["reportCheckName"]]["postUpdateDelay"] = 360
        client.request.reset_mock()
        current, checks = helpers["load_check_catalog"](client)
        helpers["ensure_check_catalog"](client, current, checks)
        updates = [call for call in client.request.call_args_list if call.args[0] == "PUT"]
        self.assertEqual(len(updates), len(checks))
        self.assertTrue(all(call.args[2]["postUpdateDelay"] == 120 for call in updates))
        self.assertEqual([catalog[check["reportCheckName"]] for check in original], original)
        client.request.reset_mock()
        current, checks = helpers["load_check_catalog"](client)
        helpers["ensure_check_catalog"](client, current, checks)
        self.assertTrue(all(call.args[0] == "GET" for call in client.request.call_args_list))
        existing = dict(original[0], reportCheckName="mac_address", cliCommand="custom command")
        catalog["mac_address"] = copy.deepcopy(existing)
        current, checks = helpers["load_check_catalog"](client)
        helpers["ensure_check_catalog"](client, current, checks)
        self.assertEqual(catalog["mac_address"], existing)
        del catalog["OSPF_state"]
        with self.assertRaisesRegex(ValueError, "OSPF_state"):
            helpers["load_check_catalog"](client)

    def test_upgrade_rules_validate_and_replace_defaults(self):
        from nd_interfaces import nd_helpers
        config = {"upgrade_rules": [{"models": ["N9K-C93240YC-FX2"], "source_version": "10.6",
                                     "target_version": "10.6.4"}]}
        helpers = nd_helpers()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.yaml"
            path.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"}, **config}))
            args = helpers["parse_args"](["--config", str(path)])
        switch = helpers["Switch"]("S1", "r143b-sw1", "", "N9K-C93240YC-FX2",
                                    "10.6(3)", "n9k", "", "", "F1")
        self.assertIsNone(helpers["target_for"](switch))
        self.assertEqual(helpers["target_for"](switch, args.upgrade_rules), "10.6.4")
        switch = helpers["Switch"]("S2", "other", "", "N9K-C93240YC-FX2",
                                    "10.3(8)", "n9k", "", "", "F1")
        self.assertIsNone(helpers["target_for"](switch, args.upgrade_rules))
        for invalid in (None, [], "rules", [{"models": ["*"], "source_version": "10.6", "target_version": "10.6.4",
                                            "other": True}],
                        [{"models": ["*"], "source_version": 10.6, "target_version": "10.6.4"}]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                helpers["load_upgrade_rules"](invalid)

    def test_legacy_i_train_target_passes_cli_and_exact_image_selection(self):
        from nd_interfaces import nd_helpers
        helpers = nd_helpers()
        target = "7.0.3.I7.10"
        name = "nxos.7.0.3.I7.10.bin"
        rules = {"upgrade_rules": [{"models": ["*"], "source_version": "7.0", "target_version": target}]}
        mappings = {"image_mappings": {target: name}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.yaml"
            path.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"}, **rules, **mappings}))
            args = helpers["parse_args"](["--config", str(path)])
        switch = helpers["Switch"]("S1", "dcmepibsw002", "", "N9K-C93180YC-EX",
                                   "7.0(3)I7(3)", "n9k", "", "", "F1")
        self.assertEqual(helpers["target_for"](switch, args.upgrade_rules), target)
        image = {"imageName": name, "platform": "n9k", "imagePresent": "Verified", "imageSubType": "nx-os"}
        other = {**image, "imageName": "nxos.7.0.3.I7.3.bin", "releaseVersion": "7.0.3.I7.3"}
        for release in (target, "7.0(3)I7(10)", None):
            catalog = [other, {**image, **({"releaseVersion": release} if release else {})}]
            with self.subTest(release=release):
                plan = helpers["make_plan"]("legacy", [switch], [], catalog, args.upgrade_rules, args.image_mappings)
                self.assertEqual(plan.image_name, name)
                self.assertEqual(plan.target_version, target)
                with self.assertRaisesRegex(ValueError, "found none"):
                    helpers["select_image"]([other], switch, target, other["imageName"])
        for invalid in ("7.0.3.I7", "7.0.3.I.10", "7.0.3.foo.10", "7.0.3.I7.10/evil", "7.0.3..I7.10"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                helpers["load_upgrade_rules"]([{"models": ["*"], "source_version": "7.0", "target_version": invalid}])
            with self.subTest(mapping=invalid), self.assertRaises(ValueError):
                helpers["load_image_mappings"]({invalid: name})

    def test_named_group_selection_matches_the_bundled_script(self):
        selection = nd_switch_selection("named", groups=[
            {"name": "leaf-fx-10_6_4", "hosts": "leaf101, leaf102\nleaf101"},
            {"name": "border-ex-10_3_10", "hosts": "192.0.2.21 192.0.2.22"}])
        self.assertEqual(selection, {"update_groups": {
            "leaf-fx-10_6_4": {"hosts": ["leaf101", "leaf102"]},
            "border-ex-10_3_10": {"hosts": ["192.0.2.21", "192.0.2.22"]}}})
        self.assertNotIn("switches", selection)
        from nd_interfaces import nd_helpers
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.yaml"
            path.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"}, **selection}, sort_keys=False))
            arguments = nd_helpers()["parse_args"](["--config", str(path)])
        self.assertEqual(arguments.update_groups[0], ("leaf-fx-10_6_4", ["leaf101", "leaf102"]))
        self.assertEqual(arguments.device, [])

    def test_group_selection_rejects_invalid_and_overlapping_groups(self):
        for groups in ([], [{"name": "bad name", "hosts": "leaf101"}], [{"name": "empty", "hosts": ""}],
                       [{"name": "same", "hosts": "leaf101"}, {"name": "same", "hosts": "leaf102"}],
                       [{"name": "first", "hosts": "leaf101"}, {"name": "second", "hosts": "LEAF101"}]):
            with self.subTest(groups=groups), self.assertRaises(ValueError):
                nd_switch_selection("named", groups=groups)
        self.assertEqual(nd_switch_selection("per_switch", "leaf101, leaf102 leaf101"),
                         {"switches": {"hosts": ["leaf101", "leaf102"]}})
        self.assertEqual(nd_switch_selection("per_switch", ["S1", "S2", "S1"]),
                         {"switches": {"hosts": ["S1", "S2"]}})
        self.assertEqual(nd_switch_selection("named", groups=[{"name": "g", "hosts": ["S1", "S2"]}]),
                         {"update_groups": {"g": {"hosts": ["S1", "S2"]}}})

    def test_image_selections_per_model_and_version_reach_and_drive_the_script(self):
        from nxos_jobs import nd_image_selections
        from nd_interfaces import nd_helpers
        helpers = nd_helpers()
        selection = nd_image_selections([
            {"model": "N9K-C9336C-FX2", "version": "10.6(3)", "image": "nxos64-cs.10.6.4.M.bin"},
            {"model": "N9K-C93108TC-EX", "version": "10.3(8)", "image": ""}])
        self.assertEqual(selection, {"image_selections": [
            {"model": "N9K-C9336C-FX2", "version": "10.6(3)", "image": "nxos64-cs.10.6.4.M.bin"}]})
        for entries in ([], [{"model": "m", "version": "v", "image": ""}],
                        [{"model": "m", "version": "v", "image": "a.bin"}, {"model": "M", "version": "v", "image": "b.bin"}]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                nd_image_selections(entries)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.yaml"
            path.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"}, **selection}))
            args = helpers["parse_args"](["--config", str(path)])
            self.assertEqual(args.image_selections, {("N9K-C9336C-FX2", "10.6(3)"): "nxos64-cs.10.6.4.M.bin"})
            path.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"}, **selection,
                                            "image_mappings": {}}))
            with self.assertRaises(SystemExit):
                helpers["parse_args"](["--config", str(path)])
        def image(name, release):
            return {"imageName": name, "imagePresent": "present", "imageSubType": "nx-os", "platform": "n9k",
                    "imageVersion": release, "releaseVersion": release}

        def record(name, model, version, fabric="Core", **extra):
            return {"fabricName": fabric, "fabricType": "classicLan", "hostname": name, "model": model,
                    "softwareVersion": version, "serialNumber": name.upper(), "switchId": name.upper(),
                    "fabricManagementIp": "192.0.2.10", "additionalData": {"usage": "others"}, **extra}

        images = {"uploadedImages": [
            image("nxos64-cs.10.6.4.M.bin", "10.6.4"), image("nxos64-s1.10.6.3.F.bin", "10.6.3"),
            image("nxos64-s1.10.6.4.M.bin", "10.6.4"),
            {**image("nxos64-cs.10.6.5.M.bin", "10.6.5"), "imagePresent": "missing"}]}
        inventory = {"switches": [
            record("core01", "N9K-C9336C-FX2", "10.6(3)",
                   vpcData={"peerName": "core02", "vpcRole": "primary"}),
            record("sg2", "N9364E-SG2-O", "10.6(4)", "AI"),
            record("apic-leaf", "N9K-C9336C-FX2", "16.1(5e)", "Asgard", fabricType="Aci",
                   additionalData={"usage": "aci"})]}
        switches = helpers["load_switches"](inventory)
        self.assertEqual([(switch.fabric, switch.name) for switch in switches], [("AI", "sg2"), ("Core", "core01")])
        core = switches[1]
        self.assertEqual((core.serial, core.model, core.version, core.address, core.is_vpc),
                         ("CORE01", "N9K-C9336C-FX2", "10.6(3)", "192.0.2.10", True))
        self.assertEqual([item["name"] for item in helpers["eligible_images"](images)],
                         ["nxos64-s1.10.6.4.M.bin", "nxos64-cs.10.6.4.M.bin", "nxos64-s1.10.6.3.F.bin"])
        chosen = {("N9K-C9336C-FX2", "10.6(3)"): "nxos64-cs.10.6.4.M.bin"}
        plan = helpers["make_plan"]("core", [core], [], images, image_selections=chosen)
        self.assertEqual((plan.target_version, plan.image_name), ("10.6.4", "nxos64-cs.10.6.4.M.bin"))
        sg2 = switches[0]
        self.assertIsNone(helpers["make_plan"]("none", [sg2], [], images, image_selections=chosen))
        silicon_one = {("N9364E-SG2-O", "10.6(4)"): "nxos64-s1.10.6.4.M.bin"}
        self.assertEqual(helpers["make_plan"]("sg2", [sg2], [], images, image_selections=silicon_one).image_name,
                         "nxos64-s1.10.6.4.M.bin")
        with self.assertRaisesRegex(ValueError, "no upgrade image selected"):
            helpers["make_plan"]("mixed", [core, sg2], [], images, image_selections=chosen)
        with self.assertRaisesRegex(ValueError, "not a Present/Verified"):
            helpers["make_plan"]("core", [core], [], images, image_selections={
                ("N9K-C9336C-FX2", "10.6(3)"): "nxos64-cs.10.6.5.M.bin"})

    def test_platform_families_keep_cloud_scale_and_silicon_one_apart(self):
        from nd_interfaces import nd_helpers
        helpers = nd_helpers()

        def image(name, release):
            return {"imageName": name, "imagePresent": "present", "imageSubType": "nx-os", "platform": "n9k",
                    "releaseVersion": release}

        images = [image("nxos64-cs.10.6.4.M.bin", "10.6.4"), image("nxos64-s1.10.6.4.M.bin", "10.6.4"),
                  image("nxos.9.3.16.bin", "9.3.16")]
        self.assertEqual({entry["name"]: entry["family"] for entry in helpers["eligible_images"](images)},
                         {"nxos64-cs.10.6.4.M.bin": "cloud-scale", "nxos64-s1.10.6.4.M.bin": "silicon-one",
                          "nxos.9.3.16.bin": "cloud-scale"})
        cloud = helpers["Switch"]("A", "leaf", "", "N9K-C9336C-FX2", "10.6(3)", "n9k", "", "", "F1")
        silicon = helpers["Switch"]("B", "spine", "", "N9364E-SG2-O", "10.6(3)", "", "", "", "F1")
        families = {"N9K-C9336C-FX2": "cloud-scale", "N9364E-SG2-O": "silicon-one"}
        choose = {("N9K-C9336C-FX2", "10.6(3)"): "nxos64-cs.10.6.4.M.bin",
                  ("N9364E-SG2-O", "10.6(3)"): "nxos64-s1.10.6.4.M.bin"}
        self.assertEqual(helpers["make_plan"]("a", [cloud], [], images, image_selections=choose,
                                              platform_families=families).image_name, "nxos64-cs.10.6.4.M.bin")
        with self.assertRaisesRegex(ValueError, "mixes cloud-scale and silicon-one"):
            helpers["make_plan"]("both", [cloud, silicon], [], images, image_selections=choose,
                                 platform_families=families)
        with self.assertRaisesRegex(ValueError, "cloud-scale image but spine"):
            helpers["make_plan"]("b", [silicon], [], images, platform_families=families, image_selections={
                ("N9364E-SG2-O", "10.6(3)"): "nxos64-cs.10.6.4.M.bin"})
        with self.assertRaisesRegex(ValueError, "not in the Cloud Scale / Silicon One platform table"):
            helpers["make_plan"]("c", [silicon], [], images, image_selections=choose,
                                 platform_families={"N9K-C9336C-FX2": "cloud-scale"})
        for invalid in (None, {}, {"M": "other"}, {"": "cloud-scale"}):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                helpers["load_platform_families"](invalid)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.yaml"
            document = {"nexus_dashboard": {"host": "nd.example.test"}, "platform_families": {"n9k-x": "silicon-one"}}
            path.write_text(yaml.safe_dump(document))
            with self.assertRaises(SystemExit):
                helpers["parse_args"](["--config", str(path)])
            document["image_selections"] = [{"model": "N9K-X", "version": "1", "image": "a.bin"}]
            path.write_text(yaml.safe_dump(document))
            self.assertEqual(helpers["parse_args"](["--config", str(path)]).platform_families,
                             {"N9K-X": "silicon-one"})

    def test_group_execution_defaults_to_serial_and_parallel_refuses_vpc_peers(self):
        from nd_interfaces import nd_helpers
        helpers = nd_helpers()
        peer_a = helpers["Switch"]("A", "core01", "", "N9K-X", "10.6(3)", "n9k", "core02", "primary", "F1")
        peer_b = helpers["Switch"]("B", "core02", "", "N9K-X", "10.6(3)", "n9k", "core01", "secondary", "F1")
        alone = helpers["Switch"]("C", "leaf", "", "N9K-X", "10.6(3)", "n9k", "", "", "F1")
        plan = lambda *members: helpers["Plan"](tuple(members), "10.6.4", "x.bin", "g", ())
        helpers["check_parallel_vpc"]([plan(peer_a, peer_b)], "serial")
        helpers["check_parallel_vpc"]([plan(peer_a, alone), plan(peer_b)], "parallel")
        with self.assertRaisesRegex(ValueError, "vPC peers core01 and core02"):
            helpers["check_parallel_vpc"]([plan(peer_a, alone, peer_b)], "parallel")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.yaml"
            path.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"}}))
            self.assertEqual(helpers["parse_args"](["--config", str(path)]).execution, "serial")
            path.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"}, "execution": "parallel"}))
            self.assertEqual(helpers["parse_args"](["--config", str(path)]).execution, "parallel")
            self.assertEqual(helpers["parse_args"](["--config", str(path), "--execution", "serial"]).execution, "serial")
            path.write_text(yaml.safe_dump({"nexus_dashboard": {"host": "nd.example.test"}, "execution": "both"}))
            with self.assertRaises(SystemExit):
                helpers["parse_args"](["--config", str(path)])
        client = MagicMock()
        client.request.return_value = {"updateReportChecks": []}
        group = helpers["Plan"]((alone,), "10.6.4", "x.bin", "g", ())
        helpers["apply_plan"](client, group, [], [], False, "parallel")
        put = next(call for call in client.request.call_args_list if call.args[0] == "PUT")
        self.assertEqual(put.args[2]["execution"], "parallel")

    def test_nd_collections_follow_remaining_page_counts(self):
        from nd_interfaces import nd_helpers
        client = MagicMock()
        client.request.side_effect = [
            {"switches": [{"serialNumber": "A"}], "meta": {"counts": {"remaining": 1}}},
            {"switches": [{"serialNumber": "B"}], "meta": {"counts": {"remaining": 0}}}]
        merged = nd_helpers()["fetch_all"](client, "/manage/inventory/switches", "switches")
        self.assertEqual([item["serialNumber"] for item in merged["switches"]], ["A", "B"])
        self.assertEqual(client.request.call_args_list[1].args[1], "/manage/inventory/switches?max=1&offset=1")
        client.request.side_effect = [{"switches": [{"serialNumber": "A"}], "meta": {"counts": {"remaining": 5}}},
                                      {"switches": []}]
        with self.assertRaises(RuntimeError):
            nd_helpers()["fetch_all"](client, "/manage/inventory/switches", "switches")

    def test_staging_implementations_are_bundled_in_this_repository(self):
        directory = Path(__file__).resolve().parent / "nxos-scripts"
        for script in ("nd_stage_nexus_updates.py", "nxos_bootflash_stage.py"):
            path = directory / script
            self.assertTrue(path.is_file())
            result = subprocess.run([sys.executable, str(path), "--help"],
                                    capture_output=True, text=True, check=True)
            self.assertIn("usage:", result.stdout)
        with tempfile.TemporaryDirectory() as temporary:
            job = NXJob("nd", Path(temporary) / "job", {}, {"password": "synthetic"})
            self.assertEqual(job.script.parent, directory)

    def test_nd_defaults_to_plan_and_never_puts_password_in_arguments(self):
        with patch("nxos_jobs.Path.is_file", return_value=True):
            job = NXJob("nd", Path("/tmp/job"), {}, {"password": "top-secret"})
            self.assertNotIn("--apply", job.command())
            self.assertNotIn("top-secret", " ".join(job.command()))
            self.assertEqual(job.redact("token top-secret"), "token [REDACTED]")
            job.apply = True
            self.assertIn("--apply", job.command())

    def test_yaml_rejects_plaintext_passwords(self):
        with self.assertRaises(ValueError):
            reject_plaintext_passwords({"nexus_dashboard": {"password": "secret"}})
        with self.assertRaises(ValueError):
            reject_plaintext_passwords({"nexus_dashboard": {"vault_file": "/etc/private"}})

    def test_bootflash_rejects_custom_ssh_options(self):
        with self.assertRaises(ValueError):
            validate_bootflash_config({"switches": {"ssh_options": ["-oProxyCommand=evil"]}})


class NXProcessTests(unittest.IsolatedAsyncioTestCase):
    INVENTORY = {
        "switches": [
            {"fabric": "F1", "name": "F1-switch", "serial": "F1-serial", "address": "192.0.2.1",
             "model": "N9K-C93180YC-EX", "version": "9.3(8)", "is_vpc": False},
            {"fabric": "F1", "name": "F1-extra", "serial": "extra-serial", "address": "192.0.2.3",
             "model": "N9K-C93240YC-FX2", "version": "10.3(8)", "is_vpc": True},
            {"fabric": "F2", "name": "F2-switch", "serial": "F2-serial", "address": "192.0.2.2",
             "model": "N9K-C93180YC-EX", "version": "9.3(8)", "is_vpc": False},
            {"fabric": "F2", "name": "F2-s1", "serial": "s1-serial", "address": "192.0.2.4",
             "model": "N9364E-SG2-O", "version": "10.6(4)", "is_vpc": False},
            {"fabric": "F1", "name": "F1-new", "serial": "new-serial", "address": "192.0.2.5",
             "model": "N9K-NEW", "version": "10.6(4)", "is_vpc": False}],
        "images": [{"name": "nxos.9.3.16.bin", "version": "9.3.16", "family": "cloud-scale"},
                   {"name": "nxos64-cs.10.6.4.M.bin", "version": "10.6.4", "family": "cloud-scale"},
                   {"name": "nxos64-s1.10.6.4.M.bin", "version": "10.6.4", "family": "silicon-one"}],
        "groups": [{"fabric": fabric, "name": "leaf", "members": [fabric + "-serial"]} for fabric in ("F1", "F2")],
    }

    def nd_ui(self, directory):
        """Patches the ND staging panel and returns (context manager, helper namespace)."""
        import automation_ui as web
        from nicegui import ui
        from nicegui.client import Client

        async def io_bound(function, *args):
            return function(*args)

        async def click(button):
            handler = next(listener.handler for listener in button._event_listeners.values()
                           if listener.type == "click")
            result = inspect.getclosurevars(handler).nonlocals["callback"]()
            if inspect.isawaitable(result):
                await result

        service = MagicMock()
        service.staging_inventory.return_value = self.INVENTORY
        job = MagicMock(cancelled=False)
        job.run = AsyncMock(return_value=0)
        stack = contextlib.ExitStack()
        stack.enter_context(Client(ui.page("/_nd_staging_test")))
        stack.enter_context(patch.object(web, "app", SimpleNamespace(storage=SimpleNamespace(user={}))))
        stack.enter_context(patch.object(web, "owner", return_value="operator"))
        stack.enter_context(patch.object(web, "dashboard_picker",
                                         side_effect=lambda label: ui.select({"nd": "ND", "nd2": "ND2"}, value="nd")))
        store = stack.enter_context(patch.object(web, "STORE", create=True))
        stack.enter_context(patch.object(web, "saved_credentials", side_effect=lambda *args: {
            "username": "netops", "domain": "local", "password": "synthetic"}))
        client_type = stack.enter_context(patch.object(web, "InterfaceDescriptions", return_value=service))
        stack.enter_context(patch.object(web.run, "io_bound", side_effect=io_bound))
        stack.enter_context(patch.object(web, "output_directory", return_value=Path(directory)))
        factory = stack.enter_context(patch.object(web, "NXJob", return_value=job))
        stack.enter_context(patch.object(web, "confirm", new=AsyncMock(return_value=True)))
        error = stack.enter_context(patch.object(web, "notify_error"))
        store.dashboards.return_value = [
            {"id": item, "name": item, "address": item + ".example.test", "verify_tls": True} for item in ("nd", "nd2")]
        store.switch_platforms.return_value = {"N9K-C93180YC-EX": "cloud-scale", "N9K-C93240YC-FX2": "cloud-scale",
                                               "N9364E-SG2-O": "silicon-one"}
        with ui.column() as container:
            web.nxos_panel("nd")

        def find(**match):
            for item in container.descendants():
                if all(getattr(item, "text", None) == value if key == "text" else item._props.get(key) == value
                       for key, value in match.items()):
                    return item
            raise AssertionError(f"No element matching {match}")

        def image_menu(prefix):
            return next(item for item in container.descendants()
                        if str(item._props.get("label", "")).startswith(prefix))

        return stack, SimpleNamespace(container=container, click=click, find=find, image_menu=image_menu, ui=ui,
                                      service=service, client_type=client_type, factory=factory, job=job,
                                      error=error)

    async def test_existing_group_ui_loads_members_additions_and_invalidates_dashboard(self):
        with tempfile.TemporaryDirectory() as directory:
            stack, t = self.nd_ui(directory)
            with stack:
                next(item for item in t.container.descendants()
                     if getattr(item, "options", {}).get("existing") == "Existing update groups").value = "existing"
                start = t.find(label="Run staging")
                await t.click(start)
                t.factory.assert_not_called()
                t.error.assert_called_once()
                t.error.reset_mock()
                await t.click(t.find(label="Connect dashboard"))
                t.client_type.assert_called_once_with("https://nd.example.test", "netops", "synthetic", True, "local")
                t.service.close.assert_called_once()
                for fabric in ("F1", "F2"):
                    t.find(text=f"{fabric} / leaf").value = True
                    self.assertTrue(any(getattr(item, "text", "") == f"Current members: {fabric}-switch [{fabric}-serial] | Cloud Scale"
                                        for item in t.container.descendants()))
                additions = [item for item in t.container.descendants()
                             if item._props.get("label") == "Additional switches (optional)"]
                self.assertEqual(list(additions[0].options), ["extra-serial"])
                self.assertEqual(list(additions[1].options), [])
                additions[0].value = ["extra-serial"]
                await t.click(start)
                t.error.assert_called_once()
                t.factory.assert_not_called()
                t.error.reset_mock()
                t.image_menu("N9K-C93180YC-EX (Cloud Scale) running 9.3(8) (2 switch").value = "nxos.9.3.16.bin"
                t.image_menu("N9K-C93240YC-FX2 (Cloud Scale) running 10.3(8)").value = "skip"
                for apply in (False, True):
                    t.find(text="Apply staging changes").value = apply
                    await t.click(start)
                    t.error.assert_not_called()
                    config = t.factory.call_args.args[2]
                    self.assertNotIn("update_groups", config)
                    self.assertNotIn("upgrade_rules", config)
                    self.assertEqual(config["parallel_groups"], 10)
                    self.assertEqual(config["existing_groups"], [
                        {"fabric": fabric, "name": "leaf", "members": [fabric + "-serial"],
                         "add_hosts": ["extra-serial"] if fabric == "F1" else []} for fabric in ("F1", "F2")])
                    self.assertEqual(config["image_selections"], [
                        {"model": "N9K-C93180YC-EX", "version": "9.3(8)", "image": "nxos.9.3.16.bin"}])
                    self.assertEqual(config["platform_families"], {"N9K-C93180YC-EX": "cloud-scale",
                                                                    "N9K-C93240YC-FX2": "cloud-scale"})
                    self.assertEqual(t.factory.call_args.kwargs["apply"], apply)
                t.factory.reset_mock()
                next(item for item in t.container.descendants()
                     if getattr(item, "options", {}) == {"nd": "ND", "nd2": "ND2"}).value = "nd2"
                await t.click(start)
                t.factory.assert_not_called()
                t.error.assert_called_once()
                self.assertFalse(any(item._props.get("label") == "Additional switches (optional)"
                                     for item in t.container.descendants()))
                t.container.delete()

    async def test_nd_ui_builds_named_and_per_switch_groups_across_fabrics_with_image_menus(self):
        with tempfile.TemporaryDirectory() as directory:
            stack, t = self.nd_ui(directory)
            with stack:
                start = t.find(label="Run staging")
                await t.click(t.find(label="Connect dashboard"))
                fabric = t.find(label="Fabric")
                table = next(item for item in t.container.descendants() if isinstance(item, t.ui.table))
                add = next(item for item in t.container.descendants()
                           if getattr(item, "text", "") == "Add update group")
                self.assertEqual(fabric.options, ["F1", "F2"])
                self.assertFalse(any(label in str(item._props.get("label", "")) for item in t.container.descendants()
                                     for label in ("Upgrade rules YAML", "Image mappings YAML")))

                def choose(name, serial):
                    fabric.value = name
                    self.assertEqual({row["serial"] for row in table.rows} >= {serial}, True)
                    table.selected = [row for row in table.rows if row["serial"] == serial]

                choose("F1", "F1-serial")
                await t.click(add)
                t.error.assert_called_once()
                t.error.reset_mock()
                t.find(label="Update group name").value = "leaf-one"
                await t.click(add)
                t.error.assert_not_called()
                self.assertNotIn("F1-serial", {row["serial"] for row in table.rows})
                choose("F2", "F2-serial")
                self.assertNotIn("new-serial", {row["serial"] for row in table.rows})
                table.selected = list(table.rows)
                t.find(label="Update group name").value = "mixed"
                await t.click(add)
                t.error.assert_called_once()
                self.assertIn("cannot share", str(t.error.call_args.args[0]))
                t.error.reset_mock()
                table.selected = [row for row in table.rows if row["serial"] == "F2-serial"]
                t.find(label="Update group name").value = "leaf-two"
                await t.click(add)
                t.error.assert_not_called()
                choose("F2", "s1-serial")
                t.find(label="Update group name").value = "spine-s1"
                await t.click(add)
                t.error.assert_not_called()
                self.assertEqual(list(t.image_menu("N9364E-SG2-O (Silicon One) running 10.6(4)").options),
                                 ["skip", "nxos64-s1.10.6.4.M.bin"])
                self.assertEqual(list(t.image_menu("N9K-C93180YC-EX (Cloud Scale)").options),
                                 ["skip", "nxos.9.3.16.bin", "nxos64-cs.10.6.4.M.bin"])
                t.image_menu("N9364E-SG2-O (Silicon One)").value = "nxos64-s1.10.6.4.M.bin"
                await t.click(start)
                t.error.assert_called_once()
                t.factory.assert_not_called()
                t.error.reset_mock()
                t.image_menu("N9K-C93180YC-EX (Cloud Scale) running 9.3(8) (2 switch").value = "nxos.9.3.16.bin"
                await t.click(start)
                t.error.assert_not_called()
                config = t.factory.call_args.args[2]
                self.assertEqual(config["update_groups"], {"leaf-one": {"hosts": ["F1-serial"]},
                                                           "leaf-two": {"hosts": ["F2-serial"]},
                                                           "spine-s1": {"hosts": ["s1-serial"]}})
                self.assertEqual(config["platform_families"], {"N9K-C93180YC-EX": "cloud-scale",
                                                                "N9364E-SG2-O": "silicon-one"})
                self.assertEqual({entry["model"]: entry["image"] for entry in config["image_selections"]},
                                 {"N9K-C93180YC-EX": "nxos.9.3.16.bin", "N9364E-SG2-O": "nxos64-s1.10.6.4.M.bin"})
                self.assertNotIn("upgrade_rules", config)
                next(item for item in t.container.descendants()
                     if getattr(item, "options", {}).get("per_switch") == "Per-switch groups").value = "per_switch"
                self.assertEqual(next(item for item in t.container.descendants()
                                      if getattr(item, "text", "") in ("Add update group", "Add switches")).text,
                                 "Add switches")
                choose("F1", "F1-serial")
                await t.click(add)
                choose("F2", "F2-serial")
                await t.click(add)
                t.error.assert_not_called()
                t.factory.reset_mock()
                await t.click(start)
                t.error.assert_not_called()
                config = t.factory.call_args.args[2]
                self.assertEqual(config["switches"], {"hosts": ["F1-serial", "F2-serial"]})
                self.assertNotIn("update_groups", config)
                t.container.delete()

    async def test_child_environment_is_isolated_and_console_is_redacted(self):
        with tempfile.TemporaryDirectory() as directory, patch("nxos_jobs.Path.is_file", return_value=True):
            job = NXJob("nd", Path(directory) / "job", {}, {"password": "synthetic-job-secret"})
            job.command = lambda: [sys.executable, "-c",
                "import os; print(os.environ['DC_ND_PASSWORD']); print('vault-key-inherited', 'DC_AUTOMATION_KEY' in os.environ)"]
            messages = []
            with patch.dict(os.environ, {"DC_AUTOMATION_KEY": "master-secret"}):
                code = await job.run(messages.append)
                self.assertEqual(os.environ["DC_AUTOMATION_KEY"], "master-secret")
                self.assertNotEqual(os.environ.get("DC_ND_PASSWORD"), "synthetic-job-secret")
            self.assertEqual(code, 0)
            self.assertEqual(messages, ["[REDACTED]", "vault-key-inherited False"])
            self.assertNotIn("synthetic-job-secret", (job.directory / "console.log").read_text())
            self.assertEqual(job.credentials, {})


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.root = Path(self.directory.name)
        self.store = ProfileStore(self.root / "data", self.root / "keys" / "vault.key")
        self.store.add_user("operator", "test-web-password")

    def tearDown(self):
        self.directory.cleanup()

    def test_device_validation_and_console_server_options(self):
        import inventory
        good = {"name": "leaf101", "address": "192.0.2.11", "os": "nx-os", "model": "N9K"}
        self.assertEqual(inventory.clean_device("switch", good)["os"], "NX-OS")
        for kind, values in (("switch", {**good, "os": "Linux"}), ("switch", {**good, "name": "bad;name"}),
                             ("switch", {**good, "address": "host name"}), ("firewall", {**good, "name": ""}),
                             ("console_server", {**good, "type": "Raritan"}),
                             ("console_server", {**good, "type": "OpenGear", "ssh_port": "70000"}),
                             ("console_server", {**good, "type": "OpenGear", "clear_command": "clear line 1; reload"}),
                             ("firewall", {**good, "notes": "x" * 501})):
            with self.subTest(kind=kind, values=values), self.assertRaises(ValueError):
                inventory.clean_device(kind, values)
        cisco = inventory.clean_device("console_server", {**good, "type": "cisco terminal server"})
        self.assertEqual(cisco["extra"], {"type": "Cisco terminal server", "protocol": "ssh", "ssh_port": 22,
                                          "telnet_port": 23, "line_login": False,
                                          "clear_command": "clear line {line}"})
        self.assertTrue(inventory.clean_device("console_server", {**good, "type": "OpenGear", "line_login": "Yes"})["extra"]["line_login"])
        good = {**good, "type": "OpenGear"}
        telnet = inventory.clean_device("console_server", {**good, "protocol": "Telnet", "telnet_port": "2000"})
        self.assertEqual((telnet["extra"]["protocol"], telnet["extra"]["telnet_port"]), ("telnet", 2000))
        for bad in ({"protocol": "rsh"}, {"telnet_port": "0"}, {"telnet_port": "x"}):
            with self.subTest(bad), self.assertRaises(ValueError):
                inventory.clean_device("console_server", {**good, **bad})

    def test_import_updates_by_serial_keeps_manual_settings_and_resolves_name_clashes(self):
        row = {"name": "leaf101", "address": "192.0.2.11", "vendor": "Cisco", "model": "N9K", "serial": "FDO1",
               "os": "ACI", "fabric": "Asgard"}
        self.assertEqual(self.store.import_devices("switch", [row], "APIC: Asgard", "apic1")["added"], 1)
        device = self.store.devices("switch")[0]
        self.store.save_device("switch", {**row, "credential": "lab", "notes": "spare"}, device["id"])
        moved = {**row, "address": "192.0.2.99", "name": "leaf101-renamed", "credential": "", "notes": ""}
        result = self.store.import_devices("switch", [moved], "Nexus Dashboard: ND", "nd1")
        self.assertEqual((result["added"], result["updated"]), (0, 1))
        device = self.store.devices("switch")[0]
        self.assertEqual((device["name"], device["address"], device["credential"], device["notes"], device["source"]),
                         ("leaf101-renamed", "192.0.2.99", "lab", "spare", "Nexus Dashboard: ND"))
        other = {**row, "name": "leaf101-renamed", "serial": "FDO2", "fabric": "Wakanda", "address": "192.0.2.50"}
        self.store.import_devices("switch", [other], "APIC: Wakanda", "apic2")
        self.assertEqual({item["name"] for item in self.store.devices("switch")},
                         {"leaf101-renamed", "leaf101-renamed (Wakanda)"})
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.store.save_device("switch", {**row, "name": "LEAF101-RENAMED", "serial": ""})

    def test_console_connections_link_inventory_items_and_reject_duplicates(self):
        server = self.store.save_device("console_server", {"name": "console-1", "address": "192.0.2.31",
                                                           "type": "OpenGear"})
        switch = self.store.save_device("switch", {"name": "leaf101", "address": "192.0.2.11", "os": "NX-OS"})
        self.store.save_device("firewall", {"name": "fw1", "address": "192.0.2.21"})
        first = self.store.save_connection(server, {"port": "port01", "item_kind": "switch", "item": "LEAF101"})
        self.store.save_connection(server, {"port": "port02", "item_kind": "firewall", "item": "fw1"})
        self.store.save_connection(server, {"port": "port03", "item_kind": "other", "item": "UPS"})
        with self.assertRaisesRegex(ValueError, "already used"):
            self.store.save_connection(server, {"port": "port01", "item_kind": "other", "item": "x"})
        with self.assertRaisesRegex(ValueError, "not in the switch inventory"):
            self.store.save_connection(server, {"port": "port09", "item_kind": "switch", "item": "missing"})
        connections = self.store.connections(server)
        self.assertEqual([(item["port"], item["item_name"], bool(item["item_id"])) for item in connections],
                         [("port01", "leaf101", True), ("port02", "fw1", True), ("port03", "UPS", False)])
        result = self.store.import_connections([
            {"console_server": "CONSOLE-1", "port": "port01", "item_kind": "other", "item": "spare", "_row": 2},
            {"console_server": "nope", "port": "1", "item_kind": "other", "item": "x", "_row": 3}])
        self.assertEqual((result["updated"], len(result["errors"])), (1, 1))
        self.store.delete_devices([switch])
        self.assertEqual(self.store.connections(server)[1]["item_id"], self.store.devices("firewall")[0]["id"])
        self.store.delete_devices([server])
        self.assertEqual(self.store.connections(), [])
        self.assertIsNotNone(first)

    def test_credential_defaults_and_named_sets_are_private_and_resolved_per_device(self):
        import inventory
        self.store.add_user("other", "other-web-password")
        device = {"kind": "switch", "os": "NX-OS", "credential": ""}
        with self.assertRaisesRegex(ValueError, "default switches"):
            inventory.resolve_credentials(self.store, "operator", device)
        self.store.save_category_credentials("operator", "switch", "netops", "switch-secret")
        self.assertEqual(inventory.resolve_credentials(self.store, "operator", device)["username"], "netops")
        with self.assertRaises(ValueError):
            self.store.save_category_credentials("operator", "switch", "changed", "")
        set_id = self.store.save_credential_set("operator", "lab", "labuser", "lab-secret", "enable-secret")
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.store.save_credential_set("operator", "LAB", "x", "y")
        picked = inventory.resolve_credentials(self.store, "operator", {**device, "credential": "LAB"})
        self.assertEqual((picked["username"], picked["enable_password"]), ("labuser", "enable-secret"))
        self.store.save_credential_set("operator", "lab", "labuser", "", set_id=set_id)
        self.assertEqual(self.store.credential_set_by_name("operator", "lab")["password"], "lab-secret")
        with self.assertRaisesRegex(ValueError, "not defined"):
            inventory.resolve_credentials(self.store, "other", {**device, "credential": "lab"})
        with self.assertRaises(ValueError):
            inventory.resolve_credentials(self.store, "other", device)
        self.assertNotIn(b"lab-secret", self.store.path.read_bytes())
        self.store.delete_credential_set("operator", set_id)
        self.assertEqual(self.store.credential_sets("operator"), {})

    def test_aci_switches_use_the_apic_account_and_ssh_domain_format(self):
        import inventory
        apic = self.store.save_apic("Asgard", "apic.example.test")
        self.store.save_credentials("operator", "aci-default", {"username": "shared", "password": "p", "domain": "local"})
        self.store.save_credentials("operator", "aci:" + apic, {"username": "netops", "password": "q", "domain": "TACACS"})
        device = {"kind": "switch", "os": "ACI", "credential": "", "source": "APIC: Asgard", "source_id": apic}
        self.assertEqual(inventory.resolve_credentials(self.store, "operator", device)["username"], "apic#TACACS\\netops")
        nd_sourced = {**device, "source": "Nexus Dashboard: ND", "source_id": "nd"}
        self.assertEqual(inventory.resolve_credentials(self.store, "operator", nd_sourced)["username"], "shared")

    def test_spreadsheet_upload_parsing_for_csv_and_excel(self):
        import inventory
        text = ("Name,IP Address,Vendor,Model,Serial Number,OS,Bogus\n"
                "leaf1,192.0.2.1,Cisco,N9K,S1,nx-os,x\n,192.0.2.2,Cisco,N9K,S2,NX-OS,x\n"
                "leaf1,192.0.2.3,Cisco,N9K,S3,NX-OS,x\nleaf4,192.0.2.4,Cisco,N9K,S4,Linux,x\n")
        rows = inventory.parse_table("devices.csv", text.encode())
        valid, errors = inventory.validate_rows("switch", rows)
        self.assertEqual([item["name"] for item in valid], ["leaf1"])
        self.assertEqual(len(errors), 3)
        self.assertTrue(errors[0].startswith("Row 3:"))
        workbook = inventory.template_xlsx("firewall")
        sheet = inventory.parse_table("fw.xlsx", workbook)
        self.assertEqual((sheet[0]["name"], sheet[0]["address"], sheet[0]["os"]), ("fw-edge-1", "192.0.2.21", "PAN-OS"))
        self.assertEqual(inventory.parse_table("t.csv", inventory.template_csv("connection").encode())[0]["port"], "port01")
        for name, data in (("x.pdf", b"a"), ("x.csv", b"Name\n"), ("x.csv", b"foo,bar\n1,2\n"), ("x.csv", b"\xff\xfe")):
            with self.subTest(name=name), self.assertRaises(ValueError):
                inventory.parse_table(name, data)

    def test_controller_inventories_map_to_switch_rows(self):
        import inventory
        apic = {"id": "a1", "name": "Asgard"}
        nodes = [{"name": "leaf101", "oob_ip": "192.0.2.11", "inb_ip": "", "model": "N9K-C9336C", "serial": "S1"},
                 {"name": "spine1", "oob_ip": "", "inb_ip": "198.51.100.5", "model": "N9K-C9332C", "serial": "S2"},
                 {"name": "noaddr", "oob_ip": "", "inb_ip": "", "model": "x", "serial": "S3"}]
        rows = inventory.apic_switch_rows(apic, nodes)
        self.assertEqual([(row["name"], row["address"], row["os"]) for row in rows],
                         [("leaf101", "192.0.2.11", "ACI"), ("spine1", "198.51.100.5", "ACI")])
        payload = {"switches": [
            {"hostname": "core01", "fabricManagementIp": "192.0.2.51", "model": "N9K-C9336C-FX2", "serialNumber": "C1",
             "fabricName": "Core", "fabricType": "classicLan", "additionalData": {"usage": "others", "vendor": "Cisco"}},
            {"hostname": "asgard-leaf", "fabricManagementIp": "", "serialNumber": "A1", "fabricType": "Aci",
             "telemetryIpCollection": {"outOfBandIpV4Address": "192.0.2.9"}, "fabricName": "Asgard"},
            {"hostname": "bad", "fabricManagementIp": "0.0.0.0"}]}
        rows = inventory.dashboard_switch_rows({"id": "n1", "name": "ND"}, payload)
        self.assertEqual([(row["name"], row["os"], row["address"], row["source"]) for row in rows],
                         [("core01", "NX-OS", "192.0.2.51", "Nexus Dashboard: ND"),
                          ("asgard-leaf", "ACI", "192.0.2.9", "Nexus Dashboard: ND")])


class InventoryUITests(unittest.TestCase):
    def test_inventory_pages_render_filter_credentials_and_show_console_connections(self):
        import automation_ui as web
        from nicegui import ui
        from nicegui.client import Client
        with tempfile.TemporaryDirectory() as directory:
            store = ProfileStore(Path(directory) / "data", Path(directory) / "vault.key")
            store.add_user("operator", "test-web-password")
            store.save_credential_set("operator", "lab", "labuser", "lab-secret")
            server = store.save_device("console_server", {"name": "console-1", "address": "192.0.2.31", "type": "OpenGear"})
            store.save_device("switch", {"name": "leaf101", "address": "192.0.2.11", "os": "ACI", "credential": "lab"})
            store.save_connection(server, {"port": "port01", "item_kind": "switch", "item": "leaf101"})
            with Client(ui.page("/_inventory_test")), patch.object(web, "STORE", store, create=True), \
                    patch.object(web, "owner", return_value="operator"):
                self.assertEqual(web.credential_choices(), {"": "(category default)", "lab": "lab"})
                with ui.column() as container:
                    web.credentials_panel(lambda: None, lambda: None)
                    web.device_inventory_panel("switch")
                    web.device_inventory_panel("firewall")
                    web.device_inventory_panel("console_server")
                tables = [element for element in container.descendants() if isinstance(element, ui.table)]
                switch_rows = next(table.rows for table in tables if table.rows and "os" in table.rows[0])
                self.assertEqual((switch_rows[0]["name"], switch_rows[0]["credential_label"]), ("leaf101", "lab"))
                console = next(table for table in tables if table.rows and "ssh_port" in table.rows[0])
                self.assertEqual(console.rows[0]["connections"], 1)
                labels = {element._props.get("label") for element in container.descendants()}
                self.assertTrue({"Username", "Password"}.issubset(labels))
                self.assertTrue(any(getattr(element, "text", "") == "Add console server" for element in container.descendants()))
                container.delete()

    def test_terminal_panel_lists_targets_and_keeps_files_in_the_users_own_folder(self):
        import automation_ui as web
        from nicegui import ui
        from nicegui.client import Client
        with tempfile.TemporaryDirectory() as directory:
            store = ProfileStore(Path(directory) / "data", Path(directory) / "vault.key")
            store.add_user("operator", "test-web-password")
            store.add_user("other", "test-web-password")
            server = store.save_device("console_server", {"name": "console-1", "address": "192.0.2.31", "type": "OpenGear"})
            store.save_device("switch", {"name": "leaf101", "address": "192.0.2.11", "os": "NX-OS"})
            store.save_connection(server, {"port": "port01", "item_kind": "switch", "item": "leaf101"})
            current = {"user": "operator"}
            with Client(ui.page("/_terminal_test")), patch.object(web, "STORE", store, create=True), \
                    patch.object(web, "DATA_DIR", Path(directory) / "data"), \
                    patch.object(web, "owner", side_effect=lambda: current["user"]):
                with ui.column() as container:
                    web.terminal_panel()
                tables = [element for element in container.descendants() if isinstance(element, ui.table)]
                targets = next(table for table in tables if table.rows and "address" in table.rows[0])
                self.assertEqual({row["type"] for row in targets.rows}, {"device", "console_server", "console_port"})
                results = next(table for table in tables if table.columns and table.columns[0]["name"] == "device")
                self.assertFalse(results.parent_slot.parent.visible)
                self.assertIn("Filter files", {element._props.get("label") for element in container.descendants()})
                container.delete()
                mine = web.terminal_directory()
                (mine / "run-1").mkdir()
                (mine / "run-1" / "leaf101.log").write_text("output", encoding="utf-8")
                self.assertEqual([row["path"] for row in web.terminal_files()], ["run-1/leaf101.log"])
                self.assertEqual(web.terminal_file("run-1/leaf101.log").read_text(encoding="utf-8"), "output")
                with self.assertRaises(ValueError):
                    web.terminal_file("../other/anything")
                self.assertTrue(zipfile.is_zipfile(io.BytesIO(web.zip_files([mine / "run-1" / "leaf101.log"], mine))))
                current["user"] = "other"
                self.assertEqual(web.terminal_files(), [])


class FakeDevice:
    """A scripted network device on a console: login prompts, enable mode, paging and a few commands."""

    def __init__(self, users=None, banner="", logged_in=False, privileged=True, silent=False, closes=False, pager=False):
        self.users = users or {"admin": "secret"}
        self.out, self.writes, self.state = [], [], "login"
        self.privileged, self.pager, self.closed_by_remote = privileged, pager, closes
        self.silent, self.user, self.paused = silent, "", False
        self.hostname = "sw1"
        if logged_in:
            self.state = "exec"
            self.out.append(f"{banner}\r\n{self.hostname}{'#' if privileged else '>'} ")

    @property
    def prompt(self):
        return f"{self.hostname}{'#' if self.privileged else '>'} "

    def close(self):
        self.closed = True

    def resize(self, cols, rows):
        pass

    def read(self, timeout):
        if self.closed_by_remote:
            raise EOFError("closed")
        if self.out:
            return self.out.pop(0)
        time.sleep(min(timeout, 0.005))
        return ""

    def say(self, text):
        self.out.append(text)

    def write(self, text):
        self.writes.append(text)
        if self.silent:
            return
        if text.endswith("\r"):
            self.line(text[:-1])
        elif self.paused and text == " ":
            self.paused = False
            self.say("\r\nline3\r\n" + self.prompt)

    def line(self, line):
        if self.state == "login":
            if not line:
                self.say("\r\nlogin: ")
            else:
                self.user, self.state = line, "password"
                self.say(f"{line}\r\nPassword: ")
        elif self.state == "password":
            if self.users.get(self.user) == line:
                self.state = "exec"
                self.say(f"\r\nWelcome\r\n{self.prompt}")
            else:
                self.user, self.state = "", "login"
                self.say("\r\n% Authentication failed\r\nlogin: ")
        elif self.state == "enable_password":
            self.privileged, self.state = line == "enable-secret", "exec"
            self.say(f"\r\n{self.prompt}")
        elif not line:
            self.say(f"\r\n{self.prompt}")
        elif line == "enable":
            self.state = "enable_password"
            self.say("enable\r\nPassword: ")
        elif line == "clear line 0/0/0":
            self.say("clear line 0/0/0\r\n[confirm]")
        elif line == "show run" and self.pager:
            self.paused = True
            self.say("show run\r\nline1\r\nline2\r\n --More-- ")
        elif line == "show version":
            self.say(f"show version\r\nCisco NX-OS 10.6(3)\r\n{self.prompt}")
        elif line != "exit":
            self.say(f"{line}\r\n{self.prompt}")


class TelnetTests(unittest.TestCase):
    """Telnet to a terminal server line: option negotiation, CR NUL, the scripted device login and clearing a line."""

    @staticmethod
    def serve(banner_bytes=b"", handler=None):
        import socket
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        seen = {"received": b""}

        def run():
            while True:
                try:
                    client, _ = listener.accept()
                except OSError:
                    return
                client.settimeout(5)
                try:
                    client.sendall(banner_bytes)
                    handler(client, seen)
                except OSError:
                    pass
                finally:
                    client.close()

        threading.Thread(target=run, daemon=True).start()
        return listener, seen

    def test_negotiation_is_answered_and_stripped_and_enter_is_cr_nul(self):
        import terminal
        negotiation = bytes([255, 251, 1, 255, 251, 3, 255, 253, 24, 255, 253, 31]) + b"HelloWorld\r\n"

        def handler(client, seen):
            seen["received"] = b""
            while len(seen["received"]) < 25:
                data = client.recv(100)
                if not data:
                    break
                seen["received"] += data

        listener, seen = self.serve(negotiation, handler)
        self.addCleanup(listener.close)
        stream = terminal.open_telnet("127.0.0.1", listener.getsockname()[1], 5)
        self.assertEqual(stream.read(2), "HelloWorld\r\n")
        stream.write("a\r")
        stream.resize(100, 40)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and b"a\r\x00" not in seen["received"]:
            time.sleep(0.05)
        stream.close()
        received = seen["received"]
        self.assertIn(bytes([255, 253, 1]), received)      # DO ECHO
        self.assertIn(bytes([255, 253, 3]), received)      # DO SGA
        self.assertIn(bytes([255, 252, 24]), received)     # WONT TTYPE
        self.assertIn(bytes([255, 251, 31]), received)     # WILL NAWS
        self.assertIn(b"a\r\x00", received)

    def test_a_line_over_telnet_gets_the_scripted_device_login_and_a_refused_line_is_reported(self):
        import terminal

        def handler(client, seen):
            client.sendall(b"\r\nUsername: ")
            user = b""
            while not user.endswith(b"netops\r\x00"):
                user += client.recv(100)
            client.sendall(b"\r\nPassword: ")
            password = b""
            while not password.endswith(b"pw\r\x00"):
                password += client.recv(100)
            seen["login"] = (user.replace(b"\r\x00", b""), password.replace(b"\r\x00", b""))
            client.sendall(b"\r\nsw1# ")
            time.sleep(0.5)

        listener, seen = self.serve(b"", handler)
        self.addCleanup(listener.close)
        route = terminal.Route(label="sw1", host="127.0.0.1", port=listener.getsockname()[1], protocol="telnet",
                               kind="console_port", line="0/0/0",
                               device_attempts=[{"username": "netops", "password": "pw", "source": "test"}])
        with patch.object(terminal, "PROMPT_QUIET", 0.05):
            connection = terminal.connect_route(route, timeout=5)
        connection.close()
        self.assertEqual(seen["login"], (b"netops", b"pw"))
        self.assertTrue(any("Telnet" in note for note in connection.notes))
        self.assertTrue(any("Logged in to the device" in note for note in connection.notes))
        free_port = listener.getsockname()[1]
        listener.close()
        with patch.object(terminal.time, "sleep"), self.assertRaisesRegex(terminal.TerminalError, "Cannot reach"):
            terminal.connect_route(terminal.Route(label="x", host="127.0.0.1", port=free_port, protocol="telnet",
                                                  kind="console_port", line="1"), timeout=2)

    def test_double_authentication_logs_in_to_the_terminal_server_then_the_device(self):
        import terminal

        def read_line(client):
            data = b""
            while not data.endswith(b"\r\x00"):
                chunk = client.recv(100)
                if not chunk:
                    raise OSError("closed")
                data += chunk
            return data.replace(b"\r\x00", b"")

        def handler(client, seen):
            seen["terminal_server"] = []
            while True:
                client.sendall(b"\r\nUsername: ")
                user = read_line(client)
                client.sendall(b"\r\nPassword: ")
                password = read_line(client)
                seen["terminal_server"].append((user, password))
                if password == b"local-secret":
                    break
                client.sendall(b"\r\n% Authentication failed\r\n")
            client.sendall(b"\r\n---\r\nNow Connected to: sw1\r\n---\r\n\r\nsw1 login: ")
            user = read_line(client)
            client.sendall(b"\r\nPassword: ")
            password = read_line(client)
            seen["device"] = (user, password)
            client.sendall(b"\r\nsw1# ")
            time.sleep(0.5)

        listener, seen = self.serve(b"", handler)
        self.addCleanup(listener.close)
        route = terminal.Route(
            label="sw1", host="127.0.0.1", port=listener.getsockname()[1], protocol="telnet", kind="console_port",
            line="1", line_login=True,
            attempts=[{"username": "tacacs", "password": "wrong", "source": "ts"},
                      {"username": "local", "password": "local-secret", "source": "ts fallback"}],
            device_attempts=[{"username": "netops", "password": "pw", "source": "device"}])
        with patch.object(terminal, "PROMPT_QUIET", 0.05):
            connection = terminal.connect_route(route, timeout=10)
        connection.close()
        self.assertEqual(seen["terminal_server"], [(b"tacacs", b"wrong"), (b"local", b"local-secret")])
        self.assertEqual(seen["device"], (b"netops", b"pw"))
        notes = " ".join(connection.notes)
        self.assertIn("terminal server with ts fallback (fallback)", notes)
        self.assertIn("Logged in to the device with device", notes)

    def test_telnet_console_server_routes_use_the_telnet_port_and_tcp_line_ports(self):
        import terminal
        with tempfile.TemporaryDirectory() as directory:
            store = ProfileStore(Path(directory) / "data", Path(directory) / "vault.key")
            store.add_user("operator", "test-web-password")
            store.save_category_credentials("operator", "console_server", "termuser", "term-secret")
            store.save_category_credentials("operator", "switch", "netops", "switch-secret")
            server = store.save_device("console_server", {"name": "ts1", "address": "192.0.2.31", "protocol": "telnet",
                                                          "telnet_port": "2023", "type": "Cisco terminal server"})
            store.save_device("switch", {"name": "leaf101", "address": "192.0.2.11", "os": "NX-OS"})
            store.save_connection(server, {"port": "2001", "line": "1", "item_kind": "switch", "item": "leaf101"})
            targets = {row["type"]: row for row in terminal.list_targets(store)}
            port_route = terminal.build_route(store, "operator", targets["console_port"])
            self.assertEqual((port_route.protocol, port_route.port, port_route.suffix, port_route.line),
                             ("telnet", 2001, "", "1"))
            server_route = terminal.build_route(store, "operator", targets["console_server"])
            self.assertEqual((server_route.protocol, server_route.port, server_route.scripted), ("telnet", 2023, True))
            manual = terminal.build_route(store, "operator", targets["console_server"], manual=True)
            self.assertFalse(manual.scripted)
            opengear = store.save_device("console_server", {"name": "og", "address": "192.0.2.32", "type": "OpenGear",
                                                            "protocol": "telnet"})
            with self.assertRaisesRegex(ValueError, "TCP port"):
                store.save_connection(opengear, {"port": "port01", "item_kind": "other", "item": "x"})


class LegacySSHTests(unittest.TestCase):
    """A device that only offers SHA-1 key exchange and ssh-rsa is reached by a retry; a modern one is not downgraded."""

    def setUp(self):
        import terminal
        terminal.LEGACY_ENDPOINTS.clear()
        self.addCleanup(terminal.LEGACY_ENDPOINTS.clear)

    @staticmethod
    def serve(legacy_only, kex_names=None):
        import socket
        import paramiko
        import terminal

        class Interface(paramiko.ServerInterface):
            def check_auth_password(self, username, password):
                return paramiko.AUTH_SUCCESSFUL if (username, password) == ("user", "pass") else paramiko.AUTH_FAILED

            def get_allowed_auths(self, username):
                return "password"

        from cryptography.hazmat.primitives.asymmetric import rsa
        paramiko.Transport.load_server_moduli()
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)

        def accept_all():
            while True:
                try:
                    client, _ = listener.accept()
                except OSError:
                    return
                transport = paramiko.Transport(client)
                _, legacy_key = terminal._legacy_algorithms()
                transport.add_server_key(legacy_key(key=private) if legacy_only else paramiko.RSAKey(key=private))
                if legacy_only:
                    terminal.allow_legacy_algorithms(transport)
                    transport._preferred_kex = tuple(kex_names)
                    transport._preferred_keys = ("ssh-rsa",)
                try:
                    transport.start_server(server=Interface())
                    transport.accept(5)
                except (paramiko.SSHException, EOFError, OSError):
                    transport.close()

        threading.Thread(target=accept_all, daemon=True).start()
        return listener

    def test_each_legacy_key_exchange_is_accepted_after_the_modern_attempt_fails(self):
        import terminal
        for name in terminal.LEGACY_KEX:
            with self.subTest(name):
                import paramiko
                if "exchange" in name and not paramiko.Transport.load_server_moduli():
                    continue
                listener = self.serve(True, [name])
                self.addCleanup(listener.close)
                transport = terminal.open_transport("127.0.0.1", listener.getsockname()[1], "user", "pass", 10)
                self.assertTrue(transport.is_authenticated() and transport.legacy)
                transport.close()

    def test_a_device_that_needed_legacy_is_remembered_and_a_busy_line_is_retried(self):
        import socket
        import terminal
        listener = self.serve(True, [terminal.LEGACY_KEX[0]])
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        terminal.open_transport("127.0.0.1", port, "user", "pass", 10).close()
        self.assertIn(("127.0.0.1", port), terminal.LEGACY_ENDPOINTS)
        real, refusals = socket.create_connection, [ConnectionRefusedError(111, "Connection refused")] * 2

        def busy_then_free(*args, **kwargs):
            if refusals:
                raise refusals.pop()
            return real(*args, **kwargs)

        with patch.object(terminal.socket, "create_connection", side_effect=busy_then_free), \
                patch.object(terminal.time, "sleep") as sleep:
            transport = terminal.open_transport("127.0.0.1", port, "user", "pass", 10, refused_retries=3)
        self.assertTrue(transport.is_authenticated() and transport.legacy)
        self.assertEqual(sleep.call_count, 2)
        transport.close()
        with patch.object(terminal.socket, "create_connection", side_effect=ConnectionRefusedError(111, "refused")), \
                patch.object(terminal.time, "sleep"):
            with self.assertRaisesRegex(terminal.TerminalError, "Cannot reach"):
                terminal.open_transport("127.0.0.1", port, "user", "pass", 10, refused_retries=2)

    def test_a_modern_device_is_not_downgraded_and_bad_logins_still_fail(self):
        import terminal
        listener = self.serve(False)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        transport = terminal.open_transport("127.0.0.1", port, "user", "pass", 10)
        self.assertFalse(transport.legacy)
        transport.close()
        with self.assertRaisesRegex(terminal.TerminalError, "rejected"):
            terminal.open_transport("127.0.0.1", port, "user", "wrong", 10)


class TerminalEngineTests(unittest.TestCase):
    def setUp(self):
        import terminal
        self.terminal = terminal
        self.quiet = patch.object(terminal, "PROMPT_QUIET", 0.01)
        self.quiet.start()
        self.addCleanup(self.quiet.stop)

    def attempts(self, *pairs):
        return [{"username": user, "password": password, "source": f"login {index}"}
                for index, (user, password) in enumerate(pairs)]

    def test_scripted_login_uses_the_fallback_when_the_first_login_is_rejected(self):
        device = FakeDevice({"local": "fallback-secret"})
        index, seen = self.terminal.login_device(device, self.attempts(("admin", "tacacs-secret"),
                                                                        ("local", "fallback-secret")), timeout=5)
        self.assertEqual(index, 1)
        self.assertIn("Welcome", seen)
        self.assertEqual(device.writes.count("tacacs-secret\r"), 1)
        first = FakeDevice({"admin": "secret"})
        self.assertEqual(self.terminal.login_device(first, self.attempts(("admin", "secret")), timeout=5)[0], 0)
        with self.assertRaisesRegex(self.terminal.TerminalError, "rejected every login"):
            self.terminal.login_device(FakeDevice(), self.attempts(("admin", "x"), ("root", "y")), timeout=5)

    def test_login_handles_existing_sessions_enable_mode_silence_and_closed_lines(self):
        already = FakeDevice(logged_in=True)
        self.assertEqual(self.terminal.login_device(already, self.attempts(("a", "b")), timeout=5)[0], 0)
        self.assertNotIn("a\r", already.writes)
        unprivileged = FakeDevice({"admin": "secret"}, privileged=False)
        self.terminal.login_device(unprivileged, self.attempts(("admin", "secret")), "enable-secret", timeout=5)
        self.assertIn("enable\r", unprivileged.writes)
        self.assertTrue(unprivileged.privileged)
        with self.assertRaises(self.terminal.TerminalError) as silent:
            self.terminal.login_device(FakeDevice(silent=True), self.attempts(("a", "b")), timeout=1)
        self.assertTrue(silent.exception.clearable)
        with self.assertRaises(self.terminal.TerminalError) as closed:
            self.terminal.login_device(FakeDevice(closes=True), self.attempts(("a", "b")), timeout=5)
        self.assertTrue(closed.exception.clearable)

    def test_commands_run_with_paging_echo_removed_and_pager_commands_by_os(self):
        device = FakeDevice(logged_in=True, pager=True)
        results = self.terminal.run_commands(device, ["show version", "show run"], ("terminal length 0",), timeout=5)
        self.assertEqual(results[0]["output"], "Cisco NX-OS 10.6(3)")
        self.assertIn("line1", results[1]["output"])
        self.assertIn("line3", results[1]["output"])
        self.assertNotIn("More", results[1]["output"])
        self.assertFalse(any(item["timed_out"] for item in results))
        self.assertEqual(self.terminal.pager_commands({"os": "NX-OS"}), ("terminal length 0", "terminal width 511"))
        self.assertEqual(self.terminal.pager_commands({"os": "ASA"}), ("terminal pager 0",))
        self.assertEqual(self.terminal.pager_commands({"os": "PAN-OS", "vendor": "Palo Alto"}), ("set cli pager off",))
        self.assertEqual(self.terminal.pager_commands({"os": "Linux"}), ())
        self.assertEqual(self.terminal.clean("a\x1b[31mb\x1b[0m\x08c\r\nd"), "ac\nd")

    def test_keepalive_only_fires_when_idle_and_logs_redact_secrets(self):
        device = FakeDevice(logged_in=True)
        session = self.terminal.ShellSession(self.terminal.Connection(device, []), lambda text: None, lambda: None)
        self.assertFalse(session.keepalive(60))
        session.last_input -= 120
        self.assertTrue(session.keepalive(60))
        self.assertEqual(device.writes[-1], "!\x08")
        self.assertFalse(session.keepalive(60))
        session.send("show version\r")
        self.assertFalse(session.keepalive(60))
        session.close()
        session.last_input -= 120
        self.assertFalse(session.keepalive(60))
        with tempfile.TemporaryDirectory() as directory:
            path = self.terminal.log_path(Path(directory) / "user", "leaf 101/x")
            log = self.terminal.SessionLog(path, ["super-secret"])
            log.write("password super-secret ok\x1b[0m\r\n")
            log.close()
            self.assertEqual(path.read_text(), "password [REDACTED] ok\n")
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertTrue(path.name.startswith("leaf_101_x-"))

    def test_routes_logins_and_clear_line_for_console_ports(self):
        terminal = self.terminal
        with tempfile.TemporaryDirectory() as directory:
            store = ProfileStore(Path(directory) / "data", Path(directory) / "vault.key")
            store.add_user("operator", "test-web-password")
            store.save_category_credentials("operator", "console_server", "termuser", "term-secret", "enable-secret")
            store.save_category_credentials("operator", "switch", "netops", "tacacs-secret", "", "localadmin", "local-secret")
            server = store.save_device("console_server", {"name": "ts1", "address": "192.0.2.31", "type": "Cisco terminal server"})
            switch = store.save_device("switch", {"name": "leaf101", "address": "192.0.2.11", "os": "NX-OS"})
            with self.assertRaisesRegex(ValueError, "TCP port"):
                store.save_connection(server, {"port": "4x", "item_kind": "switch", "item": "leaf101"})
            store.save_connection(server, {"port": "3003", "line": "0/0/0", "item_kind": "switch", "item": "leaf101"})
            targets = {row["type"]: row for row in terminal.list_targets(store)}
            self.assertEqual(set(targets), {"device", "console_server", "console_port"})
            self.assertEqual(targets["console_port"]["label"], "leaf101 (console ts1 3003)")
            route = terminal.build_route(store, "operator", targets["console_port"])
            self.assertEqual((route.host, route.port, route.line, route.suffix, route.attempts[0]["username"]),
                             ("192.0.2.31", 3003, "0/0/0", "", "termuser"))
            self.assertEqual([item["username"] for item in route.device_attempts], ["netops", "localadmin"])
            self.assertIn("local-secret", route.log_secrets)
            manual = terminal.build_route(store, "operator", targets["console_port"], manual=True)
            self.assertEqual(manual.device_attempts, [])
            direct = terminal.build_route(store, "operator", targets["device"])
            self.assertEqual((direct.host, direct.line, len(direct.attempts)), ("192.0.2.11", "", 2))

            calls = []

            def fake_transport(host, port, username, password, timeout, **kwargs):
                calls.append((host, username))
                if password == "tacacs-secret":
                    raise terminal.TerminalError(f"{host} rejected the login for {username}")
                return object()

            device = FakeDevice(logged_in=True)
            with patch.object(terminal, "open_transport", side_effect=fake_transport), \
                    patch.object(terminal, "open_shell", return_value=device):
                connection = terminal.connect_route(direct, timeout=5)
                self.assertEqual(calls, [("192.0.2.11", "netops"), ("192.0.2.11", "localadmin")])
                self.assertTrue(any("fallback" in note for note in connection.notes))
                calls.clear()
                port_device = FakeDevice({"netops": "tacacs-secret"})
            with patch.object(terminal, "open_transport", side_effect=lambda *args, **kwargs: calls.append(args[1:3]) or object()), \
                    patch.object(terminal, "open_shell", return_value=port_device):
                connection = terminal.connect_route(route, timeout=5)
                self.assertEqual(calls, [(3003, "termuser")])
                self.assertTrue(any("Logged in to the device" in note for note in connection.notes))
            console = FakeDevice(logged_in=True, privileged=False)
            with patch.object(terminal, "open_transport", return_value=object()), \
                    patch.object(terminal, "open_shell", return_value=console):
                transcript = terminal.clear_line(route, timeout=5)
            self.assertIn("clear line 0/0/0\r", console.writes)
            self.assertIn("[confirm]", transcript)
            self.assertIn("enable\r", console.writes)
            store.save_device("console_server", {"name": "ts2", "address": "192.0.2.32", "type": "OpenGear"})
            opengear = next(item for item in store.devices("console_server") if item["name"] == "ts2")
            store.save_connection(next(item for item in store.devices("console_server") if item["name"] == "ts2")["id"],
                                  {"port": "port01", "item_kind": "other", "item": "box"})
            og_route = terminal.build_route(store, "operator", next(
                row for row in terminal.list_targets(store) if row["type"] == "console_port" and row["port"] == "port01"))
            self.assertEqual((og_route.port, og_route.suffix, og_route.line), (22, "port01", "port01"))
            with self.assertRaisesRegex(terminal.TerminalError, "No clear command"):
                terminal.clear_line(terminal.Route(label="x", host="h", line="1", server=opengear))
            self.assertIsNotNone(switch)


class FakeChannel:
    """Scripted pseudo-terminal channel for the pre-upgrade script runner."""

    def __init__(self, chunks, status=0):
        self.chunks, self.status, self.sent, self.command = list(chunks), status, [], ""

    def get_pty(self, **kwargs):
        pass

    def exec_command(self, command):
        self.command = command

    def settimeout(self, value):
        pass

    def recv(self, size):
        if not self.chunks:
            return b""
        chunk = self.chunks.pop(0)
        if chunk is None:
            raise TimeoutError
        return chunk

    def send(self, data):
        self.sent.append(data)

    def recv_exit_status(self):
        return self.status

    def close(self):
        pass


class FakeSSH:
    def __init__(self, channel, bundle=b"bundle"):
        self.channel, self.bundle, self.put, self.removed, self.downloaded = channel, bundle, [], [], []
        outer = self

        class Sftp:
            def put(self, local, remote):
                outer.put.append(remote)

            def chmod(self, remote, mode):
                pass

            def get(self, remote, local):
                outer.downloaded.append(remote)
                Path(local).write_bytes(outer.bundle)

            def remove(self, remote):
                outer.removed.append(remote)

            def close(self):
                pass

        self.sftp = Sftp()

    def open_sftp(self):
        return self.sftp

    def get_transport(self):
        return SimpleNamespace(open_session=lambda: self.channel)

    def close(self):
        pass


class PreUpgradeValidationTests(unittest.TestCase):
    OUTPUT = (b"Enter username for APIC login          : ", None, b"admin\r\nEnter password for corresponding User  : ",
              b"\r\n[1/2] Fabric Node Status ... PASS\r\n=== Summary Result ===\r\n\r\nPASS : 20\r\n"
              b"FAIL - OUTAGE WARNING!! :  2\r\nMANUAL CHECK REQUIRED : 3\r\n\r\n"
              b"      Result Bundle: /data/techsupport/preupgrade_validator_2026.tgz\r\n")

    def runner(self, directory, **overrides):
        import aci_puv
        options = dict(host="apic1.example.test", ssh_username="apic:corp\\ops", script_user="apic#corp\\\\ops",
                       password="synthetic-secret", target="aci-apic-dk9.6.1.3f.bin", api_only=False, timeout=600,
                       directory=Path(directory) / "run")
        options.update(overrides)
        return aci_puv.PuvRun(**options)

    def test_runner_answers_prompts_privately_downloads_bundle_and_cleans_up(self):
        with tempfile.TemporaryDirectory() as directory:
            channel = FakeChannel(self.OUTPUT)
            ssh = FakeSSH(channel)
            messages = []
            result = self.runner(directory, connect=lambda: ssh).run(messages.append)
            self.assertEqual(channel.sent, ["apic#corp\\\\ops\n", "synthetic-secret\n"])
            self.assertNotIn("synthetic-secret", channel.command)
            self.assertIn("-t aci-apic-dk9.6.1.3f.bin", channel.command)
            self.assertNotIn(" -a", channel.command)
            self.assertEqual(result["summary"], {"PASS": 20, "FAIL - OUTAGE WARNING!!": 2, "MANUAL CHECK REQUIRED": 3})
            self.assertEqual(result["status"], 0)
            self.assertEqual(result["bundle"].read_bytes(), b"bundle")
            self.assertEqual(ssh.removed, ["/data/techsupport/aci-preupgrade-validation-script.py",
                                           "/data/techsupport/preupgrade_validator_2026.tgz"])
            self.assertNotIn("synthetic-secret", result["console"].read_text())
            self.assertEqual(result["console"].stat().st_mode & 0o777, 0o600)

    def test_api_only_sends_no_credentials_and_cancel_stops_the_run(self):
        with tempfile.TemporaryDirectory() as directory:
            channel = FakeChannel([b"Enter username for APIC login : ", None])
            run = self.runner(directory, api_only=True, connect=lambda: FakeSSH(channel))
            self.assertIn(" -a", run.command())
            cancel = threading.Event()
            cancel.set()
            result = run.run(lambda message: None, cancel)
            self.assertEqual((channel.sent, result["status"], result["bundle"]), ([], -15, None))

    def test_runner_validates_inputs_and_login_formats(self):
        import aci_puv
        with tempfile.TemporaryDirectory() as directory:
            for overrides in ({"target": "6.1(3f); reboot"}, {"target": ""}, {"host": "apic;1"},
                              {"timeout": 5}, {"password": ""}):
                with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                    self.runner(directory, **overrides)
        self.assertEqual(aci_puv.script_username("admin", "local"), "admin")
        self.assertEqual(aci_puv.script_username("admin", "corp"), "apic#corp\\\\admin")
        self.assertEqual(aci_puv.target_versions(SimpleNamespace(get_class=lambda *args: [
            {"isoname": "aci-apic-dk9.6.1.3f.bin"}, {"isoname": "aci-apic-dk9.5.2.7f.bin"}, {}])),
            ["aci-apic-dk9.5.2.7f.bin", "aci-apic-dk9.6.1.3f.bin"])
        self.assertEqual(aci_puv.parse_summary("no summary"), {})

    def test_bundled_script_version_matches_its_release_record_and_is_packaged(self):
        import aci_puv
        updater = appliance_module("dc_puv_updater", "scripts/update_puv_script.py")
        root = Path(__file__).resolve().parent / "aci-scripts"
        text = (root / aci_puv.SCRIPT_NAME).read_text()
        self.assertEqual(updater.script_version(text), updater.bundled_tag(root))
        self.assertEqual(aci_puv.bundled_version(), updater.bundled_tag(root))
        packaging = appliance_module("dc_package_puv", "scripts/package_source.py")
        self.assertTrue({"aci_puv.py", "aci-scripts/aci-preupgrade-validation-script.py", "aci-scripts/PUV_VERSION",
                         "aci-scripts/LICENSE-ACI-Pre-Upgrade-Validation-Script.txt"}.issubset(packaging.SOURCE_FILES))
        requirements = (Path(__file__).parent / "requirements.txt").read_text()
        self.assertTrue(all(name in requirements for name in ("six", "pexpect", "paramiko")))
        script = subprocess.run([sys.executable, str(root / aci_puv.SCRIPT_NAME), "--version"],
                                capture_output=True, text=True, check=True)
        self.assertEqual(script.stdout.strip(), updater.bundled_tag(root))

    def test_release_check_fails_when_upstream_is_newer(self):
        updater = appliance_module("dc_puv_check", "scripts/update_puv_script.py")
        current = updater.bundled_tag()
        for latest, expected in ((current, 0), ("v99.0.0", 1)):
            with self.subTest(latest=latest), patch.object(updater, "latest_tag", return_value=latest), \
                    patch.object(updater, "update") as update:
                self.assertEqual(updater.main(["--check"]), expected)
                update.assert_not_called()
        with patch.object(updater, "latest_tag", return_value="v99.0.0"), patch.object(updater, "update") as update:
            self.assertEqual(updater.main([]), 0)
            update.assert_called_once_with("v99.0.0")
        with patch.object(updater, "fetch", return_value=b'SCRIPT_VERSION = "v1.0.0"\n'), \
                self.assertRaisesRegex(ValueError, "refusing to bundle"):
            updater.update("v2.0.0", Path(tempfile.gettempdir()))


class DocumentationTests(unittest.TestCase):
    def test_every_document_exists_is_linked_from_start_here_and_links_resolve(self):
        import automation_ui as web
        slugs = [slug for slug, _ in web.DOCUMENTS]
        self.assertEqual(slugs[0], "index")
        index = web.document_text("index")
        for slug in slugs:
            text = web.document_text(slug)
            self.assertNotIn("is not installed", text, slug)
            for target in re.findall(r"\(#doc/([a-z-]+)\)", text):
                self.assertIn(target, slugs, f"{slug} links to unknown document {target}")
            if slug != "index":
                self.assertIn(f"(#doc/{slug})", index, f"Start Here does not link to {slug}")
                self.assertIn("(#doc/index)", text, f"{slug} has no link back to Start Here")
        self.assertIn("add", index.lower())
        self.assertLess(index.index("Before you start: set up the Inventory"), index.index("Which page do I use?"))
        with self.assertRaises(ValueError):
            web.document_text("../README")
        packaging = appliance_module("dc_package_docs", "scripts/package_source.py")
        self.assertEqual({f"docs/ui/{slug}.md" for slug in slugs},
                         {name for name in packaging.SOURCE_FILES if name.startswith("docs/ui/")})

    def test_command_and_check_tables_match_what_the_tools_actually_run(self):
        import aci_puv
        import automation_ui as web
        from nd_interfaces import nd_helpers
        validations = web.document_text("upgrades-switch-validations")
        for command in dict.fromkeys(common.DIAGNOSTIC_COMMANDS):
            self.assertIn(f"| `{command.replace('|', chr(92) + '|')}` |", validations, command)
        staging = web.document_text("upgrades-staging")
        helpers = nd_helpers()
        for name in (*helpers["REQUESTED_CHECK_NAMES"], *helpers["NEW_CHECKS"]):
            self.assertIn(f"`{helpers['CUSTOM_CHECK_PREFIX']}{name}`", staging, name)
        for command in helpers["NEW_CHECKS"].values():
            self.assertIn(command.replace("|", chr(92) + "|"), staging)
        self.assertIn(f"{helpers['POST_UPDATE_DELAY']}-second", staging)
        apic = web.document_text("upgrades-apic-checks")
        total = subprocess.run([sys.executable, str(aci_puv.SCRIPT_DIR / aci_puv.SCRIPT_NAME), "--total-checks"],
                               capture_output=True, text=True, check=True).stdout
        count = int(re.search(r"(\d+)", total)[1])
        self.assertIn(aci_puv.bundled_version(), apic, "Refresh the check tables when the bundled script changes")
        self.assertIn(f"**{count} checks**", apic)
        rows = [line for line in apic.split("### General checks")[1].split("## Steps")[0].splitlines()
                if line.startswith("| ") and not line.startswith(("| Check", "| ---"))]
        self.assertEqual(len(rows), count)
        self.assertEqual(sum(row.rstrip().endswith("| Yes |") for row in rows), 8)



class SnapshotTests(unittest.TestCase):
    @patch("aci_checks.capture_leaf_commands")
    @patch("aci_checks.ApicClient")
    def test_role_specific_capture_preserves_commands_and_uses_shared_dns(self, client_type, capture):
        client_type.return_value.get_class.side_effect = [[
            {"id": "101", "name": "leaf101", "role": "leaf"},
            {"id": "201", "name": "spine201", "role": "spine"},
        ], [{"id": "101", "oobMgmtAddr": "192.0.2.101"}]]

        def output(*args, commands, **kwargs):
            return {command: {"status": "OK", "output": "eth1/1 0 eth trunk up none 10G --"
                              if command == common.COMMAND else '{"totalCount":"0","imdata":[]}'
                              if command in (common.MAC_QUERY, common.ISIS_QUERY) else "stable"} for command in commands}

        capture.side_effect = output
        profile = {"id": "fabric", "address": "192.0.2.1", "verify_tls": True, "dns_suffix": "obsolete.test"}
        custom = {role: (*commands, "show version") for role, commands in common.ROLE_COMMANDS.items()}
        pre = capture_snapshot(profile, "user", "synthetic", role_commands=custom, dns_domain="corp.test")
        self.assertEqual(len(pre["nodes"][0]["commands"]), 10)
        self.assertEqual(len(pre["nodes"][1]["commands"]), 6)
        self.assertEqual(pre["nodes"][1]["target"], "spine201.corp.test")
        self.assertNotIn("show vpc", pre["nodes"][1]["commands"])
        post = capture_snapshot(profile, "user", "synthetic", baseline=pre, role="spine",
                                role_commands={"leaf": ["show clock"], "spine": ["show clock"]}, dns_domain="corp.test")
        self.assertEqual(len(post["nodes"]), 1)
        self.assertEqual(post["nodes"][0]["target"], "spine201.corp.test")
        self.assertIn("show version", post["nodes"][0]["commands"])
        self.assertNotIn("show clock", post["nodes"][0]["commands"])
        rows = snapshot_results(post, pre)
        self.assertEqual(len(rows), 6)
        self.assertTrue(all(row["role"] == "spine" and row["state"] == "MATCH" for row in rows))
        self.assertEqual(summarize_results(rows)["spine_count"], 1)
        self.assertEqual(filter_results(rows, result="all", role="leaf"), [])

    def test_pre_output_is_only_in_pre_field_even_for_existing_snapshots(self):
        output = "eth1/1 0 eth trunk up none 10G --"
        snapshot = {"phase": "pre", "nodes": [{"leaf": {"node_id": "101", "name": "leaf101"},
                    "error": "", "commands": {common.COMMAND: {"status": "OK", "output": output}}}]}
        row = snapshot_results(snapshot)[0]
        self.assertEqual(row["pre"], output)
        self.assertEqual(row["post"], "")
        self.assertEqual(row["state"], "CAPTURED")

    @patch("aci_checks.capture_leaf_commands")
    @patch("aci_checks.ApicClient")
    def test_pre_post_round_trip_keeps_fabric_and_original_baseline(self, client_type, capture):
        client = client_type.return_value
        client.get_class.side_effect = [[{"id": "101", "name": "leaf101", "role": "leaf", "dn": "topology/pod-1/node-101"}],
                                        [{"id": "101", "oobMgmtAddr": "192.0.2.101"}]]
        capture.return_value = {command: {"status": "OK", "output": "stable"}
                                for command in common.DIAGNOSTIC_COMMANDS}
        for command in (common.MAC_QUERY, common.ISIS_QUERY):
            if command in capture.return_value:
                capture.return_value[command]["output"] = '{"totalCount":"0","imdata":[]}'
        capture.return_value[common.COMMAND]["output"] = "eth1/1 0 eth trunk up none 10G --"
        profile = {"id": "fabric", "address": "192.0.2.10", "verify_tls": True}
        pre = capture_snapshot(profile, "netops", "synthetic")
        with tempfile.TemporaryDirectory() as directory:
            path = save_snapshot(Path(directory), pre)
            original = path.read_bytes()
            post = capture_snapshot(profile, "netops", "synthetic", baseline=pre, group="odd")
            save_snapshot(Path(directory), post)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        self.assertTrue(all(row["state"] == "MATCH" for row in compare_snapshots(pre, post)))
        self.assertTrue(all(row["state"] == "NO_BASELINE"
                    for row in compare_snapshots({**pre, "nodes": []}, post)))
        self.assertEqual(post["baseline_id"], pre["id"])
        rows = {row["command"]: row for row in snapshot_results(post, pre)}
        for command in (common.COMMAND, "show environment"):
            self.assertEqual(rows[command]["post"], post["nodes"][0]["commands"][command]["output"])
        client.login.assert_called_once()
        client.logout.assert_called_once()
        with self.assertRaises(ValueError):
            capture_snapshot({**profile, "id": "other-fabric"}, "netops", "synthetic", baseline=pre)

    def test_capture_history_combines_shared_and_legacy_user_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            common_fields = {"apic_id": "fabric", "apic": "192.0.2.1", "nodes": []}
            legacy = {**common_fields, "id": "legacy", "phase": "pre",
                      "captured_at": "2026-01-01T00:00:00+00:00"}
            shared = {**common_fields, "id": "shared", "phase": "post",
                      "captured_at": "2026-01-02T00:00:00+00:00"}
            save_snapshot(root / "runs" / "user-a" / "aci" / "fabric", legacy)
            save_snapshot(root / "captures" / "aci" / "fabric", shared)
            snapshots = load_snapshots(root, "fabric", "192.0.2.1")
        self.assertEqual([snapshot["id"] for snapshot in snapshots], ["shared", "legacy"])

    def test_age_cleanup_removes_old_captures_but_keeps_baseline_for_retained_post(self):
        now = datetime(2026, 10, 15, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            legacy = root / "runs" / "user-a" / "aci" / "fabric"
            shared = root / "captures" / "aci" / "fabric"

            def save(folder, snapshot_id, phase, age_days, baseline_id=None):
                return save_snapshot(folder, {
                    "id": snapshot_id, "phase": phase,
                    "captured_at": (now - timedelta(days=age_days)).isoformat(),
                    "baseline_id": baseline_id, "apic_id": "fabric",
                    "apic": "192.0.2.1", "nodes": [],
                })

            required_pre = save(legacy, "required-pre", "pre", 180)
            retained_post = save(shared, "retained-post", "post", 5, "required-pre")
            old_pre = save(shared, "old-pre", "pre", 120)
            old_post = save(legacy, "old-post", "post", 120, "old-pre")
            deleted = delete_old_snapshots(root, 90, now)
            self.assertEqual(deleted, 2)
            self.assertTrue(required_pre.exists())
            self.assertTrue(retained_post.exists())
            self.assertFalse(old_pre.exists())
            self.assertFalse(old_post.exists())

    def test_age_cleanup_rejects_zero_or_negative_retention(self):
        with tempfile.TemporaryDirectory() as directory:
            for days in (0, -1):
                with self.subTest(days=days), self.assertRaises(ValueError):
                    delete_old_snapshots(Path(directory), days)


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self.rows = [{"id": f"{node}:{command}", "node_id": str(node), "name": f"leaf{node}",
                      "command": command, "state": "MATCH", "detail": "", "pre": "large pre output",
                      "post": "large post output"} for node in range(101, 401)
                     for command in common.DIAGNOSTIC_COMMANDS]
        self.rows[0].update(state="REVIEW", detail="eth1/1: up -> down link-not-connected")
        self.rows[1].update(state="ERROR", detail="SSH timeout")
        self.rows[9].update(state="NO_BASELINE", detail="No pre output")

    def test_summary_counts_leaves_not_checks_and_prioritizes_incomplete_verification(self):
        summary = summarize_results(self.rows)
        self.assertEqual(summary["total"], 300)
        self.assertEqual(summary["attention"], 2)
        self.assertEqual(summary["matched"], 298)
        first = summary["leaves"][0]
        self.assertEqual(first["state"], "ERROR")
        self.assertEqual(first["review"], 1)
        self.assertEqual(first["errors"], 1)
        self.assertIn("up -> down", first["context"])

    def test_exact_result_filters_and_context_without_raw_output(self):
        reviews = filter_results(self.rows, result="REVIEW")
        self.assertEqual(len(reviews), 1)
        self.assertEqual(reviews[0]["node_id"], "101")
        self.assertIn("1 port change", reviews[0]["context"])
        self.assertNotIn("pre", reviews[0])
        self.assertEqual(len(filter_results(self.rows)), 3)
        self.assertEqual(len(filter_results(self.rows, result="all", node_id="102")), 9)
        self.assertEqual(len(filter_results(self.rows, result="all", command=common.COMMAND)), 300)
        self.assertEqual(len(filter_results(self.rows, result="all", search="SSH timeout")), 1)

    def test_pre_captures_are_not_reported_as_post_matches(self):
        for row in self.rows:
            row.update(state="CAPTURED", detail="")
        summary = summarize_results(self.rows)
        self.assertEqual(summary["captured"], 300)
        self.assertEqual(summary["matched"], 0)
        self.assertEqual(summary["attention"], 0)
        self.assertEqual(summarize_results([])["total"], 0)


class CaptureTests(unittest.TestCase):
    def test_discovery_collects_inband_and_preserves_legacy_cli_manifest_shape(self):
        client = MagicMock()
        nodes = [{"id": str(node), "name": f"leaf{node}", "role": "leaf"}
                 for node in range(101, 106)]
        systems = [
            {"id": "101", "inbMgmtAddr": " 192.0.2.101 ", "oobMgmtAddr": "192.0.2.201"},
            {"id": "102", "inbMgmtAddr": "0.0.0.0", "oobMgmtAddr": "192.0.2.202"},
            {"id": "103", "inbMgmtAddr": "::"},
            {"id": "104", "inbMgmtAddr": "2001:db8::104"},
        ]
        client.get_class.side_effect = [nodes, systems, nodes, systems]
        discovered = common.discover_active_nodes(client)
        self.assertEqual([node["inb_ip"] for node in discovered],
                         ["192.0.2.101", "", "", "2001:db8::104", ""])
        self.assertEqual(discovered[0]["oob_ip"], "192.0.2.201")
        legacy = common.discover_active_leaves(client)
        self.assertTrue(all("inb_ip" not in node and "role" not in node for node in legacy))
        self.assertTrue(all(set(node).issubset(common.MANIFEST_FIELDS) for node in legacy))

    @patch("aci_checks.capture_leaf_commands")
    @patch("aci_checks.ApicClient")
    def test_pre_and_post_use_inband_oob_then_hostname_for_direct_and_jump(self, client_type, capture):
        nodes = [{"id": str(node), "name": f"leaf{node}", "role": "leaf"}
                 for node in range(101, 105)]
        systems = [
            {"id": "101", "inbMgmtAddr": "192.0.2.101", "oobMgmtAddr": "192.0.2.201"},
            {"id": "102", "inbMgmtAddr": "0.0.0.0", "oobMgmtAddr": "192.0.2.202"},
            {"id": "103", "inbMgmtAddr": "::", "oobMgmtAddr": "0.0.0.0"},
            {"id": "104", "inbMgmtAddr": "2001:db8::104"},
        ]
        capture.return_value = {"show module": {"status": "OK", "output": "stable"}}
        profile = {"id": "fabric", "address": "192.0.2.1", "verify_tls": True}
        commands = {"leaf": ["show module"], "spine": ["show module"]}
        expected = ["192.0.2.101", "192.0.2.202", "leaf103.example.test", "2001:db8::104"]
        for jump in (None, {"host": "nd.example.test", "password": "synthetic"}):
            with self.subTest(jump=bool(jump)):
                client_type.return_value.get_class.side_effect = [nodes, systems]
                pre = capture_snapshot(profile, "user", "synthetic", workers=1,
                                       dns_domain="example.test", role_commands=commands, jump=jump)
                self.assertEqual([entry["target"] for entry in pre["nodes"]], expected)
                self.assertEqual([call.args[0] for call in capture.call_args_list], expected)
                self.assertEqual(pre["nodes"][0]["leaf"]["inb_ip"], "192.0.2.101")
                capture.reset_mock()
                client_type.reset_mock()
                post = capture_snapshot(profile, "user", "synthetic", baseline=pre, workers=1,
                                        dns_domain="example.test", jump=jump)
                self.assertEqual([entry["target"] for entry in post["nodes"]], expected)
                self.assertEqual([call.args[0] for call in capture.call_args_list], expected)
                client_type.assert_not_called()
                capture.reset_mock()
        for entry in pre["nodes"]:
            entry["leaf"].pop("inb_ip")
        legacy_post = capture_snapshot(profile, "user", "synthetic", baseline=pre, workers=1,
                                       dns_domain="example.test")
        self.assertEqual([entry["target"] for entry in legacy_post["nodes"]],
                         ["192.0.2.201", "192.0.2.202", "leaf103.example.test", "leaf104.example.test"])

    def test_discovery_includes_leaf_and_spine_roles(self):
        from unittest.mock import MagicMock
        client = MagicMock()
        client.get_class.side_effect = [[
            {"id": "101", "name": "leaf101", "role": "leaf", "dn": "topology/pod-1/node-101"},
            {"id": "201", "name": "spine201", "role": "spine", "dn": "topology/pod-1/node-201"},
            {"id": "1", "role": "controller"},
        ], [{"id": "101", "oobMgmtAddr": "192.0.2.101"}, {"id": "201", "oobMgmtAddr": "192.0.2.201"}]]
        nodes = common.discover_active_nodes(client)
        self.assertEqual([node["role"] for node in nodes], ["leaf", "spine"])
        self.assertEqual(nodes[1]["oob_ip"], "192.0.2.201")
        self.assertIn('eq(fabricNode.role,"spine")', client.get_class.call_args_list[0].args[1])

    def test_role_defaults_and_safe_custom_commands(self):
        commands = common.validate_role_commands()
        self.assertEqual(set(commands["spine"]), set(common.SHARED_DIAGNOSTIC_COMMANDS))
        self.assertTrue(set(common.LEAF_ONLY_COMMANDS).issubset(commands["leaf"]))
        self.assertTrue(set(common.LEAF_ONLY_COMMANDS).isdisjoint(commands["spine"]))
        custom = common.validate_role_commands({"leaf": ["show version"], "spine": ["show version"]})
        self.assertEqual(custom["spine"], ("show version",))
        for command in ("show vpc", "SHOW  VPC", "show mac address-table dynamic"):
            with self.subTest(command=command), self.assertRaises(ValueError):
                common.validate_role_commands({"leaf": ["show version"], "spine": [command]})
        for command in ("show version > bootflash:test", "show version & reload", "show version\t", "show version\\"):
            with self.subTest(command=command), self.assertRaises(RuntimeError):
                common.assert_read_only(command)

    def test_only_exact_mac_pipeline_is_permitted(self):
        for command in common.DIAGNOSTIC_COMMANDS:
            common.assert_read_only(command)
        for command in ("configure terminal", "show vpc; reload", "show vpc\nreload",
                        "show vpc | bash", "show mac address-table dynamic | egrep -v tun; reload",
                        "show mac address-table dynamic | egrep -v tun\n"):
            with self.subTest(command=command), self.assertRaises(RuntimeError):
                common.assert_read_only(command)

    @patch.object(common, "ConnectHandler")
    def test_bundle_uses_one_session_and_retains_invalid_output(self, connect):
        session = connect.return_value
        session.send_command.side_effect = ["eth1/1 0 eth trunk up none 10G --",
                                            "% Invalid command", "vPC status: up"]
        results = common.capture_leaf_commands(
            "192.0.2.1", "operator", "secret", commands=common.DIAGNOSTIC_COMMANDS[:3],
        )
        connect.assert_called_once()
        session.disconnect.assert_called_once()
        self.assertEqual(results["show environment"]["status"], "ERROR")
        self.assertEqual(results["show vpc"]["status"], "OK")

    @patch.object(common, "ConnectHandler")
    def test_mutating_command_is_rejected_before_connect(self, connect):
        with self.assertRaises(RuntimeError):
            common.capture_leaf_commands("host", "user", "secret", commands=("configure terminal",))
        connect.assert_not_called()

    def test_selection(self):
        leaves = [{"node_id": "101"}, {"node_id": "102"}]
        self.assertEqual(select_leaves(leaves, "odd"), leaves[:1])
        self.assertEqual(select_leaves(leaves, "even"), leaves[1:])
        self.assertEqual(select_leaves(leaves, "nodes", "102,102"), leaves[1:])
        with self.assertRaises(ValueError):
            select_leaves(leaves, "nodes", "999")

    def test_comparison_separates_interface_status_from_raw_review(self):
        import copy
        pre = {"apic_id": "fabric", "apic": "192.0.2.1", "nodes": [{
            "leaf": {"node_id": "101", "name": "leaf101"}, "error": "",
            "commands": {command: {"status": "OK", "output": "stable"}
                         for command in common.DIAGNOSTIC_COMMANDS}}]}
        pre["nodes"][0]["commands"][common.COMMAND]["output"] = "eth1/1 0 eth trunk up none 10G --"
        post = copy.deepcopy(pre)
        post["nodes"][0]["commands"][common.COMMAND]["output"] = "eth1/1 0 eth trunk down link 10G --"
        post["nodes"][0]["commands"]["show environment"]["output"] = "new temperature"
        post["nodes"][0]["commands"]["show vpc"]["status"] = "ERROR"
        rows = {row["command"]: row for row in compare_snapshots(pre, post)}
        self.assertIn("up -> down", rows[common.COMMAND]["detail"])
        self.assertEqual(rows["show environment"]["state"], "REVIEW")
        self.assertEqual(rows["show vpc"]["state"], "ERROR")
        self.assertEqual(rows["show module"]["state"], "MATCH")
        pre["nodes"][0]["commands"]["show module"]["status"] = "ERROR"
        self.assertEqual(compare_snapshots(pre, post)[6]["state"], "NO_BASELINE")

    def test_environment_comparison_ignores_power_draw_but_checks_model_and_status(self):
        import copy
        pre = {"apic_id": "fabric", "apic": "192.0.2.1", "nodes": [{
            "leaf": {"node_id": "101", "name": "leaf101"}, "error": "",
            "commands": {"show environment": {"status": "OK", "output": ""}},
        }]}
        pre_output = (
            "Supply    Model                    Output     Capacity    Status\n"
            "                                 (Watts )     (Watts )\n"
            "-------  -------------------  -----------  -----------  --------------\n"
            "1        NXA-PAC-1100W-PI2          132 W       1100 W        ok\n"
            "2        NXA-PAC-1100W-PI2          114 W       1100 W        ok\n\n"
            "Module     Model                     Draw    Allocated    Status\n"
            "                                  (Watts )     (Watts )\n"
            "--------  -------------------  -----------  -----------  --------------\n"
            "1         N9K-C9332C                 246 W        600 W    Powered-Up\n"
            "fan1      NXA-FAN-35CFM-PI             N/A          N/A    Powered-Up\n\n"
            "Total Power Capacity (based on configured mode)                2200 W\n"
            "Total Power of all Inputs (cumulative)                         2200 W\n"
            "Total Power Output (actual draw)                                246 W\n"
            "Total Power Allocated (budget)                                N/A\n"
            "Total Power Available for additional modules                  N/A\n"
        )
        pre["nodes"][0]["commands"]["show environment"]["output"] = pre_output
        post = copy.deepcopy(pre)
        post_output = (pre_output.replace("132 W", "134 W").replace("114 W", "116 W")
                       .replace("246 W", "250 W"))
        post["nodes"][0]["commands"]["show environment"]["output"] = post_output
        rows = {row["command"]: row for row in compare_snapshots(pre, post)}
        self.assertEqual(rows["show environment"]["state"], "MATCH")
        post_output = post_output.replace("N9K-C9332C", "N9K-C9336C")
        post["nodes"][0]["commands"]["show environment"]["output"] = post_output
        changed_model = {row["command"]: row for row in compare_snapshots(pre, post)}["show environment"]
        self.assertEqual(changed_model["state"], "REVIEW")
        self.assertIn("model=N9K-C9332C", changed_model["detail"])
        post_output = pre_output.replace("        ok", "        failed", 1)
        post["nodes"][0]["commands"]["show environment"]["output"] = post_output
        rows = {row["command"]: row for row in compare_snapshots(pre, post)}
        self.assertEqual(rows["show environment"]["state"], "REVIEW")

    def test_module_comparison_ignores_role_swaps_and_all_later_tables(self):
        import copy
        output = (
            "Mod  Ports  Module-Type                         Model              Status\n"
            "---  -----  ----------------------------------- ------------------ ----------\n"
            "1    36     36p 40/100G Ethernet Module          N9K-X9736C-FX       ok\n"
            "22   0      Fabric Module C8                    N9K-C9508-FM-E2    ok\n"
            "27   0      Supervisor Module                   N9K-SUP-B+         active\n"
            "28   0      Supervisor Module                   N9K-SUP-B+         standby\n"
            "29   0      System Controller                   N9K-SC-A           standby\n"
            "30   0      System Controller                   N9K-SC-A           active\n"
            "\n\nMod  Sw              Hw\n"
            "---  --------------  ------\n"
            "1    16.0(6c)        1.1\n"
            "22   16.0(6c)        1.1\n"
            "27   16.0(6c)        1.0\n"
            "\nMod  MAC-Address(es)                         Serial-Num\n"
            "---  --------------------------------------  ----------\n"
            "1    00-11-22-33-44-55 to 00-11-22-33-44-66   old-serial\n"
        )
        pre = {"apic_id": "fabric", "apic": "192.0.2.1", "nodes": [{
            "leaf": {"node_id": "201", "name": "spine201", "role": "spine"}, "error": "",
            "commands": {"show module": {"status": "OK", "output": output}},
        }], "role_commands": {"leaf": ["show module"], "spine": ["show module"]}}
        post = copy.deepcopy(pre)
        changed = (output.replace("active", "temporary").replace("standby", "active")
                   .replace("temporary", "standby").replace("16.0(6c)", "16.1(6g)")
                   .replace("1.0", "2.0").replace("old-serial", "new-serial"))
        post["nodes"][0]["commands"]["show module"]["output"] = changed
        row = compare_snapshots(pre, post)[0]
        self.assertEqual(row["state"], "MATCH")
        self.assertEqual(row["detail"], "")
        self.assertEqual(row["pre"], output)
        self.assertEqual(row["post"], changed)
        post["nodes"][0]["commands"]["show module"]["output"] = changed.split("\n\n")[0]
        self.assertEqual(compare_snapshots(pre, post)[0]["state"], "MATCH")
        for old, new in (
                ("N9K-X9736C-FX", "N9K-X9736C-EX"),
                ("36p 40/100G Ethernet Module", "36p 40/100G Other Module"),
                ("1    36", "1    32"),
                ("N9K-SUP-B+", "N9K-SUP-A+"),
                ("N9K-SC-A", "N9K-SC-B"),
                ("ok\n", "failed\n"),
                ("standby\n", "failed\n"),
                ("active\n", "powered-dn\n"),
                ("22   0      Fabric Module C8                    N9K-C9508-FM-E2    ok\n", "")):
            with self.subTest(old=old, new=new):
                post["nodes"][0]["commands"]["show module"]["output"] = changed.replace(old, new)
                row = compare_snapshots(pre, post)[0]
                self.assertEqual(row["state"], "REVIEW")
                self.assertNotIn("16.0(6c)", row["detail"])
                self.assertNotIn("old-serial", row["detail"])
        pre["nodes"][0]["commands"]["show module"]["output"] = output.replace(
            "N9K-X9736C-FX       ok", "N9K-X9736C-FX       active")
        post["nodes"][0]["commands"]["show module"]["output"] = changed.replace(
            "N9K-X9736C-FX       ok", "N9K-X9736C-FX       standby")
        self.assertEqual(compare_snapshots(pre, post)[0]["state"], "REVIEW")
        pre["nodes"][0]["commands"]["show module"]["output"] = output
        post["nodes"][0]["commands"]["show module"]["output"] = "unrecognized output"
        self.assertEqual(compare_snapshots(pre, post)[0]["state"], "REVIEW")
        post["nodes"][0]["commands"]["show module"]["status"] = "ERROR"
        self.assertEqual(compare_snapshots(pre, post)[0]["state"], "ERROR")
        post["nodes"][0]["commands"]["show module"] = pre["nodes"][0]["commands"]["show module"].copy()
        pre["nodes"][0]["commands"]["show module"]["status"] = "ERROR"
        self.assertEqual(compare_snapshots(pre, post)[0]["state"], "NO_BASELINE")

    def test_isis_comparison_ignores_hold_time_but_checks_adjacency_identity_and_state(self):
        import copy
        pre_output = (
            "IS-IS process: isis_infra VRF:overlay-1\n"
            "IS-IS adjacency database:\n"
            "System ID         SNPA            Level  State  Hold Time  Interface\n"
            "4370.4064.0000     N/A            1      UP     00:00:55   Ethernet1/31.35\n"
            "4270.4064.0000     N/A            1      UP     00:01:01   Ethernet1/32.36\n"
        )
        pre = {"apic_id": "fabric", "apic": "192.0.2.1", "nodes": [{
            "leaf": {"node_id": "101", "name": "leaf101"}, "error": "",
            "commands": {"show isis adjacency vrf all": {"status": "OK", "output": pre_output}},
        }]}
        post = copy.deepcopy(pre)
        post_output = pre_output.replace("00:00:55", "00:00:51").replace("00:01:01", "00:00:55")
        post["nodes"][0]["commands"]["show isis adjacency vrf all"]["output"] = post_output
        rows = {row["command"]: row for row in compare_snapshots(pre, post)}
        self.assertEqual(rows["show isis adjacency vrf all"]["state"], "MATCH")
        post_output = post_output.replace("N/A            1      UP", "changed-snpa    2      UP")
        post["nodes"][0]["commands"]["show isis adjacency vrf all"]["output"] = post_output
        rows = {row["command"]: row for row in compare_snapshots(pre, post)}
        self.assertEqual(rows["show isis adjacency vrf all"]["state"], "MATCH")
        post_output = post_output.replace("UP     00:00:51", "DOWN   00:00:51")
        post["nodes"][0]["commands"]["show isis adjacency vrf all"]["output"] = post_output
        changed_state = {row["command"]: row for row in compare_snapshots(pre, post)}["show isis adjacency vrf all"]
        self.assertEqual(changed_state["state"], "REVIEW")
        self.assertIn("state=DOWN", changed_state["detail"])
        post_output = pre_output.replace("Ethernet1/31.35", "Ethernet1/31.36")
        post["nodes"][0]["commands"]["show isis adjacency vrf all"]["output"] = post_output
        rows = {row["command"]: row for row in compare_snapshots(pre, post)}
        self.assertEqual(rows["show isis adjacency vrf all"]["state"], "MATCH")
        post["nodes"][0]["commands"]["show isis adjacency vrf all"]["output"] = pre_output.replace(
            "Ethernet1/31.35", "Ethernet1/54.433")
        changed_interface = {row["command"]: row for row in compare_snapshots(pre, post)}["show isis adjacency vrf all"]
        self.assertEqual(changed_interface["state"], "REVIEW")
        self.assertIn("Ethernet1/54", changed_interface["detail"])
        post["nodes"][0]["commands"]["show isis adjacency vrf all"]["output"] = pre_output.replace(
            "Ethernet1/31.35", "Ethernet1/54.433").replace("4270.4064.0000", "4280.4064.0000")
        self.assertEqual(compare_snapshots(pre, post)[-1]["state"], "REVIEW")

    @patch("aci_checks.capture_leaf_commands")
    def test_post_auth_rejection_stops_unproven_credentials(self, capture):
        from netmiko.exceptions import NetmikoAuthenticationException
        capture.side_effect = NetmikoAuthenticationException("rejected")
        baseline = {"id": "pre", "apic_id": "fabric", "apic": "192.0.2.1", "nodes": [
            {"leaf": {"node_id": str(node), "name": f"leaf{node}", "oob_ip": "192.0.2.2"}}
            for node in range(101, 105)]}
        snapshot = capture_snapshot({"id": "fabric", "address": "192.0.2.1"},
                                    "user", "wrong", baseline=baseline)
        capture.assert_called_once()
        self.assertTrue(all(entry["error"] for entry in snapshot["nodes"]))


class ACICommandComparisonTests(unittest.TestCase):
    def compare_outputs(self, before, after):
        def snapshot(outputs):
            return {"apic_id": "fabric", "apic": "192.0.2.1",
                    "role_commands": {"leaf": list(outputs), "spine": ["show module"]},
                    "nodes": [{"leaf": {"node_id": "101", "name": "leaf101"}, "error": "",
                               "commands": {command: {"status": "OK", "output": output}
                                            for command, output in outputs.items()}}]}
        return {row["command"]: row for row in compare_snapshots(snapshot(before), snapshot(after))}

    def test_one_ru_module_ignores_version_hardware_and_serial_changes(self):
        output = (
            "Mod  Ports  Module-Type                         Model              Status\n"
            "---  -----  ----------------------------------- ------------------ ----------\n"
            "1    36     30x40G/100G+6x40G/100G Switch       N9K-C9336C-FX2     ok\n\n\n"
            "Mod  Sw              Hw\n"
            "---  --------------  ------\n"
            "1    16.0(6c)        1.0\n\n\n"
            "Mod  MAC-Address(es)                         Serial-Num\n"
            "---  --------------------------------------  ----------\n"
            "1    bc-26-c7-d0-92-85 to bc-26-c7-d0-93-1a  FDO222905PA\n"
        )
        changed = output.replace("16.0(6c)", "16.1(6g)").replace("1.0", "2.0").replace("FDO222905PA", "new-serial")
        row = self.compare_outputs({"show module": output}, {"show module": changed})["show module"]
        self.assertEqual(row["state"], "MATCH")
        self.assertEqual(row["post"], changed)
        for old, new in (("ok\n", "failed\n"), ("N9K-C9336C-FX2", "N9K-C9336C-FX3"), ("1    36", "1    32")):
            with self.subTest(old=old):
                row = self.compare_outputs({"show module": output}, {"show module": changed.replace(old, new)})["show module"]
                self.assertEqual(row["state"], "REVIEW")

    def test_isis_preserves_duplicate_neighbor_counts_and_states_across_tables(self):
        header = "System ID         SNPA            Level  State  Hold Time  Interface\n"
        output = (header +
                  "418C.4364.0000     N/A             1      UP     00:00:57   Ethernet1/53.7\n"
                  "418C.4364.0000     N/A             1      UP     00:00:52   Ethernet1/54.8\n\n" +
                  "IS-IS process: other VRF:other\n" + header +
                  "428C.4364.0000     N/A             1      UP     00:00:52   Ethernet1/54.8\n")
        changed = output.replace("Ethernet1/54.8", "Ethernet1/54.433").replace("00:00:52", "00:00:01")
        command = "show isis adjacency vrf all"
        self.assertEqual(self.compare_outputs({command: output}, {command: changed})[command]["state"], "MATCH")
        for changed in (output.replace("UP     00:00:52", "DOWN   00:00:52"),
                        output.replace("418C.4364.0000     N/A             1      UP     00:00:52   Ethernet1/54.8\n", "")):
            self.assertEqual(self.compare_outputs({command: output}, {command: changed})[command]["state"], "REVIEW")

    def test_mac_show_compares_unique_mac_port_pairs_only(self):
        header = (
            "Legend:\n"
            "        * - primary entry, G - Gateway MAC\n"
            "   VLAN     MAC Address      Type      age     Secure NTFY Ports/SWID.SSID.LID\n"
            "---------+-----------------+--------+---------+------+----+------------------\n"
        )
        rows = [
            "* 110      6026.aa8e.bff8    dynamic      -       F    F    eth1/25\n",
            "* 110      6026.aa8e.d5a0    dynamic      -       F    F    eth1/24\n",
            "* 8        6026.aa8e.bff8    dynamic      -       F    F    eth1/25\n",
            "* 8        6026.aa8e.d5a0    dynamic      -       F    F    eth1/24\n",
        ]
        before = header + "".join(rows) + "dcwgpflsw002#\n"
        after = header + rows[1].replace("110", "999").replace("*", "+").replace("dynamic", "static") \
            .replace(" - ", " 45 ").replace("F", "T") + rows[0].replace("110", "123").replace("bff8", "BFF8")
        command = common.LEGACY_MAC_COMMAND
        row = self.compare_outputs({command: before}, {command: after})[command]
        self.assertEqual(row["state"], "MATCH")
        self.assertEqual(row["pre"], before)
        self.assertEqual(row["post"], after)
        for changed in (
                after.replace("eth1/25", "eth1/26"),
                after.replace("eth1/24", "po7"),
                after.replace("6026.aa8e.d5a0", "6026.aa8e.d5a1"),
                header + rows[0],
                after + "* 9 6026.aa8e.bff8 dynamic - F F eth1/27\n"):
            with self.subTest(changed=changed):
                row = self.compare_outputs({command: before}, {command: changed})[command]
                self.assertEqual(row["state"], "REVIEW")
                self.assertIn("MAC ", row["detail"])
        self.assertEqual(self.compare_outputs({command: header}, {command: header})[command]["state"], "MATCH")
        self.assertEqual(self.compare_outputs({command: before}, {command: header})[command]["state"], "REVIEW")
        malformed = header + "* 110 6026.aa8e.bff8 dynamic\n"
        self.assertEqual(self.compare_outputs({command: before}, {command: malformed})[command]["state"], "ERROR")

    def test_mac_table_ignores_port_channel_renumbering_using_physical_members(self):
        header = ("   VLAN     MAC Address      Type      age     Secure NTFY Ports/SWID.SSID.LID\n"
                  "---------+-----------------+--------+---------+------+----+------------------\n")
        row = "* 110      0000.0c9f.fb49    dynamic      -       F    F    {}\n"
        channels = "Group Port-       Type     Protocol  Member Ports\n      Channel\n{}"
        summary = "show port-channel summary"
        command = common.LEGACY_MAC_COMMAND
        before = {command: header + row.format("po4"),
                  summary: channels.format("4     Po4(SU)     Eth      LACP      Eth1/26(P)\n")}
        after = {command: header + row.format("po1"),
                 summary: channels.format("1     Po1(SU)     Eth      LACP      Eth1/26(P)\n")}
        self.assertEqual(self.compare_outputs(before, after)[command]["state"], "MATCH")
        moved = {**after, summary: after[summary].replace("Eth1/26", "Eth1/27")}
        self.assertEqual(self.compare_outputs(before, moved)[command]["state"], "REVIEW")
        changed_mac = {**after, command: header + row.format("po1").replace("0c9f.fb49", "0c9f.fb50")}
        detail = self.compare_outputs(before, changed_mac)[command]["detail"]
        self.assertIn("-MAC 0000.0c9f.fb49 on po4 (Ethernet1/26)", detail)
        self.assertIn("+MAC 0000.0c9f.fb50 on po1 (Ethernet1/26)", detail)
        extra = {**after, command: after[command] + row.format("po1").replace("fb49", "fb50")}
        detail = self.compare_outputs(before, extra)[command]["detail"]
        self.assertIn(" MAC 0000.0c9f.fb49 on po1 (Ethernet1/26) [pre: po4 (Ethernet1/26)]", detail)
        without_summary = {command: after[command]}
        self.assertEqual(self.compare_outputs({command: before[command]}, without_summary)[command]["state"], "REVIEW")

    @staticmethod
    def query_output(class_name, attributes):
        return json.dumps({"totalCount": str(len(attributes)), "imdata": [
            {class_name: {"attributes": values}} for values in attributes]})

    def test_mac_json_compares_addr_and_dn_and_ignores_tunnels_and_other_fields(self):
        first = {"addr": "00:50:56:51:4A:62", "dn": "sys/ctx-[vxlan-1]/bd-[vxlan-2]/mac-00:50:56:51:4A:62",
                 "ifId": "eth1/23", "flags": "local,mac", "createTs": "old"}
        second = {**first, "addr": "00:50:56:56:04:C2", "dn": "sys/mac-second"}
        before = self.query_output("epmMacEp", [first, second, {"ifId": "tunnel234"}])
        after = self.query_output("epmMacEp", [{**second, "ifId": "eth1/99"},
                                               {**first, "createTs": "new", "pcTag": "42"}])
        command = common.MAC_QUERY
        row = self.compare_outputs({command: before}, {command: after})[command]
        self.assertEqual(row["state"], "MATCH")
        self.assertEqual(row["command"], command)
        self.assertEqual(row["command_label"], f"{command} (show mac add dyn)")
        for attributes in ([second], [first, second, second],
                           [{**first, "addr": "00:50:56:51:4A:63"}, second],
                           [{**first, "dn": "changed-dn"}, second],
                           [{**first, "ifId": "Tunnel99"}, second]):
            with self.subTest(attributes=attributes):
                changed = self.query_output("epmMacEp", attributes)
                row = self.compare_outputs({command: before}, {command: changed})[command]
                self.assertEqual(row["state"], "REVIEW")
        empty = self.query_output("epmMacEp", [])
        row = self.compare_outputs({command: empty}, {command: self.query_output("epmMacEp", [{"ifId": "tunnel1"}])})[command]
        self.assertEqual(row["state"], "MATCH")

    def test_isis_json_compares_neighbor_and_operst_only(self):
        first = {"name": "4170.4064.0000", "sysId": "41:70:40:64:00:00", "operSt": "up",
                 "dn": "sys/isis/if-[eth1/36.7]/adj", "holdExpTs": "old", "peerCktId": "35"}
        second = {**first, "name": "4070.4064.0000", "sysId": "40:70:40:64:00:00"}
        before = self.query_output("isisAdjEp", [first, second])
        after = self.query_output("isisAdjEp", [{**second, "dn": "sys/isis/if-[eth1/35.433]/adj"},
                                                {**first, "holdExpTs": "new", "peerCktId": "99", "name": "renamed"}])
        command = common.ISIS_QUERY
        self.assertEqual(self.compare_outputs({command: before}, {command: after})[command]["state"], "MATCH")
        fallback = self.query_output("isisAdjEp", [{"name": first["name"], "operSt": "UP"},
                                                  {"name": second["name"], "operSt": "up"}])
        self.assertEqual(self.compare_outputs({command: before}, {command: fallback})[command]["state"], "MATCH")
        for attributes in ([first], [first, second, second], [{**first, "operSt": "down"}, second],
                           [{**first, "sysId": "42:70:40:64:00:00"}, second]):
            row = self.compare_outputs({command: before}, {command: self.query_output("isisAdjEp", attributes)})[command]
            self.assertEqual(row["state"], "REVIEW")

    def test_invalid_or_incomplete_json_never_matches(self):
        for command, class_name, record in (
                (common.MAC_QUERY, "epmMacEp", {"addr": "mac", "dn": "sys/mac", "ifId": "eth1/1"}),
                (common.ISIS_QUERY, "isisAdjEp", {"sysId": "41:70:40:64:00:00", "operSt": "up"})):
            valid = self.query_output(class_name, [record])
            for invalid in ("{truncated", "[]", '{"imdata":[]}', '{"totalCount":"128","imdata":[]}',
                            '{"totalCount":"1","imdata":[{}]}', self.query_output(class_name, [{}])):
                with self.subTest(command=command, invalid=invalid):
                    self.assertEqual(self.compare_outputs({command: valid}, {command: invalid})[command]["state"], "ERROR")
                    self.assertEqual(self.compare_outputs({command: invalid}, {command: valid})[command]["state"], "NO_BASELINE")

    def test_no_mos_found_is_an_empty_mac_table_not_a_json_error(self):
        command = common.MAC_QUERY
        empty = self.query_output("epmMacEp", [])
        populated = self.query_output("epmMacEp", [{"addr": "00:50:56:51:4A:62",
                                                   "dn": "sys/mac-example", "ifId": "eth1/23"}])
        for before, after, state in (
                ("No Mos found", "No Mos found", "MATCH"),
                (" \nNo Mos found\r\n", empty, "MATCH"),
                (empty, "No Mos found", "MATCH"),
                ("No Mos found", populated, "REVIEW"),
                (populated, "No Mos found", "REVIEW")):
            with self.subTest(before=before, after=after):
                row = self.compare_outputs({command: before}, {command: after})[command]
                self.assertEqual(row["state"], state)
                self.assertEqual(row["pre"], before)
                self.assertEqual(row["post"], after)
        for invalid in ("No Mos found\nERROR: query failed", "No Mos found unexpectedly"):
            with self.assertRaises(ValueError):
                common.moquery_attributes(invalid, "epmMacEp")

    CHANNELS = (
        "Flags: D - Down P - Up in port-channel\n"
        "-------------------------------------------------------------------------------\n"
        "Group Port-       Type     Protocol  Member Ports\n"
        "      Channel\n"
        "-------------------------------------------------------------------------------\n"
        "4     Po4(SD)     Eth      LACP      Eth1/26(D)\n"
        "2     Po2(SU)     Eth      LACP      Eth1/24(P) Eth1/25(P)\n"
        "10    Po10(SD)    Eth      LACP      Eth1/32(D)\n"
    )
    VPC = (
        "Legend:\n"
        "        (*) - local vPC is down, forwarding via vPC peer-link\n\n"
        "vPC domain id                     : 113\n"
        "Peer status                       : peer adjacency formed ok\n"
        "Configuration consistency status  : success\n"
        "vPC role                          : secondary\n\n"
        "vPC Peer-link status\n"
        "---------------------------------------------------------------------\n"
        "id   Port   Status Active vlans\n"
        "--   ----   ------ --------------------------------------------------\n"
        "1           up     -\n\n"
        "vPC status\n"
        "----------------------------------------------------------------------\n"
        "id   Port   Status Consistency Reason                     Active vlans\n"
        "--   ----   ------ ----------- ------                     ------------\n"
        "345  Po4    down*  success     success\n\n"
        "346  Po2    up     success     success                    32,200-201,\n"
        "                                                          226,294,424\n\n"
        "349  Po10   down*  Not         Consistency Check Not\n"
        "                   Applicable  Performed\n"
    )

    def test_port_channel_renumbering_and_row_and_member_order_do_not_change_results(self):
        command = "show port-channel summary"
        changed = (
            self.CHANNELS[:self.CHANNELS.index("4     Po4")] +
            "9     Po9(SD)     Eth      LACP      Ethernet1/32(D)\n"
            "8     Po8(SU)     Eth      LACP      Ethernet1/25(P)\n"
            "                                    Eth1/24(P)\n"
            "1     Po1(SD)     Eth      LACP      Eth1/26(D)\n"
        )
        row = self.compare_outputs({command: self.CHANNELS}, {command: changed})[command]
        self.assertEqual(row["state"], "MATCH")
        for old, new in (("Eth1/26(D)", "Eth1/26(P)"),
                         ("Po1(SD)", "Po1(SU)"),
                         ("LACP", "NONE"),
                         ("Eth1/24(P)", "Eth1/23(P)"),
                         ("Ethernet1/25(P)", "")):
            with self.subTest(old=old):
                row = self.compare_outputs({command: self.CHANNELS}, {command: changed.replace(old, new)})[command]
                self.assertEqual(row["state"], "REVIEW")

    def test_vpc_uses_each_snapshots_physical_members_and_preserves_health_checks(self):
        before = {"show port-channel summary": self.CHANNELS, "show vpc": self.VPC}
        after = {"show port-channel summary": self.CHANNELS.replace("Po4(", "Po8(").replace("Po2(", "Po9(").replace("Po10(", "Po5("),
                 "show vpc": self.VPC.replace("345  Po4", "888  Po8").replace("346  Po2", "999  Po9").replace("349  Po10", "777  Po5 ")}
        rows = self.compare_outputs(before, after)
        self.assertEqual(rows["show port-channel summary"]["state"], "MATCH")
        self.assertEqual(rows["show vpc"]["state"], "MATCH")
        for old, new, expected in (
                ("down*  success", "down*  failed ", "Consistency"),
                ("success                    32", "failure                    32", "Reason"),
                ("Applicable  Performed", "Applicable  Failed", "Reason"),
                ("Consistency Check Not", "Consistency Check Bad", "Reason"),
                ("down*  success", "up     success", "Status"),
                ("226,294,424", "226,294,425", "Active vlans"),
                ("peer adjacency formed ok", "peer adjacency failed", "vPC context")):
            with self.subTest(old=old):
                row = self.compare_outputs(before, {**after, "show vpc": after["show vpc"].replace(old, new)})["show vpc"]
                self.assertEqual(row["state"], "REVIEW")
                self.assertIn(expected, row["detail"])
                if expected != "vPC context":
                    self.assertIn("members Ethernet", row["detail"])
        swapped = after["show vpc"].replace("Po8", "temporary").replace("Po5", "Po8").replace("temporary", "Po5")
        self.assertEqual(self.compare_outputs(before, {**after, "show vpc": swapped})["show vpc"]["state"], "REVIEW")
        missing = {"show vpc": after["show vpc"]}
        row = self.compare_outputs(before, missing)["show vpc"]
        self.assertEqual(row["state"], "ERROR")
        self.assertIn("show port-channel summary", row["detail"])
        row = self.compare_outputs(before, {**after, "show port-channel summary": "unrecognized"})["show vpc"]
        self.assertEqual(row["state"], "ERROR")
        duplicate = after["show vpc"].replace("777  Po5 ", "777  Po8 ")
        row = self.compare_outputs(before, {**after, "show vpc": duplicate})["show vpc"]
        self.assertEqual(row["state"], "ERROR")
        row = self.compare_outputs(before, {**after, "show vpc": after["show vpc"].replace("Po8", "Po88")})["show vpc"]
        self.assertEqual(row["state"], "ERROR")


class ACIQueryCaptureTests(unittest.TestCase):
    @patch("aci_jump.NexusDashboardSSH")
    def test_nd_jump_reconnects_from_failed_command(self, connect):
        first, second = MagicMock(), MagicMock()
        first.send_command.side_effect = common.ReadTimeout("jump timeout")
        second.send_command.side_effect = ["retry output", "last output"]
        connect.side_effect = [first, second]
        results = common.capture_leaf_commands("switch", "user", "synthetic",
                                               commands=("show module", "show vpc"),
                                               jump={"host": "nd", "password": "synthetic-rescue"})
        self.assertEqual(connect.call_count, 2)
        self.assertEqual([call.args[0] for call in second.send_command.call_args_list],
                         ["show module", "show vpc"])
        self.assertTrue(all(row["status"] == "OK" for row in results.values()))

    @patch("aci_checks.capture_leaf_commands")
    def test_capture_records_and_passes_reconnect_limits(self, capture):
        baseline = {"id": "pre", "apic_id": "fabric", "apic": "192.0.2.1",
                    "role_commands": {"leaf": ["show module"], "spine": ["show module"]},
                    "nodes": [{"leaf": {"node_id": "101", "name": "leaf101", "oob_ip": "192.0.2.101"}}]}
        capture.return_value = {"show module": {"status": "OK", "output": "output"}}
        snapshot = capture_snapshot({"id": "fabric", "address": "192.0.2.1"}, "user", "synthetic",
                                    baseline=baseline, reconnects_per_command=2, reconnects_per_switch=5)
        self.assertEqual(snapshot["reconnects_per_command"], 2)
        self.assertEqual(snapshot["reconnects_per_switch"], 5)
        self.assertEqual(capture.call_args.kwargs["reconnects_per_command"], 2)
        self.assertEqual(capture.call_args.kwargs["reconnects_per_switch"], 5)

    @patch.object(common, "ConnectHandler")
    def test_reconnect_retries_failed_command_without_repeating_successful_commands(self, connect):
        first, second = MagicMock(), MagicMock()
        first.send_command.side_effect = ["first output", common.ReadTimeout("missing prompt")]
        second.send_command.side_effect = ["retried output", "last output"]
        connect.side_effect = [first, second]
        commands = ("show version", "show module", "show vpc")
        diagnostics = {}
        messages = []
        results = common.capture_leaf_commands("switch", "user", "synthetic", commands=commands,
                                               diagnostics=diagnostics, notify=messages.append)
        self.assertEqual([call.args[0] for call in first.send_command.call_args_list], list(commands[:2]))
        self.assertEqual([call.args[0] for call in second.send_command.call_args_list], list(commands[1:]))
        self.assertEqual(results["show version"]["output"], "first output")
        self.assertEqual(results["show module"]["status"], "OK")
        self.assertEqual(results["show module"]["retries"], 1)
        self.assertIn("missing prompt", results["show module"]["timeout_errors"][0])
        self.assertIn("reconnect 1/3", diagnostics["session_log"])
        first.disconnect.assert_called_once()
        second.disconnect.assert_called_once()

    @patch.object(common, "ConnectHandler")
    def test_exhausted_command_budget_skips_failed_command_on_another_fresh_connection(self, connect):
        sessions = [MagicMock() for _ in range(3)]
        sessions[0].send_command.side_effect = common.ReadTimeout("first timeout")
        sessions[1].send_command.side_effect = common.ReadTimeout("second timeout")
        sessions[2].send_command.return_value = "next command output"
        connect.side_effect = sessions
        results = common.capture_leaf_commands("switch", "user", "synthetic",
                                               commands=("show module", "show vpc"),
                                               reconnects_per_command=1, reconnects_per_switch=2)
        self.assertEqual(results["show module"]["status"], "ERROR")
        self.assertEqual(len(results["show module"]["timeout_errors"]), 2)
        self.assertEqual(results["show vpc"]["status"], "OK")
        self.assertEqual(sessions[2].send_command.call_args.args[0], "show vpc")
        for session in sessions:
            session.disconnect.assert_called_once()

    @patch.object(common, "ConnectHandler")
    def test_switch_budget_caps_reconnections_across_multiple_commands(self, connect):
        first, second = MagicMock(), MagicMock()
        first.send_command.side_effect = common.ReadTimeout("first timeout")
        second.send_command.side_effect = ["retried output", common.ReadTimeout("next timeout")]
        connect.side_effect = [first, second]
        results = common.capture_leaf_commands("switch", "user", "synthetic",
                                               commands=("show module", "show vpc", "show version"),
                                               reconnects_per_command=4, reconnects_per_switch=1)
        self.assertEqual(connect.call_count, 2)
        self.assertEqual(results["show module"]["status"], "OK")
        self.assertEqual(results["show vpc"]["status"], "ERROR")
        self.assertIn("Not attempted", results["show version"]["output"])

    @patch.object(common, "ConnectHandler")
    def test_zero_command_budget_skips_without_retry_and_reconnect_failure_stops(self, connect):
        first, second = MagicMock(), MagicMock()
        first.send_command.side_effect = common.ReadTimeout("timeout")
        second.send_command.return_value = "next output"
        connect.side_effect = [first, second]
        results = common.capture_leaf_commands("switch", "user", "synthetic",
                                               commands=("show module", "show vpc"),
                                               reconnects_per_command=0, reconnects_per_switch=1)
        self.assertEqual(second.send_command.call_args.args[0], "show vpc")
        self.assertEqual(results["show module"]["status"], "ERROR")
        connect.side_effect = [first, common.NetmikoAuthenticationException("rejected")]
        results = common.capture_leaf_commands("switch", "user", "synthetic",
                                               commands=("show module", "show vpc"))
        self.assertIn("timeout", results["show module"]["timeout_errors"][0])
        self.assertIn("Reconnect failed", results["show module"]["error"])
        self.assertIn("rejected", results["show vpc"]["output"])

    @patch.object(common, "ConnectHandler")
    def test_cancel_after_timeout_prevents_reconnect_and_invalid_budgets_prevent_login(self, connect):
        event = threading.Event()
        def timeout(*args, **kwargs):
            event.set()
            raise common.ReadTimeout("timeout")
        connect.return_value.send_command.side_effect = timeout
        with self.assertRaises(common.CaptureCancelled):
            common.capture_leaf_commands("switch", "user", "synthetic",
                                        commands=("show module",), cancel_event=event)
        connect.assert_called_once()
        connect.reset_mock()
        for limit in (-1, 1.5, None, True, float("nan"), float("inf")):
            with self.subTest(limit=limit), self.assertRaises(ValueError):
                common.capture_leaf_commands("switch", "user", "synthetic", reconnects_per_switch=limit)
        connect.assert_not_called()

    @patch.object(common, "ConnectHandler")
    def test_read_timeout_stops_remaining_commands_and_disconnects(self, connect):
        session = connect.return_value
        session.send_command.side_effect = ["first output", common.ReadTimeout("Prompt not detected")]
        commands = ("show version", "show module", "show vpc", "show port-channel summary")
        results = common.capture_leaf_commands("switch", "user", "synthetic", commands=commands,
                                               reconnects_per_switch=0)
        self.assertEqual(session.send_command.call_count, 2)
        self.assertEqual(results["show version"]["status"], "OK")
        self.assertIn("ReadTimeout: Prompt not detected", results["show module"]["output"])
        for command in commands[2:]:
            self.assertEqual(results[command]["status"], "ERROR")
            self.assertIn("Not attempted", results[command]["output"])
            self.assertIn("maximum reconnects per switch", results[command]["output"])
        session.disconnect.assert_called_once()

    @patch("aci_checks.capture_leaf_commands")
    @patch("aci_checks.ApicClient")
    def test_new_pre_restores_show_defaults_but_post_keeps_query_baselines(self, client, capture):
        client.return_value.get_class.side_effect = [
            [{"id": "101", "name": "leaf101", "role": "leaf"}],
            [{"id": "101", "inbMgmtAddr": "192.0.2.101"}],
        ]
        capture.return_value = {"show module": {"status": "OK", "output": "stable"}}
        profile = {"id": "fabric", "address": "192.0.2.1", "verify_tls": True}
        pre = capture_snapshot(profile, "user", "synthetic")
        self.assertIn(common.LEGACY_MAC_COMMAND, capture.call_args.kwargs["commands"])
        self.assertIn(common.LEGACY_ISIS_COMMAND, capture.call_args.kwargs["commands"])
        self.assertNotIn(common.MAC_QUERY, capture.call_args.kwargs["commands"])
        pre["role_commands"] = {"leaf": [common.MAC_QUERY, common.ISIS_QUERY], "spine": [common.ISIS_QUERY]}
        capture_snapshot(profile, "user", "synthetic", baseline=pre)
        self.assertEqual(capture.call_args.kwargs["commands"], (common.MAC_QUERY, common.ISIS_QUERY))

    @patch.object(common, "ConnectHandler")
    def test_capture_no_mos_found_mac_table_is_successful_and_keeps_raw_output(self, connect):
        output = "\nNo Mos found\n"
        connect.return_value.send_command.return_value = output
        results = common.capture_leaf_commands("switch", "user", "synthetic", commands=(common.MAC_QUERY,))
        self.assertEqual(results[common.MAC_QUERY], {"status": "OK", "output": output})
        connect.return_value.disconnect.assert_called_once()

    def test_exact_moqueries_are_allowed_but_other_shell_commands_are_rejected(self):
        for command in (common.MAC_QUERY, common.ISIS_QUERY):
            common.assert_read_only(command)
            for suffix in ("\n", "; reload", " | bash", " > output", " && reboot"):
                with self.subTest(command=command, suffix=suffix), self.assertRaises(RuntimeError):
                    common.assert_read_only(command + suffix)
        for command in ("moquery -c other -o json", "moquery -c isisAdjEp -o xml",
                        common.MAC_QUERY.replace("local", "remote")):
            with self.assertRaises(RuntimeError):
                common.assert_read_only(command)
        with self.assertRaises(ValueError):
            common.validate_role_commands({"leaf": [common.ISIS_QUERY], "spine": [common.MAC_QUERY]})

    @patch.object(common, "ConnectHandler")
    def test_json_capture_retains_raw_errors_and_successful_empty_output(self, connect):
        invalid = '{"totalCount":"128","imdata":[]}'
        empty = '{"totalCount":"0","imdata":[]}'
        connect.return_value.send_command.side_effect = [invalid, empty]
        results = common.capture_leaf_commands("switch", "user", "synthetic",
                                               commands=(common.MAC_QUERY, common.ISIS_QUERY))
        self.assertEqual(results[common.MAC_QUERY]["status"], "ERROR")
        self.assertEqual(results[common.MAC_QUERY]["output"], invalid)
        self.assertIn("Incomplete", results[common.MAC_QUERY]["error"])
        self.assertEqual(results[common.ISIS_QUERY]["status"], "OK")
        connect.return_value.disconnect.assert_called_once()

    @patch.object(common, "ConnectHandler")
    def test_cancel_during_command_disconnects_and_stops_remaining_commands(self, connect):
        event = threading.Event()
        def output(*args, **kwargs):
            event.set()
            return "output"
        connect.return_value.send_command.side_effect = output
        with self.assertRaises(common.CaptureCancelled):
            common.capture_leaf_commands("switch", "user", "synthetic",
                                        commands=("show version", "show module"), cancel_event=event)
        self.assertEqual(connect.return_value.send_command.call_count, 1)
        connect.return_value.disconnect.assert_called_once()
        connect.reset_mock()
        with self.assertRaises(common.CaptureCancelled):
            common.capture_leaf_commands("switch", "user", "synthetic", cancel_event=event)
        connect.assert_not_called()

    @patch("aci_checks.capture_leaf_commands")
    @patch("aci_checks.ApicClient")
    def test_cancel_stops_queued_switches_and_returns_no_snapshot(self, client, capture):
        event = threading.Event()
        baseline = {"id": "pre", "apic_id": "fabric", "apic": "192.0.2.1",
                    "role_commands": {"leaf": ["show module"], "spine": ["show module"]},
                    "nodes": [{"leaf": {"node_id": str(node), "name": f"leaf{node}", "oob_ip": "192.0.2.2"},
                               "commands": {}} for node in range(101, 110)]}
        def output(*args, **kwargs):
            self.assertIs(kwargs["cancel_event"], event)
            event.set()
            return {"show module": {"status": "OK", "output": "output"}}
        capture.side_effect = output
        with self.assertRaises(common.CaptureCancelled):
            capture_snapshot({"id": "fabric", "address": "192.0.2.1"}, "user", "synthetic",
                             baseline=baseline, workers=1, cancel_event=event)
        capture.assert_called_once()
        client.assert_not_called()
        capture.reset_mock()
        with self.assertRaises(common.CaptureCancelled):
            capture_snapshot({"id": "fabric", "address": "192.0.2.1"}, "user", "synthetic", cancel_event=event)
        capture.assert_not_called()
        client.assert_not_called()

    @patch("aci_checks.capture_leaf_commands")
    def test_legacy_baseline_commands_remain_unchanged_for_post(self, capture):
        baseline = {"id": "pre", "apic_id": "fabric", "apic": "192.0.2.1",
                    "nodes": [{"leaf": {"node_id": "101", "name": "leaf101", "oob_ip": "192.0.2.2"},
                               "error": "", "commands": {
                                   command: {"status": "OK", "output": "stable"}
                                   for command in (common.LEGACY_MAC_COMMAND, common.LEGACY_ISIS_COMMAND)}}]}
        capture.return_value = baseline["nodes"][0]["commands"]
        post = capture_snapshot({"id": "fabric", "address": "192.0.2.1"}, "user", "synthetic", baseline=baseline)
        self.assertEqual(capture.call_args.kwargs["commands"],
                         (common.LEGACY_MAC_COMMAND, common.LEGACY_ISIS_COMMAND))
        self.assertTrue(all(row["state"] == "MATCH" for row in compare_snapshots(baseline, post)))


class ACISSHDiagnosticsTests(unittest.TestCase):
    @patch.object(common, "ConnectHandler")
    def test_timeout_retains_partial_output_actual_pattern_and_redacts_split_secrets(self, connect):
        from netmiko.exceptions import ReadTimeout
        diagnostics = {}
        secret = "synthetic-password-123"
        raw = "partial output\r\n\x1b[0mother-prompt#"

        def connection(**kwargs):
            log = kwargs["session_log"]
            log.write("login " + secret[:10])
            log.write(secret[10:] + "\n")
            session = MagicMock(base_prompt="expected-switch")
            def command(*args, **options):
                log.write(raw)
                raise ReadTimeout("Pattern not detected: 'expected-switch\\\\#' in output.")
            session.send_command.side_effect = command
            return session

        connect.side_effect = connection
        result = common.capture_leaf_commands("192.0.2.1", "apic:AAA\\user", secret,
                                              commands=("show vpc",), diagnostics=diagnostics)
        self.assertEqual(result["show vpc"]["status"], "ERROR")
        text = diagnostics["session_log"]
        self.assertIn(raw, text)
        self.assertIn("expected-switch", text)
        self.assertIn("Pattern not detected", text)
        self.assertIn("SSH username: apic:AAA\\user", text)
        self.assertIn("SSH target: 192.0.2.1:22", text)
        self.assertIn("\\r\\n\\x1b", text)
        self.assertNotIn(secret, text)
        self.assertFalse(connect.call_args.kwargs["session_log"].record_writes)

    @patch.object(common, "ConnectHandler")
    def test_connection_failure_still_produces_diagnostics_without_password(self, connect):
        diagnostics = {}
        secret = "synthetic-password"
        def rejected(**kwargs):
            kwargs["session_log"].write("login banner\n")
            raise common.NetmikoAuthenticationException(f"Authentication failed: {secret}")
        connect.side_effect = rejected
        with self.assertRaises(common.NetmikoAuthenticationException):
            common.capture_leaf_commands("192.0.2.1", "user", secret, diagnostics=diagnostics)
        self.assertIn("login banner", diagnostics["session_log"])
        self.assertIn("Authentication failed", diagnostics["session_log"])
        self.assertNotIn(secret, diagnostics["session_log"])

    @patch.object(common, "ConnectHandler")
    def test_session_logging_is_disabled_by_default(self, connect):
        connect.return_value.send_command.return_value = "output"
        common.capture_leaf_commands("switch", "user", "synthetic", commands=("show vpc",))
        self.assertIsNone(connect.call_args.kwargs["session_log"])

    @patch("aci_jump.NexusDashboardSSH")
    def test_jump_logs_received_output_and_redacts_switch_and_rescue_passwords(self, connection):
        diagnostics = {}
        def jump(*args, **kwargs):
            kwargs["diagnostic_log"].write("switch-secret rescue-secret\r\npartial output\x1b[0m")
            session = MagicMock()
            session.session.sw_prompt_re = r"switch\#\s*$"
            session.send_command.side_effect = TimeoutError("Switch prompt not detected")
            return session
        connection.side_effect = jump
        result = common.capture_leaf_commands("switch", "user", "switch-secret",
                                              commands=("show vpc",),
                                              jump={"host": "nd", "password": "rescue-secret"},
                                              diagnostics=diagnostics)
        self.assertEqual(result["show vpc"]["status"], "ERROR")
        text = diagnostics["session_log"]
        self.assertIn("Nexus Dashboard jump", text)
        self.assertIn("partial output", text)
        self.assertIn("Switch prompt not detected", text)
        self.assertNotIn("switch-secret", text)
        self.assertNotIn("rescue-secret", text)

    @patch("aci_checks.capture_leaf_commands")
    def test_snapshots_persist_per_switch_diagnostics_and_pre_post_report(self, capture):
        from aci_checks import ssh_diagnostic_report
        baseline = {"id": "pre", "apic_id": "fabric", "apic": "192.0.2.1", "phase": "pre",
                    "role_commands": {"leaf": ["show vpc"], "spine": ["show module"]},
                    "nodes": [{"leaf": {"node_id": str(node), "name": f"leaf{node}", "oob_ip": f"192.0.2.{node}"},
                               "error": "", "commands": {"show vpc": {"status": "OK", "output": "stable"}},
                               "ssh_diagnostics": {"session_log": f"PRE transcript {node}"}}
                              for node in (101, 102)]}
        def capture_commands(target, *args, **kwargs):
            kwargs["diagnostics"]["session_log"] = f"POST transcript {target}"
            return {"show vpc": {"status": "OK", "output": "stable"}}
        capture.side_effect = capture_commands
        snapshot = capture_snapshot({"id": "fabric", "address": "192.0.2.1"}, "user", "synthetic",
                                    baseline=baseline, ssh_diagnostics=True)
        with tempfile.TemporaryDirectory() as directory:
            saved = save_snapshot(Path(directory), snapshot)
            restored = json.loads(saved.read_text())
        text = ssh_diagnostic_report(restored, baseline, "101")
        self.assertIn("PRE transcript 101", text)
        self.assertIn("POST transcript 192.0.2.101", text)
        self.assertNotIn("102", text)
        for node in baseline["nodes"]:
            node.pop("ssh_diagnostics")
        self.assertEqual(ssh_diagnostic_report(baseline, None, "101"), "")
        capture.side_effect = None
        capture.return_value = {"show vpc": {"status": "OK", "output": "stable"}}
        no_diagnostics = capture_snapshot({"id": "fabric", "address": "192.0.2.1"}, "user", "synthetic",
                                         baseline=baseline)
        self.assertTrue(all("ssh_diagnostics" not in entry for entry in no_diagnostics["nodes"]))


class ProfileTests(unittest.TestCase):
    def test_saved_query_command_lists_restore_show_commands_without_changing_custom_commands(self):
        apic = self.store.save_apic("Migration", "192.0.2.1")
        legacy = {"leaf": [common.MAC_QUERY, common.ISIS_QUERY, "show version"],
                  "spine": [common.ISIS_QUERY]}
        self.store.save_aci_commands(apic, legacy)
        commands = self.store.aci_commands(apic)
        self.assertEqual(commands["leaf"], (common.LEGACY_MAC_COMMAND, common.LEGACY_ISIS_COMMAND, "show version"))
        self.assertEqual(commands["spine"], (common.LEGACY_ISIS_COMMAND,))
        self.store.save_aci_commands(apic, commands)
        reopened = ProfileStore(self.root / "data", self.root / "keys" / "vault.key")
        self.assertEqual(reopened.aci_commands(apic), commands)

    def test_login_domain_is_inherited_and_can_be_overridden_per_server(self):
        first = self.store.save_apic("First", "192.0.2.1")
        second = self.store.save_apic("Second", "192.0.2.2")
        shared = profile_credential_values({}, "netops", "synthetic", domain="SharedAAA")
        self.store.save_credentials("operator", "aci-default", shared)
        self.assertEqual(self.store.effective_credentials("operator", "apic", first)["domain"], "SharedAAA")
        special = profile_credential_values(shared, "netops", "", domain="ServerAAA")
        self.store.save_credentials("operator", "aci:" + first, special)
        self.assertEqual(self.store.effective_credentials("operator", "apic", first)["domain"], "ServerAAA")
        self.assertEqual(self.store.effective_credentials("operator", "apic", second)["domain"], "SharedAAA")
        self.store.save_credentials("operator", "nd-default", {**shared, "domain": "ND-LDAP", "rescue_password": "synthetic-rescue"})
        dashboard = self.store.save_dashboard("ND", "nd.example.test")
        self.assertEqual(self.store.effective_credentials("operator", "dashboard", dashboard)["domain"], "ND-LDAP")
        with self.assertRaises(ValueError):
            profile_credential_values(shared, "netops", "", domain="bad\ndomain")

    def test_existing_server_accounts_keep_their_original_login_domain(self):
        profile = self.store.save_apic("Legacy", "192.0.2.1", domain="OriginalAAA")
        self.store.save_credentials("operator", "aci:" + profile, {"username": "legacy", "password": "synthetic"})
        self.store.save_credentials("operator", "aci-default", {"username": "shared", "password": "synthetic", "domain": "SharedAAA"})
        self.assertEqual(self.store.effective_credentials("operator", "apic", profile)["domain"], "OriginalAAA")
        self.store.forget_credentials("operator", "aci:" + profile)
        self.assertEqual(self.store.effective_credentials("operator", "apic", profile)["domain"], "SharedAAA")

    def test_shared_accounts_and_server_overrides_are_scoped_per_user(self):
        first = self.store.save_apic("First", "192.0.2.1")
        second = self.store.save_apic("Second", "192.0.2.2")
        self.store.save_credentials("operator", "aci-default", {"username": "shared", "password": "shared-secret"})
        for profile_id in (first, second):
            self.assertEqual(self.store.effective_credentials("operator", "apic", profile_id)["username"], "shared")
        self.store.save_credentials("operator", "aci:" + first, {"username": "special", "password": "special-secret"})
        self.assertEqual(self.store.effective_credentials("operator", "apic", first)["username"], "special")
        self.assertEqual(self.store.effective_credentials("operator", "apic", second)["username"], "shared")
        self.assertEqual(self.store.effective_credentials("other-user", "apic", second), {})
        self.store.forget_credentials("operator", "aci:" + first)
        self.assertEqual(self.store.effective_credentials("operator", "apic", first)["password"], "shared-secret")
        self.store.save_credentials("operator", "nd-default", {"username": "nd-user", "password": "nd-secret", "rescue_password": "rescue-secret"})
        self.store.save_credentials("operator", "nd-profile:nd-one", {"rescue_password": "special-rescue"})
        resolved = self.store.effective_credentials("operator", "dashboard", "nd-one")
        self.assertEqual(resolved["username"], "nd-user")
        self.assertEqual(resolved["rescue_password"], "special-rescue")
        self.assertNotIn(b"shared-secret", self.store.path.read_bytes())

    def test_apic_login_domain_persists_and_invalidates_old_credentials(self):
        profile = self.store.save_apic("ACI", "192.0.2.1", domain="TACACS")
        self.store.save_credentials("operator", "aci:" + profile, {"username": "netops", "password": "synthetic"})
        self.store.save_apic("Renamed", "192.0.2.1", profile_id=profile)
        self.assertEqual(self.store.apics()[0]["domain"], "TACACS")
        self.assertTrue(self.store.credentials("operator", "aci:" + profile))
        self.store.save_apic("Renamed", "192.0.2.1", profile_id=profile, domain="local")
        self.assertEqual(self.store.credentials("operator", "aci:" + profile), {})
        self.assertEqual(common.aci_login_username("netops", "TACACS"), "apic:TACACS\\netops")
        self.assertEqual(common.aci_login_username("netops", "local"), "netops")
        self.assertEqual(common.aci_ssh_username("netops", "TACACS"), "apic#TACACS\\netops")
        for domain in ("local", "", None):
            self.assertEqual(common.aci_ssh_username("netops", domain), "netops")
        for prefixed in ("apic#TACACS\\netops", "apic:TACACS\\netops"):
            self.assertEqual(common.aci_ssh_username(prefixed, "Other"), prefixed)

    def test_dashboard_inventory_and_credentials_are_independent_of_apics(self):
        profile = self.store.save_dashboard("ND Production", "https://ND.example.com/", domain="local")
        self.store.save_credentials("operator", "nd-profile:" + profile, {"username": "netops", "password": "nd-secret"})
        reopened = ProfileStore(self.root / "data", self.root / "keys" / "vault.key")
        self.assertEqual(reopened.dashboards(), [{"id": profile, "name": "ND Production", "address": "nd.example.com",
                                                 "domain": "local", "verify_tls": 1}])
        self.assertEqual(reopened.apics(), [])
        self.assertNotIn(b"nd-secret", self.store.path.read_bytes())
        self.store.save_dashboard("Renamed", "nd.example.com", profile_id=profile)
        self.assertTrue(self.store.credentials("operator", "nd-profile:" + profile))
        self.store.save_dashboard("Renamed", "nd.example.com", domain="external", profile_id=profile)
        self.assertEqual(self.store.credentials("operator", "nd-profile:" + profile), {})
        self.store.delete_dashboard(profile)
        self.assertEqual(self.store.dashboards(), [])

    def test_per_apic_command_lists_persist_and_validate(self):
        first = self.store.save_apic("First", "192.0.2.1")
        second = self.store.save_apic("Second", "192.0.2.2")
        self.store.save_aci_commands(first, {"leaf": ["show version"], "spine": ["show module"]})
        reopened = ProfileStore(self.root / "data", self.root / "keys" / "vault.key")
        self.assertEqual(reopened.aci_commands(first)["leaf"], ("show version",))
        self.assertIn("show vpc", reopened.aci_commands(second)["leaf"])
        with self.assertRaises(RuntimeError):
            self.store.save_aci_commands(first, {"leaf": ["reload"], "spine": ["show version"]})
        self.store.delete_apic(first)
        self.assertIn("show vpc", self.store.aci_commands(first)["leaf"])

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.environment = patch.dict(os.environ, {}, clear=False)
        self.environment.start()
        self.addCleanup(self.environment.stop)
        os.environ.pop("DC_AUTOMATION_KEY", None)
        self.store = ProfileStore(self.root / "data", self.root / "keys" / "vault.key")
        self.store.add_user("operator", "test-web-password")

    def test_apic_list_survives_restart_without_secrets(self):
        profile = self.store.save_apic("Fabric A", "https://APIC.example.com/")
        reopened = ProfileStore(self.root / "data", self.root / "keys" / "vault.key")
        self.assertEqual(reopened.apics(), [{"id": profile, "name": "Fabric A",
                                            "address": "apic.example.com", "verify_tls": 1, "domain": "local"}])

    def test_shared_dns_domain_persists_independently_of_apic_profiles(self):
        first = self.store.save_apic("First", "192.0.2.1")
        second = self.store.save_apic("Second", "192.0.2.2")
        self.assertEqual(self.store.dns_domain(), "")
        self.store.set_dns_domain(".Corp.Example.NET.")
        self.store.save_apic("Renamed", "192.0.2.1", profile_id=first)
        reopened = ProfileStore(self.root / "data", self.root / "keys" / "vault.key")
        profiles = {profile["id"]: profile for profile in reopened.apics()}
        self.assertEqual(reopened.dns_domain(), "corp.example.net")
        self.assertNotIn("dns_suffix", profiles[first])
        self.assertNotIn("dns_suffix", profiles[second])
        self.assertEqual(common.fqdn("leaf101"), "leaf101")
        self.assertEqual(common.fqdn("leaf101", reopened.dns_domain()), "leaf101.corp.example.net")
        self.assertEqual(common.fqdn("leaf101.other.net", "corp.example.net"), "leaf101.other.net")
        self.assertEqual(common.fqdn("192.0.2.1", "corp.example.net"), "192.0.2.1")
        self.assertEqual(common.fqdn("2001:db8::1", "corp.example.net"), "2001:db8::1")
        with self.assertRaises(ValueError):
            self.store.set_dns_domain("https://domain.example")
        self.store.delete_apic(first)
        self.assertEqual(self.store.dns_domain(), "corp.example.net")
        self.store.set_dns_domain("")
        self.assertEqual(ProfileStore(self.root / "data", self.root / "keys" / "vault.key").dns_domain(), "")

    def test_legacy_domains_migrate_only_when_unambiguous(self):
        first = self.store.save_apic("First", "192.0.2.1")
        second = self.store.save_apic("Second", "192.0.2.2")
        with self.store.connection() as database:
            database.execute("ALTER TABLE apics ADD COLUMN dns_suffix TEXT NOT NULL DEFAULT ''")
            database.execute("UPDATE apics SET dns_suffix = 'corp.test'")
            database.execute("DELETE FROM settings WHERE key = 'dns_domain'")
        migrated = ProfileStore(self.root / "data", self.root / "keys" / "vault.key")
        self.assertEqual(migrated.dns_domain(), "corp.test")
        with migrated.connection() as database:
            database.execute("UPDATE apics SET dns_suffix = 'other.test' WHERE id = ?", (second,))
            database.execute("DELETE FROM settings WHERE key = 'dns_domain'")
        conflicted = ProfileStore(self.root / "data", self.root / "keys" / "vault.key")
        self.assertEqual(conflicted.dns_domain(), "")
        self.assertEqual(conflicted.dns_domain_conflicts(), ["corp.test", "other.test"])
        conflicted.set_dns_domain("shared.test")
        self.assertEqual(conflicted.dns_domain_conflicts(), [])
        self.assertEqual(ProfileStore(self.root / "data", self.root / "keys" / "vault.key").dns_domain(), "shared.test")

    def test_encrypted_credentials_are_scoped_to_user_and_apic(self):
        self.store.save_credentials("operator", "aci:one", {"username": "netops", "password": "device-secret"})
        self.assertEqual(self.store.credentials("operator", "aci:one")["password"], "device-secret")
        self.assertEqual(self.store.credentials("other", "aci:one"), {})
        self.assertEqual(self.store.credentials("operator", "aci:two"), {})
        self.assertNotIn(b"device-secret", self.store.path.read_bytes())
        self.assertEqual(self.store.path.stat().st_mode & 0o777, 0o600)
        self.store.forget_credentials("operator", "aci:one")
        self.assertEqual(self.store.credentials("operator", "aci:one"), {})

    def test_authentication(self):
        self.assertTrue(self.store.authenticate("operator", "test-web-password"))
        self.assertFalse(self.store.authenticate("operator", "wrong"))
        self.assertFalse(self.store.authenticate("missing", "wrong"))
        account = self.store.login_account("operator", "test-web-password")
        self.assertEqual(set(account), {"username", "role", "auth_version", "theme"})
        self.assertEqual(self.store.login_account("operator", "wrong"), {})
        self.assertNotIn(b"test-web-password", self.store.path.read_bytes())

    def test_oidc_config_is_admin_only_group_mapped_and_secret_is_encrypted(self):
        self.store.add_user("administrator", "test-admin-password")
        self.store.create_user("operator", "regular", "test-regular-password", "operator")
        with self.assertRaises(ValueError):
            self.store.save_oidc_settings("regular", "https://issuer.example/tenant", "client", "secret",
                                          "admins", "operators", True)
        with self.assertRaises(ValueError):
            self.store.save_oidc_settings("administrator", "http://issuer.example/tenant", "client", "secret",
                                          "admins", "operators", True)
        with self.assertRaises(ValueError):
            self.store.save_oidc_settings("administrator", "https://issuer.example/tenant", "client", "secret",
                                          "same-group", "same-group", True)
        with self.assertRaises(ValueError):
            self.store.save_oidc_settings("administrator", "https://issuer.example/tenant", "client", "secret",
                                          "", "operators", True)
        config = self.store.save_oidc_settings("administrator", "https://issuer.example/tenant/", "client",
                                               "client-secret", "admins\nadmins", "operators", True)
        self.assertEqual(config["issuer"], "https://issuer.example/tenant")
        self.assertEqual(config["admin_groups"], ["admins"])
        self.assertEqual(self.store.oidc_client_secret(), "client-secret")
        self.assertNotIn(b"client-secret", self.store.path.read_bytes())
        self.assertEqual(self.store.save_oidc_settings("administrator", "https://issuer.example/tenant", "client",
                                                        "", "admins", "operators", True)["client_secret_saved"], True)

    def test_oidc_identity_uses_stable_subject_and_refreshes_role(self):
        first = self.store.login_oidc("https://issuer.example/tenant", "subject-1", "person@example.com",
                                      "Person Example", "admin")
        old_version = first["auth_version"]
        second = self.store.login_oidc("https://issuer.example/tenant", "subject-1", "new-name@example.com",
                                       "Person New", "operator")
        self.assertEqual(second["username"], first["username"])
        self.assertEqual(second["role"], "operator")
        self.assertEqual(second["auth_version"], old_version + 1)
        self.assertEqual(second["display_name"], "Person New")
        self.store.add_user("admin", "admin-web-password")
        collision = self.store.login_oidc("https://issuer.example/tenant", "subject-2", "admin",
                                          "Admin Imitator", "operator")
        self.assertNotEqual(collision["username"], "admin")
        self.assertEqual(self.store.user("admin")["role"], "admin")


    def test_group_mapping_requires_authorized_group_and_rejects_overage(self):
        config = validate_oidc_config("https://login.microsoftonline.com/tenant/v2.0", "client-id",
                                      "admin-group\nshared", "operator-group")
        self.assertEqual(role_from_claims({"groups": ["operator-group"]}, config), "operator")
        self.assertEqual(role_from_claims({"groups": ["shared"]}, config), "admin")
        for claims in ({"groups": ["unmapped"]}, {"_claim_names": {"groups": "src"}}, {"hasgroups": True}, {}):
            with self.subTest(claims=claims), self.assertRaises(OIDCLoginError):
                role_from_claims(claims, config)

    def test_oidc_client_uses_tenant_discovery_and_pkce(self):
        config = validate_oidc_config("https://login.microsoftonline.com/tenant/v2.0", "client-id",
                                      "admin-group", "operator-group")
        client = create_oidc_client(config, "client-secret")
        self.assertEqual(client.client_kwargs["code_challenge_method"], "S256")
        self.assertEqual(client._server_metadata_url,
                         "https://login.microsoftonline.com/tenant/v2.0/.well-known/openid-configuration")

    def test_release_asset_names_and_cli_instructions_are_versioned_and_verified(self):
        tag = "v1.2.3"
        archive = f"cisco-dc-operations-{tag}.tar.gz"
        release = release_details({"tag_name": tag, "name": "Stable release", "html_url": "https://github.com/example/release",
                                   "assets": [{"name": archive}, {"name": archive + ".sha256"}]})
        commands = install_instructions(release["tag"])
        self.assertEqual(release["archive_name"], archive)
        self.assertIn("sudo /usr/local/sbin/cisco-dc-update --version v1.2.3", commands)
        self.assertNotIn("curl", commands)
        self.assertNotIn("--yes", commands)
        with self.assertRaises(ValueError):
            release_details({"tag_name": "latest", "assets": []})
        with self.assertRaises(ValueError):
            release_details({"tag_name": tag, "assets": [{"name": archive}]})
        with self.assertRaises(ValueError):
            install_instructions("main")

    def test_update_checker_handles_no_releases_without_auth_or_secrets(self):
        response = type("Response", (), {"status_code": 404})()
        with patch("release_updates.requests.get", return_value=response) as get:
            with self.assertRaisesRegex(ValueError, "No published releases"):
                latest_release()
        get.assert_called_once_with(RELEASES_API, headers={"Accept": "application/vnd.github+json"}, timeout=10.0)

    def test_switch_platform_table_defaults_to_cloud_scale_and_keeps_edits(self):
        self.assertEqual(self.store.switch_platforms(), {})
        self.assertEqual(self.store.add_switch_platforms(["n9k-c9336c-fx2", "N9364E-SG2-O", "N9K-C9336C-FX2"]),
                         ["N9K-C9336C-FX2", "N9364E-SG2-O"])
        self.store.set_switch_platform("n9364e-sg2-o", "silicon-one")
        self.assertEqual(self.store.add_switch_platforms(["N9364E-SG2-O", "N9K-NEW"]), ["N9K-NEW"])
        self.assertEqual(self.store.switch_platforms(), {
            "N9364E-SG2-O": "silicon-one", "N9K-C9336C-FX2": "cloud-scale", "N9K-NEW": "cloud-scale"})
        self.store.delete_switch_platform("N9K-NEW")
        self.assertNotIn("N9K-NEW", self.store.switch_platforms())
        for model, family in (("bad model", "cloud-scale"), ("", "cloud-scale"), ("N9K-X", "other")):
            with self.subTest(model=model, family=family), self.assertRaises(ValueError):
                self.store.set_switch_platform(model, family)

    def test_only_admin_can_create_users_and_duplicates_do_not_reset_passwords(self):
        self.store.create_user("operator", "engineer", "engineer-password")
        self.assertEqual(self.store.user("engineer")["role"], "operator")
        with self.assertRaises(ValueError):
            self.store.create_user("engineer", "intruder", "intruder-password", "admin")
        with self.assertRaises(ValueError):
            self.store.users("engineer")
        with self.assertRaises(ValueError):
            self.store.create_user("operator", "engineer", "replacement-password")
        self.assertTrue(self.store.authenticate("engineer", "engineer-password"))
        self.assertEqual(len(self.store.users("operator")), 2)

    def test_password_change_preserves_credentials_and_revokes_other_sessions(self):
        self.store.save_credentials("operator", "aci:test", {"password": "device-secret"})
        previous = self.store.user("operator")["auth_version"]
        for current, new, confirmation in (("wrong", "new-password-123", "new-password-123"),
                                            ("test-web-password", "short", "short"),
                                            ("test-web-password", "new-password-123", "mismatch"),
                                            ("test-web-password", "test-web-password", "test-web-password")):
            with self.subTest(current=current, new=new), self.assertRaises(ValueError):
                self.store.change_password("operator", current, new, confirmation)
        self.store.change_password("operator", "test-web-password", "new-password-123", "new-password-123")
        self.assertFalse(self.store.authenticate("operator", "test-web-password"))
        self.assertTrue(self.store.authenticate("operator", "new-password-123"))
        self.assertEqual(self.store.user("operator")["auth_version"], previous + 1)
        self.assertEqual(self.store.credentials("operator", "aci:test")["password"], "device-secret")

    def test_admin_password_reset_preserves_account_and_credentials_and_revokes_sessions(self):
        self.store.create_user("operator", "engineer", "engineer-password")
        self.store.save_credentials("engineer", "aci:test", {"password": "device-secret"})
        self.store.set_theme("engineer", "dark")
        account = self.store.user("engineer")
        for actor, target, new, confirmation, message in (
                ("engineer", "operator", "replacement-password", "replacement-password", "Administrator"),
                ("missing", "engineer", "replacement-password", "replacement-password", "Administrator"),
                ("operator", "missing", "replacement-password", "replacement-password", "does not exist"),
                ("operator", "operator", "replacement-password", "replacement-password", "Change password"),
                ("operator", "engineer", "short", "short", "at least 12"),
                ("operator", "engineer", "replacement-password", "mismatch", "do not match"),
                ("operator", "engineer", "engineer-password", "engineer-password", "different password")):
            with self.subTest(actor=actor, target=target, new=new), self.assertRaisesRegex(ValueError, message):
                self.store.reset_password(actor, target, new, confirmation)
        self.assertEqual(self.store.user("engineer"), account)
        version = self.store.reset_password("operator", "engineer", "replacement-password", "replacement-password")
        self.assertEqual(version, account["auth_version"] + 1)
        self.assertFalse(self.store.authenticate("engineer", "engineer-password"))
        self.assertTrue(self.store.authenticate("engineer", "replacement-password"))
        self.assertEqual(self.store.user("engineer"), {**account, "auth_version": version})
        self.assertEqual(self.store.credentials("engineer", "aci:test")["password"], "device-secret")
        reopened = ProfileStore(self.root / "data", self.root / "keys" / "vault.key")
        self.assertTrue(reopened.authenticate("engineer", "replacement-password"))
        self.assertEqual(reopened.user("engineer")["auth_version"], version)
        self.store.create_user("operator", "other-admin", "admin-web-password", "admin")
        self.store.reset_password("operator", "other-admin", "replacement-password", "replacement-password")
        self.assertEqual(self.store.user("other-admin")["role"], "admin")

    def test_admin_password_reset_rejects_corporate_oidc_accounts(self):
        account = self.store.login_oidc("https://issuer.example/tenant", "subject-reset",
                                       "corporate", "Corporate User", "operator")
        with self.assertRaisesRegex(ValueError, "identity provider"):
            self.store.reset_password("operator", account["username"], "replacement-password", "replacement-password")
        self.assertEqual(self.store.user(account["username"])["auth_version"], account["auth_version"])
        self.assertFalse(self.store.authenticate(account["username"], "replacement-password"))

    def test_theme_persists_for_each_account(self):
        self.store.create_user("operator", "engineer", "engineer-password")
        self.store.set_theme("operator", "dark")
        reopened = ProfileStore(self.root / "data", self.root / "keys" / "vault.key")
        self.assertEqual(reopened.user("operator")["theme"], "dark")
        self.assertEqual(reopened.user("engineer")["theme"], "light")

    def test_existing_database_migrates_without_losing_accounts(self):
        legacy_dir = self.root / "legacy"
        legacy_dir.mkdir()
        with sqlite3.connect(legacy_dir / "profiles.sqlite3") as database:
            database.execute("CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT NOT NULL)")
            database.execute("INSERT INTO users VALUES ('first', 'existing-hash')")
            database.execute("INSERT INTO users VALUES ('second', 'existing-hash')")
        migrated = ProfileStore(legacy_dir, self.root / "keys" / "vault.key")
        self.assertEqual(migrated.user("first")["role"], "admin")
        self.assertEqual(migrated.user("second")["role"], "operator")

    def test_changing_apic_address_invalidates_credentials(self):
        profile = self.store.save_apic("Fabric", "192.0.2.1")
        self.store.save_credentials("operator", "aci:" + profile, {"password": "secret"})
        self.store.save_apic("Fabric", "192.0.2.2", profile_id=profile)
        self.assertEqual(self.store.credentials("operator", "aci:" + profile), {})
        self.store.delete_apic(profile)
        self.assertEqual(self.store.apics(), [])

    def test_reject_credentials_and_paths_in_apic_addresses(self):
        for address in ("http://apic", "https://user:password@apic", "apic/api", "apic?x=1", ""):
            with self.subTest(address=address), self.assertRaises(ValueError):
                normalize_apic(address)


if __name__ == "__main__":
    unittest.main()