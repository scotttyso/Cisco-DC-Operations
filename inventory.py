"""Device inventory rules: validation, spreadsheet import, controller imports, and credential resolution."""

from __future__ import annotations

import csv
import io
import re

KINDS = ("switch", "firewall", "console_server")
KIND_LABELS = {"switch": "Switches", "firewall": "Firewalls", "console_server": "Console servers"}
KIND_SINGULAR = {"switch": "switch", "firewall": "firewall", "console_server": "console server"}
SWITCH_OS = ("ACI", "NX-OS", "IOS-XE", "IOS", "Other")
CONSOLE_TYPES = ("OpenGear", "Cisco terminal server")
CONNECTION_ITEMS = ("switch", "firewall", "other")
CREDENTIAL_CATEGORIES = ("console_server", "firewall", "switch")
CATEGORY_LABELS = {"console_server": "Console servers", "firewall": "Firewalls", "switch": "Switches (NX-OS and other)"}
DEFAULT_CLEAR_COMMAND = {"OpenGear": "", "Cisco terminal server": "clear line {line}"}
MAX_UPLOAD_BYTES = 2 * 1024 * 1024
MAX_ROWS = 5000

NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,63}")
ADDRESS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,254}")
PORT_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,31}")
SET_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._ -]{0,47}")

# Column headers (and accepted spellings) for every spreadsheet upload.
COLUMNS = {
    "name": ("name", "hostname", "device", "device name", "switch name"),
    "address": ("ip address", "address", "ip", "hostname/ip", "management ip", "mgmt ip"),
    "vendor": ("vendor", "manufacturer"),
    "model": ("model", "platform"),
    "serial": ("serial number", "serial", "serial no", "sn"),
    "os": ("os", "operating system", "software"),
    "fabric": ("fabric", "site"),
    "credential": ("credentials", "credential", "credential set"),
    "fallback": ("fallback credentials", "fallback", "fallback credential set"),
    "notes": ("notes", "description", "comments"),
    "type": ("type", "console server type"),
    "ssh_port": ("ssh port", "port number"),
    "protocol": ("protocol", "console protocol"),
    "telnet_port": ("telnet port",),
    "line_login": ("terminal server login", "line login"),
    "console_server": ("console server", "terminal server"),
    "port": ("port", "console port", "tcp port"),
    "line": ("line", "line number", "tty line"),
    "item_kind": ("item type", "device type", "kind"),
    "item": ("item", "device", "connected device", "connected item"),
}
FILE_FIELDS = {
    "switch": ("name", "address", "vendor", "model", "serial", "os", "fabric", "credential", "fallback", "notes"),
    "firewall": ("name", "address", "vendor", "model", "serial", "os", "credential", "fallback", "notes"),
    "console_server": ("name", "address", "type", "vendor", "model", "serial", "protocol", "ssh_port", "telnet_port",
                       "line_login", "credential", "fallback",
                       "notes"),
    "connection": ("console_server", "port", "line", "item_kind", "item", "notes"),
}
FIELD_LABELS = {
    "name": "Name", "address": "IP Address", "vendor": "Vendor", "model": "Model", "serial": "Serial Number",
    "os": "OS", "fabric": "Fabric", "credential": "Credentials", "fallback": "Fallback Credentials", "notes": "Notes", "type": "Type",
    "ssh_port": "SSH Port", "protocol": "Protocol", "telnet_port": "Telnet Port", "line_login": "Terminal Server Login", "console_server": "Console Server", "port": "Port", "line": "Line", "item_kind": "Item Type",
    "item": "Item",
}
EXAMPLES = {
    "switch": {"name": "leaf101", "address": "192.0.2.11", "vendor": "Cisco", "model": "N9K-C9336C-FX2",
               "serial": "FDO12345678", "os": "NX-OS", "fabric": "Core", "credential": "", "fallback": "", "notes": ""},
    "firewall": {"name": "fw-edge-1", "address": "192.0.2.21", "vendor": "Palo Alto", "model": "PA-3220",
                 "serial": "0123456789", "os": "PAN-OS", "credential": "", "fallback": "", "notes": ""},
    "console_server": {"name": "console-1", "address": "192.0.2.31", "type": "OpenGear", "vendor": "OpenGear",
                       "model": "CM8100", "serial": "", "protocol": "ssh", "ssh_port": "22",
                       "telnet_port": "23", "line_login": "no", "credential": "", "fallback": "", "notes": ""},
    "connection": {"console_server": "console-1", "port": "port01", "line": "", "item_kind": "switch", "item": "leaf101",
                   "notes": ""},
}


def _text(value, label: str, maximum: int = 64, required: bool = False) -> str:
    text = "" if value is None else str(value).strip()
    if required and not text:
        raise ValueError(f"{label} is required")
    if len(text) > maximum or any(ord(character) < 32 or ord(character) == 127 for character in text):
        raise ValueError(f"{label} must be at most {maximum} characters without control characters")
    return text


def clean_device(kind: str, values: dict) -> dict:
    """Validated device fields. Console-server specifics are returned under ``extra``."""
    if kind not in KINDS:
        raise ValueError("Unknown inventory type")
    name = _text(values.get("name"), "Name", required=True)
    if not NAME_RE.fullmatch(name):
        raise ValueError("Name must start with a letter or digit and use letters, digits, '.', '_', '-' or spaces")
    address = _text(values.get("address"), "IP Address", 255, required=True)
    if not ADDRESS_RE.fullmatch(address):
        raise ValueError("IP Address must be a hostname or IP address")
    result = {
        "name": name, "address": address,
        "vendor": _text(values.get("vendor"), "Vendor"), "model": _text(values.get("model"), "Model"),
        "serial": _text(values.get("serial"), "Serial Number"), "os": _text(values.get("os"), "OS"),
        "fabric": _text(values.get("fabric"), "Fabric") if kind == "switch" else "",
        "credential": _text(values.get("credential"), "Credentials", 48),
        "fallback": _text(values.get("fallback"), "Fallback Credentials", 48),
        "notes": _text(values.get("notes"), "Notes", 500), "extra": {},
    }
    for key in ("credential", "fallback"):
        if result[key] and not SET_NAME_RE.fullmatch(result[key]):
            raise ValueError("Credentials must name a credential set")
    if kind == "switch":
        match = next((item for item in SWITCH_OS if item.casefold() == result["os"].casefold()), None)
        if match is None:
            raise ValueError(f"OS must be one of: {', '.join(SWITCH_OS)}")
        result["os"] = match
    elif kind == "console_server":
        kind_name = _text(values.get("type"), "Type", required=True)
        match = next((item for item in CONSOLE_TYPES if item.casefold() == kind_name.casefold()), None)
        if match is None:
            raise ValueError(f"Type must be one of: {', '.join(CONSOLE_TYPES)}")
        ports = {}
        for key, label, default in (("ssh_port", "SSH Port", 22), ("telnet_port", "Telnet Port", 23)):
            port = values.get(key)
            port = default if port in (None, "") else port
            try:
                port = int(str(port).strip())
            except ValueError:
                raise ValueError(f"{label} must be a whole number") from None
            if not 1 <= port <= 65535:
                raise ValueError(f"{label} must be between 1 and 65535")
            ports[key] = port
        line_login = values.get("line_login")
        line_login = str(line_login).strip().casefold() in ("1", "true", "yes", "y", "on") if not isinstance(
            line_login, bool) else line_login
        protocol = _text(values.get("protocol"), "Protocol").casefold() or "ssh"
        if protocol not in ("ssh", "telnet"):
            raise ValueError("Protocol must be ssh or telnet")
        clear = values.get("clear_command")
        clear = DEFAULT_CLEAR_COMMAND[match] if clear is None else _text(clear, "Clear command", 128)
        if clear and re.search(r"[;&|`$<>]", clear):
            raise ValueError("The clear command may not contain shell control characters")
        result["extra"] = {"type": match, "protocol": protocol, **ports, "line_login": line_login,
                           "clear_command": clear}
        result["os"] = result["os"] or match
    return result


def clean_connection(values: dict) -> dict:
    port = _text(values.get("port"), "Port", 32, required=True)
    if not PORT_RE.fullmatch(port):
        raise ValueError("Port must be a port label such as port01, or the SSH port of a Cisco line such as 3003")
    line = _text(values.get("line"), "Line", 32)
    if line and not PORT_RE.fullmatch(line):
        raise ValueError("Line must be a line number such as 4 or 0/0/0")
    item_kind = _text(values.get("item_kind"), "Item Type", required=True).casefold()
    if item_kind not in CONNECTION_ITEMS:
        raise ValueError(f"Item Type must be one of: {', '.join(CONNECTION_ITEMS)}")
    item = _text(values.get("item"), "Item", 64, required=True)
    return {"port": port, "line": line, "item_kind": item_kind, "item": item,
            "notes": _text(values.get("notes"), "Notes", 500)}


def normalize_header(value) -> str | None:
    text = re.sub(r"\s+", " ", str(value or "").strip().casefold())
    return next((field for field, names in COLUMNS.items() if text in names), None)


def parse_table(filename: str, data: bytes) -> list[dict]:
    """Rows of a CSV or Excel upload keyed by field name; unknown columns are ignored."""
    if len(data) > MAX_UPLOAD_BYTES:
        raise ValueError("The file is larger than 2 MB")
    name = (filename or "").casefold()
    if name.endswith(".xlsx"):
        from openpyxl import load_workbook
        try:
            sheet = load_workbook(io.BytesIO(data), read_only=True, data_only=True).worksheets[0]
            matrix = [list(row) for row in sheet.iter_rows(values_only=True)]
        except Exception as error:
            raise ValueError(f"Cannot read the Excel file: {type(error).__name__}") from None
    elif name.endswith(".csv") or name.endswith(".txt"):
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise ValueError("The CSV file must be UTF-8 text") from None
        try:
            dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        matrix = list(csv.reader(io.StringIO(text), dialect))
    else:
        raise ValueError("Upload a .csv or .xlsx file")
    matrix = [row for row in matrix if any(str(cell or "").strip() for cell in row)]
    if len(matrix) < 2:
        raise ValueError("The file needs a header row and at least one device")
    if len(matrix) - 1 > MAX_ROWS:
        raise ValueError(f"The file has more than {MAX_ROWS} rows")
    columns = {index: normalize_header(header) for index, header in enumerate(matrix[0])}
    if not any(columns.values()):
        raise ValueError("No recognized column headers; download the template for the expected columns")
    rows = []
    for number, row in enumerate(matrix[1:], start=2):
        values = {field: ("" if cell is None else str(cell).strip()) for index, cell in enumerate(row)
                  if (field := columns.get(index))}
        values["_row"] = number
        rows.append(values)
    return rows


def template_csv(kind: str) -> str:
    fields = FILE_FIELDS[kind]
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow([FIELD_LABELS[field] for field in fields])
    writer.writerow([EXAMPLES[kind].get(field, "") for field in fields])
    return buffer.getvalue()


def template_xlsx(kind: str) -> bytes:
    from openpyxl import Workbook
    workbook = Workbook()
    sheet = workbook.active
    sheet.append([FIELD_LABELS[field] for field in FILE_FIELDS[kind]])
    sheet.append([EXAMPLES[kind].get(field, "") for field in FILE_FIELDS[kind]])
    buffer = io.BytesIO()
    workbook.save(buffer)
    return buffer.getvalue()


def validate_rows(kind: str, rows: list[dict]) -> tuple[list[dict], list[str]]:
    """Split upload rows into valid device dictionaries and per-row error messages."""
    valid, errors, seen = [], [], set()
    for row in rows:
        try:
            device = clean_device(kind, row)
            if device["name"].casefold() in seen:
                raise ValueError(f"{device['name']} appears more than once in the file")
            seen.add(device["name"].casefold())
            valid.append(device)
        except ValueError as error:
            errors.append(f"Row {row.get('_row', '?')}: {error}")
    return valid, errors


def apic_switch_rows(profile: dict, nodes: list[dict]) -> list[dict]:
    """Inventory rows for the active leaf and spine nodes an APIC reports (see discover_active_nodes)."""
    rows = []
    for node in nodes:
        address = node.get("oob_ip") or node.get("inb_ip")
        if not node.get("name") or not address:
            continue
        rows.append({"name": node["name"], "address": address, "vendor": "Cisco", "model": node.get("model", ""),
                     "serial": node.get("serial", ""), "os": "ACI", "fabric": profile["name"],
                     "source": f"APIC: {profile['name']}", "source_id": profile["id"]})
    return rows


def dashboard_switch_rows(profile: dict, payload) -> list[dict]:
    """Inventory rows for the switches in a Nexus Dashboard /manage/inventory/switches response."""
    items = payload.get("switches", []) if isinstance(payload, dict) else payload or []
    rows = []
    for item in items:
        if not isinstance(item, dict):
            continue
        extra = item.get("additionalData") if isinstance(item.get("additionalData"), dict) else {}
        aci = str(item.get("fabricType", "")).casefold() == "aci" or str(extra.get("usage", "")).casefold() == "aci"
        address = str(item.get("fabricManagementIp") or "").strip()
        if aci:
            address = address or str(((item.get("telemetryIpCollection") or {}).get("outOfBandIpV4Address")) or "")
        name = str(item.get("hostname") or "").strip()
        if not name or not address or address in ("0.0.0.0", "::"):
            continue
        rows.append({"name": name, "address": address, "vendor": str(extra.get("vendor") or "Cisco"),
                     "model": str(item.get("model") or ""), "serial": str(item.get("serialNumber") or ""),
                     "os": "ACI" if aci else "NX-OS", "fabric": str(item.get("fabricName") or ""),
                     "source": f"Nexus Dashboard: {profile['name']}", "source_id": profile["id"]})
    return rows


def resolve_credentials(store, owner: str, device: dict) -> dict:
    """The logins for a device, in the order to try them.

    The primary is the device's named credential set, else the default for its category. The fallback (for example a
    local account when TACACS is down) is the device's fallback set, else the category fallback. ACI switches default
    to the APIC account they were imported from (or the shared APIC default), with the username formatted for SSH.
    The first attempt is also available as ``username``/``password`` for single-login callers.
    """
    from aci_ifstatus_common import aci_ssh_username
    attempts = []
    name = device.get("credential") or ""
    kind = device.get("kind", "switch")
    category_values = store.category_credentials(owner, kind)
    enable = ""
    if name:
        values = store.credential_set_by_name(owner, name)
        if not values:
            raise ValueError(f"Credential set {name!r} is not defined for your account")
        attempts.append({"username": values["username"], "password": values["password"],
                         "source": f"credential set {name}"})
        enable = values.get("enable_password", "")
    elif kind == "switch" and device.get("os") == "ACI":
        values = (store.effective_credentials(owner, "apic", device["source_id"]) if device.get("source_id")
                  and device.get("source", "").startswith("APIC") else store.shared_credentials(owner, "apic"))
        if not values.get("username") or not values.get("password"):
            raise ValueError("Save APIC credentials under Inventory > Credentials first")
        attempts.append({"username": aci_ssh_username(values["username"], values.get("domain", "local")),
                         "password": values["password"], "source": "APIC credentials"})
    else:
        if not category_values.get("username") or not category_values.get("password"):
            raise ValueError(f"Save default {CATEGORY_LABELS[kind].lower()} credentials under Inventory > Credentials, "
                             "or choose a credential set for this device")
        attempts.append({"username": category_values["username"], "password": category_values["password"],
                         "source": f"default {kind} credentials"})
        enable = category_values.get("enable_password", "")
    fallback_name = device.get("fallback") or ""
    fallback = None
    if fallback_name:
        values = store.credential_set_by_name(owner, fallback_name)
        if not values:
            raise ValueError(f"Fallback credential set {fallback_name!r} is not defined for your account")
        fallback = {"username": values["username"], "password": values["password"],
                    "source": f"fallback credential set {fallback_name}"}
        enable = enable or values.get("enable_password", "")
    elif category_values.get("fallback_username") and category_values.get("fallback_password"):
        fallback = {"username": category_values["fallback_username"], "password": category_values["fallback_password"],
                    "source": f"default {kind} fallback credentials"}
    if fallback and (fallback["username"], fallback["password"]) != (attempts[0]["username"], attempts[0]["password"]):
        attempts.append(fallback)
    return {"username": attempts[0]["username"], "password": attempts[0]["password"], "enable_password": enable,
            "source": attempts[0]["source"], "attempts": attempts}
