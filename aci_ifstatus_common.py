"""
Shared helpers for aci_leaf_ifstatus_pre.py and aci_leaf_ifstatus_post.py.

READ-ONLY BY DESIGN. APIC is only queried with GET class queries (plus the
aaaLogin/aaaLogout session calls). Leaves only receive guarded read-only commands.
"""

from __future__ import annotations

import contextlib
import csv
import io
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Callable

from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, ReadTimeout
from netmiko.session_log import SessionLog

SCRIPT_DIR = Path(__file__).resolve().parent

COMMAND = "show interface brief"
MAC_QUERY = """moquery -c epmMacEp -f 'epm.MacEp.flags*"local"' -o json"""
ISIS_QUERY = "moquery -c isisAdjEp -o json"
LEGACY_MAC_COMMAND = "show mac address-table dynamic | egrep -v tun"
LEGACY_ISIS_COMMAND = "show isis adjacency vrf all"
DIAGNOSTIC_COMMANDS = (
    COMMAND,
    "show environment",
    "show vpc",
    "show port-channel summary",
    LEGACY_MAC_COMMAND,
    "show endpoint summary",
    "show module",
    "show lldp neighbor",
    LEGACY_ISIS_COMMAND,
)
SHARED_DIAGNOSTIC_COMMANDS = (
    COMMAND, "show environment", "show module", "show lldp neighbor",
    LEGACY_ISIS_COMMAND,
)
LEAF_ONLY_COMMANDS = (
    "show vpc", "show port-channel summary", "show endpoint summary",
    LEGACY_MAC_COMMAND,
)
ROLE_COMMANDS = {"leaf": DIAGNOSTIC_COMMANDS, "spine": SHARED_DIAGNOSTIC_COMMANDS}

MANIFEST_PATH = SCRIPT_DIR / "ifstatus_pre_manifest.csv"
MANIFEST_FIELDS = [
    "node_id", "name", "oob_ip", "pod", "model", "serial",
    "capture_status", "ports", "error", "apic", "captured_at",
]
PORT_FIELDS = ["node_id", "host", "port", "status", "raw_status", "reason"]

if os.name == "nt":
    os.system("")  # enables ANSI colors in Windows consoles

RED, GREEN, YELLOW, RESET = "\x1b[31m", "\x1b[32m", "\x1b[33m", "\x1b[0m"


# ---------------------------------------------------------------------------
# Read-only guards
# ---------------------------------------------------------------------------
_READ_ONLY_CMD = re.compile(r"^\s*show\s+\S", re.IGNORECASE)
_CMD_CHAINERS = ("\n", "\r", ";", "&&", "||", "|", "`", "$(")


def assert_read_only(command: str) -> None:
    """Allow show commands and the two exact read-only JSON queries."""
    if command in (LEGACY_MAC_COMMAND, MAC_QUERY, ISIS_QUERY):
        return
    if not _READ_ONLY_CMD.match(command):
        raise RuntimeError(f"REFUSED: non-read-only command blocked: {command!r}")
    for bad in _CMD_CHAINERS:
        if bad in command:
            raise RuntimeError(f"REFUSED: chaining char {bad!r} in: {command!r}")
    if not re.fullmatch(r"[A-Za-z0-9 _./:,\-\[\]()]+", command):
        raise RuntimeError(f"REFUSED: unsupported characters in show command: {command!r}")


def validate_role_commands(commands: dict | None = None) -> dict[str, tuple[str, ...]]:
    """Validate role lists before opening any device connections."""
    commands = ROLE_COMMANDS if commands is None else commands
    if set(commands) != set(ROLE_COMMANDS):
        raise ValueError("Command lists must contain leaf and spine roles")
    validated = {}
    for role, values in commands.items():
        if not isinstance(values, (list, tuple)) or not values:
            raise ValueError(f"At least one command is required for {role}")
        unique = []
        for command in values:
            if not isinstance(command, str):
                raise ValueError("Commands must be strings")
            assert_read_only(command)
            command = " ".join(command.split())
            leaf_prefixes = [leaf_only.split(" | ")[0].lower()
                             for leaf_only in (*LEAF_ONLY_COMMANDS, MAC_QUERY)]
            if role == "spine" and any(command.lower() == prefix or command.lower().startswith(prefix + " ")
                                       for prefix in leaf_prefixes):
                raise ValueError(f"{command} is leaf-only")
            if command not in unique:
                unique.append(command)
        validated[role] = tuple(unique)
    return validated


def upgraded_role_commands(commands: dict | None) -> dict[str, tuple[str, ...]]:
    validated = validate_role_commands(commands)
    replacements = {MAC_QUERY: LEGACY_MAC_COMMAND, ISIS_QUERY: LEGACY_ISIS_COMMAND}
    return validate_role_commands({role: [replacements.get(command, command) for command in values]
                                   for role, values in validated.items()})


def command_label(command: str) -> str:
    return {MAC_QUERY: f"{MAC_QUERY} (show mac add dyn)",
            ISIS_QUERY: f"{ISIS_QUERY} (show isis adjacency vrf all)"}.get(command, command)


class CaptureCancelled(Exception):
    """A cancelled capture must not be saved as a completed snapshot."""


def check_capture_cancelled(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise CaptureCancelled("ACI capture cancelled")


def moquery_attributes(output: str, class_name: str) -> list[dict]:
    if class_name == "epmMacEp" and output.strip() == "No Mos found":
        return []
    try:
        payload = json.loads(output)
    except json.JSONDecodeError as error:
        raise ValueError(f"Invalid {class_name} JSON output: {error.msg}") from error
    if not isinstance(payload, dict) or not isinstance(payload.get("imdata"), list):
        raise ValueError(f"Invalid {class_name} JSON: imdata must be a list")
    count = payload.get("totalCount")
    if not isinstance(count, (str, int)) or isinstance(count, bool) or not str(count).isdigit():
        raise ValueError(f"Invalid {class_name} JSON: totalCount is required")
    if int(count) != len(payload["imdata"]):
        raise ValueError(f"Incomplete {class_name} output: totalCount does not match imdata")
    attributes = []
    for record in payload["imdata"]:
        item = record.get(class_name) if isinstance(record, dict) else None
        values = item.get("attributes") if isinstance(item, dict) else None
        if not isinstance(values, dict):
            raise ValueError(f"Invalid {class_name} record: attributes are required")
        if class_name == "epmMacEp":
            required = ("ifId",) if "tunnel" in str(values.get("ifId", "")).lower() else ("addr", "dn", "ifId")
        else:
            required = ("operSt",)
            if not any(isinstance(values.get(field), str) and values[field].strip() for field in ("sysId", "name")):
                raise ValueError("Invalid isisAdjEp record: neighbor sysId or name is required")
        if any(not isinstance(values.get(field), str) or not values[field].strip() for field in required):
            raise ValueError(f"Invalid {class_name} record: {', '.join(required)} are required")
        attributes.append(values)
    return attributes


# ---------------------------------------------------------------------------
# APIC REST (stdlib only)
# ---------------------------------------------------------------------------
class ApicClient:
    """Minimal read-only APIC REST client."""

    def __init__(self, apic: str, verify_tls: bool = False, timeout: int = 30):
        apic = re.sub(r"^https?://", "", apic.strip()).rstrip("/")
        self.apic = apic
        self.base = f"https://{apic}"
        self.timeout = timeout
        self._username = ""
        ctx = ssl.create_default_context()
        if not verify_tls:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(CookieJar()),
        )

    def _request(self, method: str, path: str, body: dict | None = None) -> dict:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers={"Content-Type": "application/json"},
        )
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")
            try:
                detail = json.loads(detail)["imdata"][0]["error"]["attributes"]["text"]
            except (ValueError, KeyError, IndexError, TypeError):
                pass
            raise RuntimeError(f"APIC HTTP {exc.code} on {path.split('?')[0]}: {detail}") from None
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, ssl.SSLCertVerificationError):
                raise RuntimeError(
                    f"APIC TLS certificate not trusted ({exc.reason.verify_message}). "
                    "Re-run without --verify-tls."
                ) from None
            raise RuntimeError(f"Cannot reach APIC {self.apic}: {exc.reason}") from None

    def login(self, username: str, password: str) -> None:
        self._username = username
        self._request("POST", "/api/aaaLogin.json",
                      {"aaaUser": {"attributes": {"name": username, "pwd": password}}})

    def logout(self) -> None:
        try:
            self._request("POST", "/api/aaaLogout.json",
                          {"aaaUser": {"attributes": {"name": self._username}}})
        except RuntimeError:
            pass

    def get_class(self, cls: str, query_filter: str | None = None) -> list[dict]:
        if not re.fullmatch(r"[A-Za-z]+", cls):
            raise RuntimeError(f"REFUSED: invalid APIC class name {cls!r}")
        path = f"/api/node/class/{cls}.json"
        if query_filter:
            path += "?" + urllib.parse.urlencode({"query-target-filter": query_filter})
        data = self._request("GET", path)
        return [next(iter(obj.values()))["attributes"] for obj in data.get("imdata", [])]


def discover_active_nodes(client: ApicClient, roles: tuple[str, ...] = ("leaf", "spine")) -> list[dict]:
    """Return active fabric switches with role and management addresses."""
    if not roles or any(role not in ROLE_COMMANDS for role in roles):
        raise ValueError("Supported fabric roles are leaf and spine")
    fabric_roles = ",".join(f'eq(fabricNode.role,"{role}")' for role in roles)
    system_roles = ",".join(f'eq(topSystem.role,"{role}")' for role in roles)
    fabric_filter = f"or({fabric_roles})" if len(roles) > 1 else fabric_roles
    system_filter = f"or({system_roles})" if len(roles) > 1 else system_roles
    nodes = client.get_class(
        "fabricNode", f'and({fabric_filter},eq(fabricNode.fabricSt,"active"))'
    )
    systems = {s.get("id"): s for s in client.get_class("topSystem", system_filter)}
    leaves = []
    for n in nodes:
        role = n.get("role", "leaf" if roles == ("leaf",) else "")
        if role not in roles:
            continue
        system = systems.get(n.get("id"), {})
        inband = (system.get("inbMgmtAddr") or "").strip()
        oob = (system.get("oobMgmtAddr") or "").strip()
        pod = re.search(r"/pod-(\d+)/", n.get("dn", ""))
        leaves.append({
            "node_id": n.get("id", ""),
            "name": n.get("name", ""),
            "inb_ip": "" if inband in ("", "0.0.0.0", "::") else inband,
            "oob_ip": "" if oob in ("", "0.0.0.0") else oob,
            "pod": pod.group(1) if pod else "",
            "model": n.get("model", ""),
            "serial": n.get("serial", ""),
            "role": role,
        })
    leaves.sort(key=lambda x: int(x["node_id"]) if x["node_id"].isdigit() else 0)
    return leaves


def discover_active_leaves(client: ApicClient) -> list[dict]:
    """Keep the original CLI manifest leaf-only and CSV-compatible."""
    return [{key: value for key, value in node.items() if key not in ("role", "inb_ip")}
            for node in discover_active_nodes(client, roles=("leaf",))]


# ---------------------------------------------------------------------------
# Leaf SSH capture + parse
# ---------------------------------------------------------------------------
_PORT_LINE = re.compile(r"^\s*eth(?:ernet)?(\d+/\d+(?:/\d+)?)\s+(.*)$", re.IGNORECASE)


def parse_interface_brief(text: str) -> list[dict]:
    """
    Parse physical Ethernet rows of `show interface brief`, e.g.:

        eth1/1        0       eth  trunk  up      none                   10G(D) --
        eth1/2        0       eth  trunk  down    sfp-missing            10G(D) --
    """
    rows: list[dict] = []
    seen: set[str] = set()
    for line in text.splitlines():
        m = _PORT_LINE.match(line)
        if not m:
            continue
        port = f"eth{m.group(1)}"
        tokens = m.group(2).split()
        idx = next((i for i, t in enumerate(tokens) if t.lower() in ("up", "down")), None)
        if idx is None:
            if len(tokens) < 4:
                continue
            idx = 3  # VLAN, Type, Mode, Status
        if port in seen:
            continue
        seen.add(port)
        raw = tokens[idx]
        tail = tokens[idx + 1:]
        reason = " ".join(tail[:-2]) if len(tail) > 2 else " ".join(tail)
        rows.append({
            "port": port,
            "status": "up" if raw.lower() == "up" else "down",
            "raw_status": raw,
            "reason": reason,
        })
    return rows


def is_default_domain(domain: str | None) -> bool:
    """The APIC's default login domain is stored as "local" (or blank): no domain prefix is sent."""
    return not domain or domain.strip().casefold() == "local"


def aci_login_username(username: str, domain: str = "local") -> str:
    """REST login name: <user> for the default domain, otherwise apic:<domain>\\<user>."""
    if is_default_domain(domain) or username.startswith(("apic:", "apic#")):
        return username
    return f"apic:{domain}\\{username}"


def aci_ssh_username(username: str, domain: str = "local") -> str:
    """SSH login name for APICs and nodes: <user> for the default domain, otherwise apic#<domain>\\<user>.

    The doubled backslash people type in a shell (ssh 'apic#dom\\\\user'@host) reaches the server as one backslash.
    """
    if is_default_domain(domain) or username.startswith(("apic:", "apic#")):
        return username
    return f"apic#{domain}\\{username}"


def fqdn(host: str, dns_domain: str = "") -> str:
    h = (host or "").strip()
    suffix = dns_domain.strip(". ")
    return h if not h or "." in h or ":" in h or not suffix else h + "." + suffix


def validate_reconnect_limits(per_command: int | float, per_switch: int | float) -> tuple[int, int]:
    for label, value in (("command", per_command), ("switch", per_switch)):
        if (isinstance(value, bool) or not isinstance(value, (int, float)) or value < 0
                or isinstance(value, float) and not value.is_integer()):
            raise ValueError(f"Maximum reconnects per {label} must be a non-negative integer")
    return int(per_command), int(per_switch)


def capture_leaf_commands(target: str, username: str, password: str,
                          connect_timeout: int = 20, read_timeout: int = 90,
                          commands: tuple[str, ...] = DIAGNOSTIC_COMMANDS,
                          jump: dict | None = None,
                          cancel_event: threading.Event | None = None,
                          diagnostics: dict | None = None,
                          reconnects_per_command: int = 1, reconnects_per_switch: int = 3,
                          notify: Callable[[str], None] = lambda message: None) -> dict[str, dict]:
    """Capture guarded commands, reconnecting within bounded timeout retry budgets."""
    reconnects_per_command, reconnects_per_switch = validate_reconnect_limits(
        reconnects_per_command, reconnects_per_switch)
    for command in commands:
        assert_read_only(command)
    check_capture_cancelled(cancel_event)
    results = {}
    conn = None
    buffer = io.BytesIO() if diagnostics is not None and not jump else None
    jump_buffer = io.StringIO() if diagnostics is not None and jump else None
    session_log = SessionLog(buffered_io=buffer, no_log={"password": password} if password else {},
                             record_writes=False) if buffer is not None else None
    diagnostic_lines = [
        f"SSH target: {target}:22", f"SSH username: {username}",
        f"Connection method: {'Nexus Dashboard jump' if jump else 'Netmiko direct'}",
        f"Connect timeout: {connect_timeout}s | Command timeout: {read_timeout}s",
    ]
    def connect():
        if jump:
            from aci_jump import NexusDashboardSSH
            connection = NexusDashboardSSH(target, username, password, jump, connect_timeout,
                                           diagnostic_log=jump_buffer)
        else:
            connection = ConnectHandler(
                device_type="cisco_nxos", host=target, username=username, password=password,
                conn_timeout=connect_timeout, auth_timeout=connect_timeout,
                banner_timeout=connect_timeout, fast_cli=False, session_log=session_log,
            )
        if diagnostics is not None:
            prompt = connection.session.sw_prompt_re if jump else connection.base_prompt
            diagnostic_lines.append(f"Detected base prompt/pattern (repr): {prompt!r}")
        return connection

    def close_connection():
        nonlocal conn
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.disconnect()
            conn = None

    index, reconnects = 0, 0
    retries = {command: 0 for command in commands}
    timeout_errors = {command: [] for command in commands}
    try:
        conn = connect()
        while index < len(commands):
            check_capture_cancelled(cancel_event)
            command = commands[index]
            if conn is None:
                if reconnects >= reconnects_per_switch:
                    reason = "Not attempted: maximum reconnects per switch reached after SSH timeout"
                    for remaining in commands[index:]:
                        results[remaining] = {"status": "ERROR", "output": reason}
                    notify(f"{target}: {reason}")
                    break
                reconnects += 1
                message = f"{target}: reconnect {reconnects}/{reconnects_per_switch}; resuming {command}"
                notify(message)
                if diagnostics is not None:
                    diagnostic_lines.append(message)
                try:
                    conn = connect()
                except CaptureCancelled:
                    raise
                except Exception as exc:
                    reason = f"Reconnect failed: {type(exc).__name__}: {exc}"
                    for secret in (password, (jump or {}).get("password", "")):
                        if secret:
                            reason = reason.replace(secret, "[REDACTED]")
                    for remaining in commands[index:]:
                        results.setdefault(remaining, {"status": "ERROR", "output": reason})
                        results[remaining]["error"] = reason
                    notify(f"{target}: {reason}")
                    if diagnostics is not None:
                        diagnostic_lines.append(reason)
                    break
            check_capture_cancelled(cancel_event)
            if diagnostics is not None:
                diagnostic_lines.append(f"Command: {command}")
            try:
                output = conn.send_command(command, read_timeout=read_timeout, cmd_verify=False)
                check_capture_cancelled(cancel_event)
                error = bool(re.search(
                    r"(?im)^\s*(?:%.*(?:invalid|error|incomplete|ambiguous)|"
                    r"(?:error:|invalid command|syntax error))", output,
                ))
                if command == COMMAND and not parse_interface_brief(output):
                    error = True
                results[command] = {"status": "ERROR" if error or not output.strip() else "OK",
                                    "output": output}
                if command in (MAC_QUERY, ISIS_QUERY):
                    try:
                        moquery_attributes(output, "epmMacEp" if command == MAC_QUERY else "isisAdjEp")
                    except ValueError as exc:
                        results[command].update(status="ERROR", error=str(exc))
            except CaptureCancelled:
                raise
            except ReadTimeout as exc:
                results[command] = {"status": "ERROR", "output": f"{type(exc).__name__}: {exc}"}
                timeout_errors[command].append(results[command]["output"])
                close_connection()
                notify(f"{target}: ReadTimeout in {command}; SSH closed")
                if diagnostics is not None:
                    diagnostic_lines.append(f"Command error: {type(exc).__name__}: {exc}")
                    diagnostic_lines.append("SSH closed after timeout")
                results[command]["timeout_errors"] = list(timeout_errors[command])
                if retries[command] < reconnects_per_command and reconnects < reconnects_per_switch:
                    retries[command] += 1
                    continue
                notify(f"{target}: skipping {command}; command or switch reconnect limit reached")
            except Exception as exc:
                results[command] = {"status": "ERROR", "output": f"{type(exc).__name__}: {exc}"}
                if diagnostics is not None:
                    diagnostic_lines.append(f"Command error: {type(exc).__name__}: {exc}")
            if timeout_errors[command]:
                results[command]["timeout_errors"] = list(timeout_errors[command])
                results[command]["retries"] = retries[command]
            index += 1
    except Exception as exc:
        if diagnostics is not None:
            diagnostic_lines.append(f"Session error: {type(exc).__name__}: {exc}")
        raise
    finally:
        close_connection()
        if diagnostics is not None:
            if session_log is not None:
                session_log.close()
            transcript = (buffer.getvalue().decode("utf-8", errors="replace") if buffer is not None
                          else jump_buffer.getvalue() if jump_buffer is not None else "")
            text = ("\n".join(diagnostic_lines) + "\n\nReceived SSH transcript:\n" + transcript
                    + "\n\nReceived tail (repr; exposes CR/ANSI/control characters):\n"
                    + repr(transcript[-2000:]))
            for secret in (password, (jump or {}).get("password", "")):
                if secret:
                    text = text.replace(secret, "[REDACTED]").replace(repr(secret)[1:-1], "[REDACTED]")
            diagnostics["session_log"] = text
        if buffer is not None:
            buffer.close()
        if jump_buffer is not None:
            jump_buffer.close()
    return results


def capture_leaf(target: str, username: str, password: str,
                 connect_timeout: int, read_timeout: int) -> list[dict]:
    """SSH to a leaf, run COMMAND, return parsed port rows. Raises on failure."""
    assert_read_only(COMMAND)
    device = {
        "device_type": "cisco_nxos",
        "host": target,
        "username": username,
        "password": password,
        "conn_timeout": connect_timeout,
        "auth_timeout": connect_timeout,
        "banner_timeout": connect_timeout,
        "fast_cli": False,
    }
    conn = ConnectHandler(**device)
    try:
        output = conn.send_command(COMMAND, read_timeout=read_timeout, cmd_verify=False)
    finally:
        try:
            conn.disconnect()
        except Exception:  # noqa: BLE001
            pass
    rows = parse_interface_brief(output)
    if not rows:
        raise ValueError(f"no Ethernet ports parsed from `{COMMAND}` output")
    return rows


def capture_leaf_with_retries(
    target: str, username: str, password: str, connect_timeout: int, read_timeout: int,
    retries: int, delay: int, notify: Callable[[str], None],
    retry_auth: Callable[[], bool] = lambda: True,
    gate: Callable[[], contextlib.AbstractContextManager] = contextlib.nullcontext,
) -> list[dict]:
    """capture_leaf() with up to `retries` extra attempts. Re-raises the last error."""
    for attempt in range(retries + 1):
        try:
            with gate():
                return capture_leaf(target, username, password, connect_timeout, read_timeout)
        except Exception as exc:  # noqa: BLE001
            if attempt >= retries:
                raise
            if isinstance(exc, NetmikoAuthenticationException) and not retry_auth():
                raise
            notify(f"  {target}: attempt {attempt + 1} failed ({type(exc).__name__}), "
                   f"retrying in {delay}s")
            time.sleep(delay)
    raise AssertionError("unreachable")


# ---------------------------------------------------------------------------
# Files
# ---------------------------------------------------------------------------
def pre_csv_path(leaf_name: str) -> Path:
    return SCRIPT_DIR / f"{leaf_name}_ifstatus_pre.csv"


def write_port_csv(path: Path, node_id: str, host: str, rows: list[dict]) -> None:
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=PORT_FIELDS)
        w.writeheader()
        for r in rows:
            w.writerow({"node_id": node_id, "host": host, **r})


def read_port_csv(path: Path) -> dict[str, dict]:
    with path.open(newline="", encoding="utf-8") as fh:
        return {r["port"]: r for r in csv.DictReader(fh) if r.get("port")}


def port_sort_key(port: str) -> list:
    return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", port) if x]


def print_banner() -> None:
    print("""********************************************************************
Use of this system is restricted to authorized users. User activity
is monitored and recorded by system personnel. Anyone using this
system expressly consents to such monitoring and recording. BE
ADVISED: if possible criminal activity is detected, system records,
along with certain personal information, may be provided to law
enforcement officials.
********************************************************************""")
    print("\nUse at your own risk!\n")
