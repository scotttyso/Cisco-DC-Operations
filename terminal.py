"""Terminal engine: SSH to devices and console ports, scripted logins, command runs, keepalive and line clearing.

Everything above the SSH layer works on a small ``Stream`` (read with a timeout, write text), so the login and command
logic can be tested without a network. ``ParamikoStream`` is the real implementation. A console port is reached by
logging in to the console server as ``<user>:<port>`` (OpenGear) or to the line's own rotary SSH port with the plain
username (Cisco terminal server); the device behind it
is then logged in with a second, scripted login.
"""

from __future__ import annotations

import codecs
import logging
import os
import re
import socket
import threading
import time
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Callable

import inventory

ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][0-9A-B]|\x1b[=>78]|\x1b\][^\x07]*\x07")
PROMPT = re.compile(r"[^\s]{1,100}\s?[#>$%]\s?$")
LOGIN_PROMPT = re.compile(r"(?i)(?:^|\n)[^\n]{0,80}\b(?:login|user ?name|user)\s*:\s*$")
PASSWORD_PROMPT = re.compile(r"(?i)password\s*:\s*$")
LOGIN_FAILURE = re.compile(
    r"(?i)(login (?:incorrect|invalid|failed)|authentication (?:failed|failure)|access denied|permission denied|"
    r"% ?(?:login|bad|authentication)|invalid (?:login|password|user)|incorrect password)")
MORE = re.compile(r"(?i)(--\s*more\s*--|<-+\s*more\s*-+>|\(END\)|---\(more[^)]*\)---)")
CONFIRM = re.compile(r"(?i)\[confirm\]\s*$|\(y/n\)\s*:?\s*$|\[y/n\]\s*:?\s*$")
KEEPALIVE = "!\x08"
PROMPT_QUIET = 0.6

# Commands that stop paging, by OS or vendor text found in the inventory.
PAGER_COMMANDS = (
    (("nx-os", "ios", "aci", "nexus"), ("terminal length 0", "terminal width 511")),
    (("asa", "ftd"), ("terminal pager 0",)),
    (("pan-os", "palo"), ("set cli pager off",)),
    (("junos", "juniper"), ("set cli screen-length 0",)),
)


class TerminalError(Exception):
    """A connection or login problem. ``clearable`` means freeing the console line might fix it."""

    def __init__(self, message: str, clearable: bool = False):
        super().__init__(message)
        self.clearable = clearable


def clean(text: str) -> str:
    """Plain text: terminal escape sequences removed, backspaces applied, line ends normalized."""
    text = ANSI.sub("", text).replace("\r\n", "\n").replace("\r", "\n")
    if "\x08" not in text:
        return text
    result = []
    for character in text:
        if character == "\x08":
            if result and result[-1] != "\n":
                result.pop()
        else:
            result.append(character)
    return "".join(result)


def is_prompt(line: str) -> bool:
    return (bool(re.search(r"\w", line)) and bool(PROMPT.search(line)) and not MORE.search(line)
            and not PASSWORD_PROMPT.search(line))


def pager_commands(device: dict) -> tuple[str, ...]:
    text = f"{device.get('os', '')} {device.get('vendor', '')} {device.get('model', '')}".casefold()
    for names, commands in PAGER_COMMANDS:
        if any(name in text for name in names):
            return commands
    return ()


class Stream:
    """Interface the logic below needs from a terminal connection."""

    def read(self, timeout: float) -> str:
        raise NotImplementedError

    def write(self, text: str) -> None:
        raise NotImplementedError

    def resize(self, cols: int, rows: int) -> None:
        pass

    def close(self) -> None:
        pass


class ParamikoStream(Stream):
    def __init__(self, channel, transport):
        self.channel, self.transport = channel, transport
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def read(self, timeout: float) -> str:
        self.channel.settimeout(timeout)
        try:
            data = self.channel.recv(65536)
        except (socket.timeout, TimeoutError):
            return ""
        if not data:
            raise EOFError("The connection was closed")
        return self.decoder.decode(data)

    def write(self, text: str) -> None:
        self.channel.sendall(text.encode("utf-8"))

    def resize(self, cols: int, rows: int) -> None:
        try:
            self.channel.resize_pty(width=max(cols, 20), height=max(rows, 5))
        except Exception:
            pass

    def close(self) -> None:
        for closing in (self.channel, self.transport):
            try:
                closing.close()
            except Exception:
                pass


IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
TELNET_ECHO, TELNET_SGA, TELNET_NAWS = 1, 3, 31


class TelnetStream(Stream):
    """A minimal Telnet client: answers option negotiation (it agrees to echo and suppress-go-ahead only), strips the
    negotiation from the data, and sends Enter as CR NUL as the protocol requires."""

    def __init__(self, sock):
        self.sock = sock
        self.pending = b""
        self.decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self.naws = False
        self.size = (120, 32)
        self.lock = threading.Lock()

    def _send(self, data: bytes) -> None:
        with self.lock:
            self.sock.sendall(data)

    def _negotiate(self, command: int, option: int) -> None:
        if command == WILL:
            self._send(bytes((IAC, DO if option in (TELNET_ECHO, TELNET_SGA) else DONT, option)))
        elif command == DO:
            if option == TELNET_NAWS:
                self.naws = True
                self._send(bytes((IAC, WILL, option)))
                self._send_size()
            else:
                self._send(bytes((IAC, WILL if option == TELNET_SGA else WONT, option)))

    def _send_size(self) -> None:
        cols, rows = self.size
        body = bytes((cols >> 8, cols & 255, rows >> 8, rows & 255)).replace(bytes((IAC,)), bytes((IAC, IAC)))
        self._send(bytes((IAC, SB, TELNET_NAWS)) + body + bytes((IAC, SE)))

    def _clean(self, data: bytes) -> bytes:
        data, out, index = self.pending + data, bytearray(), 0
        self.pending = b""
        while index < len(data):
            byte = data[index]
            if byte != IAC:
                out.append(byte)
                index += 1
                continue
            if index + 1 >= len(data):
                self.pending = data[index:]
                break
            command = data[index + 1]
            if command == IAC:
                out.append(IAC)
                index += 2
            elif command in (WILL, WONT, DO, DONT):
                if index + 2 >= len(data):
                    self.pending = data[index:]
                    break
                self._negotiate(command, data[index + 2])
                index += 3
            elif command == SB:
                end = data.find(bytes((IAC, SE)), index + 2)
                if end < 0:
                    self.pending = data[index:]
                    break
                index = end + 2
            else:
                index += 2
        return bytes(out).replace(b"\x00", b"")

    def read(self, timeout: float) -> str:
        self.sock.settimeout(timeout)
        try:
            data = self.sock.recv(65536)
        except (socket.timeout, TimeoutError):
            return ""
        except OSError as error:
            raise EOFError(str(error)) from None
        if not data:
            raise EOFError("The connection was closed")
        return self.decoder.decode(self._clean(data))

    def write(self, text: str) -> None:
        data = text.encode("utf-8").replace(bytes((IAC,)), bytes((IAC, IAC)))
        self._send(data.replace(b"\r\n", b"\r").replace(b"\r", b"\r\x00"))

    def resize(self, cols: int, rows: int) -> None:
        self.size = (max(cols, 20), max(rows, 5))
        if self.naws:
            try:
                self._send_size()
            except OSError:
                pass

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def open_telnet(host: str, port: int, timeout: float = 20, refused_retries: int = 0) -> TelnetStream:
    """Connect to a Telnet endpoint. A Cisco line accepts one connection at a time, so a refusal is retried."""
    for attempt in range(refused_retries + 1):
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            return TelnetStream(sock)
        except ConnectionRefusedError as error:
            if attempt < refused_retries:
                time.sleep(1)
                continue
            raise TerminalError(f"Cannot reach {host}:{port}: {error.strerror or error}") from None
        except OSError as error:
            raise TerminalError(f"Cannot reach {host}:{port}: {error.strerror or error}") from None
    raise TerminalError(f"Cannot reach {host}:{port}")


OAKLEY_GROUP_2 = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0"
    "A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651E"
    "CE65381FFFFFFFFFFFFFFFF", 16)
LEGACY_KEX = ("diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "diffie-hellman-group1-sha1")


@lru_cache(maxsize=1)
def _legacy_algorithms():
    """SHA-1 key exchange and ssh-rsa host keys, which paramiko no longer ships. Old terminal servers, switches and
    firewalls often offer nothing else, so they are only enabled for a retry after a normal connection fails."""
    from hashlib import sha1

    from cryptography.hazmat.primitives import hashes
    from paramiko import RSAKey
    from paramiko.kex_gex import KexGexSHA256
    from paramiko.kex_group14 import KexGroup14SHA256

    class KexGroup14SHA1(KexGroup14SHA256):
        name = "diffie-hellman-group14-sha1"
        hash_algo = sha1

    class KexGroup1SHA1(KexGroup14SHA256):
        P = OAKLEY_GROUP_2
        name = "diffie-hellman-group1-sha1"
        hash_algo = sha1

    class KexGexSHA1(KexGexSHA256):
        name = "diffie-hellman-group-exchange-sha1"
        min_bits = 1024
        hash_algo = sha1

    class LegacyRSAKey(RSAKey):
        HASHES = {**RSAKey.HASHES, "ssh-rsa": hashes.SHA1}

    return {cls.name: cls for cls in (KexGroup14SHA1, KexGexSHA1, KexGroup1SHA1)}, LegacyRSAKey


def allow_legacy_algorithms(transport) -> None:
    """Add the old algorithms after the modern ones on this transport only, so a capable device still negotiates the
    best option."""
    kex, rsa_key = _legacy_algorithms()
    transport._kex_info = {**transport._kex_info, **kex}
    transport._preferred_kex = tuple(dict.fromkeys(tuple(transport._preferred_kex) + LEGACY_KEX))
    transport._key_info = {**transport._key_info, "ssh-rsa": rsa_key}
    transport._preferred_keys = tuple(dict.fromkeys(tuple(transport._preferred_keys) + ("ssh-rsa",)))




class _QuietNegotiation(logging.Filter):
    """The first attempt against an older device fails by design. Paramiko logs that failure as one message followed by
    the traceback line by line; drop the whole block."""

    def __init__(self):
        super().__init__()
        self.dropping = False

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        if "Exception (client): Incompatible ssh peer" in message:
            self.dropping = True
            return False
        if self.dropping:
            if message.startswith("paramiko.ssh_exception.IncompatiblePeer"):
                self.dropping = False
            return False
        return True


logging.getLogger("paramiko.transport").addFilter(_QuietNegotiation())
LEGACY_ENDPOINTS: set[tuple[str, int]] = set()   # devices known to need the older algorithms


def open_transport(host: str, port: int, username: str, password: str, timeout: float = 20, legacy: bool = False,
                   refused_retries: int = 0):
    """An authenticated paramiko transport (password, then keyboard-interactive). Raises TerminalError.

    When the device offers no modern key exchange or host key, the connection is retried once with the older
    algorithms; ``transport.legacy`` is then True. ``legacy=True`` skips straight to that, and a device that needed it
    once is remembered. ``refused_retries`` waits a second and tries again when the connection is refused: a Cisco
    rotary line accepts one connection at a time and stays busy for a moment after the previous one closes."""
    import paramiko
    legacy = legacy or (host, port) in LEGACY_ENDPOINTS
    for attempt in range(refused_retries + 1):
        try:
            sock = socket.create_connection((host, port), timeout=timeout)
            break
        except ConnectionRefusedError as error:
            if attempt < refused_retries:
                time.sleep(1)
                continue
            raise TerminalError(f"Cannot reach {host}:{port}: {error.strerror or error}") from None
        except OSError as error:
            raise TerminalError(f"Cannot reach {host}:{port}: {error.strerror or error}") from None
    transport = paramiko.Transport(sock)
    transport.banner_timeout = timeout
    transport.legacy = legacy
    if legacy:
        allow_legacy_algorithms(transport)
    try:
        transport.start_client(timeout=timeout)
        if legacy:
            LEGACY_ENDPOINTS.add((host, port))
        try:
            transport.auth_password(username, password)
        except paramiko.BadAuthenticationType as error:
            if "keyboard-interactive" not in error.allowed_types:
                raise
            transport.auth_interactive_dumb(username, lambda title, instructions, prompts: [password] * len(prompts))
    except paramiko.AuthenticationException:
        transport.close()
        raise TerminalError(f"{host} rejected the login for {username}") from None
    except (paramiko.SSHException, EOFError, OSError) as error:
        transport.close()
        if not legacy and "Incompatible ssh peer" in str(error):
            return open_transport(host, port, username, password, timeout, legacy=True,
                                  refused_retries=max(refused_retries, 8))
        raise TerminalError(f"SSH to {host} failed: {error}") from None
    return transport


def open_shell(transport, cols: int = 120, rows: int = 32) -> ParamikoStream:
    channel = transport.open_session()
    channel.get_pty(term="xterm", width=cols, height=rows)
    channel.invoke_shell()
    return ParamikoStream(channel, transport)


def login_device(stream: Stream, attempts: list[dict], enable_password: str = "", timeout: float = 25,
                 on_output: Callable[[str], None] = lambda text: None, seed: str = "") -> tuple[int, str]:
    """Log in at the device's own prompt, moving to the next login when one is rejected.

    ``seed`` is output already received (and shown) that may already hold the first prompt.
    Returns (index of the login that worked, everything seen). Raises TerminalError.
    """
    deadline = time.monotonic() + timeout
    transcript, buffer = "", ""
    index, phase, wakes = 0, "start", 0
    last_data = time.monotonic()
    pending = seed

    def reject() -> None:
        nonlocal index, phase, buffer
        index, phase, buffer = index + 1, "start", ""
        if index >= len(attempts):
            raise TerminalError("The device rejected every login that was tried")
        stream.write("\r")

    try:
        seed_tail = clean(seed)[-400:]
        if not (LOGIN_PROMPT.search(seed_tail) or PASSWORD_PROMPT.search(seed_tail.split("\n")[-1])
                or is_prompt(seed_tail.split("\n")[-1])):
            stream.write("\r")
        while time.monotonic() < deadline:
            chunk, pending = (pending, "") if pending else (stream.read(0.4), "")
            if not chunk:
                if phase == "start" and wakes < 3 and time.monotonic() - last_data > 3:
                    stream.write("\r")
                    wakes += 1
                    last_data = time.monotonic()
                continue
            if chunk is not seed:
                on_output(chunk)
            transcript += chunk
            buffer += chunk
            last_data = time.monotonic()
            tail = clean(buffer)[-400:]
            last = tail.split("\n")[-1]
            at_prompt = is_prompt(last)
            if phase == "pass":
                if at_prompt and not LOGIN_FAILURE.search(tail):
                    break
                if LOGIN_FAILURE.search(tail) or LOGIN_PROMPT.search(last) or PASSWORD_PROMPT.search(last):
                    reject()
                continue
            if PASSWORD_PROMPT.search(last):
                stream.write(attempts[index]["password"] + "\r")
                phase, buffer = "pass", ""
            elif phase == "start" and LOGIN_PROMPT.search(tail):
                stream.write(attempts[index]["username"] + "\r")
                phase, buffer = "user", ""
            elif at_prompt:
                break
        else:
            seen = clean(transcript).strip()
            detail = f"The console sent: {seen[-200:]!r}" if seen else "The console sent nothing at all"
            raise TerminalError("No login prompt appeared on the console. The line may be in use or the device is not "
                                f"responding. {detail}.", clearable=True)
        if clean(buffer).rstrip().endswith(">") and enable_password:
            escalate(stream, enable_password, on_output)
        return index, transcript
    except EOFError:
        raise TerminalError("The console connection closed before the login finished (the line may be in use).",
                            clearable=True) from None


def login_terminal_server(stream: Stream, attempts: list[dict], timeout: float = 25,
                          on_output: Callable[[str], None] = lambda text: None) -> tuple[int, str]:
    """Answer the terminal server's own login on a line (double authentication). The device behind the line may speak
    straight after it, so everything received after the password is returned for the device login to continue from.
    Returns (index of the login that worked, output after the password). Raises TerminalError."""
    deadline = time.monotonic() + timeout
    index, phase, buffer, first_prompt = 0, "start", "", ""
    last_data, wakes, sent_at = time.monotonic(), 0, 0.0

    def reject() -> None:
        nonlocal index, phase, buffer
        index, phase, buffer = index + 1, "start", ""
        if index >= len(attempts):
            raise TerminalError("The terminal server rejected every login that was tried")

    try:
        while time.monotonic() < deadline:
            chunk = stream.read(0.4)
            now = time.monotonic()
            if chunk:
                on_output(chunk)
                buffer += chunk
                last_data = now
            tail = clean(buffer)[-400:]
            last = tail.split("\n")[-1]
            if phase == "pass":
                quiet = now - last_data > 1.0 or now - sent_at > 6
                if LOGIN_FAILURE.search(tail):
                    reject()
                elif quiet and not chunk:
                    if last.strip() == first_prompt and len(tail.strip()) < 80:
                        reject()
                    else:
                        return index, buffer
                continue
            if not chunk:
                if phase == "start" and not tail.strip() and wakes < 3 and now - last_data > 3:
                    stream.write("\r")
                    wakes += 1
                    last_data = now
                continue
            if PASSWORD_PROMPT.search(last):
                stream.write(attempts[index]["password"] + "\r")
                phase, buffer, sent_at = "pass", "", now
            elif phase == "start" and LOGIN_PROMPT.search(tail):
                first_prompt = last.strip()
                stream.write(attempts[index]["username"] + "\r")
                phase, buffer = "user", ""
        raise TerminalError("The terminal server did not show a login prompt on the line (it may be in use, or the line "
                            "has no login configured: turn off the terminal server login for this console server)",
                            clearable=True)
    except EOFError:
        raise TerminalError("The terminal server closed the connection during login (the line may be in use).",
                            clearable=True) from None


def escalate(stream: Stream, enable_password: str, on_output: Callable[[str], None] = lambda text: None) -> bool:
    """Enter privileged mode with ``enable``; True when the prompt ends with #."""
    stream.write("enable\r")
    deadline, buffer = time.monotonic() + 8, ""
    sent = False
    while time.monotonic() < deadline:
        chunk = stream.read(0.4)
        if not chunk:
            continue
        on_output(chunk)
        buffer += chunk
        tail = clean(buffer)[-200:]
        if PASSWORD_PROMPT.search(tail) and not sent:
            stream.write(enable_password + "\r")
            sent, buffer = True, ""
        elif tail.rstrip().endswith("#"):
            return True
        elif sent and LOGIN_FAILURE.search(tail):
            return False
    return False


def read_until_prompt(stream: Stream, timeout: float, quiet: float | None = None,
                      on_output: Callable[[str], None] = lambda text: None) -> tuple[str, bool]:
    """Read until the text ends in a prompt and nothing arrives for ``quiet`` seconds. Returns (text, timed_out)."""
    quiet = PROMPT_QUIET if quiet is None else quiet
    deadline = time.monotonic() + timeout
    text, last_data = "", time.monotonic()
    while time.monotonic() < deadline:
        chunk = stream.read(0.2)
        if chunk:
            on_output(chunk)
            text += chunk
            last_data = time.monotonic()
            if MORE.search(clean(text)[-120:]):
                stream.write(" ")
            continue
        cleaned = clean(text)
        last = cleaned.split("\n")[-1] if cleaned else ""
        if text and time.monotonic() - last_data >= quiet and is_prompt(last):
            return text, False
    return text, True


def run_command(stream: Stream, command: str, timeout: float = 60,
                on_output: Callable[[str], None] = lambda text: None) -> tuple[str, bool]:
    stream.write(command + "\r")
    raw, timed_out = read_until_prompt(stream, timeout, on_output=on_output)
    lines = clean(raw).split("\n")
    if lines and lines[0].strip().endswith(command.strip()):
        lines = lines[1:]
    if lines and is_prompt(lines[-1]):
        lines = lines[:-1]
    text = "\n".join(line.rstrip() for line in lines if not MORE.search(line) or line.strip() != "").rstrip()
    return MORE.sub("", text), timed_out


def run_commands(stream: Stream, commands: list[str], pre_commands: tuple[str, ...] = (), timeout: float = 60,
                 on_output: Callable[[str], None] = lambda text: None) -> list[dict]:
    """Run commands one after another at an already logged-in prompt."""
    stream.write("\r")
    read_until_prompt(stream, 8, on_output=on_output)
    for command in pre_commands:
        run_command(stream, command, 15, on_output)
    results = []
    for command in commands:
        output, timed_out = run_command(stream, command, timeout, on_output)
        results.append({"command": command, "output": output, "timed_out": timed_out})
    return results


@dataclass
class Route:
    """How to reach a target: SSH to ``host``, optionally into a console ``line``, then log in to the device."""
    label: str
    host: str
    port: int = 22
    attempts: list = field(default_factory=list)       # logins for the SSH host (console server or the device itself)
    line: str = ""                                       # line to clear: OpenGear port label or Cisco line number
    suffix: str = ""                                     # OpenGear: port label sent as <user>:<port>
    device_attempts: list = field(default_factory=list)  # scripted logins for the device behind a console port
    enable_password: str = ""
    device: dict = field(default_factory=dict)           # inventory row of the device behind the route (pager commands)
    server: dict = field(default_factory=dict)           # console server row when the route goes through one
    server_enable: str = ""
    kind: str = "device"                                 # device | console_port | console_server
    protocol: str = "ssh"                                # ssh | telnet (console servers and their ports only)
    scripted: bool = True                                # log in to the console server itself after a Telnet connect
    line_login: bool = False                             # the terminal server asks for a login when a line is opened
    log_secrets: list = field(default_factory=list)


def server_endpoint(server: dict) -> tuple[str, int]:
    """(protocol, port) used to log in to the console server itself."""
    extra = server.get("extra") or {}
    if extra.get("protocol") == "telnet":
        return "telnet", int(extra.get("telnet_port", 23))
    return "ssh", int(extra.get("ssh_port", 22))


def build_route(store, owner: str, target: dict, manual: bool = False) -> Route:
    """Route for a target dict from list_targets(). ``manual`` skips the scripted device login."""
    kind = target["type"]
    if kind == "console_port":
        server = store.device(target["server_id"])
        credentials = inventory.resolve_credentials(store, owner, {**server, "kind": "console_server"})
        protocol = server["extra"].get("protocol", "ssh")
        if protocol == "telnet" or server["extra"].get("type") == "Cisco terminal server":
            # Each line is reached on its own TCP port (the rotary port, or the reverse-Telnet port) with no suffix.
            if not str(target["port"]).isdigit():
                raise TerminalError(f"Port {target['port']!r} on {server['name']} must be the TCP port that reaches the line")
            port, suffix, line = int(target["port"]), "", target.get("line", "")
        else:
            port, suffix, line = int(server["extra"].get("ssh_port", 22)), target["port"], target["port"]
        route = Route(label=target["label"], host=server["address"], port=port, attempts=credentials["attempts"],
                      line=line, suffix=suffix, server=server, kind="console_port", protocol=protocol,
                      server_enable=credentials["enable_password"],
                      line_login=protocol == "telnet" and bool(server["extra"].get("line_login")))
        item = store.device(target["item_id"]) if target.get("item_id") else None
        if item and not manual:
            login = inventory.resolve_credentials(store, owner, {**item, "kind": item["kind"]})
            route.device_attempts, route.enable_password, route.device = login["attempts"], login["enable_password"], item
        elif item:
            route.device = item
    else:
        device = store.device(target["device_id"])
        credentials = inventory.resolve_credentials(store, owner, {**device, "kind": device["kind"]})
        route = Route(label=target["label"], host=device["address"], attempts=credentials["attempts"], device=device,
                      enable_password=credentials["enable_password"] if kind == "device" else "", kind=kind,
                      port=22)
        if kind == "console_server":
            route.server, route.server_enable = device, credentials["enable_password"]
            route.protocol, route.port = server_endpoint(device)
            route.scripted = not manual
    route.log_secrets = [a["password"] for a in route.attempts + route.device_attempts] + (
        [route.enable_password, route.server_enable] if route.enable_password or route.server_enable else [])
    return route


@dataclass
class Connection:
    stream: Stream
    notes: list
    greeting: str = ""

    def close(self) -> None:
        self.stream.close()


def connect_route(route: Route, timeout: float = 20, cols: int = 120, rows: int = 32,
                  on_output: Callable[[str], None] = lambda text: None, manual_credentials: dict | None = None) -> Connection:
    """SSH to the route's host (trying the fallback login if the first is rejected), enter the console line when there
    is one, and run the scripted device login. ``manual_credentials`` replaces the stored logins for this session."""
    attempts = [manual_credentials] if manual_credentials else route.attempts
    if route.protocol == "telnet":
        return _connect_telnet(route, timeout, on_output, attempts)
    notes, transport, error = [], None, None
    for number, attempt in enumerate(attempts):
        username = f"{attempt['username']}:{route.suffix}" if route.suffix else attempt["username"]
        try:
            transport = open_transport(route.host, route.port, username, attempt["password"], timeout,
                                       refused_retries=6 if route.kind == "console_port" else 0)
            notes.append(f"Logged in to {route.host} with {attempt.get('source', 'the entered login')}"
                         + (" (fallback)" if number else ""))
            if getattr(transport, "legacy", False):
                notes.append(f"{route.host} only offers older SSH algorithms (SHA-1 key exchange / ssh-rsa); "
                             "connected with those. Upgrading its SSH configuration is recommended.")
            break
        except TerminalError as failure:
            error = failure
            if number + 1 < len(attempts):
                notes.append(f"{route.host} rejected {attempt.get('source', 'the login')}; trying the fallback login")
    if transport is None:
        raise TerminalError(str(error), clearable=bool(route.line and "rejected" not in str(error)))
    stream = open_shell(transport, cols, rows)
    greeting = ""
    try:
        if route.device_attempts:
            index, greeting = login_device(stream, route.device_attempts, route.enable_password, timeout + 10, on_output)
            notes.append(f"Logged in to the device with {route.device_attempts[index].get('source', 'a stored login')}"
                         + (" (fallback)" if index else ""))
        elif route.kind == "device":
            # SSH has already authenticated; escalate if an enable password is stored.
            time.sleep(0.5)
            first, _ = read_until_prompt(stream, 8, on_output=on_output)
            greeting = first
            if route.enable_password and clean(first).rstrip().endswith(">"):
                escalate(stream, route.enable_password, on_output)
    except TerminalError:
        stream.close()
        raise
    except EOFError:
        stream.close()
        raise TerminalError("The connection closed during login", clearable=bool(route.line)) from None
    return Connection(stream, notes, greeting)


def _connect_telnet(route: Route, timeout: float, on_output, attempts: list) -> Connection:
    """Telnet to the console server (or straight to a line on it). A line needs no login on the terminal server; the
    console server's own command line does, and the device behind a line gets the scripted device login."""
    stream = open_telnet(route.host, route.port, timeout, refused_retries=6 if route.kind == "console_port" else 0)
    notes = [f"Connected to {route.host}:{route.port} with Telnet (not encrypted: logins are sent in clear text)"]
    greeting = ""
    try:
        if route.kind == "console_server" and route.scripted:
            index, greeting = login_device(stream, attempts, route.server_enable, timeout + 10, on_output)
            notes.append(f"Logged in to {route.host} with {attempts[index].get('source', 'the entered login')}"
                         + (" (fallback)" if index else ""))
        elif route.kind == "console_port":
            seed = ""
            if route.line_login:
                index, seed = login_terminal_server(stream, attempts, timeout, on_output)
                notes.append(f"Logged in to the terminal server with {attempts[index].get('source', 'the entered login')}"
                             + (" (fallback)" if index else ""))
            if route.device_attempts:
                index, greeting = login_device(stream, route.device_attempts, route.enable_password, timeout + 10,
                                               on_output, seed)
                notes.append(f"Logged in to the device with {route.device_attempts[index].get('source', 'a stored login')}"
                             + (" (fallback)" if index else ""))
    except TerminalError:
        stream.close()
        raise
    except EOFError:
        stream.close()
        raise TerminalError("The connection closed during login", clearable=bool(route.line)) from None
    return Connection(stream, notes, greeting)


def clear_line(route: Route, timeout: float = 20) -> str:
    """Log in to the route's console server and run its clear command for the route's line."""
    server = route.server
    template = (server.get("extra") or {}).get("clear_command", "")
    if not template:
        raise TerminalError("No clear command is configured for this console server (Inventory > Console Servers)")
    if not route.line:
        raise TerminalError("Set the Line on this console connection (Inventory > Console Servers) to clear it")
    if not inventory.PORT_RE.fullmatch(route.line):
        raise TerminalError("The port is not a valid line to clear")
    command = template.replace("{line}", route.line).replace("{port}", route.line)
    protocol, port = server_endpoint(server)
    server_route = Route(label=server["name"], host=server["address"], port=port, protocol=protocol,
                         attempts=route.attempts, enable_password=route.server_enable, kind="console_server",
                         server=server, server_enable=route.server_enable)
    connection = connect_route(server_route, timeout)
    transcript = ""
    try:
        stream = connection.stream
        if not clean(connection.greeting).rstrip().endswith("#") and route.server_enable:
            escalate(stream, route.server_enable)
        stream.write(command + "\r")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            chunk = stream.read(0.4)
            transcript += chunk
            cleaned = clean(transcript)
            if CONFIRM.search(cleaned[-80:]):
                stream.write("\r")
                transcript += "\n"
                deadline = time.monotonic() + 8
            elif chunk == "" and is_prompt(cleaned.split("\n")[-1] if cleaned else "") and len(cleaned) > len(command):
                break
        stream.write("exit\r")
    finally:
        connection.close()
    return clean(transcript)


class SessionLog:
    """Append-only log in the user's own folder; known passwords are replaced before anything is written."""

    def __init__(self, path: Path, secrets: list[str]):
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path = path
        self.secrets = [secret for secret in secrets if secret]
        self.lock = threading.Lock()
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self.stream = os.fdopen(descriptor, "a", encoding="utf-8")

    def write(self, text: str) -> None:
        text = clean(text)
        for secret in self.secrets:
            text = text.replace(secret, "[REDACTED]")
        with self.lock:
            self.stream.write(text)
            self.stream.flush()

    def close(self) -> None:
        with self.lock:
            self.stream.close()


def log_path(directory: Path, label: str) -> Path:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", label).strip("_")[:60] or "session"
    return directory / f"{safe}-{time.strftime('%Y%m%d-%H%M%S')}.log"


def list_targets(store) -> list[dict]:
    """Everything that can be opened: switches, firewalls, console servers and console ports."""
    rows = []
    for kind, label in (("switch", "Switch"), ("firewall", "Firewall"), ("console_server", "Console server")):
        for device in store.devices(kind):
            rows.append({"id": f"device:{device['id']}", "type": "device" if kind != "console_server" else "console_server",
                         "kind_label": label, "name": device["name"], "address": device["address"],
                         "detail": " ".join(part for part in (device["vendor"], device["model"], device["os"]) if part),
                         "device_id": device["id"], "label": device["name"]})
    for connection in store.connections():
        server = store.device(connection["console_id"])
        rows.append({"id": f"port:{connection['id']}", "type": "console_port", "kind_label": "Console port",
                     "name": f"{connection['console_name']} port {connection['port']}",
                     "address": server["address"] if server else "",
                     "detail": f"{connection['item_kind']}: {connection['item_name']}", "server_id": connection["console_id"],
                     "port": connection["port"], "line": connection.get("line", ""), "item_id": connection["item_id"],
                     "label": f"{connection['item_name']} (console {connection['console_name']} {connection['port']})"})
    return rows


class ShellSession:
    """An interactive connection: a reader thread feeds output to ``on_output``; keystrokes go to the device."""

    def __init__(self, connection: Connection, on_output: Callable[[str], None], on_closed: Callable[[], None]):
        self.connection, self.on_output, self.on_closed = connection, on_output, on_closed
        self.last_input = time.monotonic()
        self.closed = threading.Event()
        self.thread = threading.Thread(target=self._read, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def _read(self) -> None:
        try:
            while not self.closed.is_set():
                chunk = self.connection.stream.read(0.5)
                if chunk:
                    self.on_output(chunk)
        except EOFError:
            pass
        except Exception:
            pass
        finally:
            was_open = not self.closed.is_set()
            self.closed.set()
            self.connection.close()
            if was_open:
                self.on_closed()

    def send(self, text: str) -> None:
        self.last_input = time.monotonic()
        if not self.closed.is_set():
            self.connection.stream.write(text)

    def keepalive(self, idle_seconds: float) -> bool:
        """Send the keepalive when the user has been idle; True when it was sent."""
        if self.closed.is_set() or time.monotonic() - self.last_input < idle_seconds:
            return False
        self.connection.stream.write(KEEPALIVE)
        self.last_input = time.monotonic()
        return True

    def resize(self, cols: int, rows: int) -> None:
        self.connection.stream.resize(cols, rows)

    def close(self) -> None:
        was_open = not self.closed.is_set()
        self.closed.set()
        self.connection.close()
        return was_open


def probe(host: str, port: int, username: str = "", seconds: int = 20, telnet: bool = False) -> None:
    """Command-line check of one endpoint: connect (SSH with the older-algorithm retry, or Telnet), open a shell and
    print everything the far side sends, as raw text, so a silent or oddly prompting console can be diagnosed."""
    if telnet:
        stream = open_telnet(host, port, 20, refused_retries=6)
        print(f"Telnet connected to {host}:{port}")
    else:
        import getpass

        password = getpass.getpass(f"Password for {username}@{host}:{port}: ")
        try:
            transport = open_transport(host, port, username, password, 20, refused_retries=6)
        except TerminalError as error:
            raise SystemExit(f"Could not log in: {error}") from None
        print(f"SSH up: kex={transport.kex_engine.name} hostkey={transport.host_key_type} "
              f"cipher={transport.local_cipher} legacy={transport.legacy}")
        stream = open_shell(transport)
    start, wakes = time.monotonic(), [1, 4, 8]
    try:
        while time.monotonic() - start < seconds:
            if wakes and time.monotonic() - start >= wakes[0]:
                wakes.pop(0)
                stream.write("\r")
                print(f"[{time.monotonic() - start:5.1f}s] sent Enter")
            chunk = stream.read(0.5)
            if chunk:
                print(f"[{time.monotonic() - start:5.1f}s] received {chunk!r}")
    except EOFError:
        print("The far side closed the connection")
    finally:
        stream.close()
    print("Done")


if __name__ == "__main__":
    import sys

    arguments = sys.argv[2:]
    usage = "usage: python3 terminal.py probe ssh <host> <port> <username> [seconds]\n       python3 terminal.py probe telnet <host> <port> [seconds]"
    try:
        if sys.argv[1] != "probe":
            raise ValueError
        if arguments[0] == "ssh":
            probe(arguments[1], int(arguments[2]), arguments[3], int(arguments[4]) if len(arguments) > 4 else 20)
        elif arguments[0] == "telnet":
            probe(arguments[1], int(arguments[2]), "", int(arguments[3]) if len(arguments) > 3 else 20, telnet=True)
        else:
            raise ValueError
    except (IndexError, ValueError):
        raise SystemExit(usage) from None
