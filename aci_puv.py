"""Run the bundled ACI Pre-Upgrade Validation Script on an APIC over SSH and collect its results.

The upstream script only works on an APIC (it queries the local API with icurl), so this module copies it to the
APIC, runs it with a pseudo-terminal, answers its credential prompts without putting the password on a command
line, streams the output, and downloads the result bundle.
"""

from __future__ import annotations

import os
import re
import shlex
import socket
import threading
import time
from pathlib import Path
from typing import Callable

SCRIPT_DIR = Path(os.environ.get("DC_ACI_SCRIPTS_DIR", Path(__file__).resolve().parent / "aci-scripts"))
SCRIPT_NAME = "aci-preupgrade-validation-script.py"
REMOTE_DIR = "/data/techsupport"
UPSTREAM = "https://github.com/datacenter/ACI-Pre-Upgrade-Validation-Script"
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\r")
USERNAME_PROMPT = "Enter username for APIC login"
PASSWORD_PROMPT = "Enter password for corresponding User"
DEFAULT_TIMEOUT = 600
TARGET_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.()-]{0,63}")


def bundled_version() -> str:
    try:
        match = re.search(r'^SCRIPT_VERSION\s*=\s*"([^"]+)"', (SCRIPT_DIR / SCRIPT_NAME).read_text(encoding="utf-8"),
                          re.MULTILINE)
    except OSError:
        return "unavailable"
    return match[1] if match else "unavailable"


def script_username(username: str, domain: str = "local") -> str:
    """The upstream script asks for apic#DOMAIN\\\\USER (two backslashes) when a non-default login domain is used."""
    if not domain or domain.casefold() == "local" or "#" in username or ":" in username:
        return username
    return f"apic#{domain}\\\\{username}"


def validate_target(version: str) -> str:
    version = (version or "").strip()
    if not TARGET_PATTERN.fullmatch(version):
        raise ValueError("Select or enter a target APIC version such as 6.1(3f)")
    return version


def target_versions(client) -> list[str]:
    """APIC image names in the firmware repository, the values the script's target-version prompt lists."""
    records = client.get_class(
        "firmwareFirmware", 'and(wcard(firmwareFirmware.isoname,"aci-apic"),eq(firmwareFirmware.type,"controller"))')
    return sorted({record["isoname"] for record in records if record.get("isoname")})


def parse_summary(text: str) -> dict[str, int]:
    section = text.split("=== Summary Result ===", 1)
    if len(section) < 2:
        return {}
    summary = {}
    for line in section[1].splitlines():
        match = re.fullmatch(r"\s*(.+?)\s*:\s*(\d+)\s*", line)
        if match:
            summary[match[1]] = int(match[2])
    return summary


class PuvRun:
    def __init__(self, host: str, ssh_username: str, script_user: str, password: str, target: str,
                 api_only: bool, timeout: int, directory: Path, connect: Callable | None = None,
                 cleanup: bool = True):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", host or ""):
            raise ValueError("Invalid APIC hostname")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 60 <= timeout <= 7200:
            raise ValueError("Script timeout must be between 60 and 7200 seconds")
        if not password or not ssh_username:
            raise ValueError("Save a username and password for this APIC first")
        self.host, self.ssh_username, self.script_user, self.password = host, ssh_username, script_user, password
        self.target, self.api_only, self.timeout = validate_target(target), api_only, timeout
        self.directory, self.cleanup = directory, cleanup
        self.connect = connect or self._connect
        self.script = SCRIPT_DIR / SCRIPT_NAME
        if not self.script.is_file():
            raise ValueError(f"Bundled script not found: {self.script}. Set DC_ACI_SCRIPTS_DIR.")

    def _connect(self):
        import paramiko
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(self.host, port=22, username=self.ssh_username, password=self.password, timeout=20,
                       banner_timeout=20, auth_timeout=20, allow_agent=False, look_for_keys=False)
        return client

    def command(self) -> str:
        script = f"{REMOTE_DIR}/{SCRIPT_NAME}"
        arguments = ["-t", self.target, "--timeout", str(self.timeout)] + (["-a"] if self.api_only else [])
        return (f"cd {REMOTE_DIR} && if command -v python3 >/dev/null 2>&1; then PY=python3; else PY=python; fi; "
                f"$PY {script} {shlex.join(arguments)}")

    def redact(self, text: str) -> str:
        return text.replace(self.password, "[REDACTED]") if self.password else text

    def run(self, notify: Callable[[str], None], cancel: threading.Event | None = None) -> dict:
        self.directory.mkdir(parents=True, exist_ok=False, mode=0o700)
        console = self.directory / "console.log"
        client = sftp = channel = None
        output = []
        remote_script = f"{REMOTE_DIR}/{SCRIPT_NAME}"
        bundle_remote = bundle_local = None
        status = None
        try:
            notify(f"Connecting to {self.host} over SSH...")
            client = self.connect()
            sftp = client.open_sftp()
            sftp.put(str(self.script), remote_script)
            sftp.chmod(remote_script, 0o700)
            notify(f"Copied the bundled script {bundled_version()} to {REMOTE_DIR}; running checks...")
            channel = client.get_transport().open_session()
            channel.get_pty(width=220, height=50)
            channel.exec_command(self.command())
            channel.settimeout(1.0)
            sent = set()
            pending = ""
            deadline = time.monotonic() + self.timeout + 300
            while True:
                if cancel is not None and cancel.is_set():
                    channel.close()
                    notify("Cancelled; closing the SSH session.")
                    status = -15
                    break
                if time.monotonic() > deadline:
                    channel.close()
                    raise RuntimeError("The script did not finish within its timeout plus five minutes")
                try:
                    chunk = channel.recv(65536)
                except (socket.timeout, TimeoutError):
                    chunk = None
                if chunk is not None and not chunk:
                    break
                if chunk:
                    pending += ANSI.sub("", chunk.decode("utf-8", errors="replace"))
                    if not self.api_only:
                        for prompt, key, answer in ((USERNAME_PROMPT, "user", self.script_user),
                                                    (PASSWORD_PROMPT, "password", self.password)):
                            if prompt in pending and key not in sent:
                                sent.add(key)
                                channel.send(answer + "\n")
                    *lines, pending = pending.split("\n")
                    for line in lines:
                        line = self.redact(line)
                        output.append(line)
                        notify(line)
            if pending.strip():
                output.append(self.redact(pending))
                notify(self.redact(pending))
            if status is None:
                status = channel.recv_exit_status()
            text = "\n".join(output)
            match = re.search(r"Result Bundle:\s*(\S+\.tgz)", text)
            if match and status != -15:
                bundle_remote = match[1] if match[1].startswith("/") else f"{REMOTE_DIR}/{match[1]}"
                if bundle_remote.startswith(REMOTE_DIR + "/") and "/../" not in bundle_remote:
                    bundle_local = self.directory / Path(bundle_remote).name
                    sftp.get(bundle_remote, str(bundle_local))
                    bundle_local.chmod(0o600)
                    notify(f"Downloaded result bundle {bundle_local.name}")
            return {"status": status, "summary": parse_summary(text), "console": console,
                    "bundle": bundle_local, "text": text}
        finally:
            if sftp is not None and self.cleanup:
                for remote in (remote_script, bundle_remote):
                    if remote:
                        try:
                            sftp.remove(remote)
                        except OSError:
                            pass
            for closing in (channel, sftp, client):
                if closing is not None:
                    try:
                        closing.close()
                    except Exception:
                        pass
            console.write_text(self.redact("\n".join(output)) + "\n", encoding="utf-8")
            console.chmod(0o600)
