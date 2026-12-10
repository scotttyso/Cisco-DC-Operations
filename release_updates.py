"""Discover published GitHub releases and produce administrator CLI instructions."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from pathlib import Path

import requests


REPOSITORY = "scotttyso/Cisco-DC-Operations"
RELEASES_API = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"
VERSION_FILE = Path(__file__).with_name("VERSION")
TAG_PATTERN = re.compile(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\Z")
UPDATER = Path("/usr/local/sbin/cisco-dc-update")
REQUEST_FILE = Path("/var/lib/cisco-dc-automation/update-request")
REQUEST_UNIT = "cisco-dc-update-request.path"
REQUEST_UNIT_FILE = Path("/etc/systemd/system") / REQUEST_UNIT
UPDATE_LOG_DIR = Path("/var/log/cisco-dc-update")


def installed_version() -> str:
    try:
        return VERSION_FILE.read_text(encoding="utf-8").strip() or "development"
    except OSError:
        return "development"


def release_details(payload: dict) -> dict:
    tag = payload.get("tag_name", "")
    if not isinstance(tag, str) or not TAG_PATTERN.fullmatch(tag):
        raise ValueError("Latest GitHub release has an unsupported version tag")
    assets = {asset.get("name"): asset for asset in payload.get("assets", []) if isinstance(asset, dict)}
    archive_name = f"cisco-dc-operations-{tag}.tar.gz"
    checksum_name = archive_name + ".sha256"
    if archive_name not in assets or checksum_name not in assets:
        raise ValueError("Latest release is missing its source archive or SHA-256 checksum")
    return {"tag": tag, "name": str(payload.get("name") or tag),
            "url": f"https://github.com/{REPOSITORY}/releases/tag/{tag}",
            "published_at": payload.get("published_at", ""),
            "notes": str(payload.get("body") or "No release notes provided."),
            "archive_name": archive_name, "checksum_name": checksum_name}


def latest_release(timeout: float = 10.0) -> dict:
    response = requests.get(RELEASES_API, headers={"Accept": "application/vnd.github+json"}, timeout=timeout)
    if response.status_code == 404:
        raise ValueError("No published releases found for this repository yet")
    response.raise_for_status()
    return release_details(response.json())


def install_instructions(tag: str) -> str:
    if not TAG_PATTERN.fullmatch(tag):
        raise ValueError("Invalid release version")
    return f'''# Finish ALL active jobs and use a trusted published release.
# Run these commands on the application server from a normal admin shell.
# The updater verifies SHA-256, confirms the outage, backs up code/state/key,
# runs install.sh, and validates the service. Failures leave it stopped.
sudo /usr/local/sbin/cisco-dc-update --version {tag}
'''

def updater_available() -> bool:
    """The UI can request updates on a standard install whose root path unit watches for requests."""
    if not (UPDATER.is_file() and REQUEST_UNIT_FILE.is_file() and os.access(REQUEST_FILE.parent, os.W_OK)):
        return False
    try:
        return subprocess.run(["systemctl", "is-active", "--quiet", REQUEST_UNIT], stdin=subprocess.DEVNULL,
                              timeout=15, check=False).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def request_update(tag: str, username: str) -> None:
    """Queue a release install; the root-owned path unit validates the tag and runs cisco-dc-update."""
    if not TAG_PATTERN.fullmatch(tag):
        raise ValueError("Invalid release version")
    payload = json.dumps({"version": tag, "requested_by": username[:64], "requested_at": int(time.time())})
    temporary = REQUEST_FILE.with_name(f".{REQUEST_FILE.name}.{os.getpid()}")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            stream.write(payload)
        try:
            # A hard link never replaces an existing request, and the path unit only sees a complete file.
            os.link(temporary, REQUEST_FILE)
        except FileExistsError:
            raise ValueError("An update has already been requested") from None
    finally:
        temporary.unlink(missing_ok=True)


def latest_update_log(limit: int = 60000) -> tuple[str, str]:
    """(file name, tail of the text) of the newest update log, or ("", "")."""
    try:
        logs = sorted(UPDATE_LOG_DIR.glob("update-*.log"), key=lambda path: path.stat().st_mtime)
    except OSError:
        return "", ""
    if not logs:
        return "", ""
    try:
        data = logs[-1].read_bytes()[-limit:]
    except OSError:
        return logs[-1].name, ""
    return logs[-1].name, data.decode("utf-8", "replace")
