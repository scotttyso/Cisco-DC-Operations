#!/usr/bin/env python3
"""Keep the bundled ACI Pre-Upgrade Validation Script at the latest upstream release.

  --check   exit 1 when a newer upstream release exists (used by the release workflow)
  (default) download the latest release's script into aci-scripts/ and record its version
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

PROJECT_DIR = Path(__file__).resolve().parents[2]
SCRIPT_DIR = PROJECT_DIR / "aci-scripts"
SCRIPT_NAME = "aci-preupgrade-validation-script.py"
REPOSITORY = "datacenter/ACI-Pre-Upgrade-Validation-Script"
TAG_PATTERN = re.compile(r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?")


def fetch(url: str, accept: str = "*/*") -> bytes:
    request = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "cisco-dc-operations-release"})
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def latest_tag() -> str:
    payload = json.loads(fetch(f"https://api.github.com/repos/{REPOSITORY}/releases/latest",
                               "application/vnd.github+json"))
    tag = payload.get("tag_name", "")
    if not isinstance(tag, str) or not TAG_PATTERN.fullmatch(tag):
        raise ValueError(f"Unsupported upstream release tag: {tag!r}")
    return tag


def bundled_tag(directory: Path = SCRIPT_DIR) -> str:
    return (directory / "PUV_VERSION").read_text(encoding="utf-8").strip()


def script_version(text: str) -> str:
    match = re.search(r'^SCRIPT_VERSION\s*=\s*"([^"]+)"', text, re.MULTILINE)
    if not match:
        raise ValueError("Downloaded script has no SCRIPT_VERSION")
    return match[1]


def update(tag: str, directory: Path = SCRIPT_DIR) -> None:
    text = fetch(f"https://raw.githubusercontent.com/{REPOSITORY}/{tag}/{SCRIPT_NAME}").decode("utf-8")
    if script_version(text) != tag:
        raise ValueError(f"Upstream {tag} reports SCRIPT_VERSION {script_version(text)}; refusing to bundle it")
    compile(text, SCRIPT_NAME, "exec")
    (directory / SCRIPT_NAME).write_text(text, encoding="utf-8", newline="\n")
    (directory / "PUV_VERSION").write_text(tag + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="Only report whether the bundled copy is current")
    args = parser.parse_args(argv)
    try:
        latest, bundled = latest_tag(), bundled_tag()
        installed = script_version((SCRIPT_DIR / SCRIPT_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError, urllib.error.URLError) as error:
        print(f"ERROR: Cannot compare ACI Pre-Upgrade Validation Script versions: {error}", file=sys.stderr)
        return 2
    if installed != bundled:
        print(f"ERROR: aci-scripts/PUV_VERSION ({bundled}) does not match the bundled script ({installed}).",
              file=sys.stderr)
        return 1
    if latest == bundled:
        print(f"ACI Pre-Upgrade Validation Script {bundled} is the latest upstream release.")
        return 0
    if args.check:
        print(f"ERROR: Bundled ACI Pre-Upgrade Validation Script is {bundled}, but upstream released {latest}. "
              "Run automation-appliance/scripts/update_puv_script.py, review the diff, test, and commit "
              "before publishing a release.", file=sys.stderr)
        return 1
    update(latest)
    print(f"Updated the bundled ACI Pre-Upgrade Validation Script {bundled} -> {latest}. Review and test it.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
