#!/usr/bin/env python3
"""Keep the Warden version in sync across Rust, web and release metadata.

Usage:
  scripts/version.py check
  scripts/version.py set 1.2.3
  scripts/version.py bump patch|minor|major

The `VERSION` file is the source of truth. The script updates Cargo.toml,
Cargo.lock, web/package.json and web/package-lock.json.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION_FILE = ROOT / "VERSION"
CARGO_TOML = ROOT / "Cargo.toml"
CARGO_LOCK = ROOT / "Cargo.lock"
PACKAGE_JSON = ROOT / "web" / "package.json"
PACKAGE_LOCK = ROOT / "web" / "package-lock.json"

SEMVER = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def read_version() -> str:
    value = VERSION_FILE.read_text().strip()
    if not SEMVER.match(value):
        raise SystemExit(f"invalid VERSION: {value!r}")
    return value


def next_version(current: str, mode: str) -> str:
    if SEMVER.match(mode):
        return mode
    major, minor, patch = (int(part) for part in SEMVER.match(current).groups())
    if mode == "major":
        return f"{major + 1}.0.0"
    if mode == "minor":
        return f"{major}.{minor + 1}.0"
    if mode == "patch":
        return f"{major}.{minor}.{patch + 1}"
    raise SystemExit("mode must be patch, minor, major, or an explicit X.Y.Z")


def replace_cargo_workspace_version(version: str) -> None:
    text = CARGO_TOML.read_text()
    updated, count = re.subn(
        r'(\[workspace\.package\]\nversion = ")[^"]+(")',
        lambda match: match.group(1) + version + match.group(2),
        text,
        count=1,
    )
    if count != 1:
        raise SystemExit("could not update [workspace.package] version in Cargo.toml")
    CARGO_TOML.write_text(updated)


def replace_lockfile_versions(version: str) -> None:
    text = CARGO_LOCK.read_text()
    updated, count = re.subn(
        r'(?m)(\[\[package\]\]\nname = "warden(?:-[^"]+)?"\nversion = ")[^"]+(")',
        lambda match: match.group(1) + version + match.group(2),
        text,
    )
    if count == 0:
        raise SystemExit("could not find Warden packages in Cargo.lock")
    CARGO_LOCK.write_text(updated)


def write_json(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n")


def replace_web_versions(version: str) -> None:
    package = json.loads(PACKAGE_JSON.read_text())
    package["version"] = version
    write_json(PACKAGE_JSON, package)

    lock = json.loads(PACKAGE_LOCK.read_text())
    lock["version"] = version
    root = lock.get("packages", {}).get("")
    if isinstance(root, dict):
        root["version"] = version
    write_json(PACKAGE_LOCK, lock)


def cargo_workspace_version() -> str:
    match = re.search(
        r'(?ms)\[workspace\.package\].*?^version = "([^"]+)"',
        CARGO_TOML.read_text(),
    )
    if not match:
        raise SystemExit("could not read [workspace.package] version from Cargo.toml")
    return match.group(1)


def check() -> None:
    expected = read_version()
    problems: list[str] = []

    if cargo_workspace_version() != expected:
        problems.append(f"Cargo.toml workspace version is {cargo_workspace_version()}")

    lock_versions = re.findall(
        r'(?m)\[\[package\]\]\nname = "warden(?:-[^"]+)?"\nversion = "([^"]+)"',
        CARGO_LOCK.read_text(),
    )
    if any(value != expected for value in lock_versions):
        problems.append("Cargo.lock has mismatched Warden package versions")

    package = json.loads(PACKAGE_JSON.read_text())
    if package.get("version") != expected:
        problems.append(f"web/package.json version is {package.get('version')}")

    lock = json.loads(PACKAGE_LOCK.read_text())
    if lock.get("version") != expected:
        problems.append(f"web/package-lock.json version is {lock.get('version')}")
    root = lock.get("packages", {}).get("")
    if isinstance(root, dict) and root.get("version") != expected:
        problems.append('web/package-lock.json packages[""].version is mismatched')

    if problems:
        raise SystemExit("version mismatch:\n- " + "\n- ".join(problems))
    print(f"version OK: {expected}")


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    command = sys.argv[1]
    if command == "check":
        check()
        return
    if command == "set":
        if len(sys.argv) != 3 or not SEMVER.match(sys.argv[2]):
            raise SystemExit("usage: scripts/version.py set X.Y.Z")
        version = sys.argv[2]
    elif command == "bump":
        mode = sys.argv[2] if len(sys.argv) == 3 else "patch"
        version = next_version(read_version(), mode)
    else:
        raise SystemExit(__doc__)

    VERSION_FILE.write_text(version + "\n")
    replace_cargo_workspace_version(version)
    replace_lockfile_versions(version)
    replace_web_versions(version)
    print(version)


if __name__ == "__main__":
    main()
