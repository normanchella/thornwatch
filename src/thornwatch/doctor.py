"""`thornwatch doctor`: a plain-language check of this Mac's protection."""

from __future__ import annotations

import plistlib
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from . import clamd, store
from .agent import is_installed


@dataclass
class Check:
    name: str
    level: str  # ok | warn | fail
    message: str


def _run(*cmd: str) -> str:
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return (result.stdout + result.stderr).strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return f"error: {exc}"


def check_gatekeeper() -> Check:
    out = _run("spctl", "--status")
    if "enabled" in out:
        return Check("Gatekeeper", "ok", "on: unsigned or unnotarised apps are blocked by default")
    return Check("Gatekeeper", "fail", f"off ({out}). Turn it on with `sudo spctl --global-enable`")


def check_sip() -> Check:
    out = _run("csrutil", "status")
    if "enabled" in out:
        return Check("System Integrity Protection", "ok", "on")
    return Check("System Integrity Protection", "fail", out)


def check_firewall() -> Check:
    out = _run("/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate")
    if "enabled" in out:
        return Check("Firewall", "ok", "on")
    return Check("Firewall", "warn", "off. System Settings > Network > Firewall")


def check_filevault() -> Check:
    out = _run("fdesetup", "status")
    if "On" in out:
        return Check("FileVault", "ok", "disk encryption is on")
    return Check("FileVault", "warn", "disk encryption is off. System Settings > Privacy & Security > FileVault")


def check_xprotect() -> Check:
    plist = Path("/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist")
    try:
        version = plistlib.loads(plist.read_bytes()).get("CFBundleShortVersionString", "?")
    except (OSError, plistlib.InvalidFileException):
        return Check("XProtect", "warn", "could not read its version")
    return Check("XProtect", "ok", f"Apple's built-in malware definitions, version {version}")


def check_clamav() -> list[Check]:
    checks = []
    if clamd.find_binary("clamd") is None:
        return [Check("ClamAV", "fail", "not installed. `brew install clamav`")]
    checks.append(Check("ClamAV", "ok", "installed"))
    db = clamd.signature_dir()
    if db is None:
        checks.append(Check("Signatures", "fail", "none found. Run `thornwatch update`"))
        return checks
    newest = max((p.stat().st_mtime for p in db.glob("daily.c?d")), default=0)
    age_days = (time.time() - newest) / 86400
    if newest == 0:
        checks.append(Check("Signatures", "fail", "no daily database. Run `thornwatch update`"))
    elif age_days > 3:
        checks.append(Check("Signatures", "warn", f"{age_days:.0f} days old. Run `thornwatch update`"))
    else:
        checks.append(Check("Signatures", "ok", f"updated {age_days:.1f} days ago"))
    return checks


def check_thornwatch() -> list[Check]:
    checks = []
    if is_installed():
        checks.append(Check("Thornwatch agent", "ok", "runs at login"))
    else:
        checks.append(Check("Thornwatch agent", "warn", "not running at login. `thornwatch install-agent`"))
    held = len(store.list_quarantined())
    checks.append(Check("Quarantine", "ok", f"{held} file{'s' if held != 1 else ''} held"))
    return checks


def run_all() -> list[Check]:
    return [
        check_gatekeeper(),
        check_sip(),
        check_xprotect(),
        check_firewall(),
        check_filevault(),
        *check_clamav(),
        *check_thornwatch(),
    ]
