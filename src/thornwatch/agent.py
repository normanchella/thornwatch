"""Run Thornwatch at login as a per-user launchd agent (no admin rights needed)."""

from __future__ import annotations

import os
import plistlib
import subprocess
import sys
from pathlib import Path

from . import config

LABEL = "garden.eterna.thornwatch"


def plist_path() -> Path:
    return Path.home() / "Library" / "LaunchAgents" / f"{LABEL}.plist"


def build_plist() -> dict:
    home = config.home()
    return {
        "Label": LABEL,
        "ProgramArguments": [sys.executable, "-m", "thornwatch", "watch"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "ProcessType": "Background",
        "LowPriorityIO": True,
        "StandardOutPath": str(home / "watch.log"),
        "StandardErrorPath": str(home / "watch.log"),
        "EnvironmentVariables": {
            "PATH": "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin",
            "PYTHONUNBUFFERED": "1",  # otherwise launchd shows an empty log until the buffer fills
        },
    }


def _domain() -> str:
    return f"gui/{os.getuid()}"


def is_installed() -> bool:
    return plist_path().exists()


def install() -> Path:
    path = plist_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(plistlib.dumps(build_plist()))
    subprocess.run(["launchctl", "bootout", f"{_domain()}/{LABEL}"], capture_output=True)
    subprocess.run(["launchctl", "bootstrap", _domain(), str(path)], check=True, capture_output=True)
    return path


def uninstall() -> None:
    subprocess.run(["launchctl", "bootout", f"{_domain()}/{LABEL}"], capture_output=True)
    plist_path().unlink(missing_ok=True)
