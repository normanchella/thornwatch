"""Paths and settings.

Everything Thornwatch writes lives in one folder, so removing it is one `rm -rf`.
Set THORNWATCH_HOME to move it (the tests do this).
"""

from __future__ import annotations

import os
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


def home() -> Path:
    env = os.environ.get("THORNWATCH_HOME")
    path = Path(env) if env else Path.home() / "Library" / "Application Support" / "Thornwatch"
    path.mkdir(parents=True, exist_ok=True)
    return path


def quarantine_dir() -> Path:
    path = home() / "quarantine"
    path.mkdir(mode=0o700, exist_ok=True)
    return path


def db_path() -> Path:
    return home() / "thornwatch.db"


def socket_path() -> Path:
    # Unix socket paths are limited to ~100 characters on macOS.
    return home() / "clamd.sock"


def clamd_conf_path() -> Path:
    return home() / "clamd.conf"


def clamd_log_path() -> Path:
    return home() / "clamd.log"


def config_file() -> Path:
    return home() / "config.toml"


@dataclass
class Config:
    watch_paths: list[Path] = field(default_factory=lambda: [Path.home() / "Downloads"])
    settle_seconds: float = 2.0  # a file must stop changing for this long before it is scanned
    idle_timeout: int = 600  # seconds with no scans before the ClamAV engine is stopped
    max_file_mb: int = 200  # larger files are reported as skipped, never silently ignored
    notify: bool = True
    check_signatures: bool = True  # also ask macOS whether it trusts downloaded .pkg/.dmg files

    @classmethod
    def load(cls) -> "Config":
        cfg = cls()
        path = config_file()
        if not path.exists():
            return cfg
        data = tomllib.loads(path.read_text())
        if "watch_paths" in data:
            cfg.watch_paths = [Path(p).expanduser() for p in data["watch_paths"]]
        for key in ("settle_seconds", "idle_timeout", "max_file_mb", "notify", "check_signatures"):
            if key in data:
                setattr(cfg, key, data[key])
        return cfg
