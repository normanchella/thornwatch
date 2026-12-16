"""Event log (SQLite) and the quarantine vault."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import stat
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from . import config


@dataclass
class Verdict:
    path: Path
    status: str  # clean | caution | infected | skipped | error
    sha256: str = ""
    signature: str = ""
    detail: str = ""
    origin: list[str] = field(default_factory=list)
    quarantine_id: str = ""
    scanned: bool = True  # False when ClamAV did not look at the file (too large)


# --- event log -------------------------------------------------------------

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT,
    status TEXT NOT NULL,
    signature TEXT,
    detail TEXT,
    quarantine_id TEXT
)
"""


def _db() -> sqlite3.Connection:
    conn = sqlite3.connect(config.db_path())
    conn.execute(_SCHEMA)
    return conn


def record(verdict: Verdict) -> None:
    with _db() as conn:
        conn.execute(
            "INSERT INTO events (ts, path, sha256, status, signature, detail, quarantine_id) VALUES (?,?,?,?,?,?,?)",
            (
                time.time(),
                str(verdict.path),
                verdict.sha256,
                verdict.status,
                verdict.signature,
                verdict.detail,
                verdict.quarantine_id,
            ),
        )


def recent(limit: int = 20) -> list[dict]:
    with _db() as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


# --- quarantine ------------------------------------------------------------


class QuarantineError(RuntimeError):
    pass


def quarantine(verdict: Verdict) -> str:
    """Move an infected file into the vault. Returns the quarantine id."""
    qid = uuid.uuid4().hex[:10]
    vault = config.quarantine_dir()
    blob = vault / f"{qid}.blob"
    original_mode = stat.S_IMODE(verdict.path.stat().st_mode)
    meta = {
        "id": qid,
        "original_path": str(verdict.path),
        "original_mode": original_mode,
        "sha256": verdict.sha256,
        "signature": verdict.signature,
        "origin": verdict.origin,
        "quarantined_at": time.time(),
    }
    shutil.move(str(verdict.path), blob)
    os.chmod(blob, 0o400)  # no execute bit, read-only, no extension
    (vault / f"{qid}.json").write_text(json.dumps(meta, indent=2))
    return qid


def list_quarantined() -> list[dict]:
    vault = config.quarantine_dir()
    items = [json.loads(p.read_text()) for p in vault.glob("*.json")]
    return sorted(items, key=lambda m: m["quarantined_at"], reverse=True)


def _find(qid: str) -> tuple[Path, Path, dict]:
    vault = config.quarantine_dir()
    meta_path, blob = vault / f"{qid}.json", vault / f"{qid}.blob"
    if not meta_path.exists() or not blob.exists():
        raise QuarantineError(f"No quarantined item with id {qid!r}")
    return meta_path, blob, json.loads(meta_path.read_text())


def restore(qid: str) -> Path:
    meta_path, blob, meta = _find(qid)
    dest = Path(meta["original_path"])
    if dest.exists():
        dest = dest.with_name(dest.name + ".restored")
    dest.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(blob, 0o600)
    shutil.move(str(blob), dest)
    os.chmod(dest, meta.get("original_mode", 0o644))
    meta_path.unlink()
    return dest


def delete(qid: str) -> None:
    meta_path, blob, _ = _find(qid)
    os.chmod(blob, 0o600)
    blob.unlink()
    meta_path.unlink()
