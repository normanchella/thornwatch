"""The decision layer: scan a file, log it, quarantine it if infected, tell the user."""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

from . import assess, store
from .clamd import ClamavError, Engine
from .config import Config
from .notify import notify
from .store import Verdict


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def download_origin(path: Path) -> list[str]:
    """Where the file was downloaded from, as recorded by Safari/Chrome (may be empty)."""
    try:
        out = subprocess.run(
            ["mdls", "-raw", "-name", "kMDItemWhereFroms", str(path)],
            capture_output=True,
            text=True,
            timeout=10,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    return re.findall(r'"([^"]+)"', out)


def explain(v: Verdict) -> str:
    """One plain-English sentence for a verdict."""
    name = v.path.name
    if v.status == "clean":
        return f"{name}: no known threat found."
    if v.status == "caution":
        checked = "no known threat" if v.scanned else "not virus-scanned (too large)"
        return f"{name}: {checked}, but macOS does not trust it ({v.detail}). Open it only if you trust where it came from."
    if v.status == "infected":
        where = f" It came from {v.origin[0]}." if v.origin else ""
        moved = f" Moved to quarantine as {v.quarantine_id}." if v.quarantine_id else ""
        return f"{name} matches the known threat '{v.signature}'.{where}{moved}"
    if v.status == "skipped":
        return f"{name}: not scanned ({v.detail})."
    return f"{name}: could not be scanned ({v.detail})."


class Guard:
    def __init__(self, cfg: Config, engine: Engine | None = None) -> None:
        self.cfg = cfg
        self.engine = engine or Engine()

    def inspect(self, path: Path, *, quarantine: bool = True) -> Verdict:
        verdict = Verdict(path=path, status="error")
        try:
            size = path.stat().st_size
        except OSError as exc:
            verdict.detail = str(exc)
            return verdict
        if size > self.cfg.max_file_mb * 1024 * 1024:
            verdict.status = "skipped"
            verdict.scanned = False
            verdict.detail = f"larger than the {self.cfg.max_file_mb} MB limit"
            # Too big for ClamAV, but Apple's signature check is cheap and big installers are
            # exactly where it matters, so it still runs.
            self._check_trust(verdict, path)
            return self._finish(verdict)
        try:
            verdict.sha256 = sha256_of(path)
            verdict.status, detail = self.engine.scan(path)
        except (ClamavError, OSError) as exc:
            verdict.status, detail = "error", str(exc)
        if verdict.status == "infected":
            verdict.signature = detail
            verdict.origin = download_origin(path)
            if quarantine:
                verdict.quarantine_id = store.quarantine(verdict)
        else:
            verdict.detail = detail
        if verdict.status == "clean":
            self._check_trust(verdict, path)
        return self._finish(verdict)

    def _check_trust(self, verdict: Verdict, path: Path) -> None:
        """Downgrade a clean (or unscanned) installer to 'caution' if macOS does not trust it."""
        if not (self.cfg.check_signatures and assess.assessable(path)):
            return
        trust = assess.assess(path)
        if trust is not None and not trust.accepted:
            verdict.status = "caution"
            verdict.detail = trust.source or "rejected by Gatekeeper"

    def _finish(self, verdict: Verdict) -> Verdict:
        store.record(verdict)
        if self.cfg.notify and verdict.status == "infected":
            notify("Thornwatch blocked a file", explain(verdict))
        elif self.cfg.notify and verdict.status == "caution":
            notify("Thornwatch: check this installer", explain(verdict))
        return verdict
