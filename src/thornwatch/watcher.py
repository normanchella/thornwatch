"""Watch folders and scan files once they have finished arriving."""

from __future__ import annotations

import os
import queue
import time
from pathlib import Path
from typing import Callable

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from .guard import Guard, explain
from .notify import notify

PARTIAL_SUFFIXES = {".download", ".crdownload", ".part", ".partial", ".tmp", ".opdownload"}
RETRY_DELAY = 600  # seconds before a file that could not be scanned is tried again
RETRY_LIMIT = 3


def is_partial(path: str) -> bool:
    """Browser temp files and hidden files are skipped; the finished file arrives by rename."""
    name = os.path.basename(path)
    return name.startswith(".") or os.path.splitext(name)[1].lower() in PARTIAL_SUFFIXES


class Debouncer:
    """Releases a path only after its size has stopped changing for `settle` seconds."""

    def __init__(self, settle: float) -> None:
        self.settle = settle
        self._pending: dict[str, tuple[float, int]] = {}

    def touch(self, path: str, now: float) -> None:
        self._pending[path] = (now, -1)

    def __len__(self) -> int:
        return len(self._pending)

    def ready(self, now: float, size_of: Callable[[str], int | None]) -> list[str]:
        released = []
        for path, (last, size) in list(self._pending.items()):
            if now - last < self.settle:
                continue
            current = size_of(path)
            if current is None:  # vanished (renamed, deleted)
                del self._pending[path]
            elif current != size:  # still growing, or first sample
                self._pending[path] = (now, current)
            else:
                del self._pending[path]
                released.append(path)
        return released


def _size(path: str) -> int | None:
    try:
        return os.stat(path).st_size
    except OSError:
        return None


class _Handler(FileSystemEventHandler):
    def __init__(self, sink: "queue.Queue[str]") -> None:
        self.sink = sink

    def _offer(self, path: str) -> None:
        if not is_partial(path):
            self.sink.put(path)

    def on_created(self, event) -> None:
        if not event.is_directory:
            self._offer(event.src_path)

    def on_modified(self, event) -> None:
        if not event.is_directory:
            self._offer(event.src_path)

    def on_moved(self, event) -> None:
        if not event.is_directory:
            self._offer(event.dest_path)
            return
        # A whole folder moved in (an unzipped app, say): queue what is inside.
        for root, _dirs, files in os.walk(event.dest_path):
            for name in files:
                self._offer(os.path.join(root, name))


def watch(guard: Guard, *, log: Callable[[str], None] = print) -> None:
    sink: "queue.Queue[str]" = queue.Queue()
    observer = Observer()
    for folder in guard.cfg.watch_paths:
        observer.schedule(_Handler(sink), str(folder), recursive=True)
        log(f"watching {folder}")
    observer.start()

    debouncer = Debouncer(guard.cfg.settle_seconds)
    last_scan = time.monotonic()
    retry_at: dict[str, float] = {}
    retries: dict[str, int] = {}
    told = False  # one notice per outage, not one per file
    try:
        while True:
            try:
                path = sink.get(timeout=0.5)
                retry_at.pop(path, None)  # it changed or arrived again: start afresh
                retries.pop(path, None)
                debouncer.touch(path, time.monotonic())
                continue  # drain the queue before checking readiness
            except queue.Empty:
                pass
            now = time.monotonic()
            for path in [p for p, due in retry_at.items() if now >= due]:
                del retry_at[path]
                debouncer.touch(path, now)
            for path in debouncer.ready(time.monotonic(), _size):
                verdict = guard.inspect(Path(path))
                log(explain(verdict))
                last_scan = time.monotonic()
                if verdict.status == "error" and _size(path) is not None:
                    if retries.get(path, 0) < RETRY_LIMIT:
                        retries[path] = retries.get(path, 0) + 1
                        retry_at[path] = last_scan + RETRY_DELAY
                    if not told and guard.cfg.notify:
                        notify("Thornwatch could not scan a download", f"{explain(verdict)} I will try again.")
                        told = True
                elif verdict.status in ("clean", "infected"):
                    told = False
            idle = time.monotonic() - last_scan > guard.cfg.idle_timeout
            if idle and guard.engine.proc is not None and not len(debouncer):
                log("idle: stopping the ClamAV engine to free memory")
                guard.engine.stop()
    except KeyboardInterrupt:
        pass
    finally:
        observer.stop()
        observer.join()
        guard.engine.stop()
