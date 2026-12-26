"""A download the engine could not scan is tried again, and the user is told."""

import queue

import pytest

from thornwatch import watcher
from thornwatch.config import Config
from thornwatch.store import Verdict


class _NoWaitQueue(queue.Queue):
    def get(self, block=True, timeout=None):
        return super().get(block=False)


class _Guard:
    """Fails the first `failures` scans of each file, as a slow-starting clamd does."""

    def __init__(self, cfg, failures):
        self.cfg = cfg
        self.failures = failures
        self.calls = []
        self.engine = type("Engine", (), {"proc": None, "stop": lambda self: None})()

    def inspect(self, path):
        self.calls.append(path.name)
        if self.calls.count(path.name) <= self.failures:
            return Verdict(path=path, status="error", detail="clamd did not become ready in time")
        return Verdict(path=path, status="clean")


def _run(monkeypatch, folder, names, failures):
    """Drive watch() through three simulated hours with `names` arriving at the start."""
    for name in names:
        (folder / name).write_text("data")

    class Observer:
        def schedule(self, handler, *_args, **_kwargs):
            self.handler = handler

        def start(self):
            for name in names:
                self.handler._offer(str(folder / name))

        def stop(self):
            pass

        def join(self):
            pass

    clock = [0.0]

    def tick():
        clock[0] += 5
        if clock[0] > 3 * 3600:
            raise KeyboardInterrupt
        return clock[0]

    told = []
    monkeypatch.setattr(watcher, "Observer", Observer)
    monkeypatch.setattr(watcher.queue, "Queue", _NoWaitQueue)
    monkeypatch.setattr(watcher.time, "monotonic", tick)
    monkeypatch.setattr(watcher, "notify", lambda title, message: told.append(message), raising=False)
    guard = _Guard(Config(watch_paths=[folder], settle_seconds=0), failures)
    watcher.watch(guard, log=lambda _line: None)
    return guard, told


def test_unscanned_file_is_tried_again(monkeypatch, tmp_path):
    guard, told = _run(monkeypatch, tmp_path, ["a.zip"], failures=1)
    assert guard.calls == ["a.zip", "a.zip"]
    assert len(told) == 1 and "a.zip" in told[0]


def test_one_notice_for_a_whole_outage(monkeypatch, tmp_path):
    guard, told = _run(monkeypatch, tmp_path, ["a.docx", "b.docx", "c.docx"], failures=1)
    assert sorted(guard.calls) == sorted(["a.docx", "b.docx", "c.docx"] * 2)
    assert len(told) == 1


def test_retries_are_bounded(monkeypatch, tmp_path):
    guard, told = _run(monkeypatch, tmp_path, ["a.zip"], failures=99)
    assert len(guard.calls) == 1 + watcher.RETRY_LIMIT
    assert len(told) == 1
