"""A notice that cannot be delivered must never take the watcher down."""

import subprocess

import pytest

from thornwatch import notify as module


@pytest.mark.parametrize(
    "error",
    [subprocess.TimeoutExpired("osascript", 10), FileNotFoundError("osascript")],
    ids=["slow", "missing"],
)
def test_notify_swallows_delivery_failures(monkeypatch, error):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(module.subprocess, "run", fail)

    module.notify("title", "message")
