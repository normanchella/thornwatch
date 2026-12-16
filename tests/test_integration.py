"""End to end against a real ClamAV. Skipped automatically when ClamAV is not installed."""

from pathlib import Path

import pytest

from thornwatch import clamd, store
from thornwatch.config import Config
from thornwatch.guard import Guard

from conftest import EICAR

pytestmark = pytest.mark.skipif(
    clamd.find_binary("clamd") is None or clamd.signature_dir() is None,
    reason="ClamAV and its signatures are not installed",
)


@pytest.fixture
def guard(tw_home):
    g = Guard(Config(notify=False))
    yield g
    g.engine.stop()


def test_clean_file_passes(guard, tmp_path):
    f = tmp_path / "notes.txt"
    f.write_text("nothing to see here")
    v = guard.inspect(f)
    assert v.status == "clean" and f.exists()
    assert len(v.sha256) == 64


def test_eicar_is_caught_and_quarantined(guard, tmp_path):
    f = tmp_path / "invoice.pdf.exe"
    f.write_text(EICAR)
    v = guard.inspect(f)
    assert v.status == "infected"
    assert "eicar" in v.signature.lower()
    assert not f.exists()  # moved out of the user's folder
    assert [m["id"] for m in store.list_quarantined()] == [v.quarantine_id]


def test_scan_only_mode_leaves_the_file(guard, tmp_path):
    f = tmp_path / "test.txt"
    f.write_text(EICAR)
    v = guard.inspect(f, quarantine=False)
    assert v.status == "infected" and f.exists()


def test_oversize_file_is_reported_not_ignored(tw_home, tmp_path):
    g = Guard(Config(notify=False, max_file_mb=0))
    f = tmp_path / "big.bin"
    f.write_bytes(b"x" * 10)
    v = g.inspect(f)
    assert v.status == "skipped"


def test_unreadable_path_is_an_error(guard, tmp_path):
    v = guard.inspect(Path(tmp_path / "missing"))
    assert v.status == "error"
