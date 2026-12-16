"""A file too big for ClamAV must still get Apple's signature check, and be described honestly."""

from pathlib import Path

from thornwatch import assess
from thornwatch.config import Config
from thornwatch.guard import Guard, explain
from thornwatch.store import Verdict


def _guard(monkeypatch, accepted: bool) -> Guard:
    monkeypatch.setattr(assess, "assess", lambda p: assess.Assessment(accepted=accepted, source="no usable signature"))
    return Guard(Config(notify=False, max_file_mb=0))


def test_oversize_unsigned_installer_becomes_a_caution(tw_home, tmp_path, monkeypatch):
    f = tmp_path / "big.dmg"
    f.write_bytes(b"x" * 10)
    v = _guard(monkeypatch, accepted=False).inspect(f)
    assert v.status == "caution" and v.scanned is False
    assert "not virus-scanned" in explain(v) and "no usable signature" in explain(v)


def test_oversize_signed_installer_stays_skipped(tw_home, tmp_path, monkeypatch):
    f = tmp_path / "big.dmg"
    f.write_bytes(b"x" * 10)
    v = _guard(monkeypatch, accepted=True).inspect(f)
    assert v.status == "skipped" and v.scanned is False


def test_oversize_non_installer_stays_skipped(tw_home, tmp_path, monkeypatch):
    f = tmp_path / "big.bin"
    f.write_bytes(b"x" * 10)
    v = _guard(monkeypatch, accepted=False).inspect(f)
    assert v.status == "skipped"


def test_caution_text_distinguishes_scanned_from_unscanned(tmp_path):
    scanned = Verdict(path=tmp_path / "a.pkg", status="caution", detail="d", scanned=True)
    unscanned = Verdict(path=tmp_path / "a.pkg", status="caution", detail="d", scanned=False)
    assert "no known threat" in explain(scanned)
    assert "no known threat" not in explain(unscanned)
