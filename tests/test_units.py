import os
import stat
from pathlib import Path

import pytest

from thornwatch import store
from thornwatch.clamd import parse_reply
from thornwatch.guard import explain
from thornwatch.store import Verdict
from thornwatch.watcher import Debouncer, is_partial


# --- clamd reply parsing ---------------------------------------------------


def test_parse_clean():
    assert parse_reply(b"stream: OK\0") == ("clean", "")


def test_parse_found():
    assert parse_reply(b"stream: Win.Test.EICAR_HDB-1 FOUND\0") == ("infected", "Win.Test.EICAR_HDB-1")


def test_parse_error():
    status, detail = parse_reply(b"INSTREAM size limit exceeded. ERROR\0")
    assert status == "error" and "size limit" in detail


def test_parse_garbage_is_an_error_not_a_pass():
    assert parse_reply(b"")[0] == "error"
    assert parse_reply(b"something unexpected")[0] == "error"


# --- debouncer -------------------------------------------------------------


def test_debouncer_waits_for_a_stable_size():
    d = Debouncer(settle=2)
    d.touch("/f", now=0)
    assert d.ready(1, lambda p: 10) == []  # too soon
    assert d.ready(3, lambda p: 10) == []  # first size sample
    assert d.ready(6, lambda p: 10) == ["/f"]  # unchanged for a full period


def test_debouncer_restarts_while_file_grows():
    d = Debouncer(settle=2)
    d.touch("/f", now=0)
    d.ready(3, lambda p: 10)
    assert d.ready(6, lambda p: 20) == []  # grew, so wait again
    assert d.ready(9, lambda p: 20) == ["/f"]


def test_debouncer_drops_vanished_files():
    d = Debouncer(settle=1)
    d.touch("/f", now=0)
    assert d.ready(5, lambda p: None) == []
    assert len(d) == 0


@pytest.mark.parametrize(
    "name,partial",
    [
        ("report.pdf", False),
        ("setup.dmg", False),
        ("movie.mp4.crdownload", True),
        ("thing.zip.download", True),
        (".com.google.Chrome.AbC123", True),
        (".DS_Store", True),
        ("archive.part", True),
    ],
)
def test_is_partial(name, partial):
    assert is_partial(f"/Users/x/Downloads/{name}") is partial


# --- quarantine vault ------------------------------------------------------


def _infected(path: Path) -> Verdict:
    return Verdict(path=path, status="infected", sha256="abc", signature="Test.Sig", origin=["https://example.test/x"])


def test_quarantine_moves_file_and_locks_it(tw_home, tmp_path):
    victim = tmp_path / "bad.bin"
    victim.write_bytes(b"payload")
    victim.chmod(0o755)

    qid = store.quarantine(_infected(victim))

    assert not victim.exists()
    blob = Path(tw_home) / "quarantine" / f"{qid}.blob"
    assert blob.read_bytes() == b"payload"
    assert stat.S_IMODE(blob.stat().st_mode) == 0o400  # no execute bit
    assert store.list_quarantined()[0]["signature"] == "Test.Sig"


def test_restore_puts_it_back_with_original_mode(tw_home, tmp_path):
    victim = tmp_path / "bad.bin"
    victim.write_bytes(b"payload")
    victim.chmod(0o755)
    qid = store.quarantine(_infected(victim))

    restored = store.restore(qid)

    assert restored == victim and victim.read_bytes() == b"payload"
    assert stat.S_IMODE(victim.stat().st_mode) == 0o755
    assert store.list_quarantined() == []


def test_restore_never_overwrites(tw_home, tmp_path):
    victim = tmp_path / "bad.bin"
    victim.write_bytes(b"old")
    qid = store.quarantine(_infected(victim))
    victim.write_bytes(b"new file in the same place")

    restored = store.restore(qid)

    assert restored.name == "bad.bin.restored"
    assert victim.read_bytes() == b"new file in the same place"


def test_delete_removes_everything(tw_home, tmp_path):
    victim = tmp_path / "bad.bin"
    victim.write_bytes(b"payload")
    qid = store.quarantine(_infected(victim))
    store.delete(qid)
    assert list((Path(tw_home) / "quarantine").iterdir()) == []


def test_unknown_id_is_a_clear_error(tw_home):
    with pytest.raises(store.QuarantineError):
        store.restore("nope")


def test_event_log_round_trip(tw_home, tmp_path):
    store.record(Verdict(path=tmp_path / "a.txt", status="clean", sha256="h"))
    rows = store.recent()
    assert rows[0]["status"] == "clean" and rows[0]["path"].endswith("a.txt")


def test_explain_is_plain_english(tmp_path):
    v = Verdict(path=tmp_path / "x.dmg", status="infected", signature="Bad.Thing", quarantine_id="q1")
    text = explain(v)
    assert "x.dmg" in text and "Bad.Thing" in text and "quarantine" in text.lower()
