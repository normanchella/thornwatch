import shutil
import subprocess
from pathlib import Path

import pytest

from thornwatch import assess, clamd
from thornwatch.config import Config
from thornwatch.guard import Guard, explain
from thornwatch.store import Verdict

ACCEPTED = "/Applications/Thing.pkg: accepted\nsource=Notarized Developer ID\norigin=Developer ID Installer: Example Ltd (ABCDE12345)\n"
REJECTED = "/tmp/x.pkg: rejected\nsource=no usable signature\n"


def test_parse_accepted():
    a = assess.parse(0, ACCEPTED)
    assert a.accepted and a.source == "Notarized Developer ID" and "Example Ltd" in a.origin


def test_parse_rejected():
    a = assess.parse(3, REJECTED)
    assert not a.accepted and a.source == "no usable signature"


def test_only_an_explicit_accept_is_trusted():
    # Exit code 0 without the word "accepted", or garbage, must never count as trusted.
    assert not assess.parse(0, "").accepted
    assert not assess.parse(0, "something odd").accepted
    assert not assess.parse(1, ACCEPTED).accepted


def test_only_installers_are_assessed():
    assert assess.assessable(Path("a.pkg")) and assess.assessable(Path("A.DMG"))
    assert not assess.assessable(Path("notes.txt")) and not assess.assessable(Path("a.exe"))
    assert assess.assess(Path("notes.txt")) is None


def test_caution_is_explained_in_plain_words(tmp_path):
    v = Verdict(path=tmp_path / "setup.pkg", status="caution", detail="no usable signature")
    text = explain(v)
    assert "setup.pkg" in text and "no known threat" in text and "no usable signature" in text


# --- real macOS, real ClamAV ----------------------------------------------

needs_mac_tools = pytest.mark.skipif(
    shutil.which("pkgbuild") is None or shutil.which("spctl") is None or clamd.find_binary("clamd") is None
    or clamd.signature_dir() is None,
    reason="needs macOS pkgbuild/spctl and ClamAV",
)


@pytest.fixture
def unsigned_pkg(tmp_path):
    pkg = tmp_path / "installer.pkg"
    subprocess.run(
        ["pkgbuild", "--nopayload", "--identifier", "test.thornwatch", "--version", "1", str(pkg)],
        check=True,
        capture_output=True,
    )
    return pkg


@needs_mac_tools
def test_unsigned_installer_gets_a_caution_not_a_quarantine(tw_home, unsigned_pkg):
    g = Guard(Config(notify=False))
    try:
        v = g.inspect(unsigned_pkg)
    finally:
        g.engine.stop()
    assert v.status == "caution"
    assert unsigned_pkg.exists()  # a warning, never a deletion
    assert v.detail  # says why


@needs_mac_tools
def test_signature_check_can_be_switched_off(tw_home, unsigned_pkg):
    g = Guard(Config(notify=False, check_signatures=False))
    try:
        v = g.inspect(unsigned_pkg)
    finally:
        g.engine.stop()
    assert v.status == "clean"
