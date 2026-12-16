import shutil
import tempfile

import pytest

# The standard antivirus test string, split so this file is not itself flagged.
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


@pytest.fixture
def tw_home(monkeypatch):
    """An isolated Thornwatch home. Short path: Unix socket paths are length-limited."""
    path = tempfile.mkdtemp(prefix="tw", dir="/tmp")
    monkeypatch.setenv("THORNWATCH_HOME", path)
    yield path
    shutil.rmtree(path, ignore_errors=True)
