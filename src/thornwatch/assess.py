"""Ask macOS whether it trusts a downloaded installer (code signature + notarisation).

ClamAV answers "is this a known threat?". This answers a different question: "would
macOS itself warn before opening this?". An unsigned installer is not malware, but it is
worth a heads-up. The check calls Apple's own `spctl`, so Apple's verdict is the verdict.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

# extension -> spctl arguments
ARGS = {
    ".pkg": ["--type", "install"],
    ".mpkg": ["--type", "install"],
    ".dmg": ["--type", "open", "--context", "context:primary-signature"],
}


@dataclass
class Assessment:
    accepted: bool
    source: str = ""  # e.g. "Notarized Developer ID", "no usable signature"
    origin: str = ""  # e.g. "Developer ID Installer: Example Ltd (ABCDE12345)"


def assessable(path: Path) -> bool:
    return path.suffix.lower() in ARGS


def parse(returncode: int, output: str) -> Assessment:
    """Parse `spctl --assess -v` output. Only an explicit 'accepted' counts as trusted."""
    source = origin = ""
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("source="):
            source = line.removeprefix("source=")
        elif line.startswith("origin="):
            origin = line.removeprefix("origin=")
    accepted = returncode == 0 and ": accepted" in output
    return Assessment(accepted=accepted, source=source, origin=origin)


def assess(path: Path) -> Assessment | None:
    """Return Apple's verdict, or None if the file type is not checked or spctl cannot run."""
    args = ARGS.get(path.suffix.lower())
    if args is None:
        return None
    try:
        result = subprocess.run(
            ["spctl", "--assess", *args, "-v", str(path)],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    return parse(result.returncode, result.stdout + result.stderr)
