"""A minimal ClamAV daemon client, plus a lifecycle manager for the daemon itself.

Thornwatch talks to `clamd` over a private Unix socket using the INSTREAM command,
so the file is streamed by our own process and clamd never needs filesystem access
to the user's folders.
"""

from __future__ import annotations

import shutil
import socket
import struct
import subprocess
import time
from pathlib import Path

from . import config

SIGNATURE_DIRS = ["/opt/homebrew/var/lib/clamav", "/usr/local/var/lib/clamav"]
BINARY_DIRS = ["/opt/homebrew/sbin", "/opt/homebrew/bin", "/usr/local/sbin", "/usr/local/bin"]
CHUNK = 1 << 20


class ClamavError(RuntimeError):
    """ClamAV is missing, will not start, or answered with an error."""


def find_binary(name: str) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    for directory in BINARY_DIRS:
        candidate = Path(directory) / name
        if candidate.exists():
            return str(candidate)
    return None


def signature_dir() -> Path | None:
    for directory in SIGNATURE_DIRS:
        path = Path(directory)
        if path.is_dir() and any(path.glob("main.c?d")):
            return path
    return None


def parse_reply(reply: bytes) -> tuple[str, str]:
    """Turn a clamd reply into (status, detail). Status: clean, infected or error."""
    text = reply.rstrip(b"\0\n").decode("utf-8", "replace")
    if text.endswith(" OK"):
        return "clean", ""
    if text.endswith(" FOUND"):
        body = text.rsplit(" FOUND", 1)[0]
        return "infected", body.split(": ", 1)[-1]
    if text.endswith(" ERROR"):
        body = text.rsplit(" ERROR", 1)[0]
        return "error", body.split(": ", 1)[-1] or "clamd reported an error"
    return "error", text or "empty reply from clamd"


def _connect(sock_path: Path, timeout: float) -> socket.socket:
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    sock.connect(str(sock_path))
    return sock


def _read_all(sock: socket.socket) -> bytes:
    data = b""
    while True:
        part = sock.recv(4096)
        if not part:
            return data
        data += part
        if data.endswith(b"\0"):
            return data


def ping(sock_path: Path) -> bool:
    try:
        with _connect(sock_path, 3) as sock:
            sock.sendall(b"zPING\0")
            return _read_all(sock).startswith(b"PONG")
    except OSError:
        return False


def scan_stream(sock_path: Path, file_path: Path) -> tuple[str, str]:
    """Stream one file to clamd and return (status, detail)."""
    try:
        with _connect(sock_path, 300) as sock, open(file_path, "rb") as handle:
            sock.sendall(b"zINSTREAM\0")
            while chunk := handle.read(CHUNK):
                sock.sendall(struct.pack("!I", len(chunk)) + chunk)
            sock.sendall(struct.pack("!I", 0))
            return parse_reply(_read_all(sock))
    except (BrokenPipeError, ConnectionResetError):
        return "error", "clamd closed the connection (file may exceed its size limit)"
    except OSError as exc:
        return "error", str(exc)


def write_conf(path: Path) -> None:
    db = signature_dir()
    if db is None:
        raise ClamavError("No ClamAV signature database found. Run `thornwatch update` first.")
    path.write_text(
        "\n".join(
            [
                f"DatabaseDirectory {db}",
                f"LocalSocket {config.socket_path()}",
                "LocalSocketMode 600",
                "Foreground yes",
                "LogTime yes",
                "MaxThreads 2",
                "MaxFileSize 200M",
                "StreamMaxLength 200M",
                "MaxScanSize 400M",
                "",
            ]
        )
    )


class Engine:
    """Starts clamd on demand and stops it when told (or when idle)."""

    def __init__(self) -> None:
        self.proc: subprocess.Popen | None = None
        self.sock = config.socket_path()

    @property
    def running(self) -> bool:
        return ping(self.sock)

    def ensure(self, wait: float = 120.0) -> None:
        if self.running:
            return
        binary = find_binary("clamd")
        if binary is None:
            raise ClamavError("clamd not found. Install it with `brew install clamav`.")
        conf = config.clamd_conf_path()
        write_conf(conf)
        if self.sock.exists():
            self.sock.unlink()  # stale socket from a crashed run
        log = open(config.clamd_log_path(), "ab")
        self.proc = subprocess.Popen([binary, "--config-file", str(conf)], stdout=log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                raise ClamavError(f"clamd exited early; see {config.clamd_log_path()}")
            if self.running:
                return
            time.sleep(0.5)
        self.stop()
        raise ClamavError("clamd did not become ready in time")

    def stop(self) -> None:
        """Stop the daemon, but only if this process started it."""
        if self.proc is None:
            return
        self.proc.terminate()
        try:
            self.proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.proc = None
        if self.sock.exists():
            self.sock.unlink()

    def scan(self, path: Path) -> tuple[str, str]:
        self.ensure()
        return scan_stream(self.sock, path)
