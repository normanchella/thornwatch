"""Drives the real Thornwatch for the README demo recording.

Everything shown is real output from the real commands. The only staged part is the
typing, and the "download", which writes the standard EICAR test string into a demo
folder in small pieces, the way a browser writes a .crdownload file.

Record it:
    asciinema rec --window-size 110x28 -c "python docs/demo/record_demo.py" demo.cast
    agg --idle-time-limit 2 --font-size 16 demo.cast docs/demo/demo.gif
"""

import os
import shutil
import signal
import subprocess
import sys
import threading
import time

GREEN, DIM, RESET = "\033[32m", "\033[2m", "\033[0m"
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

home = "/tmp/tw"
shutil.rmtree(home, ignore_errors=True)
os.makedirs(home)
downloads = os.path.join(home, "Downloads")
os.makedirs(downloads)
with open(os.path.join(home, "config.toml"), "w") as f:
    f.write(f'watch_paths = ["{downloads}"]\nsettle_seconds = 2\nnotify = false\n')
env = dict(os.environ, THORNWATCH_HOME=home, PYTHONUNBUFFERED="1")


def typed(command: str) -> None:
    sys.stdout.write(f"{GREEN}${RESET} ")
    for ch in command:
        sys.stdout.write(ch)
        sys.stdout.flush()
        time.sleep(0.04)
    sys.stdout.write("\n")
    sys.stdout.flush()
    time.sleep(0.4)


def thornwatch(*args: str) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-m", "thornwatch", *args], env=env)


def note(text: str) -> None:
    print(f"{DIM}# {text}{RESET}", flush=True)
    time.sleep(1.2)


def fake_download() -> None:
    time.sleep(2.5)
    partial = os.path.join(downloads, "free-pdf-editor.exe.crdownload")
    with open(partial, "w") as f:
        for i in range(0, len(EICAR), 12):
            f.write(EICAR[i : i + 12])
            f.flush()
            time.sleep(0.5)
    os.rename(partial, os.path.join(downloads, "free-pdf-editor.exe"))
    with open(os.path.join(downloads, "holiday-notes.txt"), "w") as f:
        f.write("nothing to see here")


try:
    note("Is this Mac protected? Thornwatch checks the wider picture first.")
    typed("thornwatch doctor")
    thornwatch("doctor").wait()
    time.sleep(2)

    print()
    note("Now watch a Downloads folder. A browser is about to 'download' a test file.")
    typed("thornwatch watch")
    watcher = thornwatch("watch")
    threading.Thread(target=fake_download, daemon=True).start()
    time.sleep(32)
    watcher.send_signal(signal.SIGINT)
    watcher.wait(timeout=30)

    print()
    typed("thornwatch quarantine list")
    thornwatch("quarantine", "list").wait()
    time.sleep(1.5)
    typed("thornwatch log")
    thornwatch("log").wait()
    time.sleep(3)
finally:
    shutil.rmtree(home, ignore_errors=True)
