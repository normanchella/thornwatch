"""macOS notifications through osascript (no extra dependencies)."""

from __future__ import annotations

import json
import subprocess


def notify(title: str, message: str) -> None:
    # json.dumps gives a double-quoted string with quotes and backslashes escaped,
    # which AppleScript reads the same way.
    script = (
        f"display notification {json.dumps(message, ensure_ascii=False)} "
        f"with title {json.dumps(title, ensure_ascii=False)}"
    )
    try:
        subprocess.run(["osascript", "-e", script], capture_output=True, timeout=10, check=False)
    except (subprocess.TimeoutExpired, OSError) as exc:
        # A slow or missing notification must not stop the watcher; the log keeps the record.
        print(f"notification not delivered ({type(exc).__name__}): {title}", flush=True)
