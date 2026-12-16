"""Command-line interface."""

from __future__ import annotations

import argparse
import datetime as dt
import os
import subprocess
import sys
from pathlib import Path

from . import __version__, agent, clamd, doctor, store
from .config import Config
from .guard import Guard, explain
from .watcher import watch

MARK = {"ok": "✓", "warn": "!", "fail": "✗"}


def _expand(paths: list[str]) -> list[Path]:
    files: list[Path] = []
    for raw in paths:
        p = Path(raw).expanduser()
        if p.is_dir():
            for root, _dirs, names in os.walk(p):
                files.extend(Path(root) / n for n in names)
        else:
            files.append(p)
    return files


def cmd_scan(args) -> int:
    guard = Guard(Config.load())
    files = _expand(args.paths)
    counts = {"clean": 0, "caution": 0, "infected": 0, "skipped": 0, "error": 0}
    try:
        for path in files:
            verdict = guard.inspect(path, quarantine=args.quarantine)
            counts[verdict.status] += 1
            if verdict.status != "clean":
                print(explain(verdict))
    finally:
        guard.engine.stop()
    print(
        f"\nScanned {len(files)} file(s): {counts['clean']} clean, {counts['caution']} to check, "
        f"{counts['infected']} infected, {counts['skipped']} skipped, {counts['error']} unreadable."
    )
    return 1 if counts["infected"] else (2 if counts["error"] else 0)


def cmd_watch(_args) -> int:
    watch(Guard(Config.load()))
    return 0


def cmd_doctor(_args) -> int:
    checks = doctor.run_all()
    for c in checks:
        print(f" {MARK[c.level]}  {c.name:<30} {c.message}")
    worst = {c.level for c in checks}
    return 1 if "fail" in worst else 0


def cmd_update(_args) -> int:
    binary = clamd.find_binary("freshclam")
    if binary is None:
        print("freshclam not found. Install ClamAV with `brew install clamav`.")
        return 1
    return subprocess.run([binary]).returncode


def cmd_log(args) -> int:
    for row in reversed(store.recent(args.n)):
        when = dt.datetime.fromtimestamp(row["ts"]).strftime("%d %b %H:%M")
        extra = f"  [{row['signature']}]" if row["signature"] else ""
        print(f"{when}  {row['status']:<9} {row['path']}{extra}")
    return 0


def cmd_quarantine(args) -> int:
    try:
        if args.qcmd == "list":
            items = store.list_quarantined()
            if not items:
                print("Quarantine is empty.")
            for m in items:
                when = dt.datetime.fromtimestamp(m["quarantined_at"]).strftime("%d %b %H:%M")
                print(f"{m['id']}  {when}  {m['signature']}  {m['original_path']}")
        elif args.qcmd == "restore":
            print(f"Restored to {store.restore(args.id)}. Be careful: this file matched a known threat.")
        elif args.qcmd == "delete":
            store.delete(args.id)
            print(f"Deleted {args.id} permanently.")
    except store.QuarantineError as exc:
        print(exc)
        return 1
    return 0


def cmd_install_agent(_args) -> int:
    print(f"Installed {agent.install()}. Thornwatch now starts at login.")
    return 0


def cmd_uninstall_agent(_args) -> int:
    agent.uninstall()
    print("Removed the login agent.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="thornwatch", description="A small, privacy-first download guard for macOS.")
    p.add_argument("--version", action="version", version=f"thornwatch {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="scan files or folders once")
    s.add_argument("paths", nargs="+")
    s.add_argument("--quarantine", action="store_true", help="move infected files into quarantine")
    s.set_defaults(fn=cmd_scan)

    sub.add_parser("watch", help="watch your folders and scan new files").set_defaults(fn=cmd_watch)
    sub.add_parser("doctor", help="check this Mac's protection").set_defaults(fn=cmd_doctor)
    sub.add_parser("update", help="download the latest ClamAV signatures").set_defaults(fn=cmd_update)

    lg = sub.add_parser("log", help="show recent scan results")
    lg.add_argument("-n", type=int, default=20)
    lg.set_defaults(fn=cmd_log)

    q = sub.add_parser("quarantine", help="manage quarantined files")
    qs = q.add_subparsers(dest="qcmd", required=True)
    qs.add_parser("list")
    for name in ("restore", "delete"):
        qs.add_parser(name).add_argument("id")
    q.set_defaults(fn=cmd_quarantine)

    sub.add_parser("install-agent", help="start Thornwatch at login").set_defaults(fn=cmd_install_agent)
    sub.add_parser("uninstall-agent", help="stop starting at login").set_defaults(fn=cmd_uninstall_agent)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
