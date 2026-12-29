# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: memory-files-cli
#   kind: tool
#   purpose: Run the scan, report and copies commands.
#   owner: platform
#   trigger: [manual]
#   inputs: the command line
#   outputs: counts, ids and line ranges
#   exit:
#     "0": imported
"""``scan``, ``report`` and ``copies``. Exit 0: done; 2: something cannot be read or is
misconfigured. Output is counts, ids, line ranges and sizes, never text of a memory."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from typing import Any

from .config import Config, ConfigError, load_config
from .index import files_by_id, open_index, scan
from .sources import Walk
from .state import StateError

PROG = "python -m hnx_modules.memory_files"


def _printable(name: str) -> str:
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in name)


def _scan(config: Config, now: datetime) -> int:
    result = scan(config, now)
    print(f"indexed {result.files} files, {result.blocks} blocks")
    print(f"links not followed: {result.links}")
    for fid, source, reason in result.skipped:
        print(f"left out: file {fid} of source {source}: {reason}")
    for source in result.unreadable_sources:
        print(f"source {source}: something in it is missing or cannot be read", file=sys.stderr)
    return 0 if result.complete else 2


def _print_report(report: dict[str, Any]) -> None:
    print(f"scanned at {report['scanned_at']}")
    for sid, s in report["sources"].items():
        print(
            f"source {sid} ({s['kind']}): {s['files']} files, {s['bytes']} bytes,"
            f" {s['blocks']} entries, {s['chars']} characters,"
            f" {s['always_loaded']} always loaded, {s['deployed_copies']} in deployed copies"
        )
        print("  " + ", ".join(f"{k} {n}" for k, n in s["by_block_kind"].items()))
    several = report["in_several_places"]
    print(
        f"in more than one place: {several['entries']} entries, {several['copies']} copies of them"
    )
    print("left out: " + ", ".join(f"{r} {n}" for r, n in report["skipped"].items()))
    print(f"links not followed: {report['links_not_followed']}")
    if report["unreadable_sources"]:
        print("incomplete, not all read: " + ", ".join(report["unreadable_sources"]))


def _report(config: Config, as_json: bool, names: bool) -> int:
    with open_index(config) as index:
        report = index.report()
        key = index.key
    if names:
        report["names"] = {
            fid: _printable(str(mf.path)) for fid, mf in files_by_id(config, key, Walk())
        }
    if as_json:
        print(json.dumps(report, indent=2))
        return 0
    _print_report(report)
    if names:
        print("file names, which can carry a topic (--names):")
        for fid, name in report["names"].items():
            print(f"  {fid}  {name}")
    return 0


def _copies(config: Config) -> int:
    with open_index(config) as index:
        groups = index.copies()
    print(f"{len(groups)} entries stand in more than one place")
    for g in groups:
        print(f"entry {g['group']}: {g['kind']}, {g['chars']} characters, {g['files']} files")
        for b in g["blocks"]:
            print(f"  file {b['file']}  block {b['block']}  lines {b['start']}-{b['end']}")
    return 0


def main(argv: list[str] | None = None, *, now: datetime | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=PROG, description="A read-only index of memory kept as markdown files."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    for name, text in (
        ("scan", "read the sources and rebuild the index"),
        ("report", "counts and sizes per source and kind"),
        ("copies", "the entries that stand in more than one file, by id"),
    ):
        p = sub.add_parser(name, help=text)
        p.add_argument("--config", required=True, metavar="FILE")
        if name == "report":
            p.add_argument("--json", action="store_true")
            p.add_argument(
                "--names",
                action="store_true",
                help="also show which file each id is (off by default: a name can carry a topic)",
            )
    args = parser.parse_args(argv)
    try:
        config = load_config(args.config)
        if args.command == "scan":
            return _scan(config, now or datetime.now(UTC))
        if args.command == "report":
            return _report(config, args.json, args.names)
        return _copies(config)
    except (ConfigError, StateError) as exc:
        print(f"memory-files: {exc}", file=sys.stderr)
    except Exception as exc:
        # the message of an unforeseen error could quote a file: its type only, no traceback
        print(f"memory-files: failed ({type(exc).__name__})", file=sys.stderr)
    return 2
