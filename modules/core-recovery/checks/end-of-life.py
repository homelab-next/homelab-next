#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: end-of-life
#   kind: check
#   purpose: Fail when a pinned data engine is past its end of support or no row of the table names it.
#   owner: platform
#   trigger: [manual]
#   invariant: [core-recovery/engines-supported]
#   inputs: the image pins (of the tree, or as read into data/pins.json at deploy time), the end-of-life table and the pin-freshness report
#   outputs: one line per pinned engine line
#   fixture_arg: --fixture
#   data: [data/end-of-life.yml]
#   source_tree: true
#   input_args: [--pins, --data, --table, --today, --freshness]
#   exit:
#     "0": every pinned engine is supported (a warning is named in the output)
#     "1": an engine is past its end of support, or a pinned image is unclassified
#     "100": could not measure (a row nobody looked up or to look at again, no pin, an unreadable table, or a pin-freshness report that is missing, unreadable or too old)
"""The end-of-life table held against the tree's image pins (ADR-0042 decision 10).

``--site FILE`` (the site's module selection) judges the selected modules, the core modules and
the core's roles only; without it the whole tree is judged, and the first line says so.
``--fixture DIR`` reads the roles under ``DIR``, ``DIR/end-of-life.yml``, ``DIR/pin-freshness.json``
and the date in ``DIR/now``.

With no tree (a host's installed copy) the pins are those ``hnx invariants units`` read into
``data/pins.json`` beside this check, with the report it found in ``data/pin-freshness.json``
(``--data FILE`` names another).  Pins that are missing or too old are "could not measure".

The pin-freshness report (``python tools/pin_freshness.py report --json
build/pin-freshness.json``, or ``--freshness FILE``) must be there and at most 14 days old, else
the check could not measure.  A newer release it lists is printed as information and fails nothing.
"""

from __future__ import annotations

import argparse
import datetime
import sys
from pathlib import Path

from homelabnext.recovery import eol

COULD_NOT_MEASURE = 100
MODULE = Path(__file__).resolve().parents[1]
TABLE = MODULE / "data" / "end-of-life.yml"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="end-of-life", description=__doc__.split("\n")[0])
    ap.add_argument(
        "--pins", type=Path, help="the tree whose roles pin images (default: this directory)"
    )
    ap.add_argument("--data", type=Path, help="pins read at deploy time, in place of a tree")
    ap.add_argument("--table", default=TABLE, type=Path)
    ap.add_argument("--today", help="the date to judge by (YYYY-MM-DD)")
    ap.add_argument("--site", type=Path, help="the site's module selection (lab/modules.yml)")
    ap.add_argument(
        "--freshness",
        type=Path,
        help="the pin-freshness report (default: <pins>/build/pin-freshness.json)",
    )
    ap.add_argument("--fixture", type=Path, help="a directory to judge instead of the tree")
    args = ap.parse_args(argv)
    try:
        if args.fixture:
            args.pins, args.table = args.fixture, args.fixture / "end-of-life.yml"
            args.today = (args.fixture / "now").read_text(encoding="utf-8").strip()
            args.freshness = args.fixture / "pin-freshness.json"
        today = (
            datetime.date.fromisoformat(args.today)
            if args.today
            else datetime.datetime.now(datetime.timezone.utc).date()  # noqa: UP017
        )
        data = args.data
        if data is None and args.pins is None and not Path("ansible/roles").is_dir():
            data = MODULE / eol.SITE_DATA
        if data:
            # pins already read hold the selection and what was accepted, both of one table
            if args.site or args.pins or args.table != TABLE:
                raise ValueError(
                    "--site, --pins and --table go with a tree, not with pins already read"
                )
            pinned, decided, source = eol.load_site_data(data, today)
            root, default = None, MODULE / eol.SITE_FRESHNESS
        else:
            root = args.pins or Path(".")
            modules, absent = eol.selected(root, args.site) if args.site else (None, [])
            pinned = eol.pins(root, modules)
            pinned.unread += absent
            decided, source = None, f"under {root}"
            default = root / "build" / "pin-freshness.json"
        if not pinned.images:
            raise ValueError(f"no image pin found {source}")
        rows = eol.judge(eol.load(args.table), pinned, today, root, decided)
        report, unread = [], None
        path = args.freshness or default
        try:
            report = eol.load_freshness(path, today)
        except (OSError, ValueError) as exc:
            unread = f"pin-freshness report {path}: {str(exc)[:200]}"
    except Exception as exc:  # a crash would exit 1 and read as the check's verdict
        print(f"end-of-life: could not measure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return COULD_NOT_MEASURE
    if data:
        print(f"end of life: judging {source}")
    elif args.site:
        print(
            f"end of life: judging the modules of {args.site}, the core modules and the core's roles"
        )
    else:
        print("end of life: no --site, judging the whole tree, selected or not")
    if unread:
        print(f"UNKNOWN  {unread}")
    for item, state, why in sorted(rows, key=lambda r: (r[1] == "ok", r[1] != "fail", r[0])):
        print(f"{state.upper():7}  {item}: {why}")
    states = [state for _, state, _ in rows]
    failed, unknown = states.count("fail"), states.count("unknown")
    for line in eol.newer(report):
        print(f"INFO     newer release: {line}")
    measured = "" if unread is None else "; the pin-freshness report was not read"
    print(
        f"end of life: {failed} failing, {unknown} not looked up, "
        f"{states.count('warn')} soon{measured}"
    )
    return 1 if failed else COULD_NOT_MEASURE if unknown or unread else 0


if __name__ == "__main__":
    sys.exit(main())
