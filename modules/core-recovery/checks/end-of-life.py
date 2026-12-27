#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: end-of-life
#   kind: check
#   purpose: Fail when a pinned data engine is past its end of support or no row of the table names it.
#   owner: platform
#   trigger: [manual]
#   invariant: [core-recovery/engines-supported]
#   inputs: the image pins of the roles' defaults and vars, and the end-of-life table
#   outputs: one line per pinned engine line
#   fixture_arg: --fixture
#   exit:
#     "0": every pinned engine is supported (a warning is named in the output)
#     "1": an engine is past its end of support, or a pinned image is unclassified
#     "100": could not measure (a row nobody looked up or to look at again, no pin, or an unreadable table)
"""The end-of-life table held against the tree's image pins (ADR-0042 decision 10).

``--fixture DIR`` reads the roles under ``DIR``, ``DIR/end-of-life.yml`` and the date in ``DIR/now``.
"""

from __future__ import annotations

import argparse
import datetime
import sys
from pathlib import Path

from homelabnext.recovery import eol

COULD_NOT_MEASURE = 100
TABLE = Path(__file__).resolve().parents[1] / "data" / "end-of-life.yml"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="end-of-life", description=__doc__.split("\n")[0])
    ap.add_argument("--pins", default=Path("."), type=Path, help="the tree whose roles pin images")
    ap.add_argument("--table", default=TABLE, type=Path)
    ap.add_argument("--today", help="the date to judge by (YYYY-MM-DD)")
    ap.add_argument("--fixture", type=Path, help="a directory to judge instead of the tree")
    args = ap.parse_args(argv)
    try:
        if args.fixture:
            args.pins, args.table = args.fixture, args.fixture / "end-of-life.yml"
            args.today = (args.fixture / "now").read_text(encoding="utf-8").strip()
        today = (
            datetime.date.fromisoformat(args.today)
            if args.today
            else datetime.datetime.now(datetime.timezone.utc).date()  # noqa: UP017
        )
        pinned = eol.pins(args.pins)
        if not pinned:
            raise ValueError(f"no image pin found under {args.pins}")
        rows = eol.judge(eol.load(args.table), pinned, today, args.pins)
    except Exception as exc:  # a crash would exit 1 and read as the check's verdict
        print(f"end-of-life: could not measure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return COULD_NOT_MEASURE
    for item, state, why in sorted(rows, key=lambda r: (r[1] == "ok", r[1] != "fail", r[0])):
        print(f"{state.upper():7}  {item}: {why}")
    states = [state for _, state, _ in rows]
    failed, unknown = states.count("fail"), states.count("unknown")
    print(f"end of life: {failed} failing, {unknown} not looked up, {states.count('warn')} soon")
    return 1 if failed else COULD_NOT_MEASURE if unknown else 0


if __name__ == "__main__":
    sys.exit(main())
