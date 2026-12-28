#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: end-of-life
#   kind: check
#   purpose: Fail when a pinned data engine is past its end of support or no row of the table names it.
#   owner: platform
#   trigger: [manual]
#   invariant: [core-recovery/engines-supported]
#   inputs: the image pins of the roles' defaults and vars, the end-of-life table and the pin-freshness report
#   outputs: one line per pinned engine line
#   fixture_arg: --fixture
#   data: [data/end-of-life.yml]
#   source_tree: true
#   input_args: [--pins, --table, --today, --freshness]
#   exit:
#     "0": every pinned engine is supported (a warning is named in the output)
#     "1": an engine is past its end of support, or a pinned image is unclassified
#     "100": could not measure (a row nobody looked up or to look at again, no pin, an unreadable table, or a pin-freshness report that is missing, unreadable or too old)
"""The end-of-life table held against the tree's image pins (ADR-0042 decision 10).

``--site FILE`` (the site's module selection) judges the selected modules, the core modules and
the core's roles only; without it the whole tree is judged, and the first line says so.
``--fixture DIR`` reads the roles under ``DIR``, ``DIR/end-of-life.yml``, ``DIR/pin-freshness.json``
and the date in ``DIR/now``.

The pin-freshness report (``python tools/pin_freshness.py report --json
build/pin-freshness.json``, or ``--freshness FILE``) must be there and at most 14 days old, else
the check could not measure.  A newer release it lists is printed as information and fails nothing.
"""

from __future__ import annotations

import argparse
import datetime
import sys
from pathlib import Path

from homelabnext.modules import loader as ld
from homelabnext.recovery import eol

COULD_NOT_MEASURE = 100
TABLE = Path(__file__).resolve().parents[1] / "data" / "end-of-life.yml"


def selected(root: Path, path: Path) -> tuple[set[str], list[tuple[str, str]]]:
    """The modules of the selection ``path`` (as ``hnx modules`` reads it) and every core module of
    the tree; with them, each selected module the tree does not hold."""
    site = ld.load_yaml(path)
    errors = ld._errors(ld._schema("platform", "module_selection.schema.json"), site)
    if errors:
        raise ValueError(f"site selection {path}: schema: {errors[0]}")
    names = {c["provider"] for v in site["slots"].values() if isinstance(v, list) for c in v}
    names |= set(site.get("features", {})) | set(site.get("core", {}))
    for manifest in root.glob("modules/*/module.yml"):
        if ld.load_yaml(manifest).get("kind") == "core":
            names.add(manifest.parent.name)
    missing = sorted(n for n in names if not (root / "modules" / n).is_dir())
    return names, [
        (f"module {n}", "selected, not in this tree: its pins are unread") for n in missing
    ]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="end-of-life", description=__doc__.split("\n")[0])
    ap.add_argument("--pins", default=Path("."), type=Path, help="the tree whose roles pin images")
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
        modules, absent = selected(args.pins, args.site) if args.site else (None, [])
        pinned = eol.pins(args.pins, modules)
        pinned.unread += absent
        if not pinned.images:
            raise ValueError(f"no image pin found under {args.pins}")
        rows = eol.judge(eol.load(args.table), pinned, today, args.pins)
        report, unread = [], None
        path = args.freshness or args.pins / "build" / "pin-freshness.json"
        try:
            report = eol.load_freshness(path, today)
        except (OSError, ValueError) as exc:
            unread = f"pin-freshness report {path}: {str(exc)[:200]}"
    except Exception as exc:  # a crash would exit 1 and read as the check's verdict
        print(f"end-of-life: could not measure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return COULD_NOT_MEASURE
    if args.site:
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
