# SPDX-License-Identifier: Apache-2.0
"""``hnx cutover check|render|gate LEDGER_DIR``.

Exit codes: 0 clean, 1 problems (or, for ``gate``, rows that are not finished), 2 usage error.
``LEDGER_DIR`` is the overlay's ``lab/registers/cutover``.

``hnx cutover revocations check REVOCATIONS_DIR [--ledger DIR] [--old-names FILE]`` and
``hnx cutover roster check ROSTER [--ledger DIR] [--charters FILE ...]`` are the checks of
ADR-0043 decisions 8 and 9; ``gate --archive-gate`` takes ``--revocations`` and ``--rows``.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from collections.abc import Callable

from .model import (
    ahead_of_proof,
    archive_gate,
    check_ledger,
    load_ledger,
    plane_gate,
    render_json,
    render_markdown,
)
from .revocations import check_revocations, load_revocations, read_names
from .roster import SOURCES, check_roster, load_roster


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx cutover", description="The cutover ledger (ADR-0043).")
    ap.add_argument("cmd", choices=["check", "render", "gate"])
    ap.add_argument("ledger", help="ledger directory (the overlay's lab/registers/cutover)")
    ap.add_argument(
        "--format", choices=["json", "md"], metavar="FMT", default="md", help="render format"
    )
    ap.add_argument(
        "--plane",
        action="append",
        default=[],
        help="gate: a plane every row of which must be finished (repeatable)",
    )
    ap.add_argument(
        "--archive-gate",
        action="store_true",
        help="gate: every row old-retired, none undecided, none soaking",
    )
    ap.add_argument(
        "--revocations",
        metavar="DIR",
        help="gate --archive-gate: the revocation ledger; every record a gated row consumes must be verified",
    )
    ap.add_argument(
        "--old-names",
        metavar="FILE",
        help="gate --archive-gate: names-only credential export; a name with no record fails",
    )
    ap.add_argument(
        "--rows",
        action="append",
        default=None,
        metavar="UID",
        help="gate --archive-gate: scope the gate to these row uids (repeatable)",
    )
    ap.add_argument(
        "--strict", action="store_true", help="check: a state ahead of its proof also fails"
    )
    ap.add_argument("--today", help="YYYY-MM-DD (default: today)")
    return ap


def _sub_parser(cmd: str) -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog=f"hnx cutover {cmd}")
    ap.add_argument("action", choices=["check"])
    ap.add_argument(
        "target", help="revocations: the record directory; roster: roster-of-record.yml"
    )
    ap.add_argument(
        "--ledger", metavar="DIR", help="the cutover ledger (consumers and rows must exist)"
    )
    if cmd == "revocations":
        ap.add_argument("--old-names", metavar="FILE", help="names-only credential export")
        ap.add_argument("--today", help="YYYY-MM-DD (default: today)")
    else:
        for name in SOURCES:
            ap.add_argument(f"--{name}", metavar="FILE", help=f"names-only list: {name}")
    return ap


def _report(cmd: str, problems: list[str], what: str) -> int:
    for p in problems:
        print(p)
    print(f"cutover {cmd}: {what}, {len(problems)} problems")
    return 1 if problems else 0


def _sub_main(cmd: str, argv: list[str], clock: Callable[[], dt.date]) -> int:
    try:
        args = _sub_parser(cmd).parse_args(argv)
        today = dt.date.fromisoformat(args.today) if getattr(args, "today", None) else clock()
        ledger = load_ledger(args.ledger) if args.ledger else None
        if cmd == "revocations":
            names = read_names(args.old_names) if args.old_names else None
            revs = load_revocations(args.target)
            problems = check_revocations(revs, ledger, today, names)
            return _report(f"{cmd} check", problems, f"{len(revs.rows)} records")
        doc, problems = load_roster(args.target)
        sources = {n: read_names(getattr(args, n)) for n in SOURCES if getattr(args, n)}
        uids = set(ledger.rows) if ledger else None
        problems += check_roster(doc, sources, uids)
        return _report(f"{cmd} check", problems, f"{len(doc.get('agents') or [])} agents")
    except SystemExit as exc:
        return 2 if exc.code else 0
    except (OSError, ValueError) as exc:
        print(f"hnx cutover {cmd}: {exc}", file=sys.stderr)
        return 2


def main(argv: list[str] | None = None, *, clock: Callable[[], dt.date] = dt.date.today) -> int:
    args_in = sys.argv[1:] if argv is None else argv
    if args_in and args_in[0] in ("revocations", "roster"):
        return _sub_main(args_in[0], args_in[1:], clock)
    try:
        args = _parser().parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    try:
        today = dt.date.fromisoformat(args.today) if args.today else clock()
    except ValueError:
        print("hnx cutover: --today must be YYYY-MM-DD", file=sys.stderr)
        return 2
    ledger = load_ledger(args.ledger)
    if args.cmd == "render":
        if args.format == "json":
            print(json.dumps(render_json(ledger, today), indent=2))
        else:
            print(render_markdown(ledger, today), end="")
        return 0
    problems = check_ledger(ledger, today)
    if args.cmd == "gate":
        if not args.plane and not args.archive_gate:
            print("hnx cutover gate: name --plane or --archive-gate", file=sys.stderr)
            return 2
        for plane in args.plane:
            problems += [f"[{plane}] {p}" for p in plane_gate(ledger, plane, today)]
        if args.archive_gate:
            revs = load_revocations(args.revocations) if args.revocations else None
            problems += archive_gate(ledger, today, args.rows, revs)
            if revs is not None:
                names = read_names(args.old_names) if args.old_names else None
                problems += check_revocations(revs, ledger, today, names)
    warns = ahead_of_proof(ledger)
    if args.strict:
        problems += warns
        warns = []
    for p in problems:
        print(p)
    for w in warns:
        print(f"WARN ahead of proof: {w}")
    print(
        f"cutover {args.cmd}: {len(ledger.rows)} rows, {len(problems)} problems, {len(warns)} warnings"
    )
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
