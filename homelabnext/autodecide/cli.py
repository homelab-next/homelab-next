# SPDX-License-Identifier: Apache-2.0
"""``hnx vault auto-decide``: judge one proposal, or replay the evaluator over a vault.

``eval PROPOSAL VERDICT --policy FILE [--vault DIR] [--card-label L] [--now T] [--waive-stamps]
[--clef JSON] [--waive-floor]``
    one decision as JSON.  ``--vault`` lists the vault's files so a DUPLICATE can be checked.
``backtest --vault DIR --policy FILE [--json]``
    every verdict with a known operator outcome, compared with the evaluator's decision; the table
    per class, per rule and per stamp group.  Reads the vault, writes nothing.

Exit: 0 done, 2 usage or an unreadable policy or file.  ``eval`` exits 0 whatever it decides."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from .backtest import _listing, render, run_backtest, score, to_json
from .evaluate import evaluate
from .policy import PolicyError, load_policy

__all__ = ["main"]


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hnx vault auto-decide", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("eval", help="judge one proposal and its verdict")
    e.add_argument("proposal", type=Path)
    e.add_argument("verdict", type=Path)
    e.add_argument("--policy", type=Path, required=True)
    e.add_argument("--vault", type=Path, help="a vault directory, to check a DUPLICATE's files")
    e.add_argument("--card-label", help="the verdict label shown on the request's card")
    e.add_argument("--now", help="ISO time: switches on the verdict age check")
    e.add_argument("--waive-stamps", action="store_true", help="treat a missing stamp as old")
    e.add_argument(
        "--clef",
        type=Path,
        help="JSON: Clef-2's answers to the three floor questions (id -> probability or yes/no/unsure)",
    )
    e.add_argument(
        "--waive-floor", action="store_true", help="a backtest of old verdicts: skip the floor"
    )
    b = sub.add_parser("backtest", help="score the evaluator against the operator's decisions")
    b.add_argument("--vault", type=Path, required=True)
    b.add_argument("--policy", type=Path, required=True)
    b.add_argument("--json", action="store_true")
    return p


def main(argv: Sequence[str]) -> int:
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        for problem in exc.problems:
            print(f"hnx vault auto-decide: {problem}", file=sys.stderr)
        return 2
    if args.cmd == "backtest":
        if not args.vault.is_dir():
            print(f"hnx vault auto-decide: {args.vault} is not a directory", file=sys.stderr)
            return 2
        res = run_backtest(args.vault, policy)
        scored = score(res.rows)
        if args.json:
            print(json.dumps(to_json(res, scored), indent=2, sort_keys=True))
        else:
            print(render(res, scored))
        return 0
    try:
        ptext = args.proposal.read_text(encoding="utf-8")
        vtext = args.verdict.read_text(encoding="utf-8")
        now = datetime.fromisoformat(args.now.replace("Z", "+00:00")) if args.now else None
        clef = json.loads(args.clef.read_text(encoding="utf-8")) if args.clef else None
        if clef is not None and not isinstance(clef, dict):
            raise ValueError("the --clef file must hold a JSON object")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        print(f"hnx vault auto-decide: {exc}", file=sys.stderr)
        return 2
    d = evaluate(
        policy,
        ptext,
        vtext,
        proposal_name=args.proposal.name,
        card_label=args.card_label,
        known_paths=_listing(args.vault) if args.vault else None,
        now=now,
        stamps="waive" if args.waive_stamps else "require",
        clef=clef,
        floor="waive" if args.waive_floor else "require",
    )
    print(json.dumps(d.to_dict(), indent=2, sort_keys=True))
    return 0
