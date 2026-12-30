# SPDX-License-Identifier: Apache-2.0
"""``hnx vault auto-decide``: judge one proposal, replay the evaluator over a vault, or run the
trial.

``eval PROPOSAL VERDICT --policy FILE [--vault DIR] [--card-label L] [--now T] [--waive-stamps]
[--clef JSON] [--waive-floor]``
    one decision as JSON.  ``--vault`` lists the vault's files so a DUPLICATE can be checked.
``backtest --vault DIR --policy FILE [--json]``
    every verdict with a known operator outcome, compared with the evaluator's decision; the table
    per class, per rule and per stamp group.  Reads the vault, writes nothing.
``shadow --vault DIR --policy FILE --rows FILE [--classifier-url URL --classifier-model NAME
[--classifier-key-file FILE] [--allow-plaintext]] [--probes DIR] [--max N]``
    the trial run: judge every waiting proposal that has a verdict and append what would have been
    decided to the rows file.  Decides nothing, writes nothing into the vault.
``report --vault DIR --rows FILE [--ledger FILE] [--since ISO] [--json]``
    the rows next to what the person then decided.
``act --vault DIR --policy FILE --subject NAME --ledger FILE --off FILE (--socket PATH |
--relay-command WORD...) [--dry-run] [--metrics FILE]``
    approve, at the broker, the waiting detection rules an ``enforce`` policy lets through
    (:mod:`.act`); ``act --policy FILE --print-digest`` prints the digest the manifest names.

Exit: 0 done, 2 usage or an unreadable policy or file.  ``eval`` exits 0 whatever it decides;
``shadow`` exits 1 when every proposal it tried to judge failed with an error, ``act`` when the
broker or its ledger failed."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from homelabnext._secretfile import read_secret_file

from . import act
from .backtest import _listing, render, run_backtest, score, to_json
from .evaluate import evaluate
from .policy import PolicyError, load_policy
from .report import build_report, clean, render_report
from .shadow import Classifier, ShadowError, run_shadow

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
    s = sub.add_parser("shadow", help="the trial run: record what would have been decided")
    s.add_argument("--vault", type=Path, required=True)
    s.add_argument("--policy", type=Path, required=True)
    s.add_argument("--rows", type=Path, required=True, help="JSONL, appended to; not in the vault")
    s.add_argument("--classifier-url", help="the decision model's base URL (/v1/systemone)")
    s.add_argument("--classifier-model")
    s.add_argument("--classifier-key-file", type=Path, help="mode 0600; holds the key alone")
    s.add_argument(
        "--allow-plaintext",
        action="store_true",
        help="send the key over plain http to a private address or host name (not loopback)",
    )
    s.add_argument("--probes", type=Path, help="made-up proposals that must go to a person")
    s.add_argument("--max", type=int, help="judge at most this many proposals in this run")
    r = sub.add_parser("report", help="compare the trial's rows with the person's decisions")
    r.add_argument("--vault", type=Path, required=True)
    r.add_argument("--rows", type=Path, required=True)
    r.add_argument("--ledger", type=Path, help="the executor's JSONL ledger")
    r.add_argument("--since", help="ISO time: leave out older rows")
    r.add_argument("--json", action="store_true")
    act.add_parser(sub)
    return p


def _classifier(args: argparse.Namespace) -> Classifier | None:
    given = (args.classifier_url, args.classifier_model, args.classifier_key_file)
    if not any(given):
        return None
    if not (args.classifier_url and args.classifier_model):
        raise ShadowError("--classifier-url and --classifier-model go together")
    key = None
    if args.classifier_key_file:
        key = read_secret_file(args.classifier_key_file, "--classifier-key-file", one_token=True)
    return Classifier(
        args.classifier_url, args.classifier_model, key, allow_plaintext=args.allow_plaintext
    )


def _fail(message: object) -> int:
    print(f"hnx vault auto-decide: {clean(str(message))}", file=sys.stderr)
    return 2


def _report(args: argparse.Namespace) -> int:
    if not args.vault.is_dir():
        return _fail(f"{args.vault} is not a directory")
    if not args.rows.is_file():
        return _fail(f"{args.rows} is not a file")
    try:
        data = build_report(args.vault, args.rows, ledger=args.ledger, since=args.since)
    except (OSError, ValueError) as exc:
        return _fail(exc)
    except (KeyError, TypeError) as exc:
        return _fail(f"a row is not in the expected shape ({type(exc).__name__}: {exc})")
    print(json.dumps(data, indent=2) if args.json else render_report(data))
    return 0


def _shadow(args: argparse.Namespace, policy: dict) -> int:
    if args.max is not None and args.max < 0:
        return _fail("--max is not negative")
    try:
        line, code = run_shadow(
            args.vault,
            policy,
            args.rows,
            classifier=_classifier(args),
            probes=args.probes,
            max_items=args.max,
        )
    except (OSError, ValueError) as exc:  # ShadowError and SecretFileError are ValueErrors
        return _fail(exc)
    print(clean(line))
    return code


def main(argv: Sequence[str]) -> int:
    try:
        args = _parser().parse_args(list(argv))
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 2
    if args.cmd == "report":
        return _report(args)
    if args.cmd == "act":
        return act.main(args)
    try:
        policy = load_policy(args.policy)
    except PolicyError as exc:
        for problem in exc.problems:
            print(f"hnx vault auto-decide: {problem}", file=sys.stderr)
        return 2
    if args.cmd == "shadow":
        return _shadow(args, policy)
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
