# SPDX-License-Identifier: Apache-2.0
"""``hnx decide``: eval (synthetic gold set), scan (impact keywords), lint (decision specs),
safety (the required safety specs pass their cases), questions (the decision-question registry:
check it, evaluate a question against an endpoint, or have a teacher label a set; ADR-0055)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .evalset import EXAMPLES, demo_cascade, generate_gold_set
from .impact_scan import ImpactScanner
from .replay import gate, replay


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="hnx decide", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    ev = sub.add_parser("eval", help="replay the synthetic gold set through the demo cascade")
    ev.add_argument("--n", type=int, default=200)
    ev.add_argument("--seed", type=int, default=7)
    sc = sub.add_parser("scan", help="run the deterministic impact scan over TEXT")
    sc.add_argument("text")
    sc.add_argument("--keywords", default=str(EXAMPLES / "impact_keywords.yml"))
    li = sub.add_parser("lint", help="lint every decision spec in the git tree, or PATHS")
    li.add_argument("paths", nargs="*", type=Path, help="spec files or directories")
    li.add_argument("--root", type=Path, default=None, help="git tree to search (default: cwd)")
    sf = sub.add_parser("safety", help="the required safety specs exist and pass their cases")
    sf.add_argument("--dir", type=Path, default=None, help="spec directory (default: built-in)")
    qs = sub.add_parser("questions", help="the decision-question registry (ADR-0055)")
    qs.add_argument("action", choices=("check", "eval", "label"))
    qs.add_argument("question", nargs="?", help="question id (eval, label)")
    qs.add_argument("--dir", type=Path, default=None, help="registry directory (default: built-in)")
    qs.add_argument("--data", type=Path, help="eval or label set (JSONL)")
    qs.add_argument("--base-url", help="gateway (or backend) base URL, without /v1")
    qs.add_argument("--backend", choices=("systemone", "chat"), default="systemone")
    qs.add_argument("--model", help="model alias (default: the question's role for the backend)")
    qs.add_argument("--key-env", default="HNX_DECIDE_KEY", help="env var holding the caller key")
    qs.add_argument("--key-file", type=Path, help="file whose first line is the caller key")
    qs.add_argument("--allow-plaintext", action="store_true", help="send the key over plain http")
    qs.add_argument("--allow-silver", action="store_true", help="measure on silver labels")
    qs.add_argument(
        "--tier",
        choices=("gold", "public-benchmark"),
        default="gold",
        help="grade on gold labels, or on a public benchmark's own `bench` labels (ADR-0055)",
    )
    qs.add_argument("--workers", type=int, default=1)
    qs.add_argument("--timeout", type=float, default=30.0)
    qs.add_argument("--out", type=Path, help="label: write the labelled set here")
    args = ap.parse_args(argv)
    if args.cmd == "questions":
        return _questions(args)
    if args.cmd == "safety":
        from .safety import main as safety_main

        return safety_main(args.dir)
    if args.cmd == "lint":
        return _lint(args.paths, args.root)
    if args.cmd == "scan":
        res = ImpactScanner.load(args.keywords).scan(args.text)
        print(json.dumps({"tier": res.tier, "keywords": list(res.keywords)}))
        return 0
    rep = replay(generate_gold_set(args.n, args.seed), demo_cascade())
    g = gate(rep)
    print(json.dumps({"report": rep.to_dict(), "gate": g.to_dict()}, indent=2, sort_keys=True))
    return 0 if g.passed else 1


def _lint(paths: list[Path], root: Path | None) -> int:
    from .lint import LintError, lint_paths

    try:
        n, problems = lint_paths(paths, root=root)
    except LintError as exc:
        print(f"decide lint: {exc}", file=sys.stderr)
        return exc.code
    for p in problems:
        print(p)
    print(f"decide lint: {n} spec(s), {len(problems)} problem(s)")
    return 1 if problems else 0


def _questions(args: argparse.Namespace) -> int:
    import os

    from .question_eval import evaluate, label_items, load_items, make_asker
    from .questions import QUESTIONS_DIR, QuestionError, load_registry

    try:
        reg = load_registry(args.dir or QUESTIONS_DIR)
    except QuestionError as exc:
        print(f"decide questions: {exc}", file=sys.stderr)
        return 1
    if args.action == "check":
        for q in reg.values():
            print(f"{q.id}\tv{q.version}\t{q.status}\t{q.serving}\t{q.answer_type}")
        print(f"decide questions: {len(reg)} question(s), valid")
        return 0
    if not args.question or args.question not in reg or not args.data or not args.base_url:
        print(
            "decide questions: eval/label need a known QUESTION, --data, --base-url",
            file=sys.stderr,
        )
        return 2
    if args.action == "label" and not args.out:
        print("decide questions: label needs --out", file=sys.stderr)
        return 2
    key = os.environ.get(args.key_env, "").strip() or None
    if key is None and args.key_file:
        key = args.key_file.read_text(encoding="utf-8").splitlines()[0].strip() or None
    q = reg[args.question]
    ask = make_asker(
        q,
        args.base_url,
        backend=args.backend,
        model=args.model,
        api_key=key,
        allow_plaintext=args.allow_plaintext,
        timeout=args.timeout,
    )
    items = load_items(args.data)
    if args.action == "label":
        source = f"{args.backend}:{args.model or ''}"
        rows = label_items(q, items, ask, source=source, workers=args.workers)
        with open(args.out, "w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        failed = sum(1 for r in rows if r["teacher"]["label"] is None)
        print(json.dumps({"labelled": len(rows) - failed, "failed": failed, "out": str(args.out)}))
        return 0 if not failed else 1
    report, _ = evaluate(
        q,
        items,
        ask,
        allow_silver=args.allow_silver,
        workers=args.workers,
        tier=args.tier.replace("-", "_"),
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["verdict"]["passed"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
