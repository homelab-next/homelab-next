# SPDX-License-Identifier: Apache-2.0
"""``hnx decide``: eval (synthetic gold set), scan (impact keywords), lint (decision specs),
safety (the required safety specs pass their cases), questions (the decision-question registry:
check it, evaluate a question against an endpoint, have a teacher label a set, or make, freeze and
check its gold set; ADR-0055), audit (silent: a gate that answered nothing; agreement: the stored
sample agreement with the main reasoner; run: ask the fallback role about the sampled answers;
queue: the disagreements a person labels or drops), ask (one question, one answer at run time: the fast role,
then the fallback role; exit 0 answered, 10 a person decides, 11 not answered and let through
(fail-open), 2 could not ask)."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from .evalset import EXAMPLES, demo_cascade, generate_gold_set
from .impact_scan import ImpactScanner
from .replay import gate, replay


def main(argv: list[str], now: datetime | None = None) -> int:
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
    qs.add_argument(
        "action",
        choices=("check", "lock", "eval", "label", "sample", "sheet", "apply-sheet", "freeze"),
        help="lock records a new version's wording; sample/sheet/apply-sheet/freeze make a gold "
        "set; eval grades only a frozen one",
    )
    qs.add_argument("question", nargs="?", help="question id (eval, label; lock: default all)")
    qs.add_argument("--dir", type=Path, default=None, help="registry directory (default: built-in)")
    qs.add_argument(
        "--data",
        type=Path,
        help="eval or label set (JSONL); eval defaults to $HNX_DECIDE_DATA/<eval_set.gold>",
    )
    qs.add_argument("--base", help="check: the commit whose wording record must be kept")
    qs.add_argument("--train-pool", type=Path, help="eval: refuse any overlap with this pool")
    qs.add_argument("--sheet", type=Path, help="apply-sheet: the filled-in sheet (YAML)")
    qs.add_argument("--by", default="label", help="sample: the field to stratify on")
    qs.add_argument("--per-stratum", type=int, default=30, help="sample: items per value of --by")
    qs.add_argument("--seed", type=int, default=7, help="sample: the seed of the hash ordering")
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
    au = sub.add_parser("audit", help="the fast tier's live answers: a silent or disagreeing gate")
    au.add_argument(
        "action",
        choices=("silent", "agreement", "run", "queue"),
        help="exit 0 pass, 1 a gate is silent or below the level, 100 could not measure",
    )
    au.add_argument(
        "what", nargs="*", help="queue: nothing (list), show ID, label ID LABEL, or drop ID"
    )
    au.add_argument(
        "--gate",
        action="append",
        help="silent, agreement: the gateway key's name or a question id; silent takes NAME or "
        "NAME:HOURS; repeatable",
    )
    au.add_argument("--usage", type=Path, help="silent: the gateway's usage.jsonl")
    au.add_argument("--hours", type=float, default=24.0, help="silent: the default window")
    au.add_argument(
        "--report", type=Path, help="agreement reads, run and queue label add to: records (JSONL)"
    )
    au.add_argument("--samples", type=Path, help="run, queue: the sample directory (mode 0700)")
    au.add_argument("--limit", type=int, default=20, help="run: the most samples asked")
    au.add_argument("--drop-stale", action="store_true", help="run: delete other wordings' samples")
    au.add_argument(
        "--answers", action="store_true", help="queue show: also what the two models answered"
    )
    au.add_argument("--by", help="queue label: who labels")
    au.add_argument("--replace", action="store_true", help="queue label: overwrite a candidate")
    au.add_argument("--base-url", help="run: gateway base URL, without /v1")
    au.add_argument("--dir", type=Path, default=None, help="run, queue: registry directory")
    au.add_argument("--key-env", default="HNX_DECIDE_KEY", help="env var holding the caller key")
    au.add_argument("--key-file", type=Path, help="file whose first line is the caller key")
    au.add_argument("--allow-plaintext", action="store_true", help="send the key over plain http")
    au.add_argument("--timeout", type=float, default=60.0, help="run: seconds for one call")
    au.add_argument(
        "--min", type=float, default=0.8, help="agreement: the lowest level that passes"
    )
    au.add_argument("--min-asked", type=int, default=10, help="agreement: fewer: not measured")
    au.add_argument("--days", type=float, default=7.0, help="agreement: the records summed")
    one = sub.add_parser("ask", help="ask one registered question now (ADR-0055 decision 7)")
    one.add_argument("question", help="question id")
    one.add_argument("--input", type=Path, required=True, help="the state: text, or a JSON object")
    one.add_argument("--base-url", required=True, help="gateway base URL, without /v1")
    one.add_argument("--metrics", type=Path, required=True, help="the .prom file of the counts")
    one.add_argument("--usable", action="append", help="a label you can act on; default: all")
    one.add_argument("--report", type=Path, help="an eval report; a failed one bars the fast role")
    one.add_argument("--samples", type=Path, help="the audit's sample directory (mode 0700)")
    one.add_argument("--item-id", help="names the item in the audit's choice; default: its hash")
    one.add_argument(
        "--fallback-timeout-ms", type=int, help="default: the question's own, else 60000"
    )
    one.add_argument("--dir", type=Path, default=None, help="registry directory")
    one.add_argument("--key-env", default="HNX_DECIDE_KEY", help="env var holding the caller key")
    one.add_argument("--key-file", type=Path, help="file whose first line is the caller key")
    one.add_argument("--allow-plaintext", action="store_true", help="send the key over plain http")
    args = ap.parse_args(argv)
    if args.cmd == "ask":
        return _ask(args)
    if args.cmd == "audit":
        return _audit(args, now)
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


def _caller_key(args: argparse.Namespace) -> str | None:
    import os

    key = os.environ.get(args.key_env, "").strip() or None
    if key is None and args.key_file:
        key = args.key_file.read_text(encoding="utf-8").splitlines()[0].strip() or None
    return key


def _ask(args: argparse.Namespace) -> int:
    """One JSON answer.  No message here quotes the input, the key or a file's content, and
    every fault is exit 2 with one line."""
    from .ask import CouldNotAsk, ask_question
    from .questions import QUESTIONS_DIR, QuestionError, load_registry

    try:
        q = load_registry(args.dir or QUESTIONS_DIR).get(args.question)
        if q is None:
            raise CouldNotAsk("no such question")
        text = args.input.read_text(encoding="utf-8")
        outcome = ask_question(
            q,
            text if q.input["state"] == "string" else json.loads(text),
            base_url=args.base_url,
            metrics=args.metrics,
            api_key=_caller_key(args),
            allow_plaintext=args.allow_plaintext,
            usable=args.usable,
            report=json.loads(args.report.read_text(encoding="utf-8")) if args.report else None,
            fallback_timeout_ms=args.fallback_timeout_ms,
            samples=args.samples,
            item_id=args.item_id,
        )
        if not outcome.counted:
            print(f"decide ask: the counts could not be written to {args.metrics}", file=sys.stderr)
        print(json.dumps(outcome.to_dict(), sort_keys=True))
        return {"answered": 0, "person": 10, "let_through": 11}[outcome.result]
    except (CouldNotAsk, QuestionError) as exc:
        print("decide ask: " + " ".join(str(exc).split()), file=sys.stderr)
    except Exception as exc:  # never a traceback: its text could quote the input
        print(f"decide ask: could not ask: {type(exc).__name__}", file=sys.stderr)
    return 2


def _audit(args: argparse.Namespace, now: datetime | None) -> int:
    """Counts and gate names only, but for ``queue show``: the first lines say what failed (a page
    shows the first ones)."""
    from .audit import CANNOT_MEASURE, agreement, audit_counts, silent_gates

    if args.action in ("run", "queue"):
        return _audit_samples(args, now or datetime.now(UTC))
    if args.what or not args.gate:
        print(f"decide audit: {args.action} takes --gate and no other argument", file=sys.stderr)
        return 2

    path = args.usage if args.action == "silent" else args.report
    if path is None:
        flag = "--usage" if args.action == "silent" else "--report"
        print(f"decide audit: {args.action} needs {flag}", file=sys.stderr)
        return 2
    now = now or datetime.now(UTC)
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            if args.action == "silent":
                gates = {}
                for g in args.gate:
                    name, _, hours = g.partition(":")
                    gates[name] = float(hours) if hours else args.hours
                answered, silent, unknown = silent_gates(fh, gates, now)
                for g in silent:
                    print(f"silent: {g} answered nothing in {gates[g]:g} h")
                for g in unknown:
                    print(f"not measured: {g}: the usage log does not cover {gates[g]:g} h")
                for g, n in answered.items():
                    print(f"{g}: {n} answered in {gates[g]:g} h")
                return 1 if silent else CANNOT_MEASURE if unknown else 0
            lines = fh.readlines()
    except ValueError:
        print("decide audit: a --gate window is not a number", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"not measured: cannot read {path}: {type(exc).__name__}")
        return CANNOT_MEASURE
    low = few = False
    for g in args.gate:
        asked, agreed = agreement(lines, g, args.days, now)
        if asked < args.min_asked:
            few = True
            print(f"not measured: {g}: {asked} compared in {args.days:g} d, needs {args.min_asked}")
            continue
        level = agreed / asked
        below = level < args.min
        low = low or below
        word = "below the level" if below else "ok"
        print(f"{g}: agreement {agreed}/{asked} ({level:.0%}, level {args.min:.0%}): {word}")
    for g in args.gate:
        if counts := audit_counts(lines, g, args.days, now):
            print(f"{g}: " + ", ".join(f"{n} {k}" for k, n in counts.items()))
    return 1 if low else CANNOT_MEASURE if few else 0


def _age(since: str, now: datetime) -> str:
    seconds = max(0.0, (now - datetime.fromisoformat(since)).total_seconds())
    for unit, size in (("d", 86400), ("h", 3600)):
        if seconds >= size:
            return f"{int(seconds // size)} {unit}"
    return f"{int(seconds // 60)} min"


def _audit_samples(args: argparse.Namespace, now: datetime) -> int:
    """``run`` and ``queue``.  Only ``queue show`` prints any of an input, escaped."""
    from . import samples
    from .audit import CANNOT_MEASURE
    from .question_eval import make_asker
    from .questions import QUESTIONS_DIR, QuestionError, load_registry

    what = args.what
    show = args.action == "queue" and what[:1] == ["show"] and len(what) == 2
    mark = args.action == "queue" and what[:1] == ["label"] and len(what) == 3
    drop = args.action == "queue" and what[:1] == ["drop"] and len(what) == 2
    if args.samples is None or not (not what or show or mark or drop):
        print(
            "decide audit: run | queue [show ID | label ID LABEL | drop ID], each with "
            "--samples DIR",
            file=sys.stderr,
        )
        return 2
    if mark and not (args.by or "").strip():
        print("decide audit: queue label needs --by NAME", file=sys.stderr)
        return 2
    if args.action == "run" and not (args.base_url and args.report):
        print("decide audit: run needs --base-url and --report", file=sys.stderr)
        return 2
    try:
        reg = load_registry(args.dir or QUESTIONS_DIR)
        if args.action == "run":
            key = _caller_key(args)

            def ask_for(q):
                return make_asker(
                    q,
                    args.base_url,
                    backend="chat",
                    api_key=key,
                    allow_plaintext=args.allow_plaintext,
                    timeout=args.timeout,
                )

            done = samples.run(
                args.samples,
                reg,
                ask_for,
                limit=args.limit,
                now=now,
                drop_stale=args.drop_stale,
            )
            samples.flush(args.samples, args.report, now)
            print(
                f"asked {done.asked}: {done.agreed} agreed, {done.disagreed} for a person; "
                f"{done.errors} failed, {done.waiting} waiting, {done.stale} of an old wording, "
                f"{done.unreadable} unreadable"
            )
            return CANNOT_MEASURE if done.errors or done.unreadable else 0
        if mark or drop:
            if drop:
                samples.drop(args.samples, what[1])
                print("dropped")
            else:
                done = samples.label(
                    args.samples, reg, what[1], what[2], now, by=args.by, replace=args.replace
                )
                if done.note:
                    print(f"note: {done.note}")
                if done.replaced is not None:
                    print(f"replaced: {samples.describe(done.replaced)}")
                print(f"candidate added to {done.target}")
            if args.report:
                samples.flush(args.samples, args.report, now)
            return 0
        queue, waiting, unreadable = samples.held(args.samples)
        if show:
            doc = next((d for d in queue if d["id"] == what[1]), None)
            if doc is None:
                raise samples.SampleError("no such entry in the queue")
            _show(reg.get(doc["question"]), doc, now, args.answers)
            return 0
        for doc in queue:
            age = _age(doc["sampled_at"], now)
            print(f"{doc['id']}  {samples.printable(doc['question'])} v{doc['version']}  {age}")
        for name, docs in (("for a person", queue), ("waiting for the teacher", waiting)):
            oldest = f", the oldest {_age(docs[0]['sampled_at'], now)} old" if docs else ""
            print(f"{len(docs)} {name}{oldest}")
        if unreadable:
            print(f"{unreadable} unreadable")
        return 0
    except (samples.SampleError, QuestionError) as exc:
        print("decide audit: " + " ".join(str(exc).split()), file=sys.stderr)
    except Exception as exc:  # never a traceback: its text could quote an input
        print(f"decide audit: could not {args.action}: {type(exc).__name__}", file=sys.stderr)
    return CANNOT_MEASURE


def _show(q, doc: dict, now: datetime, answers: bool) -> None:
    """One disagreement.  The two answers are left out unless asked for, so that they do not
    steer the person's label (as on a gold sheet)."""
    from .samples import outdated, printable

    def line(text: str) -> None:
        print(printable(text).replace("\n", "\\n"))

    line(f"{doc['id']}  {doc['question']} v{doc['version']}, {_age(doc['sampled_at'], now)} old")
    line(f"item: {doc['item']}")
    if note := outdated(q, doc):
        line(f"note: {note}")
    if q is not None:
        line(f"question: {q.instructions}")
        for lb in q.labels:
            line(f"  {lb.id}: {lb.definition}")
    state = doc["state"]
    if not isinstance(state, str):
        state = json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True)
    print("input:")
    for part in printable(state).split("\n"):
        print(f"  | {part}")
    if answers:
        for who in ("fast", "teacher"):
            line(f"{who}: {doc.get(who + '_label')} ({doc.get(who + '_confidence')})")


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
    from .goldset import GoldError, gold_path, overlap, verify
    from .question_eval import evaluate, label_items, load_items, make_asker
    from .questions import QUESTIONS_DIR, QuestionError, load_registry

    try:
        reg = load_registry(args.dir or QUESTIONS_DIR)
    except QuestionError as exc:
        print(f"decide questions: {exc}", file=sys.stderr)
        return 1
    if args.action in ("check", "lock"):
        return _wording(args, reg)
    if args.action in ("sample", "sheet", "apply-sheet", "freeze"):
        return _gold_action(args, reg)
    needs_data = args.action == "label" or args.tier == "public-benchmark"
    if (
        not args.question
        or args.question not in reg
        or not args.base_url
        or (needs_data and not args.data)
    ):
        print(
            "decide questions: eval/label need a known QUESTION, --base-url and --data",
            file=sys.stderr,
        )
        return 2
    if args.action == "label" and not args.out:
        print("decide questions: label needs --out", file=sys.stderr)
        return 2
    key = _caller_key(args)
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
    gold_sha = None
    data = args.data
    if args.action == "eval" and args.tier == "gold":
        try:
            data = data or gold_path(q)
            if not args.allow_silver:  # silver measures only; a gold run needs a frozen file
                gold_sha = verify(data)
            if args.train_pool:
                shared = overlap(load_items(data), load_items(args.train_pool))
                if shared:
                    raise GoldError(
                        f"{len(shared)} item(s) in both gold and the pool: {shared[:5]}"
                    )
        except (GoldError, OSError, ValueError) as exc:
            print(f"decide questions: {exc}", file=sys.stderr)
            return 1
    elif not data:
        print("decide questions: eval needs --data", file=sys.stderr)
        return 2
    items = load_items(data)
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
        gold_sha256=gold_sha,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["verdict"]["passed"] else 1


def _wording(args: argparse.Namespace, reg: dict) -> int:
    """check: the files and their wording record; lock: record what is not yet recorded."""
    from . import wording
    from .questions import QUESTIONS_DIR
    from .safety import SPECS_DIR
    from .spec import SpecError

    directory = args.dir or QUESTIONS_DIR
    try:
        if args.action == "lock":
            if args.question and args.question not in reg:
                print("decide questions: lock needs a known QUESTION, or none", file=sys.stderr)
                return 2
            chosen = {args.question: reg[args.question]} if args.question else reg
            added = wording.lock(directory, chosen)
            print(f"decide questions: recorded {', '.join(added) or 'nothing new'}")
            return 0
        record = wording.read_record(directory)
        problems = wording.check_base(directory, args.base) if args.base else []
        if record is not None:
            problems += wording.check(reg, record)
        elif directory.resolve() == QUESTIONS_DIR:
            problems.append(f"{wording.RECORD} is missing from {directory}; restore it from git.")
        if directory.resolve() == QUESTIONS_DIR:
            problems += wording.check_specs(reg, SPECS_DIR)
    except (wording.WordingError, SpecError, OSError) as exc:
        problems, record = [str(exc)], None
    if problems:
        for why in problems:
            print(f"decide questions: {why}", file=sys.stderr)
        return 1
    for q in reg.values():
        print(f"{q.id}\tv{q.version}\t{q.status}\t{q.serving}\t{q.answer_type}")
    if record is None:
        print(
            f"decide questions: note: {directory} has no {wording.RECORD}, so a changed wording "
            "is not seen; `hnx decide questions lock --dir DIR` starts one"
        )
    print(f"decide questions: {len(reg)} question(s), valid")
    return 0


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")


def _gold_action(args: argparse.Namespace, reg: dict) -> int:
    """sample, sheet, apply-sheet and freeze: make a gold set and freeze it (ADR-0055)."""
    from . import goldset
    from .question_eval import load_items

    q = reg.get(args.question or "")
    needs_out = args.action in ("sample", "sheet", "apply-sheet")
    if q is None or (needs_out and not (args.out and args.data)):
        print(
            "decide questions: " + args.action + " needs a known QUESTION, --data, --out",
            file=sys.stderr,
        )
        return 2
    try:
        if args.action == "freeze":
            target = args.data or goldset.gold_path(q)
            side = goldset.freeze(target)
            print(json.dumps({"frozen": str(side), "gold_sha256": goldset.verify(target)}))
            return 0
        items = load_items(args.data)
        if args.action == "sample":
            rows = goldset.stratified_sample(items, args.by, args.per_stratum, args.seed)
            _write_jsonl(args.out, rows)
            print(json.dumps({"sampled": len(rows), "out": str(args.out)}))
        elif args.action == "sheet":
            args.out.write_text(goldset.to_sheet(q, items), encoding="utf-8")
            print(json.dumps({"items": len(items), "out": str(args.out)}))
        else:
            if not args.sheet:
                print("decide questions: apply-sheet needs --sheet", file=sys.stderr)
                return 2
            rows = goldset.apply_sheet(q, items, args.sheet.read_text(encoding="utf-8"))
            _write_jsonl(args.out, rows)
            print(
                json.dumps(
                    {"gold": len(rows), "unchecked": len(items) - len(rows), "out": str(args.out)}
                )
            )
    except (goldset.GoldError, OSError, ValueError) as exc:
        print(f"decide questions: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
