# SPDX-License-Identifier: Apache-2.0
"""hnx registers: build the pages, convert between the two register forms, refresh links.

build SRC_DIR OUT_DIR [--results FILE] [--policy FILE | --no-review-policy | --no-policy]
                     validate and render lessons/runbooks/invariants (fatal); no review policy
                     given or found is refused unless opted out (either spelling)
split FILE.yml DIR   a single-file register -> one record file per entry
join DIR FILE.yml    the reverse (for review or a downstream tool)
links DIR... [--check]
                     regenerate each record's `## Links` block; --check only reports stale
                     ones (exit 1)
review SRC_DIR [--today YYYY-MM-DD] [--strict] [--json] [--policy FILE | --no-review-policy]
                     what the lesson review should do (missing reviews, retire, incorporate,
                     supersede, update, keep); warns and exits 0 unless --strict
summaries PATH... [--json]
                     check every front-matter `summary:` of the records and pages under PATH (one
                     line, <= 160 chars, ADR-0032): a missing or malformed one fails (exit 1), and
                     so does an authored page whose `summary_of` outline digest is absent or stale
summaries --restamp PATH...
                     after rereading each named page's summary, rewrite only its `summary_of`
                     line (refuses a page with no authored summary); --restamp-all PATH... does
                     the same for every authored page under PATH (only for a migration)
events migrate PATH...
                     move inline reviews/recurrences of a record directory (or a docs/systems
                     directory's reviews) into <record>.events/ files, losslessly
events add RECORD EVENT.yml [--require-reviews]
                     validate one event (review, recurrence, verified) against the register as it
                     will be, then append it to RECORD's sidecar under a fresh name
decide REGISTER_ROOT RECORDS_ROOT --as ISSUER:SUBJECT [--dry-run] [--json]
       [--policy FILE | --no-review-policy | --no-policy]
                     apply, deny or hold every register-transition intent in the records inbox
                     (exit 0; 1 on a fatal error, and when no review policy is found)
adr DIR [--pull N=DIR]... [--check]
                     the design decisions of DIR as JSON (registers/adr_index): status, and whether
                     each is built, as its front matter says; --pull adds those an open pull request
                     brings in; --check writes nothing and fails on a page that says something
                     that does not fit
"""

import argparse
import datetime as dt
import json
import sys
from pathlib import Path

from homelabnext._yaml import safe_load as _yaml_safe_load

from . import RegisterError, build_all, join_register, split_register, stale_links


def _policy_args(p: argparse.ArgumentParser, where: str) -> None:
    g = p.add_mutually_exclusive_group()
    g.add_argument(
        "--policy", help=f"review policy (default review-policy.yml in or beside {where})"
    )
    g.add_argument(
        "--no-review-policy",
        "--no-policy",
        dest="no_review_policy",
        action="store_true",
        help="run without a review policy (a local experiment; either spelling); without this, "
        "none found is refused",
    )


def _policy_path(ns):
    """``--policy FILE``, ``False`` for ``--no-review-policy``/``--no-policy``, else None (look
    it up; none found fails closed, :data:`homelabnext.reviews.NO_POLICY`)."""
    return False if ns.no_review_policy else ns.policy


def _pull(text: str) -> tuple[int, str]:
    number, _, directory = text.partition("=")
    if not (number.isascii() and number.isdigit() and int(number) and directory):
        raise argparse.ArgumentTypeError(f"{text!r} is not N=DIR")
    return int(number), directory


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="hnx registers", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="validate and render registers to HTML + JSON")
    b.add_argument("src")
    b.add_argument("out")
    b.add_argument(
        "--results", help="invariants results JSON (default SRC/invariants.results.json)"
    )
    _policy_args(b, "SRC")
    s = sub.add_parser("split", help="convert lessons.yml/runbooks.yml into a record directory")
    s.add_argument("src")
    s.add_argument("dir")
    j = sub.add_parser("join", help="convert a record directory back into one YAML file")
    j.add_argument("dir")
    j.add_argument("out")
    lk = sub.add_parser("links", help="regenerate the `## Links` block of every record file")
    lk.add_argument("dirs", nargs="+")
    lk.add_argument("--check", action="store_true", help="report stale blocks, write nothing")
    rv = sub.add_parser("review", help="what is due in the lesson review, grouped by action")
    rv.add_argument("src")
    rv.add_argument("--today", type=dt.date.fromisoformat, help="YYYY-MM-DD (default: today)")
    rv.add_argument("--strict", action="store_true", help="exit 1 when anything is due")
    rv.add_argument("--json", action="store_true", help="machine-readable output")
    rv.add_argument("--results", help="invariants results JSON (default SRC/...results.json)")
    _policy_args(rv, "SRC")
    sm = sub.add_parser("summaries", help="lint the front-matter summaries of records and pages")
    sm.add_argument("paths", nargs="*")
    sm.add_argument("--json", action="store_true", help="machine-readable output")
    sm.add_argument(
        "--restamp",
        action="store_true",
        help="after rereading the summary, set summary_of of each named page (explicit paths)",
    )
    sm.add_argument(
        "--restamp-all",
        action="store_true",
        help="restamp every authored page under PATH; only for a migration",
    )
    evp = sub.add_parser("events", help="sidecar events: migrate inline state, add an event")
    esub = evp.add_subparsers(dest="ecmd", required=True)
    em = esub.add_parser("migrate", help="inline reviews/recurrences -> <record>.events/")
    em.add_argument("paths", nargs="+")
    ea = esub.add_parser("add", help="validate and append one event to a record's sidecar")
    ea.add_argument("record")
    ea.add_argument("event", help="a YAML file holding the event mapping")
    ea.add_argument("--require-reviews", action="store_true", help="also demand the policy tiers")
    dc = sub.add_parser("decide", help="apply the register-transition intents of a records inbox")
    dc.add_argument("register_root")
    dc.add_argument("records_root")
    dc.add_argument("--as", dest="decided_by", required=True, help="issuer:subject of the decider")
    _policy_args(dc, "the register root")
    dc.add_argument("--dry-run", action="store_true", help="report, write and move nothing")
    dc.add_argument("--json", action="store_true", help="machine-readable output")
    ad = sub.add_parser("adr", help="the design decisions as JSON: accepted, and built or not")
    ad.add_argument("dir", help="the directory of NNNN-title.md pages")
    ad.add_argument(
        "--pull",
        action="append",
        default=[],
        type=_pull,
        metavar="N=DIR",
        help="pages of open pull request N (those the first directory does not have are added)",
    )
    ad.add_argument("--check", action="store_true", help="write nothing, fail on any problem")
    ns = ap.parse_args(argv)
    try:
        if ns.cmd == "events":
            return _events(ns)
        if ns.cmd == "decide":
            return _decide(ns)
        if ns.cmd == "summaries":
            return _summaries(ns)
        if ns.cmd == "adr":
            return _adr(ns)
        if ns.cmd == "build":
            for p in build_all(ns.src, ns.out, ns.results, _policy_path(ns)):
                print(p)
        elif ns.cmd == "review":
            from .due import review
            from .render import load_sources

            rep = review(load_sources(ns.src, _policy_path(ns), ns.results), ns.today)
            if ns.json:
                print(json.dumps(rep.as_json(), indent=2, sort_keys=True))
            else:
                for line in rep.lines():
                    print(f"[registers] {line}")
            if (rep.items or rep.warnings) and ns.strict:
                return 1
        elif ns.cmd == "split":
            written = split_register(ns.src, ns.dir)
            print(f"[registers] {ns.src}: {len(written)} record file(s) in {ns.dir}")
        elif ns.cmd == "join":
            print(join_register(ns.dir, ns.out))
        else:
            stale = [p for d in ns.dirs for p in stale_links(d, write=not ns.check)]
            for p in stale:
                print(f"[registers] {'stale' if ns.check else 'rewrote'} links block: {p}")
            if ns.check and stale:
                print(
                    "[registers] FATAL: run `hnx registers links " + " ".join(ns.dirs) + "`",
                    file=sys.stderr,
                )
                return 1
    except (RegisterError, PermissionError) as ex:  # a records tree is its broker's alone
        print(f"[registers] FATAL: {ex}", file=sys.stderr)
        return 1
    return 0


def _adr(ns) -> int:
    from .adr import adr_index

    document, problems = adr_index(ns.dir, ns.pull)
    for line in problems:
        print(f"[registers] {line}", file=sys.stderr)
    if ns.check:
        print(f"[registers] adr: {len(document['decisions'])} page(s), {len(problems)} problem(s)")
        return 1 if problems else 0
    print(json.dumps(document, indent=2, ensure_ascii=False))
    return 0


def _summaries(ns) -> int:
    from dataclasses import asdict

    from .summaries import lint_summaries

    if not ns.paths:
        print("[registers] FATAL: summaries needs at least one PATH", file=sys.stderr)
        return 1
    if ns.restamp or ns.restamp_all:
        return _restamp(ns)
    rep = lint_summaries(ns.paths)
    if ns.json:
        print(json.dumps(asdict(rep), indent=2, sort_keys=True))
    else:
        for line in rep.lines():
            print(f"[registers] {line}")
    return 0 if rep.ok else 1


def _restamp(ns) -> int:
    from homelabnext.context.levels import GENERATED_KEY, front_matter

    from .summaries import RestampError, _files, restamp_many

    targets: list[Path] = []
    if ns.restamp_all:
        for raw in ns.paths:
            for f, is_record in _files(Path(raw)):
                front, _ = front_matter(f.read_text(encoding="utf-8", errors="replace"))
                if (
                    not is_record
                    and front
                    and "summary" in front
                    and front.get(GENERATED_KEY) is not True
                ):
                    targets.append(f)
    else:
        for raw in ns.paths:
            if Path(raw).is_dir():
                print(
                    f"[registers] FATAL: {raw}: --restamp takes pages, not a directory "
                    "(--restamp-all is for a migration only)",
                    file=sys.stderr,
                )
                return 1
            targets.append(Path(raw))
    try:
        done = restamp_many(targets)  # every target is validated before the first is written
    except RestampError as ex:
        print(f"[registers] FATAL: {ex}", file=sys.stderr)
        return 1
    for t, changed in done:
        print(f"[registers] {'restamped' if changed else 'unchanged'} {t}")
    return 0


def _events(ns) -> int:
    if ns.ecmd == "migrate":
        from .migrate import migrate

        for p in ns.paths:
            written = migrate(p)
            print(f"[registers] {p}: {len(written)} file(s) written")
        return 0

    from .write import write_event

    with open(ns.event, encoding="utf-8") as fh:
        event = _yaml_safe_load(fh)
    if not isinstance(event, dict):
        raise RegisterError("events", [f"{ns.event}: not a YAML mapping"])
    print(write_event(ns.record, event, require_reviews=ns.require_reviews))
    return 0


def _decide(ns) -> int:
    from homelabnext.reviews import ReviewError, require_policy

    from .transitions import TransitionDecider

    try:
        policy = False if ns.no_review_policy else require_policy(ns.policy) if ns.policy else None
    except ReviewError as ex:
        raise RegisterError("review policy", ex.problems) from None
    try:
        d = TransitionDecider(
            ns.register_root, ns.records_root, decided_by=ns.decided_by, policy=policy
        )
    except ValueError as ex:
        raise RegisterError("decide", [str(ex)]) from None
    outcomes = d.decide_all(dry_run=ns.dry_run)
    if ns.json:
        print(json.dumps([o.as_json() for o in outcomes], indent=2, sort_keys=True))
    else:
        for o in outcomes:
            print(f"[registers] {o.line()}")
        if not outcomes:
            print("[registers] no register-transition intent in the inbox")
    return 0


if __name__ == "__main__":
    sys.exit(main())
