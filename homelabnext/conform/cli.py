# SPDX-License-Identifier: Apache-2.0
"""``hnx conform``: list suites, run one against a target, export the coverage report.

    hnx conform list [--all] [--json]      (also: hnx conform --list)
    hnx conform run CAPABILITY|all [--target NAME] [--check ID ...] [--contract-version X.Y|--claimed]
                    [--strict] [--json] [--out FILE]
    hnx conform mutants [CAPABILITY|all] [--all] [--json]   (--all: the extended suites too)
    hnx conform versions list [CAPABILITY] [--json]
    hnx conform versions freeze CAPABILITY|--all
    hnx conform matrix [list|run --job JOB] [--json]
    hnx conform report [--target NAME] [--capability CAP ...] [--json] [--out FILE] [--no-mutants]

Exit codes: 0 ok, 1 a check failed, too few checks executed (or a capability has no passing
test), 2 misconfiguration (including an unknown ``--check`` id, a ``--contract-version`` above the
suite's or one no check names, or an adapter missing an endpoint or credential), 100 the run could not be measured (a subject could not be built).  When several
capabilities run, the code is decided by their verdicts in that order of precedence: one failure
gives 1 however many others could not be measured.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import matrix
from .consumers import consumers
from .registry import CAPABILITIES, ConformError, find_root, load_suite, names
from .report import build_report, exit_code, render_human
from .runner import CapabilityRun, mutation_runs, run_capability, run_claimed
from .surface import freeze, lock_summary

__all__ = ["main"]


def _print_json(doc: Any) -> None:
    print(json.dumps(doc, indent=2, sort_keys=True))


def _cmd_list(args: argparse.Namespace) -> int:
    rows = []
    for cap in names(args.all):
        row: dict[str, Any] = {
            "capability": cap,
            "tier": "core" if cap in CAPABILITIES else "extended",
        }
        try:
            suite = load_suite(cap, args.root)
            row["summary"] = suite.summary
            row["checks"] = {
                "must": sum(s.severity == "must" for s in suite.specs),
                "should": sum(s.severity == "should" for s in suite.specs),
            }
        except ConformError as exc:
            row["error"] = str(exc)
        rows.append(row)
    if args.json:
        _print_json({"capabilities": rows})
    else:
        for row in rows:
            c = row.get("checks")
            n = f"{c['must']}+{c['should']} checks" if c else "no suite"
            print(f"{row['capability']:<18} {n:<14} {row.get('summary', row.get('error', ''))}")
    return 0


def _human_run(run: CapabilityRun, verbose: bool, *, versioned: bool = False) -> str:
    # could-not-measure (exit 100) is neither a pass nor a failure (docs/conformance.md)
    verdict = {"unmeasured": "COULD NOT MEASURE", "misconfigured": "MISCONFIGURED"}.get(
        run.verdict, run.verdict.upper()
    )
    # which contract version ran, when the caller asked for one
    name = f"{run.capability}@{run.contract_version}" if versioned else run.capability
    lines = [f"{verdict}  {name}  target={run.target}  {len(run.executed)} executed"]
    if run.deprecated:
        lines.append(
            f"  note: contract version {run.contract_version} is deprecated since {run.deprecated}"
        )
    if run.error:
        lines.append(f"  ERROR {run.error}")
    if run.too_few:
        lines.append(f"  FAIL {run.too_few}")
    for r in run.results:
        if r.status == "pass" and not verbose:
            continue
        tag = {
            "pass": "ok",
            "fail": "FAIL",
            "skip": "skip",
            "waived": "waived",
            "untested": "UNTESTED",
        }[r.status]
        sev = "" if r.severity == "must" else " (should)"
        lines.append(f"  [{tag}] {r.check}{sev}: {r.evidence}")
    return "\n".join(lines)


def _cmd_run(args: argparse.Namespace) -> int:
    caps = list(CAPABILITIES) if args.capability == "all" else [args.capability]
    selection: dict[str, list[str] | None] = dict.fromkeys(caps)
    if args.check:
        wanted = list(dict.fromkeys(args.check))
        known = {c: set(load_suite(c, args.root).ids()) for c in caps}
        unknown = [i for i in wanted if not any(i in ids for ids in known.values())]
        if unknown:
            raise ConformError(f"unknown check id(s) for {args.capability}: {', '.join(unknown)}")
        selection = {c: [i for i in wanted if i in known[c]] for c in caps}
        selection = {c: ids for c, ids in selection.items() if ids}
    if args.claimed:
        runs = [
            r
            for c, ids in selection.items()
            for r in run_claimed(c, args.target, args.root, only=ids)
        ]
    else:
        runs = [
            run_capability(
                c, args.target, args.root, only=ids, contract_version=args.contract_version
            )
            for c, ids in selection.items()
        ]
    if args.json or args.out:
        doc = {"target": args.target, "runs": [r.to_dict() for r in runs]}
        if args.out:
            _write_out(args.out, doc)
        if args.json:
            _print_json(doc)
    if not args.json:
        for r in runs:
            versioned = args.claimed or args.contract_version is not None
            print(_human_run(r, args.verbose, versioned=versioned))
    failed = any(not (r.ok_strict() if args.strict else r.ok) for r in runs if r.error is None)
    if failed:
        return 1
    if any(r.verdict == "misconfigured" for r in runs):
        return 2
    return 100 if any(r.error for r in runs) else 0


def _write_out(path: str, doc: Any) -> None:
    """Write ``doc`` to ``--out``, creating its directory (``build/`` is absent in a fresh clone);
    a path that cannot be written is misconfiguration (exit 2), never a failed check."""
    out = Path(path)
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    except OSError as exc:
        raise ConformError(f"cannot write --out {path}: {exc}") from exc


def _cmd_mutants(args: argparse.Namespace) -> int:
    if args.all and args.capability not in (None, "all"):
        raise ConformError("--all runs every suite; name no capability with it")
    caps = names(args.all) if args.capability in (None, "all") else [args.capability]
    rows = [m for c in caps for m in mutation_runs(c, args.root)]
    if args.json:
        _print_json(
            {
                "mutants": [
                    {
                        "capability": m.capability,
                        "name": m.name,
                        "expected_check": m.expected,
                        "failed": m.failed,
                        "detected": m.detected,
                    }
                    for m in rows
                ]
            }
        )
    else:
        for m in rows:
            print(
                f"{'caught' if m.detected else 'MISSED'}  {m.capability}/{m.name}: "
                f"expected {m.expected!r}, failed {m.failed or 'nothing'}"
            )
    return 0 if all(m.detected for m in rows) else 1


def _today(now: Callable[..., datetime] = datetime.now) -> str:
    """The date of a new lock record: the one clock read of ``versions freeze``."""
    return now(UTC).date().isoformat()


def _cmd_versions(args: argparse.Namespace) -> int:
    if args.versions_cmd == "list":
        caps = names(True) if args.capability in (None, "all") else [args.capability]
        rows = [lock_summary(c, args.root) for c in caps]
        if args.json:
            _print_json({"capabilities": rows})
        else:
            for r in rows:
                held = ", ".join(
                    f"{v['version']} {v['status']} (patch {v['patch']})" for v in r["versions"]
                )
                sync = "" if r["in_step"] else "  NOT IN STEP WITH Suite.version"
                print(f"{r['capability']:<24} {r['suite_version']:<8} {held or 'no lock'}{sync}")
        return 1 if any(r["locked"] and not r["in_step"] for r in rows) else 0
    if args.versions_cmd == "consumers":
        if args.capability not in names(True):
            raise ConformError(f"unknown capability {args.capability!r}")
        found = consumers(find_root(args.root), args.capability, args.major)
        if args.json:
            _print_json({"consumers": [asdict(c) for c in found]})
        else:
            for c in found:
                print(f"{c.kind:<13} {c.version or '(none)':<8} {c.path}")
            if not found:
                print(f"nothing in the tree names {args.capability} major {args.major}")
        return 1 if found else 0
    if args.all == (args.capability is not None):
        raise ConformError("name one capability, or --all")
    caps = names(True) if args.all else [args.capability]
    today = _today()
    for c in caps:
        res = freeze(c, args.root, today=today)
        what = "; ".join(res.actions) if res.changed else "unchanged"
        print(f"{c}: {what}")
    return 0


def _cmd_matrix(args: argparse.Namespace) -> int:
    if args.matrix_cmd == "run":
        ran = matrix.run_job(args.job, args.root)
        if not ran:
            raise ConformError(f"the matrix runs no entry itself in job {args.job!r}")
        for e, r in ran:
            print(f"{r.verdict.upper()}  {e.capability}@{e.version}  {e.target}")
            if not r.ok:
                print(_human_run(r, False))
        return 0 if all(r.ok for _, r in ran) else 1
    rows = [
        {
            "target": e.target,
            "capability": e.capability,
            "version": e.version,
            "job": matrix.job_of(e),
        }
        for e in matrix.entries(args.root)
        if args.job is None or args.job in [r.job for r in matrix.assignments(e)]
    ]
    if args.json:
        _print_json({"entries": rows})
    else:
        for row in rows:
            print(f"{row['capability']}@{row['version']}  {row['target']}  {row['job']}")
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    rep = build_report(
        args.root,
        args.target,
        mutants=False if args.no_mutants else None,
        capabilities=args.capability,
    )
    if args.out:
        _write_out(args.out, rep)
    if args.json:
        _print_json(rep)
    else:
        print(render_human(rep))
    return exit_code(rep)


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hnx conform", description="Capability conformance harness.")
    p.add_argument("--root", help="source checkout holding conformance/ (default: this checkout)")
    sub = p.add_subparsers(dest="cmd", required=True)
    ls = sub.add_parser("list", help="list capability suites")
    ls.add_argument("--all", action="store_true", help="include extended (non-core) suites")
    ls.add_argument("--json", action="store_true")
    rn = sub.add_parser("run", help="run a suite against a target")
    rn.add_argument("capability", help="a capability name, or 'all'")
    rn.add_argument("--target", default="fake", help="fake | broken[:MUTANT] | file or name")
    rn.add_argument("--check", action="append", help="run only this check id (repeatable)")
    at = rn.add_mutually_exclusive_group()
    at.add_argument(
        "--contract-version",
        metavar="X.Y",
        help="run the checks live at this contract version, each at its severity there "
        "(default: the suite's newest)",
    )
    at.add_argument("--claimed", action="store_true", help="at every version the target claims")
    rn.add_argument("--strict", action="store_true", help="a failing SHOULD check fails the run")
    rn.add_argument("--json", action="store_true")
    rn.add_argument("--out", help="also write the JSON result to this file")
    rn.add_argument("-v", "--verbose", action="store_true", help="show passing checks too")
    mu = sub.add_parser("mutants", help="prove the suites catch their deliberately broken fakes")
    mu.add_argument(
        "capability", nargs="?", help="a capability name or 'all' (default: the core suites)"
    )
    mu.add_argument("--all", action="store_true", help="the extended suites too")
    mu.add_argument("--json", action="store_true")
    vs = sub.add_parser("versions", help="the lock of each suite's contract versions (ADR-0041)")
    vsub = vs.add_subparsers(dest="versions_cmd", required=True)
    vl = vsub.add_parser("list", help="the locked versions of one or every suite")
    vl.add_argument("capability", nargs="?", help="a capability name (default: all, extended too)")
    vl.add_argument("--json", action="store_true")
    vf = vsub.add_parser(
        "freeze",
        help="write or extend conformance/versions/CAP.json from the code; append-only",
    )
    vf.add_argument("capability", nargs="?")
    vf.add_argument("--all", action="store_true", help="every suite, extended too")
    vc = vsub.add_parser("consumers", help="who in the tree names a major; exit 1 when any does")
    vc.add_argument("capability")
    vc.add_argument("--major", type=int, required=True)
    vc.add_argument("--json", action="store_true")
    mx = sub.add_parser("matrix", help="the claimed versions and the CI job that runs each")
    mx.add_argument("matrix_cmd", nargs="?", choices=("list", "run"), default="list")
    mx.add_argument("--job")
    mx.add_argument("--json", action="store_true")
    rp = sub.add_parser("report", help="capabilities without a passing conformance test")
    rp.add_argument("--target", default="fake")
    rp.add_argument("--json", action="store_true")
    rp.add_argument("--out", help="also write the JSON report to this file")
    rp.add_argument("--no-mutants", action="store_true", help="skip the mutation requirement")
    rp.add_argument(
        "--capability",
        action="append",
        help="report on exactly this capability (repeatable); default: the declared ones less "
        "the frozen and experimental (registry.EXPERIMENTAL)",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw[:1] == ["--list"]:  # the spelling used in docs/interfaces.md
        raw[0] = "list"
    args = _parser().parse_args(raw)
    handler = {
        "list": _cmd_list,
        "run": _cmd_run,
        "mutants": _cmd_mutants,
        "versions": _cmd_versions,
        "matrix": _cmd_matrix,
        "report": _cmd_report,
    }
    try:
        return handler[args.cmd](args)
    except ConformError as exc:
        print(f"hnx conform: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
