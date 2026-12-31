# SPDX-License-Identifier: Apache-2.0
"""The exporter: which capabilities have no *passing* conformance test.

A capability has a passing test when its suite (a) exists, (b) runs at least ``MIN_CHECKS``
checks against the target, (c) has no failing MUST check, and (d) - for the built-in ``fake``
target - catches every one of its deliberately broken fakes.  Clause (d) is what stops a
vacuous suite from counting: a test that cannot fail proves nothing.

Every entry carries a ``verdict`` (``runner.VERDICTS``): ``pass``; ``fail`` (no suite, a failing
MUST check, too few checks executed, a mutant not caught or none to catch); ``unmeasured`` (the
subject could not be built, and nothing else failed); ``misconfigured`` (the binding or the
adapter's settings are wrong, and nothing else failed).  The exit code is a function of the
verdicts alone (:func:`exit_code`), so one capability's outage never hides another's failure.

The JSON form is the input of invariant X-10 (``homelabnext.conform.plugins.x10_conformance``).
"""

from __future__ import annotations

import contextlib
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from . import registry
from .registry import CAPABILITIES, EXPERIMENTAL, EXTENDED, ConformError, find_root, load_suite
from .runner import (
    MIN_CHECKS,
    VERDICTS,
    CapabilityRun,
    claimed_versions,
    git_sha,
    mutation_runs,
    run_capability,
)
from .target import load_target

__all__ = ["SCHEMA", "build_report", "declared_capabilities", "exit_code", "render_human"]

#: how many capabilities the report builds at once (ADR-0041 decision 5 is per capability, so
#: parallel at the outer loop is safe: each capability's runs own their factory and their
#: loopback ports).  Only the fakes run side by side: a real target gets one suite at a time.
#: ``HOMELABNEXT_CONFORM_REPORT_WORKERS=1`` turns this off for a serial pass.
REPORT_WORKERS = max(1, int(os.environ.get("HOMELABNEXT_CONFORM_REPORT_WORKERS", "4") or "1"))

SCHEMA = "homelabnext.conform.report/1"


def declared_capabilities(root: Path) -> list[str]:
    """Capabilities the tree declares (``capabilities.yml``, validated by
    :func:`registry.declared_capabilities`), else the eighteen."""
    declared = registry.declared_capabilities(root)
    return list(CAPABILITIES) if declared is None else declared


def exit_code(rep: dict[str, Any]) -> int:
    """``hnx conform report``'s exit code, from the entries' verdicts alone.

    1 when any capability fails, else 2 when any is misconfigured, else 100 when any could not
    be measured, else 0.  A failure outranks an outage: "could not measure" is reported only
    when nothing that was measured failed.
    """
    verdicts = {e.get("verdict") for e in rep["capabilities"].values()}
    if "fail" in verdicts:
        return 1
    if "misconfigured" in verdicts:
        return 2
    if "unmeasured" in verdicts:
        return 100
    return 0


def _claimed_runs(capability: str, target: str, root: Path) -> list[CapabilityRun]:
    """One run at each version the target's binding claims; at the suite's newest for none."""
    try:
        versions = claimed_versions(load_target(target, root).binding(capability))
    except ConformError:
        versions = [None]  # the run says what is wrong with the target
    return [
        run_capability(capability, target, root)
        if v is None
        else run_capability(capability, target, root, contract_version=v)
        for v in versions
    ]


def _version_record(run: CapabilityRun) -> dict[str, Any]:
    """What one claimed version's run showed: the evidence for a requirement that version meets."""
    note = {"deprecated_in": run.deprecated} if run.deprecated else {}
    return {
        **note,
        "contract_version": run.contract_version,
        "suite_digest": run.suite_digest,
        "verdict": run.verdict,
        "passing": run.verdict == "pass",
        "executed": len(run.executed),
        "failed_must": [x.check for x in run.failed_must],
        "failed_should": [x.check for x in run.failed_should],
        "skipped": [x.check for x in run.results if x.status == "skip"],
        "untested": [x.check for x in run.results if x.status == "untested"],
    }


def _build_one(
    cap: str, target: str, r: Path, with_mutants: bool
) -> tuple[str, dict[str, Any], int]:
    """One capability's entry, and the ``errors`` delta.  Pure of the caller's state: the result
    is folded in by ``build_report`` after every capability is built, in order."""
    if cap not in (*CAPABILITIES, *EXTENDED):
        return (
            cap,
            {
                "suite": False,
                "passing": False,
                "verdict": "fail",
                "reason": "no conformance suite",
            },
            0,
        )
    try:
        load_suite(cap, r)
    except ConformError as exc:  # the suite itself is missing or broken: no test at all
        return (
            cap,
            {
                "suite": False,
                "passing": False,
                "verdict": "fail",
                "reason": str(exc),
            },
            0,
        )
    try:  # at every version the target's binding claims (ADR-0041 decision 5)
        runs = _claimed_runs(cap, target, r)
    except ConformError as exc:  # the suite exists; the target's binding for it is wrong
        return (
            cap,
            {
                "suite": True,
                "passing": False,
                "verdict": "misconfigured",
                "error": str(exc),
                "reason": str(exc),
            },
            1,
        )
    run = runs[-1]  # the newest claimed: what the entry's evidence is about
    e: dict[str, Any] = {
        "suite": True,
        "executed": len(run.executed),
        "failed_must": sorted({x.check for one in runs for x in one.failed_must}),
        "failed_should": sorted({x.check for one in runs for x in one.failed_should}),
        "skipped": sorted({x.check for one in runs for x in one.results if x.status == "skip"}),
        "untested": sorted(
            {x.check for one in runs for x in one.results if x.status == "untested"}
        ),
        "error": run.error,
        "contract_version": run.contract_version,
        "suite_version": run.suite_version,
        "suite_digest": run.suite_digest,
        "provenance": dict(run.meta),
    }
    if old := {one.contract_version: one.deprecated for one in runs if one.deprecated}:
        e["deprecated"] = old  # version to the release that deprecated it
    if len(runs) > 1:
        e["versions"] = [_version_record(one) for one in runs]
    reasons: list[str] = []
    failed = False  # a reason that is a real failure, not an outage
    errors = 0
    for one in runs:
        at = f"at {one.contract_version}: " if len(runs) > 1 else ""
        if one.error:
            errors += 1
            reasons.append(at + one.error)
            e["error"] = e["error"] or one.error
            continue
        if one.failed_must:
            failed = True
            musts = ", ".join(x.check for x in one.failed_must)
            reasons.append(f"{at}failing MUST check(s): {musts}")
        if len(one.executed) < MIN_CHECKS:
            failed = True
            reasons.append(f"{at}only {len(one.executed)} check(s) executed")
    if with_mutants:
        ms = mutation_runs(cap, r)
        e["mutants"] = [
            {
                "name": m.name,
                "expected_check": m.expected,
                "failed": m.failed,
                "detected": m.detected,
                "reason": m.reason,
            }
            for m in ms
        ]
        if not ms:
            failed = True
            reasons.append("no deliberately broken fake")
        for m in ms:
            if not m.detected:
                failed = True
                reasons.append(f"mutant {m.name!r} not caught by check {m.expected!r}: {m.reason}")
    e["passing"] = not reasons
    unmeasured = next((one.verdict for one in runs if one.error), "pass")
    e["verdict"] = "fail" if failed else unmeasured
    if reasons:
        e["reason"] = "; ".join(reasons)
    return cap, e, errors


def build_report(
    root: str | Path | None = None,
    target: str = "fake",
    *,
    mutants: bool | None = None,
    capabilities: list[str] | None = None,
) -> dict[str, Any]:
    r = find_root(root)
    if not (r / "conformance" / "suites").is_dir():
        raise ConformError(
            f"no conformance/suites/ under {r}: hnx conform report needs a source checkout"
        )
    skipped: list[str] = []
    if capabilities is not None:
        caps = list(capabilities)
    else:  # the blocking set: a frozen or experimental capability only when named
        declared = declared_capabilities(r)
        caps = [c for c in declared if c not in EXPERIMENTAL]
        skipped = [c for c in declared if c in EXPERIMENTAL]
    if not caps:
        raise ConformError("no capabilities to report on: a report of nothing proves nothing")
    with_mutants = (target == "fake") if mutants is None else mutants
    results: list[tuple[str, dict[str, Any], int]]
    workers = min(REPORT_WORKERS, len(caps)) if target == "fake" else 1
    if workers > 1:
        # Pre-import every capability's suite module on this thread, so the pool never races
        # on CPython's per-module import lock.  When two pool threads first-import unrelated
        # modules whose paths cross one another's __init__, _ModuleLock raises _DeadlockError
        # (seen in CI on 3.13: conformance/suites/inference.py pulled a chain through
        # homelabnext.status.agents).  An import that raises here is handled the same way
        # inside ``_build_one``, so the pre-import does not change outcomes.
        for cap in caps:
            if cap in (*CAPABILITIES, *EXTENDED):
                with contextlib.suppress(ConformError):
                    registry.load_module(cap, r)
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="conform-report") as pool:
            # map preserves caps' order, so the report's capabilities dict comes back as before
            results = list(pool.map(lambda c: _build_one(c, target, r, with_mutants), caps))
    else:
        results = [_build_one(c, target, r, with_mutants) for c in caps]
    entries: dict[str, Any] = {c: e for c, e, _ in results}
    errors = sum(dn for _, _, dn in results)
    without = [c for c in caps if not entries[c]["passing"]]
    return {
        "schema": SCHEMA,
        "target": target,
        "git_sha": git_sha(r),
        "ok": not without,
        "measurement_errors": errors,
        "verdicts": {v: sum(e["verdict"] == v for e in entries.values()) for v in VERDICTS},
        "capabilities": entries,
        "capabilities_without_passing_test": without,
        "experimental_skipped": skipped,
    }


def render_human(rep: dict[str, Any]) -> str:
    lines = [f"conformance report (target: {rep['target']})"]
    for cap, e in rep["capabilities"].items():
        if not e.get("suite"):
            lines.append(f"  NONE  {cap:<16} {e.get('reason', '')}")
            continue
        if "executed" not in e:  # misconfigured before anything ran
            lines.append(f"  MISCONFIGURED  {cap:<16} {e.get('reason', '')}")
            continue
        mark = {"pass": "PASS", "unmeasured": "COULD NOT MEASURE"}.get(
            e.get("verdict", ""), e.get("verdict", "fail").upper()
        )
        mut = ""
        if "mutants" in e:
            caught = sum(m["detected"] for m in e["mutants"])
            mut = f", mutants caught {caught}/{len(e['mutants'])}"
        lines.append(f"  {mark}  {cap:<16} {e['executed']} checks executed{mut}")
        for version, release in e.get("deprecated", {}).items():
            lines.append(f"        note: contract version {version} is deprecated since {release}")
        if not e["passing"]:
            lines.append(f"        {e.get('reason', '')}")
    without = rep["capabilities_without_passing_test"]
    lines.append(
        "capabilities without a passing test: " + (", ".join(without) if without else "none")
    )
    return "\n".join(lines)
