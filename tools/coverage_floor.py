#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: coverage-floor
#   kind: check
#   purpose: Fail when a security-critical unit drops below its line-coverage floor from its own tests.
#   owner: maintainers
#   trigger: [ci:ci/coverage-part, make:coverage, script:test-selection, script:ci-local]
#   invariant: [Q-07]
#   inputs: the units listed in this file and their tests (runs pytest with coverage)
#   outputs: a per-unit coverage table (--json FILE evaluates an existing coverage json report instead)
#   input_args: [--json]
#   exit:
#     "0": every unit at or above the floor
#     "1": some unit below it or not measured
#     "2": coverage could not be run
"""Gate: the security-critical code keeps at least 80% line coverage from its own tests.

Each unit below is measured by the tests that exist for it (not by the whole suite, so a unit
cannot ride on coverage some unrelated test happens to give it): units are grouped by the tests
they name, and each group runs in its own pytest with coverage of its own units only.  Units
that name the same tests share a group: the four ``homelabnext/status`` units are all measured
by ``tests/status``, the package's tests, so they can credit each other.  Each unit must reach
``FLOOR`` percent of its statements on its own; one aggregate number would let a well-covered
package hide a poorly covered one.  The floor is on lines, not branches.  The tests are selected
as every blocking job selects them (``-m "not live and not experimental"``), without the ``perf``
ones (a wall-clock bound means nothing under a line tracer; they run at night), and the code of a
component ``tools/experimental.yml`` takes out of the blocking set (its ``code:``) is not
counted.  Raising a unit's coverage is always fine; lowering ``FLOOR`` or dropping a unit is a
reviewed change to this file.

``UNITS`` below is the one list of the units and the tests that measure each: the broker, its
tiers and grant lookup, the scope guard, the records lifecycle, the decide cascade, the agent's
grant ceiling, reader rule, handoff, memory and its deny set and screen, the operator's memory admin, workflow runs, model budgets and TLP labels, context retrieval, the
MCP server, the status hub's front door, ingest and approval paths, the generators' backstop, the
TLP label type, egress and reader ceilings, the SSH certificate authority, and the leak
scan.  Nothing else lists them in full.

Usage: python tools/coverage_floor.py [--floor N] [--json FILE | --part I/N]
  --json FILE  evaluate one existing ``coverage json`` report for every unit instead of running
               the tests
  --part I/N   run only the I-th of N parts of the groups (group n, counted from 0 in ``UNITS``
               order, is in part ``n % N + 1``) and hold only their units to the floor: CI runs
               the N parts as N jobs side by side (ci.yml ``coverage-part``), and together they
               are the whole gate, since no unit's figure depends on another group's run
Exit: 0 every unit at or above the floor, 1 some unit below it (or not measured at all),
2 the tests failed or the report could not be produced.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "tools"))
import experimental  # noqa: E402 (the one list of experimental components)
from experimental import BLOCKING_SELECT  # noqa: E402 (the one marker expression)

SELECT = f"{BLOCKING_SELECT} and not perf"
FLOOR = 80.0
REPORT_DIR = REPO_ROOT / "build" / "coverage-security"

#: the agent units and the memory admin share one run, so tests/agent is traced once
_AGENT_TESTS = ("tests/agent", "tests/memory_admin")

# unit (a package directory or one module) -> the tests that exercise it
UNITS: dict[str, tuple[str, ...]] = {
    "homelabnext/broker": ("tests/broker", "conformance/broker"),
    # the broker tiers and the grant lookup the broker, the compiler and the handoff share
    "homelabnext/grants.py": ("tests/grants",),
    "homelabnext/scope": ("tests/scope",),
    "homelabnext/records": ("tests/records", "conformance/records"),
    "homelabnext/decide": ("tests/decide",),
    "homelabnext/agent/compiler.py": _AGENT_TESTS,
    "homelabnext/agent/readers.py": _AGENT_TESTS,
    "homelabnext/agent/handoff.py": _AGENT_TESTS,
    "homelabnext/agent/memory.py": _AGENT_TESTS,
    "homelabnext/agent/screen.py": _AGENT_TESTS,
    # the operator's retraction tool (ADR-0037 decision 12) and the deny set it writes
    "homelabnext/memory_admin": _AGENT_TESTS,
    "homelabnext/agent/deny.py": _AGENT_TESTS,
    "homelabnext/workflows": ("tests/workflows",),
    "homelabnext/registry/limits.py": ("tests/models",),
    "homelabnext/registry/model_tlp.py": ("tests/models",),
    "homelabnext/context": ("tests/context", "conformance/context"),
    "homelabnext/mcp": ("tests/mcp",),
    "homelabnext/status/agents/auth.py": ("tests/status",),
    "homelabnext/status/agents/ingest.py": ("tests/status",),
    "homelabnext/status/approvals.py": ("tests/status",),
    "homelabnext/status/serve.py": ("tests/status",),
    "homelabnext/generators/safe.py": ("tests/generators",),
    # the one identity-header declaration the edge strip, the edge lint and the hub trust
    "homelabnext/edge_identity.py": ("tests/generators",),
    "homelabnext/tlp.py": ("tests/tlp",),
    "homelabnext/tlp_egress.py": ("tests/tlp",),
    "homelabnext/lake/ceiling.py": ("tests/lake",),
    "homelabnext/notify/ceiling.py": ("tests/notify",),
    "homelabnext/sshca.py": ("tests/sshca",),
    "tools/leak_scan.py": ("tools/tests/test_leak_scan.py",),
}


# The code of the components tools/experimental.yml takes out of the blocking set (their `code:`):
# their tests are deselected here as in every blocking job (SELECT), so that code is left
# out of its unit's count rather than letting a component that blocks nothing fail this gate
EXPERIMENTAL_CODE: frozenset[str] = frozenset(p for c in experimental.load() for p in c.code)


def _cov_target(unit: str) -> str:
    """What ``--cov`` measures for a unit: a directory, never a dotted module name: the unit's
    own directory for a package, else the directory its file lives in, which ``per_unit`` then
    narrows to the file.  A dotted name makes coverage import the package before the tests run
    to find its files, then drop what that import added to ``sys.modules``: a package attribute
    set by that import (``homelabnext.tlp`` once ``homelabnext.registry`` imports it) is left
    naming a discarded module, and the tests see two copies of one module (two ``Label``
    types)."""
    if unit.endswith(".py"):
        return Path(unit).parent.as_posix()
    return unit.rstrip("/")


def groups(units: dict[str, tuple[str, ...]] = UNITS) -> dict[tuple[str, ...], list[str]]:
    """The units measured together: those naming the same tests share one pytest run."""
    out: dict[tuple[str, ...], list[str]] = {}
    for unit, tests in units.items():
        out.setdefault(tuple(tests), []).append(unit)
    return out


def parse_part(text: str) -> tuple[int, int]:
    """``"I/N"`` -> ``(I, N)``, with ``1 <= I <= N``; ValueError otherwise."""
    index, sep, count = text.partition("/")
    try:
        i, n = int(index), int(count)
    except ValueError:
        i = n = 0
    if not sep or not 1 <= i <= n:
        raise ValueError(f"--part: expected I/N with 1 <= I <= N, got {text!r}")
    return i, n


def part_of(position: int, count: int) -> int:
    """The part (1..count) that runs the group at ``position`` (from 0, in ``groups()`` order)."""
    return position % count + 1


def per_unit(report: dict, units: dict[str, tuple[str, ...]] = UNITS) -> dict[str, float | None]:
    """Line coverage percent per unit from a ``coverage json`` report (None = no file measured)."""
    files = report.get("files", {})
    out: dict[str, float | None] = {}
    for unit in units:
        stmts = covered = 0
        seen = False
        for name, data in files.items():
            path = Path(name)
            if path.is_absolute() and path.is_relative_to(REPO_ROOT):
                path = path.relative_to(REPO_ROOT)
            path = path.as_posix()
            if path in EXPERIMENTAL_CODE:
                continue
            hit = path == unit if unit.endswith(".py") else path.startswith(unit.rstrip("/") + "/")
            if not hit:
                continue
            seen = True
            stmts += data["summary"]["num_statements"]
            covered += data["summary"]["covered_lines"]
        out[unit] = None if not seen else (100.0 if stmts == 0 else 100.0 * covered / stmts)
    return out


def below_floor(coverage: dict[str, float | None], floor: float = FLOOR) -> list[str]:
    problems = []
    for unit, pct in sorted(coverage.items()):
        if pct is None:
            problems.append(
                f"{unit}: not measured (moved or renamed? update tools/coverage_floor.py)"
            )
        elif pct < floor:
            problems.append(f"{unit}: {pct:.1f}% line coverage is below the {floor:.0f}% floor")
    return problems


COVERAGE_BUDGET_SCALE = "2"


def run_tests(report: Path, tests: tuple[str, ...], units: list[str]) -> int:
    """Run ``tests`` under coverage of ``units`` only, writing a json report to ``report``."""
    report.parent.mkdir(parents=True, exist_ok=True)
    # Python subprocesses the tests start (a CLI run as a program) are measured too: coverage's
    # `patch = subprocess` (coverage >= 7.10), which pytest-cov 7 leaves to coverage itself
    rc = report.with_suffix(".coveragerc")
    rc.write_text("[run]\npatch = subprocess\n")
    # the blocking selection: the tests of tools/experimental.yml's components never fail this gate
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-m", SELECT]
    cmd += [f"--cov={t}" for t in dict.fromkeys(_cov_target(u) for u in units)]
    cmd += [f"--cov-config={rc}", "--cov-report=", f"--cov-report=json:{report}", *tests]
    # the data file goes under build/ with the report, not into the working tree
    env = {**os.environ, "COVERAGE_FILE": str(report.with_suffix(".coverage"))}
    # tracing slows every test, so the per-suite time budgets are scaled as tests/suite_policy.py
    # intends for a coverage run; an explicit HNX_SUITE_BUDGET_SCALE still wins
    env.setdefault("HNX_SUITE_BUDGET_SCALE", COVERAGE_BUDGET_SCALE)
    return subprocess.run(cmd, cwd=REPO_ROOT, check=False, env=env).returncode


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--floor", type=float, default=FLOOR)
    ap.add_argument("--json", type=Path, help="an existing coverage json report to evaluate")
    ap.add_argument("--part", metavar="I/N", help="run only the I-th of N parts of the groups")
    args = ap.parse_args(argv)
    if args.json is not None and args.part:
        ap.error("--json evaluates one report for every unit: it takes no --part")
    try:
        index, count = parse_part(args.part) if args.part else (1, 1)
    except ValueError as exc:
        ap.error(str(exc))
    if args.json is not None:
        plan = [(args.json, None, list(UNITS))]  # one report, every unit
    else:
        plan = [
            (REPORT_DIR / f"group-{n}.json", tests, units)
            for n, (tests, units) in enumerate(groups().items())
            if part_of(n, count) == index
        ]
    if not plan:  # more parts than groups: this one has nothing to measure, and says so
        print(f"coverage_floor: part {index}/{count} holds no group (there are {len(groups())})")
        return 0
    coverage: dict[str, float | None] = {}
    for report_path, tests, units in plan:
        if tests is not None and run_tests(report_path, tests, units) != 0:
            print(
                f"coverage_floor: the tests failed ({' '.join(tests)}); coverage not evaluated",
                file=sys.stderr,
            )
            return 2
        try:
            report = json.loads(report_path.read_text())
        except (OSError, ValueError) as exc:
            print(f"coverage_floor: cannot read {report_path}: {exc}", file=sys.stderr)
            return 2
        coverage.update(per_unit(report, dict.fromkeys(units, ())))
    for unit, pct in sorted(coverage.items()):
        print(f"  {unit:<34} {'-' if pct is None else f'{pct:5.1f}%'}")
    problems = below_floor(coverage, args.floor)
    for p in problems:
        print(f"coverage_floor: {p}", file=sys.stderr)
    if problems:
        return 1
    part = f" of part {index}/{count}" if args.part else ""
    print(f"coverage_floor: all {len(coverage)} security-critical units{part} >= {args.floor:.0f}%")
    return 0


if __name__ == "__main__":
    sys.exit(main())
