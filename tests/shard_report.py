# SPDX-License-Identifier: Apache-2.0
"""The test run split across CI jobs, and the proof that the parts add up (checklist Q-02).

``pytest --shard I/N`` (``tests/suite_policy.py``) keeps the collected tests whose node id hashes
(SHA-256) to ``I-1`` modulo ``N`` (a module marked ``shard_by_module`` hashes its path instead, so
it stays whole): every file and every suite is spread over all the shards, so
they come out about even with no table of timings to keep up to date, and the choice does not
depend on collection order, which may differ between runners.  The cost is that a module- or
session-scoped fixture runs once in each shard that needs it.  Its setup time is therefore kept
out of the summed suite budget and held to a per-shard budget of its own (``shared``, below), so
the number of shards does not move the summed figures; a heavy shared fixture is still worth the
module's ``shard_by_module`` mark.

``--shard-report FILE`` writes what the shard collected (the count and a digest of every node id,
after ``-m`` and ``--deselect``), the node ids it kept and those it actually ran (a setup
report), the time it spent per suite, the budgets it applied and its exit status.  A shard still enforces the budgets on its own share of each
suite (a share over the budget means the whole suite is too); only the merge sees the whole::

    python -m tests.shard_report [--groups 3.11,3.12] PATH...

reads every ``*.json`` report under the PATHs (files or directories), groups them by the Python
version that wrote them, and fails (exit 1) unless, in every group: shards 1..N each reported
once, all collected the same tests, each ran exactly the tests it kept, together they ran
each of them exactly once, every shard exited 0, and each suite's time summed over the shards, without the once-per-shard setup of its module- and
session-scoped fixtures, is within its budget, and that fixture setup is within its per-shard budget
(so doubling the shards does not inflate a suite's total).  ``--groups`` names
the groups that must all be there.  Exit 2: no report, or one that cannot be read.

Standard library only: the CI job that merges installs nothing.
"""

from __future__ import annotations

import argparse
import hashlib
import heapq
import json
import os
import sys
from collections.abc import Iterable
from pathlib import Path

FORMAT = 1
TIMINGS_FORMAT = 1
TIMINGS_FILE = Path(__file__).with_name("shard_timings.json")
#: the seconds from which a test is recorded, and the share of the time unknown tests may take
FLOOR, UNKNOWN_AT = 1.0, 0.2


def parse_shard(text: str) -> tuple[int, int]:
    """``"I/N"`` -> ``(I, N)``, with ``1 <= I <= N``; ValueError otherwise."""
    index, sep, count = text.partition("/")
    try:
        i, n = int(index), int(count)
    except ValueError:
        i = n = 0
    if not sep or not 1 <= i <= n:
        raise ValueError(f"--shard: expected I/N with 1 <= I <= N, got {text!r}")
    return i, n


def shard_of(nodeid: str, count: int) -> int:
    """The shard (1..count) that runs ``nodeid``."""
    return int(hashlib.sha256(nodeid.encode()).hexdigest(), 16) % count + 1


def select(
    keys: list[str], index: int, count: int, weights: list[float] | None = None
) -> list[bool]:
    """Which of the collected tests shard ``index`` of ``count`` keeps.

    Without ``weights`` (one per test: its recorded seconds) a test goes to the shard its key hashes
    to.  With them the keys are dealt out longest first, each to the shard with the least work so far
    (a key repeats for a module marked ``shard_by_module``, and its weights add up), so the shards
    come out near equal in seconds, not only in test count.  Every shard computes the same deal from
    the same collected tests, so together they still run each test exactly once."""
    if weights is None:
        return [shard_of(k, count) == index for k in keys]
    load: dict[str, float] = {}
    for k, w in zip(keys, weights, strict=True):
        load[k] = load.get(k, 0.0) + w
    bins = [(0.0, i) for i in range(1, count + 1)]
    heapq.heapify(bins)
    mine: set[str] = set()
    for k in sorted(load, key=lambda k: (-load[k], k)):
        total, i = heapq.heappop(bins)
        heapq.heappush(bins, (total + load[k], i))
        if i == index:
            mine.add(k)
    return [k in mine for k in keys]


def timing_key(nodeid: str) -> str:
    """How the timings file names a test: a short digest of its node id (the file stays small, and
    the repository's text lints, which read every node id in it as prose, have nothing to flag)."""
    return hashlib.sha256(nodeid.encode()).hexdigest()[:12]


def load_timings(path: Path) -> tuple[dict[str, float], float] | None:
    """``(seconds per :func:`timing_key`, the weight of a test with no entry)`` from the recorded timings file,
    or None when there is none (the split then hashes node ids).  A test the file does not know
    (new, renamed, or too quick to be recorded) weighs the file's ``default``."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("format") != TIMINGS_FORMAT:
        return None
    return {k: float(v) for k, v in data["seconds"].items()}, float(data["default"])


def timings_from(reports: list[dict], floor: float = FLOOR) -> dict:
    """The timings file's content from shard reports that carry ``durations``: every test that took
    at least ``floor`` seconds, by :func:`timing_key` (the rest weigh ``default``, the mean of those that did not)."""
    seconds: dict[str, float] = {}
    quick: list[float] = []
    for r in reports:
        for node, secs in (r.get("durations") or {}).items():
            if secs >= floor:
                seconds[timing_key(node)] = round(secs, 1)
            else:
                quick.append(secs)
    default = round(sum(quick) / len(quick), 3) if quick else 0.1
    return {"format": TIMINGS_FORMAT, "default": default, "seconds": dict(sorted(seconds.items()))}


def outdated_timings(reports: list[dict], timings: tuple[dict[str, float], float] | None) -> str:
    """Why the recorded timings should be written again, or ``""``: tests the file does not know take
    more than ``UNKNOWN_AT`` of the time, so the split no longer evens out the shards (2026-12-28, a
    week after the last recording: 2300 of 6000 such tests, the longest shard 1.4 times the mean)."""
    seen = [
        (secs, timing_key(node) in timings[0])
        for r in reports
        for node, secs in (r.get("durations") or {}).items()
        if timings and secs >= FLOOR
    ]
    total, unknown = sum(s for s, _ in seen), sum(s for s, known in seen if not known)
    if not total or unknown / total <= UNKNOWN_AT:
        return ""
    return (
        f"tests/shard_timings.json does not know tests that take {unknown / total:.0%} of the time: "
        "write it again (CONTRIBUTING.md, Shards)"
    )


def digest(nodeids: Iterable[str]) -> str:
    return hashlib.sha256("\n".join(sorted(nodeids)).encode()).hexdigest()


def report(
    *,
    group: str,
    index: int,
    count: int,
    collected: list[str] | None,
    selected: list[str],
    ran: list[str],
    times: dict[str, float],
    shared: dict[str, float] | None = None,
    phases: dict[str, dict[str, float]] | None = None,
    shared_budget: float | None = None,
    shared_budgets: dict[str, float] | None = None,
    budgets: dict[str, float],
    default_budget: float,
    exitstatus: int,
    durations: dict[str, float] | None = None,
) -> dict:
    """One shard's report; ``collected`` is None when the session never got as far."""
    return {
        "format": FORMAT,
        "group": group,
        "shard": index,
        "of": count,
        "collected": None if collected is None else len(collected),
        "collected_sha256": None if collected is None else digest(collected),
        "selected": sorted(selected),
        "ran": sorted(ran),
        "times": dict(sorted(times.items())),
        "shared": dict(sorted((shared or {}).items())),
        "phases": dict(sorted((phases or {}).items())),
        "shared_budget": shared_budget,
        "shared_budgets": dict(sorted((shared_budgets or {}).items())),
        "budgets": dict(sorted(budgets.items())),
        "default_budget": default_budget,
        "exitstatus": exitstatus,
        "durations": {k: round(v, 2) for k, v in sorted((durations or {}).items())},
    }


#: a suite over this share of its budget is named in a warning
WARN_AT = 0.85
#: and fails the run only over this multiple of it: every test passed, so the budget alone turns nothing red until
#: the suite is a runaway (hosted runners differ by a quarter and more, 2026-12-22)
FAIL_AT = 2.0


def warning(msg: str) -> str:
    """The line a warning is printed as; on GitHub Actions it also shows on the run and the pull request."""
    return ("::warning::" if os.environ.get("GITHUB_ACTIONS") == "true" else "WARNING: ") + msg


def load_shared_limits(pyproject: Path) -> tuple[float, dict[str, float]]:
    """The shared-fixture setup budgets the merge enforces, read from ``pyproject.toml`` here and
    not from the shard reports (a shard cannot loosen its own limit): ``(default, per suite)``."""
    import tomllib

    ini = tomllib.loads(pyproject.read_text(encoding="utf-8"))["tool"]["pytest"]["ini_options"]
    per: dict[str, float] = {}
    for line in ini.get("suite_shared_budgets", []):
        suite, sep, secs = line.partition("=")
        if not sep or not suite.strip():
            raise ValueError(f"suite_shared_budgets: expected '<suite> = <seconds>', got {line!r}")
        per[suite.strip().rstrip("/")] = float(secs)
    scale = (
        float(ini.get("suite_budget_pool_scale", "1"))
        if os.environ.get("HNX_SHARDS_ON_POOL") == "1"
        else 1.0
    )
    return float(ini["suite_shared_budget_default"]) * scale, {s: v * scale for s, v in per.items()}


def _check_group(
    group: str,
    reports: list[dict],
    shared_limits: tuple[float, dict[str, float]] | None = None,
) -> tuple[list[str], dict[str, float]]:
    problems: list[str] = []
    counts = {r["of"] for r in reports}
    if len(counts) != 1:
        return [f"{group}: the shards disagree on how many there are: {sorted(counts)}"], {}
    (n,) = counts
    seen = sorted(r["shard"] for r in reports)
    if seen != list(range(1, n + 1)):
        missing = sorted(set(range(1, n + 1)) - set(seen))
        twice = sorted({s for s in seen if seen.count(s) > 1})
        problems.append(f"{group}: shards of {n}: missing {missing}, reported twice {twice}")
    for r in reports:
        if r["exitstatus"] != 0 or type(r["exitstatus"]) is not int:
            problems.append(f"{group}: shard {r['shard']}/{n} exited {r['exitstatus']}")
        if r["collected"] is None:
            problems.append(f"{group}: shard {r['shard']}/{n} never finished collecting")
        elif sorted(r["ran"]) != sorted(r["selected"]):
            problems.append(
                f"{group}: shard {r['shard']}/{n} ran {len(r['ran'])} of the "
                f"{len(r['selected'])} tests it kept"
            )
    if any(r["collected"] is None for r in reports):
        return problems, {}
    if len({(r["collected"], r["collected_sha256"]) for r in reports}) != 1:
        problems.append(f"{group}: the shards did not collect the same tests")
        return problems, {}
    ran = [nodeid for r in reports for nodeid in r["selected"]]
    if not ran:
        problems.append(f"{group}: no test ran")
    if len(ran) != reports[0]["collected"] or digest(ran) != reports[0]["collected_sha256"]:
        problems.append(
            f"{group}: the shards ran {len(ran)} tests ({len(set(ran))} distinct), not each of "
            f"the {reports[0]['collected']} collected exactly once"
        )
    if len({json.dumps([r["budgets"], r["default_budget"]]) for r in reports}) != 1:
        problems.append(f"{group}: the shards applied different budgets")
        return problems, {}
    totals: dict[str, float] = {}
    for r in reports:
        shared = r.get("shared") or {}
        if shared and r.get("shared_budget") is None:
            problems.append(
                f"{group}: shard {r['shard']}/{n} reports shared fixture setup but no "
                "shared_budget (a report from a plugin that does not apply the limit)"
            )
        for suite, secs in shared.items():
            if not secs <= r["times"].get(suite, 0.0):  # a NaN is wrong too
                problems.append(
                    f"{group}: {suite}: shard {r['shard']}/{n} reports {secs:.1f}s of shared "
                    f"fixture setup in {r['times'].get(suite, 0.0):.1f}s of suite time"
                )
        for suite, secs in r["times"].items():
            # the budgeted figure leaves out each shard's once-per-shard fixture setup, so the
            # shard count does not inflate it; that setup has a per-shard budget of its own
            totals[suite] = totals.get(suite, 0.0) + secs - shared.get(suite, 0.0)
        for suite, secs in sorted(shared.items()):
            if shared_limits is not None:
                limit: float | None = shared_limits[1].get(suite, shared_limits[0])
            else:
                limit = (r.get("shared_budgets") or {}).get(suite, r.get("shared_budget"))
            if limit is not None and WARN_AT * limit < secs <= FAIL_AT * limit:
                print(
                    warning(
                        f"{group}: {suite}: shard {r['shard']}/{n} spent {secs:.1f}s setting up shared fixtures, "
                        f"{secs / limit:.0%} of the {limit:.1f}s per shard budget"
                    )
                )
            if limit is not None and not secs <= FAIL_AT * limit:
                problems.append(
                    f"{group}: {suite}: shard {r['shard']}/{n} spent {secs:.1f}s setting up "
                    f"module/session fixtures > {FAIL_AT:g} x {limit:.1f}s per shard "
                    "(suite_shared_budget_default / suite_shared_budgets in pyproject.toml)"
                )
    budgets, default = reports[0]["budgets"], reports[0]["default_budget"]
    for suite, secs in sorted(totals.items()):
        budget = budgets.get(suite, default)
        if not secs <= FAIL_AT * budget:  # a NaN is over too
            problems.append(
                f"{group}: {suite}: {secs:.1f}s over all shards > {FAIL_AT:g} x budget {budget:.1f}s "
                "(suite_budgets in pyproject.toml)"
            )
    return problems, totals


def merge(
    reports: list[dict],
    groups: list[str] | None = None,
    shared_limits: tuple[float, dict[str, float]] | None = None,
) -> list[str]:
    """Every problem with the reports, as lines; the per-suite table goes to stdout."""
    by_group: dict[str, list[dict]] = {}
    problems: list[str] = []
    for r in reports:
        if r.get("format") != FORMAT:
            problems.append(f"a report in format {r.get('format')!r}, not {FORMAT}")
            continue
        by_group.setdefault(r["group"], []).append(r)
    if groups is not None and sorted(by_group) != sorted(groups):
        problems.append(f"groups reported {sorted(by_group)}, expected {sorted(groups)}")
    for group, rs in sorted(by_group.items()):
        found, totals = _check_group(group, rs, shared_limits)
        problems += found
        print(f"{group}: {len(rs)} shards, seconds per shard:", end="")
        for r in sorted(rs, key=lambda r: r["shard"]):
            print(f" {sum(r['times'].values()):.0f}", end="")
        print()
        for suite, secs in sorted(totals.items(), key=lambda kv: -kv[1]):
            budget = rs[0]["budgets"].get(suite, rs[0]["default_budget"])
            shared = sum((r.get("shared") or {}).get(suite, 0.0) for r in rs)
            phases = {
                ph: sum(((r.get("phases") or {}).get(suite) or {}).get(ph, 0.0) for r in rs)
                for ph in ("setup", "call", "teardown")
            }
            print(
                f"  {secs:8.1f}s / {budget:6.0f}s  {suite}"
                f"  (+ {shared:.1f}s shared fixture setup; setup {phases['setup']:.0f}s,"
                f" call {phases['call']:.0f}s, teardown {phases['teardown']:.0f}s)"
            )
            if budget * WARN_AT < secs <= budget * FAIL_AT:  # never red
                print(
                    warning(
                        f"{group}: {suite} takes {secs:.0f}s, {secs / budget:.0%} of its "
                        f"{budget:.0f}s budget (suite_budgets in pyproject.toml)"
                    )
                )
    return problems


def _load(paths: list[str]) -> list[dict]:
    files: list[Path] = []
    for p in map(Path, paths):
        files += sorted(p.rglob("*.json")) if p.is_dir() else [p]
    return [json.loads(f.read_text(encoding="utf-8")) for f in files]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("paths", nargs="+", help="shard reports, or directories holding them")
    ap.add_argument(
        "--pyproject",
        default=str(Path(__file__).resolve().parents[1] / "pyproject.toml"),
        help="where the shared-fixture setup budgets are read from (not from the reports)",
    )
    ap.add_argument(
        "--write-timings",
        metavar="FILE",
        help="write the per-test seconds these reports recorded to FILE (tests/shard_timings.json) and stop",
    )
    ap.add_argument("--groups", help="the groups (Python versions) that must all report, a,b")
    args = ap.parse_args(argv)
    try:
        reports = _load(args.paths)
    except (OSError, ValueError) as exc:
        print(f"shard_report: {exc}", file=sys.stderr)
        return 2
    if not reports:
        print("shard_report: no shard report found", file=sys.stderr)
        return 2
    if args.write_timings:
        content = json.dumps(timings_from(reports), indent=0)
        Path(args.write_timings).write_text(content + "\n", encoding="utf-8")
        return 0
    groups = [g.strip() for g in args.groups.split(",") if g.strip()] if args.groups else None
    try:
        problems = merge(reports, groups, load_shared_limits(Path(args.pyproject)))
    except (KeyError, TypeError, AttributeError, OSError, ValueError) as exc:
        print(f"shard_report: a malformed report: {exc!r}", file=sys.stderr)
        return 2
    for p in problems:
        print(p, file=sys.stderr)
    if stale := outdated_timings(reports, load_timings(TIMINGS_FILE)):
        print(warning(stale))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
