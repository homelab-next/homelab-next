# SPDX-License-Identifier: Apache-2.0
"""The test run split across CI jobs, and the proof that the parts add up (checklist Q-02).

``pytest --shard I/N`` (``tests/suite_policy.py``) runs the I-th of N parts.  With recorded seconds
per test file (``tests/shard_timings.json``, ``files``) whole files are dealt out (:func:`deal`),
heaviest first, each to the shard with the least work so far, so a shard imports only its own files.
A file over ``PART_SECONDS`` is split into parts, and the shards that hold them divide its tests
between them (:func:`select`); a file that names ``shard_by_module`` is never split.  A file the
timings do not know weighs ``NEW_FILE_SECONDS``.  Without recorded files, or when a single test is
named, every shard collects everything and keeps the tests whose node id hashes (SHA-256) to
``I-1`` modulo ``N`` (by recorded seconds where tests have them; a module marked
``shard_by_module`` stays whole).  A module- or session-scoped fixture runs once in each shard that
needs it.  Its setup time is therefore kept out of the summed suite budget and held to a per-shard
budget of its own (``shared``, below), so the number of shards does not move the summed figures; a
heavy shared fixture is still worth the module's ``shard_by_module`` mark.

``--shard-report FILE`` writes what the shard collected (the count and a digest of every node id,
after ``-m`` and ``--deselect``), the node ids it kept and those it actually ran (a setup
report), the time it spent per suite, the budgets it applied and its exit status.  A shard that was
dealt files also writes the digest of the whole deal and, for each of its files, the parts it has,
how many there are, and the count and digest of the tests collected in the file.  A shard still
enforces the budgets on its own share of each suite (a share over the budget means the whole suite
is too); only the merge sees the whole::

    python -m tests.shard_report [--groups 3.11,3.12] PATH...

reads every ``*.json`` report under the PATHs (files or directories), groups them by the Python
version that wrote them, and fails (exit 1) unless, in every group: shards 1..N each reported
once, each ran exactly the tests it kept, together they ran each collected test exactly once,
every shard exited 0, and each suite's time summed over the shards, without the once-per-shard
setup of its module- and session-scoped fixtures, is within its budget, and that fixture setup is
within its per-shard budget (so doubling the shards does not inflate a suite's total).  "Each
collected test" means, for dealt files: all shards name the same deal, every part of every file is
in exactly one report, each dealt file was collected, the shards that share a file collected the
same tests in it, and the tests they kept of it are those, each once.  For reports without a deal it
means: all shards collected the same tests and kept each of them once.  A mix of the two fails.
``--groups`` names the groups that must all be there.  Exit 2: no report, or one that cannot be
read.

Standard library only: the CI job that merges installs nothing.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import heapq
import json
import math
import os
import sys
from collections.abc import Iterable
from pathlib import Path

FORMAT = 1
TIMINGS_FORMAT = 1
TIMINGS_FILE = Path(__file__).with_name("shard_timings.json")
#: the seconds from which a test is recorded, and the share of the time unknown tests may take
FLOOR, UNKNOWN_AT = 1.0, 0.2
#: the weight of a test file the timings do not know, and the seconds over which a file is split
NEW_FILE_SECONDS, PART_SECONDS = 5.0, 60.0
#: the least a file weighs, about what importing it costs: files recorded at 0.0 s then spread over
#: the shards instead of all going to the one with the least work
MIN_FILE_SECONDS = 0.1

#: one shard's share of the files: {path: (its part numbers, the number of parts)}
Share = dict[str, tuple[list[int], int]]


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


def file_of(nodeid: str) -> str:
    """The test file of a node id, as the deal names it (relative to the root directory)."""
    return nodeid.split("::", 1)[0]


def _matches(path: str, pattern: str) -> bool:
    """pytest's own reading of a ``python_files`` or ``norecursedirs`` pattern."""
    if os.sep not in pattern:
        return fnmatch.fnmatch(os.path.basename(path), pattern)
    if not os.path.isabs(pattern):
        pattern = f"*{os.sep}{pattern}"
    return fnmatch.fnmatch(path, pattern)


def list_test_files(
    args: Iterable[str],
    base: Path,
    root: Path,
    python_files: Iterable[str],
    norecursedirs: Iterable[str],
    ignore: Iterable[str] = (),
    ignore_glob: Iterable[str] = (),
) -> list[str]:
    """The test files pytest would collect for ``args`` (files and folders, relative to ``base``),
    relative to ``root``, without importing any of them.  A file named in ``args`` counts whatever
    its name; in a folder only the ``python_files`` count, ``norecursedirs``, ``__pycache__`` and
    virtual environments are not entered, and ``--ignore`` and ``--ignore-glob`` apply."""
    patterns, norecurse, globs = list(python_files), list(norecursedirs), list(ignore_glob)
    ignored = {os.path.abspath(os.path.join(base, p)) for p in ignore}
    found: set[str] = set()

    def left_out(path: str) -> bool:
        return path in ignored or any(fnmatch.fnmatch(path, g) for g in globs)

    def walk(folder: str) -> None:
        with os.scandir(folder) as entries:
            for entry in entries:
                if left_out(entry.path):
                    continue
                if entry.is_dir():
                    if not (
                        entry.name == "__pycache__"
                        or any(_matches(entry.path, p) for p in norecurse)
                        or os.path.isfile(os.path.join(entry.path, "pyvenv.cfg"))
                    ):
                        walk(entry.path)
                elif any(_matches(entry.path, p) for p in patterns):
                    found.add(entry.path)

    for arg in args:
        path = os.path.abspath(os.path.join(base, arg))
        if left_out(path):
            continue
        if os.path.isdir(path):
            walk(path)
        elif os.path.isfile(path):
            found.add(path)
    top = Path(os.path.abspath(root))
    return sorted(Path(p).relative_to(top).as_posix() for p in found if Path(p).is_relative_to(top))


def deal(
    files: Iterable[str], count: int, timings: dict[str, float], whole: Iterable[str] = ()
) -> list[Share]:
    """Deals the test ``files`` to ``count`` shards by their recorded seconds (``timings``, per
    :func:`timing_key` of the path): parts longest first, each to the shard with the least so far,
    among those equally loaded to one without a part of that file.  A file over ``PART_SECONDS`` is
    split into parts of equal weight, a file in ``whole`` never.  The same files give the same deal
    in any order."""
    whole = set(whole)
    parts: list[tuple[float, str, int, int]] = []
    for path in set(files):
        weight = max(timings.get(timing_key(path), NEW_FILE_SECONDS), MIN_FILE_SECONDS)
        n = 1 if path in whole else max(1, min(math.ceil(weight / PART_SECONDS), count))
        parts += [(weight / n, path, part, n) for part in range(1, n + 1)]
    shares: list[Share] = [{} for _ in range(count)]
    load = [0.0] * count
    for weight, path, part, n in sorted(parts, key=lambda p: (-p[0], p[1], p[2])):
        i = min(range(count), key=lambda i: (load[i], path in shares[i], i))
        load[i] += weight
        shares[i].setdefault(path, ([], n))[0].append(part)
    return shares


def deal_digest(shares: dict[int, Share]) -> str:
    """A digest of a whole deal: every part of every file and the shard (1..N) that has it."""
    rows = sorted(
        (path, part, n, shard)
        for shard, share in shares.items()
        for path, (parts, n) in share.items()
        for part in parts
    )
    return hashlib.sha256(json.dumps(rows).encode()).hexdigest()


def load_timings(path: Path) -> tuple[dict[str, float], float, dict[str, float]] | None:
    """``(seconds per test, the weight of a test with no entry, seconds per file)`` from the recorded
    timings file, both keyed by :func:`timing_key`, or None when there is none (the split then hashes
    node ids).  A test the file does not know (new, renamed, or too quick to be recorded) weighs the
    file's ``default``.  A file written before the per-file figures has none."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("format") != TIMINGS_FORMAT:
        return None
    seconds, files = (
        {k: float(v) for k, v in (data.get(part) or {}).items()} for part in ("seconds", "files")
    )
    return seconds, float(data["default"]), files


def timings_from(reports: list[dict], floor: float = FLOOR) -> dict:
    """The timings file's content from shard reports that carry ``durations``: every test that took
    at least ``floor`` seconds, by :func:`timing_key` (the rest weigh ``default``, the mean of those that did not),
    and under ``files`` the sum over all the tests of each file, quick ones too."""
    seconds: dict[str, float] = {}
    quick: list[float] = []
    for r in reports:
        for node, secs in (r.get("durations") or {}).items():
            if secs >= floor:
                seconds[timing_key(node)] = round(secs, 1)
            else:
                quick.append(secs)
    default = round(sum(quick) / len(quick), 3) if quick else 0.1
    tests = {node: secs for r in reports for node, secs in (r.get("durations") or {}).items()}
    files: dict[str, float] = {}
    for node, secs in sorted(tests.items()):
        files[file_of(node)] = files.get(file_of(node), 0.0) + secs
    return {
        "format": TIMINGS_FORMAT,
        "default": default,
        "seconds": dict(sorted(seconds.items())),
        "files": dict(sorted((timing_key(f), round(s, 1)) for f, s in files.items())),
    }


def outdated_timings(reports: list[dict], timings: tuple | None) -> str:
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
    deal: str | None = None,
    files: dict[str, list] | None = None,
) -> dict:
    """One shard's report; ``collected`` is None when the session never got as far.  ``deal`` and
    ``files`` (``{path: [parts, number of parts, tests collected, their digest]}``, the last two
    None for a file that was never collected) are there when the shard was dealt files."""
    dealt = {} if deal is None else {"deal": deal, "files": dict(sorted((files or {}).items()))}
    return {
        **dealt,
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


def _check_deal(group: str, n: int, reports: list[dict]) -> list[str]:
    """The proof for shards that were dealt files: each of them collected only its own."""
    by_deal: dict[str, list[int]] = {}
    for r in reports:
        by_deal.setdefault(r["deal"], []).append(r["shard"])
    if len(by_deal) != 1:
        said = "; ".join(f"{d[:12]} in shards {sorted(s)}" for d, s in sorted(by_deal.items()))
        return [f"{group}: the shards dealt the files differently: {said}"]
    problems: list[str] = []
    holders: dict[str, list[tuple[int, list]]] = {}
    kept: dict[str, list[str]] = {}
    for r in sorted(reports, key=lambda r: r["shard"]):
        for path, entry in r["files"].items():
            holders.setdefault(path, []).append((r["shard"], entry))
            if entry[2] is None:
                problems.append(
                    f"{group}: {path}: shard {r['shard']}/{n} was dealt it and never collected it"
                )
        unlisted = set()
        for nodeid in r["selected"]:
            path = file_of(nodeid)
            if path in r["files"]:
                kept.setdefault(path, []).append(nodeid)
            else:
                unlisted.add(path)
        problems += [
            f"{group}: {path}: shard {r['shard']}/{n} kept tests of it, but was not dealt it"
            for path in sorted(unlisted)
        ]
    whole_deal = True
    for path, held in sorted(holders.items()):
        shards = [shard for shard, _ in held]
        totals = sorted({entry[1] for _, entry in held})
        got = [part for _, entry in held for part in entry[0]]
        missing = sorted(set(range(1, totals[-1] + 1)) - set(got))
        twice = sorted({part for part in got if got.count(part) > 1})
        if len(totals) != 1 or missing or twice or len(got) != totals[-1]:
            whole_deal = False
            problems.append(
                f"{group}: {path}: of {totals} parts, missing {missing}, in two shards {twice} "
                f"(shards {shards})"
            )
        collected = {(entry[2], entry[3]) for _, entry in held if entry[2] is not None}
        if len(collected) > 1:
            said = ", ".join(f"shard {shard}: {entry[2]}" for shard, entry in held)
            problems.append(f"{group}: {path}: the shards collected different tests in it ({said})")
        elif collected:
            ((count, sha),) = collected
            ran = kept.get(path, [])
            if len(ran) != count or digest(ran) != sha:
                problems.append(
                    f"{group}: {path}: shards {shards} kept {len(ran)} tests of it "
                    f"({len(set(ran))} distinct), not each of the {count} collected exactly once"
                )
    union = {r["shard"]: {p: (e[0], e[1]) for p, e in r["files"].items()} for r in reports}
    if whole_deal and deal_digest(union) not in by_deal:
        problems.append(
            f"{group}: the files in the reports of the {len(reports)} shards do not make up the deal "
            "they name: a file or a part is missing"
        )
    if not kept:
        problems.append(f"{group}: no test ran")
    return problems


def _check_group(
    group: str,
    reports: list[dict],
    near: list[tuple[float, str]],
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
    dealt = sorted(r["shard"] for r in reports if "deal" in r)
    if dealt and len(dealt) != len(reports):
        old = sorted(r["shard"] for r in reports if "deal" not in r)
        problems.append(
            f"{group}: shards {dealt} were dealt files and shards {old} collected everything "
            "(no deal): not one run"
        )
        return problems, {}
    if dealt:
        problems += _check_deal(group, n, reports)
    elif len({(r["collected"], r["collected_sha256"]) for r in reports}) != 1:
        problems.append(f"{group}: the shards did not collect the same tests")
        return problems, {}
    else:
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
                near.append(
                    (
                        secs / limit,
                        f"{group}: {suite}: shard {r['shard']}/{n} spent {secs:.1f}s setting up shared fixtures, "
                        f"{secs / limit:.0%} of the {limit:.1f}s per shard budget",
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
    near: list[tuple[float, str]] = []  # (share of the budget, warning)
    for r in reports:
        if r.get("format") != FORMAT:
            problems.append(f"a report in format {r.get('format')!r}, not {FORMAT}")
            continue
        by_group.setdefault(r["group"], []).append(r)
    if groups is not None and sorted(by_group) != sorted(groups):
        problems.append(f"groups reported {sorted(by_group)}, expected {sorted(groups)}")
    for group, rs in sorted(by_group.items()):
        found, totals = _check_group(group, rs, near, shared_limits)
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
                near.append(
                    (
                        secs / budget,
                        f"{group}: {suite} takes {secs:.0f}s, {secs / budget:.0%} of its "
                        f"{budget:.0f}s budget (suite_budgets in pyproject.toml)",
                    )
                )
    # the nearest to red first: GitHub shows ten warnings of a step and drops the rest
    for _, text in sorted(near, key=lambda kv: -kv[0]):
        print(warning(text))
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
