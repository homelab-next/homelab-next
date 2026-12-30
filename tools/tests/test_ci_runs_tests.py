# SPDX-License-Identifier: Apache-2.0
"""Q-01 and F-08's checkout half: CI runs the tests, lint and secret scan on every change.

Every push to main and every pull request starts ci.yml, whose jobs run the unit and contract
tests over the whole tree, ruff, and both secret scans. Whether main is green, and whether a red
run blocks a merge, live on the forge, not in the checkout (F-08, a SERVER row with a manual
criterion).

Each rule is a function over the parsed workflow that returns its problems, so the negative
self-tests below can feed it a workflow edited the ways a selection quietly shrinks (an
``--ignore``, a different ``-m``, a path filter on either trigger, a job-level ``if:``,
``PYTEST_ADDOPTS``, a shard that no job runs or no merge counts) and prove each one is caught.

The test job runs the suite in shards (``--shard "$SHARD/N"``, one job per shard of the matrix),
which is a selection only in each job: :func:`shard_problems` holds that the matrix runs shards
1..N and that the ``test-ok`` job merges their reports (``tests/shard_report.py``), proving they
ran every test exactly once, and fails unless every shard passed.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shlex
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
#: the one deselection CI makes: the floor test re-runs the suite under coverage (the coverage job)
FLOOR_TEST = "tools/tests/test_coverage_floor.py::test_this_repo_meets_the_floor"
#: the jobs that carry Q-01: tests, lint (in precheck, `make precheck`) and the two secret scans
GUARDED_JOBS = ("test", "precheck", "leak-scan", "secret-scan")
#: the job-level condition of the docs-only lane: skipped when tools/docs_lane.py (the base commit's
#: copy, run by the lane job) found the diff to be documentation
DOCS_SKIP = "needs.lane.outputs.docs_only != 'true'"
#: false only on a push to main of a commit the merge queue already ran green (the lane job's
#: ``proven``; tools/tests/test_ci_push_proven.py)
UNPROVEN = "needs.lane.outputs.proven != 'true'"
#: the condition of the test shards and of most jobs: the lane's skip, or already tested
LANE_SKIP = f"{DOCS_SKIP} && {UNPROVEN}"
#: of an aggregate check: whatever its jobs did
AGGREGATE_IF = f"always() && {UNPROVEN}"
#: of a gate that needs nothing but the lane job: it runs even when that job failed
GATE_IF = "${{ !cancelled() && " + UNPROVEN + " }}"
#: the lane-skipped jobs that still run on a proven push, because they save a cache on main
CACHE_JOBS = (
    "go-modules",
    "orchestration-conformance",
    "agent-runtime-hermes",
    "agent-runtime-hermes-install",
)
LANE_ONLY = "needs.lane.outputs.docs_only == 'true'"
#: the two events the classifier is asked about; in the queue it says yes to video links only
LANE_EVENTS = (
    'if [ "$GITHUB_EVENT_NAME" = pull_request ] || [ "$GITHUB_EVENT_NAME" = merge_group ]; then'
)
LANE_BASE = "${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha }}"
#: the job that decides the lane in each workflow.  In ci.yml it was a step of precheck until
#: 2026-12-20; every job then waited for precheck (7.5 min) before it could start
LANE_JOB = "lane"
#: the jobs the lane skips (every required check among them still reports: a job skipped by its
#: own `if` counts as passing), and the ones that must run in it
LANE_SKIPPED_JOBS = (
    "test",
    "test-role-keyorder",
    "external-tools",
    "real-tools",
    "secret-store-recovery",
    "handler-units",
    "unit-launcher",
    "agent-runtime-hermes-unit",
    "coverage-part",
    "experimental",
    "go-modules",
    "gateway-conformance",
    "fleet-stop-drill",
    "orchestration-conformance",
    "agent-runtime-hermes",
    "agent-runtime-hermes-install",
    "packaging",
    "regression-tests",
    "pip-audit",
)
LANE_KEPT_JOBS = ("precheck", "leak-scan", "secret-scan", "dependency-review")
#: what a guarded step runs; such a step must not be conditional
GUARDED_COMMANDS = ("pytest", "ruff check", "tools/leak_scan.py", "gitleaks", "make precheck")
#: trigger keys that run the workflow on only some changes
NARROWING = ("paths", "paths-ignore", "branches-ignore", "types")
#: GitHub's default pull_request activity types: a `types:` list holding all of them narrows nothing
PR_DEFAULT_TYPES = {"opened", "synchronize", "reopened"}
#: the flag-value pairs of CI's pytest selection: the tests of the experimental and frozen
#: components (tools/experimental.yml) run in the non-blocking experimental job instead
#: (tools/tests/test_experimental.py holds that job and the marker to the list)
#: and the xdist workers the shard runs on (how many, and which tests a worker takes together)
#: (the `static` rules run in precheck and the `perf` tests in the nightly workflow)
SELECT = "not live and not experimental and not static and not perf"
PAIRS = {
    ("-m", SELECT),
    ("--deselect", FLOOR_TEST),
    ("-n", "auto"),
    ("--dist", "loadfile"),
}
#: the flags without a value: quiet, and the xdist workers take the files in the order the shard sorted
#: them (heaviest first, tests/suite_policy.py); neither leaves a test out
BARE = ("-q", "--no-loadscope-reorder")
#: the shard flags: which shard (the job's own, of N) and where its report goes
#: (the count is the lane job's answer: every shard of a full run, fewer of a selected one)
SHARD = "$SHARD/$SHARDS"
#: the change-aware selection (tools/test_selection.py, run by the lane job's select step): the
#: one condition a step of the test, key-order and coverage matrices carries, so that a job with
#: no work skips its steps and still reports under its name
SHARD_IF = "matrix.shard <= fromJSON(needs.lane.outputs.shards)"
TEST_SHARDS_EXPR = "${{ vars.HNX_TEST_SHARDS || '48' }}"
SHARD_MATRIX_EXPR = "${{ fromJSON(needs.lane.outputs.shard_matrix) }}"
KEYORDER_IF = "matrix.shard <= fromJSON(needs.lane.outputs.keyorder_shards)"
PART_IF = "contains(fromJSON(needs.lane.outputs.coverage_parts), matrix.part)"
#: what the test job's full run starts with: the suite runs as the runner user in a network
#: namespace with only loopback, so no subprocess a test starts can reach the network either
NO_NETWORK = (
    'sudo -E env "PATH=$PATH" "HOME=$HOME" "USER=$(id -un)" "LOGNAME=$(id -un)" unshare --net -- '
    "sh -c 'ip link set lo up && u=$1 g=$2 && shift 2 && "
    'exec setpriv --no-new-privs --reuid="$u" --regid="$g" --init-groups -- "$@"\' '
    'sh "$(id -u)" "$(id -g)" '
)


#: ci's own form of it: the change-aware selection's list is handed to ``env`` by name, because
#: the hosted image's sudo ignores ``-E`` and a list that never reaches pytest leaves nothing out
#: (measured: run 50704027062)
NO_NETWORK_SELECTED = NO_NETWORK.replace(
    '"LOGNAME=$(id -un)" ', '"LOGNAME=$(id -un)" "HNX_TEST_IGNORE=$HNX_TEST_IGNORE" '
)
assert NO_NETWORK_SELECTED != NO_NETWORK

#: the test job's form: every ``HNX_`` variable the step sets is handed to ``env`` by name the same
#: way; the HNX_REQUIRE_* lists were lost to sudo too, so a broken extra, tool or Go build skipped
#: instead of failing (2026-12-21)
SHARD_ENV_BY_NAME = (
    "HNX_TEST_IGNORE",
    "HNX_REQUIRE_GO",
    "HNX_CONTROLLER_BIN",
    "HNX_REQUIRE_MODULES",
    "HNX_REQUIRE_TOOLS",
    "HNX_JSDOM_DIR",
)
NO_NETWORK_SHARDS = NO_NETWORK.replace(
    '"LOGNAME=$(id -un)" ',
    '"LOGNAME=$(id -un)" ' + "".join(f'"{k}=${k}" ' for k in SHARD_ENV_BY_NAME),
)


def without_network(run: str) -> str:
    """A run less the :data:`NO_NETWORK` wrapper, if it has it: the command run inside."""
    return (
        run.removeprefix(NO_NETWORK_SHARDS)
        .removeprefix(NO_NETWORK_SELECTED)
        .removeprefix(NO_NETWORK)
    )


def _ci():
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    return doc


def _on(doc):
    return doc.get("on", doc.get(True))  # PyYAML reads the bare key `on` as True


def trigger_problems(doc) -> list[str]:
    on = _on(doc) or {}
    out = []
    branches = (on.get("push") or {}).get("branches") or []
    # more branches than main widen the trigger; a negated pattern can take main back out
    if "main" not in branches or any(str(b).startswith("!") for b in branches):
        out.append("push: must start on every push to main")
    if "pull_request" not in on:
        out.append("pull_request: must start on every pull request")
    elif (on["pull_request"] or {}).get("branches"):
        out.append("pull_request: a branches filter skips some pull requests")
    for event in ("push", "pull_request"):
        for key in NARROWING:
            value = (on.get(event) or {}).get(key)
            if value is None:
                continue
            if event == "pull_request" and key == "types" and set(value) >= PR_DEFAULT_TYPES:
                continue  # e.g. adding ready_for_review: every default type still starts it
            out.append(f"{event}: {key} would skip some changes")
    return out


def pytest_problems(run: str) -> list[str]:
    """The test job's pytest is ``python -m pytest -q -m SELECT --deselect FLOOR_TEST``,
    in any order, with optionally the other :data:`PAIRS` and :data:`BARE` flags and
    ``--shard "$SHARD/$SHARDS" --shard-report FILE`` (checked against
    the job by :func:`shard_problems`): an allowlist, so any other flag, value or word
    (``--ignore``, ``-k``, ``-p no:...``, a path, ``|| true``) is a problem."""
    words = shlex.split(run)
    if words[:3] != ["python", "-m", "pytest"]:
        return [f"the test step is not `python -m pytest ...`: {run!r}"]
    out, rest = [], words[3:]
    i = 0
    while i < len(rest):
        w = rest[i]
        if w in BARE:
            i += 1
        elif (
            (w, *rest[i + 1 : i + 2]) in PAIRS
            or (w == "--shard" and rest[i + 1 : i + 2] == [SHARD])
            or (w == "--shard-report" and len(rest) > i + 1)
        ):
            i += 2
        else:
            out.append(f"pytest argument {w!r} is not part of CI's selection")
            i += 1
    if rest.count("-m") != 1:
        out.append(f'pytest must select exactly -m "{SELECT}"')
    if rest.count("--shard") > 1 or rest.count("--shard-report") != rest.count("--shard"):
        out.append("pytest takes --shard and --shard-report once each, or neither")
    return out


def shard_problems(doc, run: str) -> list[str]:
    """A sharded run: the matrix runs shards 1..N, each job its own, and test-ok merges them."""
    words = shlex.split(run)
    if "--shard" not in words:
        return []
    jobs = doc.get("jobs") or {}
    test = jobs.get("test") or {}
    out = select_problems(doc)
    # the count is a budget, the repository variable HNX_TEST_SHARDS (default 48): the lane job lists
    # 1..N from the select step's validated TEST_SHARDS, and the matrix is that list
    if _select_env(doc).get("TEST_SHARDS") != "${{ steps.budget.outputs.shard_total }}":
        out.append("test: the select step's TEST_SHARDS must be the budget step's validated count")
    budget = next((s for s in _lane_steps(doc) if s.get("id") == "budget"), {})
    if (budget.get("env") or {}).get("HNX_TEST_SHARDS") != TEST_SHARDS_EXPR:
        out.append(f"test: the budget step's HNX_TEST_SHARDS must be {TEST_SHARDS_EXPR}")
    if (test.get("strategy") or {}).get("matrix", {}).get("shard") != SHARD_MATRIX_EXPR:
        out.append(f"test: the matrix must run shards 1..N: shard: {SHARD_MATRIX_EXPR}")
    lane_out = (jobs.get(LANE_JOB) or {}).get("outputs") or {}
    if lane_out.get("shard_matrix") != "${{ steps.budget.outputs.shard_matrix }}":
        out.append("lane: shard_matrix must be the select step's list 1..TEST_SHARDS")
    (step,) = [s for s in test.get("steps") or [] if without_network(s.get("run", "")) == run]
    if not step.get("run", "").startswith(NO_NETWORK_SHARDS):
        out.append(
            "test: the wrapper must hand every HNX_ variable to env by name (sudo drops them)"
        )
    env = step.get("env") or {}
    if env.get("SHARD") != "${{ matrix.shard }}":
        out.append("test: SHARD must be the job's own ${{ matrix.shard }}")
    if env.get("SHARDS") != "${{ needs.lane.outputs.shards }}":
        out.append("test: SHARDS must be the lane job's count of shards with work")
    if env.get("HNX_TEST_IGNORE") != "${{ needs.lane.outputs.ignore }}":
        out.append("test: HNX_TEST_IGNORE must be the lane job's list, nothing else")
    # a shard above the count skips its steps (and reports success); one within it runs the suite
    if step.get("if") != SHARD_IF:
        out.append(f"test: the suite's step runs exactly when `{SHARD_IF}`")
    for st in test.get("steps") or []:
        want = {None, SHARD_IF, f"matrix.python.go && {SHARD_IF}", f"always() && {SHARD_IF}"}
        # the upload's second try (tests/gates/test_ci_upload_retry.py): an upload, nothing that runs
        retry = st.get("uses", "").startswith("actions/upload-artifact@") and (
            st.get("if") == "always() && steps.report.outcome == 'failure'"
        )
        if st.get("if") not in want and not retry:
            out.append(f"test: a step's only condition is `{SHARD_IF}`: {st.get('if')!r}")
    ok = jobs.get("test-ok") or {}
    needs = ok.get("needs")
    needs = [needs] if isinstance(needs, str) else needs or []
    for need in ("test", "precheck", LANE_JOB, "docs-tests"):
        if need not in needs:
            out.append(f"test-ok: must need {need}, so it waits for it and reads its result")
    if ok.get("if") != AGGREGATE_IF or "continue-on-error" in ok:
        out.append(
            f"test-ok: must run whatever the shards did (if: {AGGREGATE_IF}), and fail with them"
        )
    versions = sorted(
        str(p.get("version")) for p in test.get("strategy", {}).get("matrix", {}).get("python", [])
    )
    merges = [s for s in ok.get("steps") or [] if "tests.shard_report" in s.get("run", "")]
    if len(merges) != 1:
        return [*out, "test-ok: must have one step merging the shard reports"]
    (merge,) = merges
    for key in ("if", "continue-on-error", "shell"):
        if key in merge:
            out.append(f"test-ok: the merge step's {key}: lets it skip or pass while red")
    want_env = {
        "TEST": "${{ needs.test.result }}",
        "DOCS_TESTS": "${{ needs.docs-tests.result }}",
        "PRECHECK": "${{ needs.precheck.result }}",
        "PARTS": "${{ needs.precheck-parts.result }}",
        "DOCS_ONLY": "${{ needs.lane.outputs.docs_only }}",
    }
    if (merge.get("env") or {}) != want_env:
        out.append(f"test-ok: the merge step's env must be exactly {want_env}")
    # the default shell stops at the first failing line.  Outside the lane: the merge, then
    # precheck's verdict (the shards do not wait for it, so nothing else here says it passed), the
    # shards' own and docs-tests not having run; in it (the lane output true, precheck passed):
    # the shards skipped and docs-tests passed
    lines = [ln.strip() for ln in merge["run"].splitlines() if ln.strip()]
    lines = [
        ln
        for ln in lines
        if not ln.startswith("echo ") or any(c in ln for c in ("|", ";", "&", "`", "$("))
    ]
    want = [
        'if [ "$DOCS_ONLY" = true ]; then',
        '[ "$PARTS" = success ] && [ "$PRECHECK" = success ] && [ "$TEST" = skipped ] && [ "$DOCS_TESTS" = success ]',
        "else",
        f'python3 -m tests.shard_report --groups {",".join(versions)} "$RUNNER_TEMP/shards"',
        '[ "$PARTS" = success ] && [ "$PRECHECK" = success ] && [ "$TEST" = success ] && [ "$DOCS_TESTS" = skipped ]',
        "fi",
    ]
    if lines != want:
        out.append(f"test-ok: the merge step must run exactly {want} (any echo aside)")
    return out


def _lane_steps(doc) -> list:
    return ((doc.get("jobs") or {}).get(LANE_JOB) or {}).get("steps") or []


def _select_env(doc) -> dict:
    steps = ((doc.get("jobs") or {}).get(LANE_JOB) or {}).get("steps") or []
    return next((s.get("env") or {} for s in steps if s.get("id") == "select"), {})


def select_problems(doc) -> list[str]:
    """The change-aware selection: the lane job's ``select`` step runs the BASE commit's
    ``tools/test_selection.py`` (never the checkout's own), only for a pull request, and anything
    short of its five answers is the full run; the job exposes exactly those answers."""
    lane = (doc.get("jobs") or {}).get(LANE_JOB) or {}
    steps = [s for s in lane.get("steps") or [] if s.get("id") == "select"]
    if len(steps) != 1:
        return [f"{LANE_JOB}: one step with id select decides the selection"]
    (step,) = steps
    run = step.get("run", "")
    out = []
    if "if" in step or "continue-on-error" in step:
        out.append("select: the step must not be conditional")
    lines = [ln.strip() for ln in run.splitlines()]
    calls = [ln for ln in lines if "python3 -I" in ln or "test_selection.py" in ln.split("#")[0]]
    if calls != [
        'tool="$RUNNER_TEMP/judge/tools/test_selection.py"',
        'python3 -I "$tool" --repo "$GITHUB_WORKSPACE" --event "$GITHUB_EVENT_NAME" '
        '--base "$base" --head HEAD \\',
        'echo "test selection: a push, or a base without tools/test_selection.py: everything runs"',
    ]:
        out.append("select: the tool runs only as python3 -I, from the base worktree's copy")
    if 'if [ "$GITHUB_EVENT_NAME" = pull_request ] && [ -f "$tool" ]; then' not in lines:
        out.append("select: only a pull request, with the tool on its base, is selected")
    fallback = [
        '{ echo mode=full; echo "shards=$TEST_SHARDS"; echo "keyorder_shards=$KEYORDER_SHARDS"',
        'echo \'ignore=[]\'; echo "coverage_parts=[$(seq -s, 1 "$COVERAGE_PARTS")]"; } > "$out"',
        "fi",
        'cat "$out" >> "$GITHUB_OUTPUT"',
    ]
    if lines[-4:] != fallback or sum("GITHUB_OUTPUT" in ln for ln in lines) != 1:
        out.append("select: anything short of the tool's five answers must be the full run")
    for key in ("mode", "shards", "keyorder_shards", "ignore", "coverage_parts"):
        if (lane.get("outputs") or {}).get(key) != f"${{{{ steps.select.outputs.{key} }}}}":
            out.append(f"{LANE_JOB}: {key} must be the select step's output")
    return out


def keyorder_problems(doc) -> list[str]:
    """The key-order rerun's matrix is the select step's KEYORDER_SHARDS, each job its own shard
    of the lane job's count, and every step runs exactly when the shard has work."""
    job = (doc.get("jobs") or {}).get("test-role-keyorder") or {}
    n = _select_env(doc).get("KEYORDER_SHARDS", "")
    n = int(n) if str(n).isdigit() else 0
    out = []
    if (job.get("strategy") or {}).get("matrix", {}).get("shard") != list(range(1, n + 1)):
        out.append(f"test-role-keyorder: the matrix must run shards 1..{n}")
    runs = [s for s in job.get("steps") or [] if "make test-role-keyorder" in s.get("run", "")]
    if len(runs) != 1 or not runs[0]["run"].endswith(
        'make test-role-keyorder PY=python SHARD="$SHARD/$SHARDS"'
    ):
        return [*out, "test-role-keyorder: one step runs the target on its own shard"]
    want = {
        "SHARD": "${{ matrix.shard }}",
        "SHARDS": "${{ needs.lane.outputs.keyorder_shards }}",
        "HNX_TEST_IGNORE": "${{ needs.lane.outputs.ignore }}",
    }
    if (runs[0].get("env") or {}) != want:
        out.append(f"test-role-keyorder: the step's env must be exactly {want}")
    if not runs[0]["run"].startswith(NO_NETWORK_SELECTED):
        out.append("test-role-keyorder: the wrapper must hand HNX_TEST_IGNORE to env by name")
    if any(s.get("if") != KEYORDER_IF for s in job.get("steps") or []):
        out.append(f"test-role-keyorder: every step runs exactly when `{KEYORDER_IF}`")
    return out


CODEQL_IF = (
    "needs.lane.outputs.docs_only != 'true' && "
    "(matrix.language != 'go' || needs.lane.outputs.go != 'false')"
)
CODEQL_GO_IF = (
    "needs.lane.outputs.docs_only != 'true' && matrix.language == 'go' && "
    "needs.lane.outputs.go != 'false'"
)


def lane_problems(doc, *, workflow: str = "ci", job: str = LANE_JOB, first: int = 1) -> list[str]:
    """The docs-only lane's decision: a step that runs the BASE commit's classifier from a
    worktree of the base (never the checkout's own copy), early in ``job``, whose output the
    job exposes; and every job the lane skips carries exactly the lane condition."""
    jobs = doc.get("jobs") or {}
    out = []
    j = jobs.get(job) or {}
    steps = j.get("steps") or []
    lanes = [i for i, s in enumerate(steps) if s.get("id") == "lane"]
    if len(lanes) != 1 or lanes[0] > first:
        return [f"{job}: one step with id lane, right after the checkout, decides the lane"]
    step = steps[lanes[0]]
    run = step.get("run", "")
    if "if" in step or "continue-on-error" in step:
        out.append(f"{job}: the lane step must not be conditional")
    if 'git worktree add --detach "$RUNNER_TEMP/judge" "$base"' not in run:
        out.append(f"{job}: the classifier must come from a worktree of the base commit")
    calls = [
        ln
        for ln in run.splitlines()
        if "docs_lane.py" in ln and "git cat-file" not in ln and "echo" not in ln
    ]
    if len(calls) != 1 or 'python3 -I "$RUNNER_TEMP/judge/tools/docs_lane.py"' not in calls[0]:
        out.append(f"{job}: the classifier must run only as python3 -I from the base worktree")
    if LANE_EVENTS not in run or "--base" not in run:
        out.append(
            f"{job}: only a pull request or a queue entry, against its base, can be in the lane"
        )
    if (step.get("env") or {}).get("HNX_PR_BASE") != LANE_BASE:
        out.append(f"{job}: the lane's base must be the pull request's or the queue entry's")
    if (j.get("outputs") or {}).get("docs_only") != "${{ steps.lane.outputs.docs_only }}":
        out.append(f"{job}: docs_only must be the lane step's output")
    if "needs" in j or "if" in j or "continue-on-error" in j or "strategy" in j:
        out.append(f"{job}: the lane job waits for nothing and always runs, once")
    if workflow == "ci":
        for name in LANE_SKIPPED_JOBS:
            want = DOCS_SKIP if name in CACHE_JOBS else LANE_SKIP
            if (jobs.get(name) or {}).get("if") != want:
                out.append(f"{name}: must carry exactly `if: {want}`")
            if job not in _needs(jobs.get(name) or {}):
                out.append(f"{name}: must need {job}, whose output its `if` reads")
        for name in LANE_KEPT_JOBS:
            if "docs_only" in str(jobs.get(name, {}).get("if", "")):
                out.append(f"{name}: runs in the lane (a scan, or the gates themselves)")
        docs = jobs.get("docs-tests") or {}
        if docs.get("if") != LANE_ONLY or docs.get("needs") != job:
            out.append(f"docs-tests: must need {job} and run only `if: {LANE_ONLY}`")
        runs = " ".join(s.get("run", "") for s in docs.get("steps") or [])
        if '-m "not live and not experimental and not static and not perf and docs"' not in runs:
            out.append("docs-tests: must select the docs-marked tests (and not live ...)")
        if "-k" in runs.split() or "--ignore" in runs or "||" in runs:
            out.append("docs-tests: narrows or ignores its own result")
        if (jobs.get("pip-audit") or {}).get("if") != LANE_SKIP:
            out.append("pip-audit: skipped in the lane (operator 2026-12-19)")
        go = jobs.get("go-ok") or {}
        env = go.get("env") or (go.get("steps") or [{}])[0].get("env") or {}
        if env.get("DOCS_ONLY") != "${{ needs.lane.outputs.docs_only }}":
            out.append(f"go-ok: must read the lane output from {job}")
        if not {"precheck", job} <= set(_needs(go)) or go.get("if") != AGGREGATE_IF:
            out.append(f"go-ok: must need precheck and {job}, and run `if: {AGGREGATE_IF}`")
        # the Go jobs do not wait for precheck, so go-ok asks for its result, in the lane and out
        go_run = (go.get("steps") or [{}])[0].get("run", "")
        asked = go_run.count('[ "$PRECHECK" = success ] && [ "$MODULES" = ')
        if env.get("PRECHECK") != "${{ needs.precheck.result }}" or asked != 2:
            out.append("go-ok: must fail unless precheck passed, in the lane and outside it")
        out += coverage_problems(doc) + keyorder_problems(doc)
    else:
        analyze = jobs.get("analyze") or {}
        if analyze.get("if") or analyze.get("needs") != job:
            out.append("analyze: a matrix job is skipped by its steps, never at job level")
        for st in analyze.get("steps") or []:
            want = {"needs.lane.outputs.docs_only != 'true'"}
            if workflow == "codeql":
                # every step also sits out the Go entry of a change without Go; the two steps only
                # Go needs run for that entry alone
                want = {CODEQL_IF}
                if str(st.get("uses", "")).startswith("actions/setup-go@") or st.get("name") == (
                    "build every Go module (what CodeQL reads is what the compiler saw)"
                ):
                    want = {CODEQL_GO_IF}
            if st.get("if") not in want:
                out.append(f"analyze: step {st.get('uses')} must skip itself in the lane")
    return out


def _needs(job: dict) -> list[str]:
    needs = job.get("needs") or []
    return [needs] if isinstance(needs, str) else list(needs)


#: `coverage` is a required check name; its work runs as the parts of the `coverage-part` matrix
COVERAGE_PART = re.compile(r'^python tools/coverage_floor\.py --part "\$PART/([1-9][0-9]*)"$')


def coverage_problems(doc) -> list[str]:
    """The coverage floor in parts: the matrix runs parts 1..N, each job its own, and the
    ``coverage`` job (the required name) fails unless every part ran and passed.  A job that
    merely needed the parts would be skipped when one failed, and a skipped required check
    counts as passing: so it runs always() and reads their result."""
    jobs = doc.get("jobs") or {}
    part, ok = jobs.get("coverage-part") or {}, jobs.get("coverage") or {}
    out = []
    runs = [s for s in part.get("steps") or [] if "coverage_floor.py" in s.get("run", "")]
    found = COVERAGE_PART.match(runs[0].get("run", "").strip()) if len(runs) == 1 else None
    if not found:
        return ['coverage-part: one step runs `python tools/coverage_floor.py --part "$PART/N"`']
    n = int(found[1])
    if (part.get("strategy") or {}).get("matrix", {}).get("part") != list(range(1, n + 1)):
        out.append(f"coverage-part: the matrix must run parts 1..{n}, the N of --part")
    if _select_env(doc).get("COVERAGE_PARTS") != str(n):
        out.append(f"coverage-part: the select step's COVERAGE_PARTS must be that {n}")
    # a part the change does not touch skips every step (the lane job's select step decides)
    if any(s.get("if") != PART_IF for s in part.get("steps") or []):
        out.append(f"coverage-part: every step runs exactly when `{PART_IF}`")
    if (runs[0].get("env") or {}).get("PART") != "${{ matrix.part }}":
        out.append("coverage-part: PART must be the job's own ${{ matrix.part }}")
    if "continue-on-error" in part or "continue-on-error" in runs[0]:
        out.append("coverage-part: the floor must not be conditional or allowed to fail")
    if not {"coverage-part", LANE_JOB} <= set(_needs(ok)):
        out.append(f"coverage: must need coverage-part and {LANE_JOB}")
    if ok.get("if") != AGGREGATE_IF or "continue-on-error" in ok:
        out.append(
            f"coverage: must run whatever the parts did (if: {AGGREGATE_IF}), and fail with them"
        )
    steps = ok.get("steps") or []
    if len(steps) != 1 or any(k in steps[0] for k in ("if", "continue-on-error", "shell")):
        return [*out, "coverage: one unconditional step decides"]
    want_env = {
        "DOCS_ONLY": "${{ needs.lane.outputs.docs_only }}",
        "PARTS": "${{ needs.coverage-part.result }}",
    }
    if (steps[0].get("env") or {}) != want_env:
        out.append(f"coverage: the step's env must be exactly {want_env}")
    lines = [ln.strip() for ln in steps[0].get("run", "").splitlines() if ln.strip()]
    lines = [
        ln
        for ln in lines
        if not ln.startswith("echo ") or any(c in ln for c in ("|", ";", "&", "`", "$("))
    ]
    want = [
        'if [ "$DOCS_ONLY" = true ]; then',
        '[ "$PARTS" = skipped ]',
        "else",
        '[ "$PARTS" = success ]',
        "fi",
    ]
    if lines != want:
        out.append(f"coverage: the step must run exactly {want} (any echo aside)")
    return out


def _env_names(*scopes) -> set[str]:
    return {k for s in scopes for k in (s or {}).get("env", {}) or {}}


def job_problems(doc) -> list[str]:
    out = []
    jobs = doc.get("jobs") or {}
    if "PYTEST_ADDOPTS" in _env_names(doc):
        out.append("workflow env: PYTEST_ADDOPTS changes every pytest's selection")
    for name, job in jobs.items():
        steps = job.get("steps") or []
        if "PYTEST_ADDOPTS" in _env_names(job, *steps):
            out.append(f"{name}: PYTEST_ADDOPTS changes pytest's selection")
    for name in GUARDED_JOBS:
        job = jobs.get(name)
        if job is None:
            out.append(f"{name}: job is missing")
            continue
        allowed = LANE_SKIP if name == "test" else GATE_IF
        for key in ("if", "continue-on-error"):
            if key == "if" and job.get(key) == allowed:
                continue  # the docs-only lane (test-ok then requires docs-tests) and a proven push
            if key in job:
                out.append(f"{name}: job-level {key}: lets it skip or pass while red")
        for step in job.get("steps") or []:
            run = step.get("run", "")
            if any(c in run for c in GUARDED_COMMANDS):
                for key in ("if", "continue-on-error"):
                    if key == "if" and name == "test" and step.get(key) == SHARD_IF:
                        continue  # a shard above the selection's count (shard_problems)
                    if key in step:
                        out.append(f"{name}: step-level {key}: on {run.split()[:3]}")
    return out


def _pytest_runs(doc) -> list[str]:
    """Every test-job step that runs pytest.  A step that only names it (installing a plugin,
    printing a version) is not one, and an extra pytest run cannot shrink the full one."""
    runs = [without_network(s.get("run", "")) for s in doc["jobs"]["test"]["steps"]]
    return [r for r in runs if shlex.split(r)[:3] == ["python", "-m", "pytest"]]


def network_problems(doc) -> list[str]:
    """The full run (the step selecting ``not live``) runs inside :data:`NO_NETWORK`."""
    full = [
        s.get("run", "")
        for s in doc["jobs"]["test"]["steps"]
        if "python -m pytest" in s.get("run", "") and "not live" in s.get("run", "")
    ]
    if not full:
        return ["the test job has no full `python -m pytest` run"]
    return [
        f"the suite runs with the network: {r!r}"
        for r in full
        if not r.startswith((NO_NETWORK, NO_NETWORK_SELECTED, NO_NETWORK_SHARDS))
    ]


def selection_problems(doc) -> list[str]:
    runs = _pytest_runs(doc)
    if not runs:
        return ["the test job has no `python -m pytest` step"]
    found = [pytest_problems(r) or shard_problems(doc, r) for r in runs]
    return [] if [] in found else [p for f in found for p in f]


def test_ci_starts_on_every_push_to_main_and_every_pull_request():
    assert trigger_problems(_ci()) == []


@pytest.mark.static
def test_the_test_job_runs_every_suite_with_no_selection_but_ci_s_own():
    assert selection_problems(_ci()) == []
    with (ROOT / "pyproject.toml").open("rb") as f:
        ini = tomllib.load(f)["tool"]["pytest"]["ini_options"]
    # no positional path: pytest's testpaths decide, so every suite runs
    assert set(ini["testpaths"]) == {"tests", "tools/tests", "conformance"}
    # and addopts only reports and tightens; it never selects
    assert set(shlex.split(ini.get("addopts", ""))) <= {"-ra", "--strict-markers"}


def test_the_suite_runs_without_the_network():
    assert network_problems(_ci()) == []

    def unwrap(doc):
        for s in doc["jobs"]["test"]["steps"]:
            s["run"] = without_network(s.get("run", ""))

    assert network_problems(_edited(unwrap))
    # the selection is the same either way, but for the wrapper's own part of it
    assert selection_problems(_edited(unwrap)) == [
        "test: the wrapper must hand every HNX_ variable to env by name (sudo drops them)"
    ]


def test_no_guarded_job_is_conditional_or_carries_pytest_addopts():
    assert job_problems(_ci()) == []


def test_lint_and_both_secret_scans_run():
    jobs = _ci()["jobs"]
    precheck = [s.get("run", "") for s in jobs["precheck"]["steps"]]
    assert "make precheck PY=python" in precheck
    # make precheck runs make lint: ruff check and ruff format --check
    from test_experimental import make_target_lines

    lines = make_target_lines((ROOT / "Makefile").read_text(), "precheck-run")
    assert [line.split(" -m ", 1)[1] for line in lines["lint"]] == [
        "ruff check .",
        "ruff format --check .",
    ]
    scans = " ".join(s.get("run", "") for j in GUARDED_JOBS for s in jobs[j].get("steps", []))
    assert "tools/leak_scan.py" in scans and "gitleaks git" in scans


# --- negative self-tests: each edit that narrows what CI runs is caught --------------------------

BASE_RUN = f'python -m pytest -q -m "{SELECT}" --deselect {FLOOR_TEST}'


@pytest.mark.parametrize(
    "run",
    [
        BASE_RUN + " --ignore=tests/broker",
        BASE_RUN + " --ignore tests/broker",
        BASE_RUN + " --ignore-glob=tests/a*",
        BASE_RUN + " --deselect tests/broker/test_x.py::test_y",
        BASE_RUN + " -p no:randomly",
        BASE_RUN + " -k broker",
        BASE_RUN + " tests/broker",
        BASE_RUN + " || true",
        'python -m pytest -q -m "not live and not slow"',
        'python -m pytest -q -m "not live and not experimental and not slow"',
        "python -m pytest -q -m live",
        "python -m pytest -q",
        BASE_RUN + ' -m "not live"',
        BASE_RUN.replace("not live and not experimental", "not experimental"),
        BASE_RUN.replace(" and not static and not perf", ""),
        f'python -m pytest -q -m="{SELECT}" --deselect {FLOOR_TEST}',
        BASE_RUN.replace("python -m pytest", "pytest"),
        BASE_RUN + ' --shard "1/4" --shard-report r.json',  # a fixed shard, not the job's own
        BASE_RUN + ' --shard "$SHARD/4"',  # no report: nothing can count it
        BASE_RUN + ' --shard "$SHARD/4" --shard "$SHARD/2" --shard-report r.json',
    ],
)
def test_a_narrowed_pytest_line_is_caught(run):
    assert pytest_problems(run), run


def test_ci_s_own_line_passes_in_any_order():
    line = f'python -m pytest --deselect {FLOOR_TEST} -m "{SELECT}" -q'
    assert pytest_problems(line) == []


def _edited(edit):
    doc = copy.deepcopy(_ci())
    edit(doc)
    return doc


@pytest.mark.parametrize("event", ["push", "pull_request"])
@pytest.mark.parametrize("key", NARROWING)
def test_a_narrowing_trigger_filter_is_caught(event, key):
    def edit(doc):
        on = _on(doc)
        on[event] = dict(on[event] or {}, **{key: ["homelabnext/broker/**"]})

    assert trigger_problems(_edited(edit))


def test_a_branch_filter_on_pull_requests_or_another_push_branch_is_caught():
    assert trigger_problems(_edited(lambda d: _on(d).update(pull_request={"branches": ["x"]})))
    assert trigger_problems(_edited(lambda d: _on(d).update(push={"branches": ["release"]})))
    assert trigger_problems(_edited(lambda d: _on(d).update(push={"branches": ["main", "!main"]})))
    assert trigger_problems(_edited(lambda d: _on(d).pop("pull_request")))
    narrow = {"types": ["opened", "reopened"]}  # no synchronize: a pushed fix is never tested
    assert trigger_problems(_edited(lambda d: _on(d).update(pull_request=narrow)))


# --- legitimate edits that widen or leave CI's selection alone pass ----------------------------


def test_widening_the_triggers_is_not_a_problem():
    wide = {"types": ["opened", "synchronize", "reopened", "ready_for_review"]}
    assert trigger_problems(_edited(lambda d: _on(d).update(pull_request=wide))) == []
    more = {"branches": ["main", "release/**"]}
    assert trigger_problems(_edited(lambda d: _on(d).update(push=more))) == []


def test_another_step_naming_or_running_pytest_is_not_a_problem():
    def edit(doc):
        steps = doc["jobs"]["test"]["steps"]
        steps.insert(-1, {"run": "python -m pip install pytest-timeout"})
        steps.append({"run": "python -m pytest -q tests/cli -p no:randomly"})

    doc = _edited(edit)
    assert selection_problems(doc) == [] and job_problems(doc) == []


def test_a_test_job_whose_only_pytest_is_narrowed_is_still_caught():
    def edit(doc):
        for s in doc["jobs"]["test"]["steps"]:
            if "python -m pytest" in s.get("run", ""):
                s["run"] += " --ignore=tests/broker"

    assert selection_problems(_edited(edit))


@pytest.mark.parametrize("job", GUARDED_JOBS)
@pytest.mark.parametrize("key", ["if", "continue-on-error"])
def test_a_conditional_guarded_job_is_caught(job, key):
    assert job_problems(_edited(lambda d: d["jobs"][job].update({key: "false"})))


@pytest.mark.parametrize("key", ["if", "continue-on-error"])
def test_a_conditional_pytest_step_is_caught(key):
    def edit(doc):
        for s in doc["jobs"]["test"]["steps"]:
            if "python -m pytest" in s.get("run", ""):
                s[key] = "github.event_name == 'push'"

    assert job_problems(_edited(edit))


@pytest.mark.parametrize("scope", ["workflow", "job", "step"])
def test_pytest_addopts_in_any_env_is_caught(scope):
    def edit(doc):
        target = {
            "workflow": doc,
            "job": doc["jobs"]["test"],
            "step": next(
                s for s in doc["jobs"]["test"]["steps"] if "python -m pytest" in s.get("run", "")
            ),
        }[scope]
        target.setdefault("env", {})["PYTEST_ADDOPTS"] = "--ignore=tests/broker"

    assert job_problems(_edited(edit))


def _select_step(doc):
    return next(s for s in doc["jobs"][LANE_JOB]["steps"] if s.get("id") == "select")


def _sharded_step(doc):
    (step,) = [s for s in doc["jobs"]["test"]["steps"] if "--shard" in s.get("run", "")]
    return step


@pytest.mark.parametrize(
    "edit",
    [
        lambda d: d["jobs"]["test"]["strategy"]["matrix"].update(shard=[1, 2, 3, 4, 5]),
        lambda d: d["jobs"]["test"]["strategy"]["matrix"].update(shard=[1, 2, 3, 4, 5, 6, 7]),
        lambda d: d["jobs"]["test"]["strategy"]["matrix"].pop("shard"),
        lambda d: _sharded_step(d)["env"].update(SHARD="1"),
        # the change-aware selection: a count, a list or a condition that is not the lane job's
        lambda d: _sharded_step(d)["env"].update(SHARDS="2"),
        lambda d: _sharded_step(d)["env"].pop("SHARDS"),
        lambda d: _sharded_step(d)["env"].update(HNX_TEST_IGNORE='["tests/roles/test_x.py"]'),
        lambda d: _sharded_step(d)["env"].pop("HNX_TEST_IGNORE"),
        lambda d: _sharded_step(d).pop("if"),
        # the list set in the step's env and dropped by sudo: nothing would be left out
        lambda d: _sharded_step(d).update(
            run=_sharded_step(d)["run"].replace(' "HNX_TEST_IGNORE=$HNX_TEST_IGNORE"', "")
        ),
        lambda d: _sharded_step(d).update({"if": "matrix.shard <= 2"}),
        lambda d: d["jobs"]["test"]["steps"][0].update({"if": "false"}),
        lambda d: _select_step(d)["env"].update(TEST_SHARDS="12"),
        lambda d: _select_step(d).update({"if": "false"}),
        lambda d: _select_step(d).update(
            run=_select_step(d)["run"].replace(
                'tool="$RUNNER_TEMP/judge/tools/test_selection.py"',
                "tool=tools/test_selection.py",
            )
        ),
        lambda d: _select_step(d).update(
            run=_select_step(d)["run"].replace('"$GITHUB_EVENT_NAME" = pull_request', "true")
        ),
        lambda d: _select_step(d).update(
            run=_select_step(d)["run"].replace("echo mode=full", "echo mode=selected")
        ),
        lambda d: _select_step(d).update(
            run=_select_step(d)["run"].replace('"shards=$TEST_SHARDS"', '"shards=1"')
        ),
        lambda d: _select_step(d).update(
            run=_select_step(d)["run"].replace("echo 'ignore=[]'", 'echo "ignore=$IGNORE"')
        ),
        lambda d: d["jobs"][LANE_JOB]["outputs"].update(shards="1"),
        lambda d: d["jobs"][LANE_JOB]["outputs"].update(ignore='["tests/roles/test_x.py"]'),
        lambda d: d["jobs"][LANE_JOB]["steps"].pop(),
        lambda d: d["jobs"].pop("test-ok"),
        lambda d: d["jobs"]["test-ok"].update(needs=["precheck", LANE_JOB]),
        lambda d: d["jobs"]["test-ok"].pop("if"),
        lambda d: d["jobs"]["test-ok"].update({"continue-on-error": True}),
        lambda d: d["jobs"]["test-ok"]["steps"][-1].update(run="echo ok"),
        lambda d: d["jobs"]["test-ok"]["steps"][-1]["env"].update(TEST="success"),
        lambda d: d["jobs"]["test-ok"]["steps"][-1].update({"continue-on-error": True}),
        lambda d: d["jobs"]["test-ok"]["steps"][-1].update({"if": "false"}),
        lambda d: d["jobs"]["test-ok"]["steps"][-1].update(shell="bash {0}"),
        lambda d: d["jobs"]["test-ok"]["steps"][-1].update(
            run=d["jobs"]["test-ok"]["steps"][-1]["run"].replace('/shards"', '/shards" || true')
        ),
        lambda d: d["jobs"]["test-ok"]["steps"][-1].update(
            run="set +e\n" + d["jobs"]["test-ok"]["steps"][-1]["run"]
        ),
        lambda d: d["jobs"]["test-ok"]["steps"][-1].update(
            run=d["jobs"]["test-ok"]["steps"][-1]["run"].replace("--groups 3.13", "")
        ),
        lambda d: d["jobs"]["test-ok"]["steps"][-1].update(
            run=d["jobs"]["test-ok"]["steps"][-1]["run"].replace("3.13", "3.12")
        ),
        lambda d: d["jobs"]["test-ok"]["steps"][-1].update(
            run=d["jobs"]["test-ok"]["steps"][-1]["run"] + "echo $(false) || true\n"
        ),
    ],
)
def test_a_shard_no_job_runs_or_no_merge_counts_is_caught(edit):
    assert selection_problems(_edited(edit))


# --- the docs-only lane (tools/docs_lane.py): the shape that keeps it from skipping real work -----


def _codeql():
    return yaml.safe_load((ROOT / ".github" / "workflows" / "codeql.yml").read_text())


def _test_ok_step(doc):
    return doc["jobs"]["test-ok"]["steps"][-1]


def test_the_docs_lane_is_decided_from_the_base_commit_and_every_skip_carries_its_condition():
    assert lane_problems(_ci()) == []
    assert lane_problems(_codeql(), workflow="codeql") == []


@pytest.mark.parametrize(
    "edit",
    [
        # the classifier read from the head (the checkout) instead of the base worktree
        lambda d: _lane_step(d).update(
            run=_lane_step(d)["run"].replace(
                '"$RUNNER_TEMP/judge/tools/docs_lane.py"', "tools/docs_lane.py"
            )
        ),
        lambda d: _lane_step(d).update(
            run=_lane_step(d)["run"].replace(
                'git worktree add --detach "$RUNNER_TEMP/judge" "$base"', "true"
            )
        ),
        lambda d: _lane_step(d).update({"if": "false"}),
        lambda d: _lane_step(d).update(
            run=_lane_step(d)["run"].replace('"$GITHUB_EVENT_NAME" = pull_request', "true")
        ),
        # every event in the lane, or a queue entry judged against no base of its own
        lambda d: _lane_step(d).update(
            run=_lane_step(d)["run"].replace('"$GITHUB_EVENT_NAME" = merge_group', "true")
        ),
        lambda d: _lane_step(d)["env"].update(
            HNX_PR_BASE="${{ github.event.pull_request.base.sha }}"
        ),
        lambda d: _lane_step(d)["env"].update(HNX_PR_BASE="${{ github.event.before }}"),
        lambda d: d["jobs"][LANE_JOB]["outputs"].update(docs_only="true"),
        lambda d: d["jobs"][LANE_JOB]["steps"].insert(0, {"run": "true"}),
        # a lane job that may not run, or a skipped job that does not wait for its answer
        lambda d: d["jobs"][LANE_JOB].update({"if": "github.event_name == 'push'"}),
        lambda d: d["jobs"][LANE_JOB].update(needs="precheck"),
        lambda d: d["jobs"]["packaging"].pop("needs"),
        lambda d: d["jobs"]["docs-tests"].update(needs="precheck"),
        # a lane-skipped job without its condition, or with a looser one
        lambda d: d["jobs"]["packaging"].pop("if"),
        lambda d: d["jobs"]["external-tools"].update({"if": "always()"}),
        lambda d: d["jobs"]["pip-audit"].pop("if"),
        # a scan or a gate skipped in the lane
        lambda d: d["jobs"]["leak-scan"].update({"if": DOCS_SKIP}),
        lambda d: d["jobs"]["dependency-review"].update({"if": LANE_SKIP}),
        # docs-tests missing, always on, or narrowed
        lambda d: d["jobs"].pop("docs-tests"),
        lambda d: d["jobs"]["docs-tests"].pop("if"),
        lambda d: d["jobs"]["docs-tests"]["steps"][-1].update(
            run=d["jobs"]["docs-tests"]["steps"][-1]["run"] + " || true"
        ),
        lambda d: d["jobs"]["docs-tests"]["steps"][-1].update(
            run=d["jobs"]["docs-tests"]["steps"][-1]["run"].replace(" and docs", "")
        ),
        # go-ok blind to the lane, or not waiting for precheck
        lambda d: d["jobs"]["go-ok"]["steps"][0]["env"].pop("DOCS_ONLY"),
        lambda d: d["jobs"]["go-ok"]["needs"].remove("precheck"),
        lambda d: d["jobs"]["go-ok"]["steps"][0]["env"].update(PRECHECK="success"),
        lambda d: d["jobs"]["go-ok"]["steps"][0].update(
            run=d["jobs"]["go-ok"]["steps"][0]["run"].replace(
                '[ "$PRECHECK" = success ] && [ "$MODULES" = success ]', '[ "$MODULES" = success ]'
            )
        ),
        # the coverage floor: a part no job runs, or a required name that passes without them
        lambda d: d["jobs"]["coverage-part"]["strategy"]["matrix"].update(part=[1, 2, 3]),
        lambda d: d["jobs"]["coverage-part"]["steps"][-1]["env"].update(PART="1"),
        lambda d: d["jobs"]["coverage-part"]["steps"][-1].update(
            run="python tools/coverage_floor.py"
        ),
        lambda d: d["jobs"]["coverage-part"]["steps"][-1].update({"continue-on-error": True}),
        lambda d: d["jobs"]["coverage-part"]["steps"][-1].update({"if": "false"}),
        lambda d: d["jobs"]["coverage-part"]["steps"][-1].pop("if"),
        lambda d: _select_step(d)["env"].update(COVERAGE_PARTS="3"),
        # the key-order rerun: a shard no job runs, or a list or count that is not the lane job's
        lambda d: d["jobs"]["test-role-keyorder"]["strategy"]["matrix"].update(shard=[1, 2]),
        lambda d: d["jobs"]["test-role-keyorder"]["steps"][-1]["env"].update(SHARDS="1"),
        lambda d: d["jobs"]["test-role-keyorder"]["steps"][-1]["env"].update(HNX_TEST_IGNORE="[]"),
        lambda d: d["jobs"]["test-role-keyorder"]["steps"][-1].update({"if": "false"}),
        lambda d: d["jobs"]["test-role-keyorder"]["steps"][-1].update(
            run=d["jobs"]["test-role-keyorder"]["steps"][-1]["run"].replace(
                ' "HNX_TEST_IGNORE=$HNX_TEST_IGNORE"', ""
            )
        ),
        lambda d: d["jobs"]["test-role-keyorder"]["steps"][-1].update(
            run=d["jobs"]["test-role-keyorder"]["steps"][-1]["run"].replace("$SHARDS", "40")
        ),
        lambda d: d["jobs"]["coverage-part"].pop("if"),
        lambda d: d["jobs"]["coverage"].update({"if": LANE_SKIP}),
        lambda d: d["jobs"]["coverage"].pop("if"),
        lambda d: d["jobs"]["coverage"].update(needs=[LANE_JOB]),
        lambda d: d["jobs"]["coverage"]["steps"][0]["env"].update(PARTS="success"),
        lambda d: d["jobs"]["coverage"]["steps"][0].update(
            run=d["jobs"]["coverage"]["steps"][0]["run"].replace('"$PARTS" = success', "true")
        ),
        lambda d: d["jobs"]["coverage"]["steps"][0].update(
            run=d["jobs"]["coverage"]["steps"][0]["run"].replace(
                '"$DOCS_ONLY" = true', '"$DOCS_ONLY" != false'
            )
        ),
    ],
)
def test_a_lane_that_could_skip_real_work_is_caught(edit):
    assert lane_problems(_edited(edit))


def _lane_step(doc):
    return next(s for s in doc["jobs"][LANE_JOB]["steps"] if s.get("id") == "lane")


@pytest.mark.parametrize("workflow", ["ci", "codeql"])
@pytest.mark.parametrize(
    ("event", "changed", "want"),
    [
        ("merge_group", "video", "true"),
        ("pull_request", "video", "true"),
        ("merge_group", "docs", "false"),
        ("pull_request", "docs", "true"),
        ("merge_group", "code", "false"),
        ("push", "video", "false"),
    ],
)
def test_the_lane_step_answers_for_a_queue_entry_and_a_pull_request(
    tmp_path, workflow, event, changed, want
):
    """The step's own script, over a repository whose base commit holds the classifier."""
    doc = _ci() if workflow == "ci" else _codeql()
    repo, temp = tmp_path / "repo", tmp_path / "temp"
    temp.mkdir()
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "PYTHONPATH": str(ROOT),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(repo), *args], env=env, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(files: dict[str, str]) -> str:
        for rel, text in files.items():
            (repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (repo / rel).write_text(text)
        git("add", "-A")
        git("commit", "-q", "-m", "c")
        return git("rev-parse", "HEAD")

    repo.mkdir()
    git("init", "-q", "-b", "main")
    base = commit(
        {
            "tools/docs_lane.py": (ROOT / "tools" / "docs_lane.py").read_text(),
            "modules/a/README.md": "# a\n",
            "docs/guide.md": "# g\n",
            "code.py": "x = 1\n",
        }
    )
    link = "https://github.com/user-attachments/assets/0a1b2c3d-0000-4000-8000-0123456789ab"
    commit(
        {
            "video": {"modules/a/README.md": f"{link}\n\n# a\n"},
            "docs": {"docs/guide.md": "# other\n"},
            "code": {"code.py": "x = 2\n"},
        }[changed]
    )
    output = tmp_path / "output"
    env |= {
        "GITHUB_EVENT_NAME": event,
        "GITHUB_WORKSPACE": str(repo),
        "GITHUB_OUTPUT": str(output),
        "RUNNER_TEMP": str(temp),
        "HNX_PR_BASE": "" if event == "push" else base,
        "LABELS": "",
    }
    script = _lane_step(doc)["run"]
    subprocess.run(["bash", "-e", "-c", script], cwd=repo, env=env, check=True)
    assert output.read_text() == f"docs_only={want}\n"


def test_codeql_builds_the_go_it_analyses_and_keeps_the_required_names():
    analyze = _codeql()["jobs"]["analyze"]
    # one matrix key: a second would rename the required checks "analyze (python)" and (actions)
    assert analyze["strategy"]["matrix"] == {"language": ["python", "actions", "go"]}
    uses = [str(s.get("uses", s.get("name", ""))).split("@")[0] for s in analyze["steps"]]
    init, build = (
        uses.index("github/codeql-action/init"),
        next(i for i, s in enumerate(analyze["steps"]) if "go build ./..." in s.get("run", "")),
    )
    assert init < build < uses.index("github/codeql-action/analyze")
    assert "'go' && 'manual' || 'none'" in analyze["steps"][init]["with"]["build-mode"]


def test_an_analysis_step_narrowed_to_go_is_caught():
    doc = copy.deepcopy(_codeql())
    doc["jobs"]["analyze"]["steps"][-1]["if"] += " && matrix.language == 'go'"
    assert lane_problems(doc, workflow="codeql")


@pytest.mark.parametrize(
    ("changed", "base", "want"),
    [
        ("docs/a.md", True, "false"),
        ("homelabnext/a.py", True, "false"),
        ("orchestrator/a.go", True, "true"),
        ("orchestrator/go.mod", True, "true"),
        ("orchestrator/go.sum", True, "true"),
        ("tools/codeql.baseline.json", True, "true"),
        (".github/workflows/codeql.yml", True, "true"),
        ("docs/a.md", False, "true"),  # a push to main or the weekly run: no base
        ("docs/a.md", "0" * 40, "true"),  # a base git cannot read: analyse
    ],
)
def test_go_is_analysed_when_it_changed_and_always_without_a_base(tmp_path, changed, base, want):
    steps = _codeql()["jobs"]["lane"]["steps"]
    (step,) = [s for s in steps if s.get("id") == "gocode"]
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "GIT_CONFIG_NOSYSTEM": "1"}
    env |= {f"GIT_{who}_{what}": "t@example.com" for who in ("AUTHOR", "COMMITTER")
            for what in ("NAME", "EMAIL")}  # fmt: skip
    repo = tmp_path / "repo"
    repo.mkdir()

    def git(*args: str) -> str:
        done = subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)
        return done.stdout.decode().strip()

    git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", "base")
    first = git("rev-parse", "HEAD")
    (repo / changed).parent.mkdir(parents=True, exist_ok=True)
    (repo / changed).write_text("x\n")
    git("add", "-A")
    git("commit", "-q", "-m", "change")
    output = tmp_path / "output"
    env["BASE"] = first if base is True else base or ""
    env["GITHUB_OUTPUT"] = str(output)
    subprocess.run(["bash", "-e", "-c", step["run"]], cwd=repo, env=env, check=True)
    assert output.read_text() == f"go={want}\n"


def test_a_codeql_matrix_job_skipped_at_job_level_is_caught():
    def edit(d):
        d["jobs"]["analyze"]["if"] = "needs.lane.outputs.docs_only != 'true'"

    doc = copy.deepcopy(_codeql())
    edit(doc)
    assert lane_problems(doc, workflow="codeql")
    doc = copy.deepcopy(_codeql())
    del doc["jobs"]["analyze"]["steps"][1]["if"]
    assert lane_problems(doc, workflow="codeql")


def test_the_lane_condition_is_allowed_on_the_test_job_only():
    assert job_problems(_ci()) == []
    assert job_problems(_edited(lambda d: d["jobs"]["test"].update({"if": "always()"})))
    assert job_problems(_edited(lambda d: d["jobs"]["precheck"].update({"if": LANE_SKIP})))
    assert job_problems(_edited(lambda d: d["jobs"]["secret-scan"].update({"if": LANE_SKIP})))


@pytest.mark.parametrize(
    "edit",
    [
        # the lane accepting skipped shards with docs_only false (or not asking)
        lambda d: _test_ok_step(d).update(
            run=_test_ok_step(d)["run"].replace('"$DOCS_ONLY" = true', '"$DOCS_ONLY" != false')
        ),
        lambda d: _test_ok_step(d)["env"].update(DOCS_ONLY="true"),
        lambda d: _test_ok_step(d)["env"].pop("DOCS_ONLY"),
        # test-ok passing when docs-tests failed
        lambda d: _test_ok_step(d).update(
            run=_test_ok_step(d)["run"].replace('[ "$DOCS_TESTS" = success ]', "true")
        ),
        lambda d: _test_ok_step(d).update(
            run=_test_ok_step(d)["run"].replace(
                '[ "$DOCS_TESTS" = success ]', '[ "$DOCS_TESTS" != failure ]'
            )
        ),
        lambda d: _test_ok_step(d)["env"].update(DOCS_TESTS="success"),
        lambda d: d["jobs"]["test-ok"].update(needs=["precheck", LANE_JOB, "test"]),
        lambda d: d["jobs"]["test-ok"].update(needs=[LANE_JOB, "test", "docs-tests"]),
        lambda d: d["jobs"]["test-ok"].update(needs=["precheck", "test", "docs-tests"]),
        # passing with precheck red, in the lane or outside it (the shards do not wait for it)
        lambda d: _test_ok_step(d).update(
            run=_test_ok_step(d)["run"].replace(
                '[ "$PRECHECK" = success ] && [ "$TEST" = skipped ]', '[ "$TEST" = skipped ]'
            )
        ),
        lambda d: _test_ok_step(d).update(
            run=_test_ok_step(d)["run"].replace(
                '[ "$PRECHECK" = success ] && [ "$TEST" = success ]', '[ "$TEST" = success ]'
            )
        ),
        lambda d: _test_ok_step(d)["env"].update(PRECHECK="success"),
        # outside the lane: docs-tests may not stand in for the shards, nor the shards be skipped
        lambda d: _test_ok_step(d).update(
            run=_test_ok_step(d)["run"].replace(
                '[ "$TEST" = success ] && [ "$DOCS_TESTS" = skipped ]', '[ "$TEST" = success ]'
            )
        ),
        lambda d: _test_ok_step(d).update(
            run=_test_ok_step(d)["run"].replace('"$TEST" = success', '"$TEST" != failure')
        ),
    ],
)
def test_a_test_ok_that_would_pass_without_the_suite_is_caught(edit):
    assert selection_problems(_edited(edit))


def test_every_sudo_step_hands_its_hnx_variables_to_env_by_name():
    """The hosted image's sudo ignores ``-E``, so a step that sets an ``HNX_`` variable and runs
    pytest under ``sudo -E`` must name each one on its ``env`` line, or the tests never see it."""
    doc = _ci()
    problems = []
    for job_name, job in doc["jobs"].items():
        for step in job.get("steps") or []:
            run = step.get("run") or ""
            if "sudo -E env" not in run:
                continue
            for key in step.get("env") or {}:
                if key.startswith("HNX_") and f'"{key}=${key}"' not in run:
                    problems.append(f"{job_name}: {key} is set but not handed to env by name")
    assert problems == []


def _recovery_steps():
    return _ci()["jobs"]["secret-store-recovery"]["steps"]


@pytest.mark.parametrize(
    ("changed", "affected"),
    [
        ("ansible/roles/store/defaults/main.yml", "true"),
        ("ansible/roles/store/tasks/main.yml", "true"),
        ("tests/roles/test_secret_store_recovery.py", "true"),
        ("tests/roles/test_secret_store_restore.py", "true"),
        ("tests/roles/test_secret_store_drill.py", "true"),
        ("homelabnext/secretseed/drill.py", "true"),
        ("tests/roles/secret_store_support.py", "true"),
        ("docs/recovery.md", "true"),
        ("tests/suite_policy.py", "true"),
        (".github/workflows/ci.yml", "true"),
        ("ansible/roles/other/defaults/main.yml", "false"),
        ("tests/suite_policy.pyc", "false"),
        ("docs/ansible/roles/store/notes.txt", "false"),
    ],
)
def test_the_recovery_rehearsal_runs_when_the_role_the_test_or_the_job_changes(
    tmp_path, changed, affected
):
    """LL-566: the job's own decide script, over a change in a repository of its own."""
    (decide,) = [s for s in _recovery_steps() if s.get("id") == "decide"]
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "PYTHONPATH": str(ROOT),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.com",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.com",
    }
    repo = tmp_path / "repo"

    def git(*args):
        return subprocess.run(
            ["git", "-C", str(repo), *args], env=env, check=True, capture_output=True, text=True
        ).stdout.strip()

    def commit(rel, text):
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(text)
        git("add", "-A")
        git("commit", "-qm", "c")

    repo.mkdir()
    git("init", "-q")
    for role, text in (("other", "x: 1\n"), ("store", "store_admin_socket: ''\n")):
        commit(f"ansible/roles/{role}/defaults/main.yml", text)
    base = git("rev-parse", "HEAD")
    commit(changed, "store_admin_socket: ''\n# changed\n" if "store/defaults" in changed else "#\n")
    out = tmp_path / "out"
    env |= {
        "GITHUB_EVENT_NAME": "pull_request",
        "GITHUB_OUTPUT": str(out),
        "HNX_PR_BASE": base,
        "RECOVERY_PATHS": decide["env"]["RECOVERY_PATHS"],
    }
    subprocess.run(
        ["bash", "-c", decide["run"]], cwd=repo, env=env, check=True, capture_output=True
    )
    assert out.read_text() == f"affected={affected}\n"


def test_the_nightly_runs_the_recovery_rehearsals_and_none_may_skip():
    """ADR-0042 step 5: the pull request job's steps, without the decision, every night; every
    rehearsal file is named, so a new one cannot be left out."""
    nightly = yaml.safe_load((ROOT / ".github/workflows/nightly.yml").read_text())
    job = nightly["jobs"]["secret-store-recovery"]
    assert "if" not in job and "needs" not in job
    steps = _recovery_steps()
    after = steps.index(next(s for s in steps if s.get("id") == "decide")) + 1
    assert job["steps"][1:] == [{k: v for k, v in s.items() if k != "if"} for s in steps[after:]]
    run = job["steps"][-1]
    assert run["env"]["HNX_REQUIRE_TOOLS"] == "bao" and 'skipped="0"' in run["run"]
    rehearsals = sorted(
        f"tests/roles/{name}"
        for name in os.listdir(ROOT / "tests/roles")
        if name.startswith("test_secret_store_")
    )
    assert sorted(run["env"]["RECOVERY_TESTS"].split()) == rehearsals


@pytest.mark.requires_tool("jq")
@pytest.mark.parametrize(
    ("result", "nodes", "want"),
    [
        ("failure", [], [["create"]]),
        ("cancelled", [("github-actions", "Bot")], [["comment", "4"]]),
        ("failure", [("someone", "User")], [["create"]]),
        ("success", [("github-actions", "Bot")], [["close", "4"]]),
        ("success", [], []),
    ],
)
def test_a_red_recovery_night_keeps_one_issue(tmp_path, result, nodes, want):
    jobs = yaml.safe_load((ROOT / ".github/workflows/nightly.yml").read_text())["jobs"]
    report = jobs["secret-store-recovery-report"]
    assert report["permissions"] == {"issues": "write"}
    assert report["needs"] == ["secret-store-recovery"] and "always()" in report["if"]
    (step,) = report["steps"]
    assert step["env"]["RESULT"] == "${{ needs.secret-store-recovery.result }}"
    body = "<!-- hnx:secret-store-recovery -->\nold"
    # first another workflow's issue, which has not the marker and must never be touched
    bot = {"login": "github-actions", "__typename": "Bot"}
    listed = [{"number": 3, "body": "<!-- hnx:other -->", "author": bot}]
    listed += [{"number": 4, "body": body, "author": {"login": who, "__typename": kind}}
               for who, kind in nodes]  # fmt: skip
    gh = tmp_path / "gh"
    gh.write_text(
        f"#!{sys.executable}\n"
        "import json, os, subprocess, sys\n"
        "args = sys.argv[1:]\n"
        'open(os.environ["CALLS"], "a").write(json.dumps(args) + "\\n")\n'
        'if args[:2] == ["api", "graphql"]:\n'
        '    page = {"data": {"repository": {"issues": {"nodes": json.loads(os.environ["NODES"])}}}}\n'
        '    jq = ["jq", "-rc", args[args.index("--jq") + 1]]\n'
        "    sys.exit(subprocess.run(jq, input=json.dumps(page), text=True).returncode)\n"
    )
    gh.chmod(0o755)
    calls = tmp_path / "calls"
    env = {
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "REPO": "o/r",
        "RESULT": result,
        "RUN": "https://example.com/run/1",
        "CALLS": str(calls),
        "NODES": json.dumps(listed),
    }
    subprocess.run(["bash", "-e", "-c", step["run"]], env=env, check=True)
    made = [json.loads(line) for line in calls.read_text().splitlines()]
    assert [["create"] if c[1] == "create" else c[1:3] for c in made if c[0] == "issue"] == want


def test_the_recovery_rehearsal_fetches_the_roles_pin_and_gates_every_step_on_the_decision():
    steps = _recovery_steps()
    (decide,) = [s for s in steps if s.get("id") == "decide"]
    for step in steps[steps.index(decide) + 1 :]:
        assert step["if"] == "steps.decide.outputs.affected == 'true'", step
    fetch = next(s for s in steps if "sha256sum" in s.get("run", ""))["run"]
    script = fetch.split("<<'PIN'\n", 1)[1].split("\nPIN\n", 1)[0]
    out = subprocess.run(
        [sys.executable, "-c", script], cwd=ROOT, check=True, capture_output=True, text=True
    ).stdout.split()
    assert re.fullmatch(r"https://\S+/v([0-9.]+)/[a-z]+_\1_linux_amd64\.tar\.gz", out[0]), out
    assert re.fullmatch(r"[0-9a-f]{64}", out[1]), out


def test_the_unit_launcher_job_runs_on_a_change_of_the_run_helpers():
    doc = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
    (paths,) = [
        step["env"]["UNIT_LAUNCHER_PATHS"]
        for step in doc["jobs"]["unit-launcher"]["steps"]
        if "UNIT_LAUNCHER_PATHS" in step.get("env", {})
    ]
    for changed in (
        "orchestrator/internal/runpack/report.go",
        "orchestrator/internal/config/runpack.go",
        "homelabnext/agent/run_report.py",
        "conformance/agent-runner/unit-host.yml",
        "modules/orchestration/roles/orchestration/templates/memory-consolidate.service.j2",
    ):
        assert re.search(paths, changed), changed


def test_the_unit_launcher_host_play_does_each_thing_once():
    plays = yaml.safe_load((ROOT / "conformance" / "agent-runner" / "unit-host.yml").read_text())
    names = [task["name"] for play in plays for task in play.get("tasks", [])]
    assert sorted(set(names)) == sorted(names), names
