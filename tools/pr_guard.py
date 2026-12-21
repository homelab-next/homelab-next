#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: pr-guard
#   kind: tool
#   purpose: "Require that the test shards really ran and passed on a pull request that could switch them off; every other pull request passes at once, without waiting for ci."
#   owner: maintainers
#   trigger: [ci:pr-guard/guard]
#   inputs: the git diff between a base and a head commit, the checks API for the head commit (read with the job's GITHUB_TOKEN through gh), only when a guarded path changed
#   outputs: one line per reason and a final verdict line on stdout
#   exit:
#     "0": no guarded path changed, or every shard ran and passed
#     "1": a guarded path changed and a shard was skipped, cancelled or failed, or the wait ran out
#     "2": usage error
"""The required workflow's judge: can this pull request merge without anyone trusting its own ci.yml?

``.github/workflows/pr-guard.yml`` is meant to be an organization-required workflow, so GitHub
runs main's copy and a pull request cannot edit it.  It runs main's copy of THIS file too (a
worktree of the base commit, ``python3 -I``), so the rules below cannot be changed by the pull
request they judge.

``test-ok`` and the other required checks of the "Main" ruleset already hold a pull request to its
tests, and a required check that never reports blocks the merge, so this judge does not repeat
them.  What they cannot do is hold a pull request that changes what decides whether the tests
run: the ``ci.yml`` that runs is the pull request's own, and its ``lane`` job runs Python from the
pull request's checkout.  So:

1. A diff (from the merge base) that touches none of the guarded paths passes at once, without
   looking at ``ci``: a pull request whose ``ci`` fails is not red here, and no runner waits.
2. A guarded path is one of ``FULL_SUITE_PATHS`` (the workflows, the composite actions, the
   classifier and its reader list, the shard selection, the base rule the ``lane`` job imports,
   this tool), or a top-level name that would shadow a standard library module for that job's
   ``python3 -m``.  A diff that cannot be read counts too.
3. For a guarded diff, each of the ``test (3.13, n/N)`` check runs on the head commit (N is
   ci's shard count) must have completed with ``success``.  A skipped, cancelled or failed shard
   is a failure at once; one not finished yet is waited for, every ``POLL_SECONDS``, until
   ``WAIT_TIMEOUT_SECONDS``, then the guard fails and says which shard it was waiting for.  So
   such a pull request is still red here when its shards fail: the one case left, because only
   the check runs show that the tests ran, and reading the pull request's files cannot.

Limit: since the change-aware selection (``tools/test_selection.py``, 2026-12-21) a shard that
passed says only that the tests ci selected for it passed: on a pull request whose every path
lies in a role, a module, a test file or the docs lane, the role and module tests that name
other roles are left out, and a shard above the selection's count runs nothing.  The guard
cannot tell such a run from a full one; the selection is main's copy of that tool too, and a
diff that touches a path below is never selected.

Limit: a check run is trusted by name and by the GitHub Actions app; a pull request's own
workflow could report a run of that name, which is why it needs ``workflows: write`` and the
operator's tier (ADR-0046 decision 1).  Code that a pull request runs inside a shard (a test, a
``conftest.py``) can make the shard pass without testing anything; no check here sees that.

Usage: python tools/pr_guard.py --repo-dir DIR --repository OWNER/NAME --event NAME --base SHA
                                --head SHA [--shard-count N]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections.abc import Callable

__all__ = [
    "FULL_SUITE_PATHS",
    "POLL_SECONDS",
    "SHARD_NAMES",
    "WAIT_TIMEOUT_SECONDS",
    "changed_paths",
    "forced_full_suite",
    "judge_shards",
    "main",
    "wait_for_shards",
]

#: how long the guard waits for the shards: a shard's timeout is 30 minutes and runs queue behind
#: each other on a busy day, so two hours.  The workflow's timeout-minutes must stay above it.
WAIT_TIMEOUT_SECONDS = 120 * 60
#: the checks API is read this often
POLL_SECONDS = 60
#: the shards ci.yml's test job runs (name: ``test (<python>, <n>/<count>)``); the count is the
#: matrix's and ``--shard``'s there (tools/tests/test_pr_guard.py holds the three equal).  The judge
#: is main's copy, so the one pull request that changes the count is judged by the old one: its
#: guard waits for names that never come, and is cancelled or left to time out
SHARD_GROUP = "3.13"
#: the default count: ci.yml's HNX_TEST_SHARDS default (the repository variable of that name, when set, is the count and the
#: workflow passes it as ``--shard-count``); the budget is measured in docs/ci-capacity.md
SHARD_COUNT = 48


def shard_names(count: int = SHARD_COUNT) -> tuple[str, ...]:
    """The check names of a run's ``count`` shards."""
    return tuple(f"test ({SHARD_GROUP}, {n}/{count})" for n in range(1, count + 1))


SHARD_NAMES = shard_names()
#: the app whose check runs count (GitHub Actions)
ACTIONS_APP = "github-actions"
#: a diff that touches one of these (a path prefix, or a whole file) runs the whole suite
FULL_SUITE_PATHS = (
    ".github/workflows/",
    ".github/actions/",
    "tools/docs_lane.py",
    "tests/docs_readers.txt",
    "tools/pr_guard.py",
    "tools/test_selection.py",
    # the lane job runs ``python3 -m homelabnext.gitbase`` from the pull request's checkout: what
    # that imports can write the job's outputs, the docs-only answer included
    "homelabnext/__init__",  # .py, or an extension module that Python would load first
    "homelabnext/__pycache__/",
    "homelabnext/_version",
    "homelabnext/gitbase",
    "__pycache__/",
)

Fetch = Callable[[], list[dict]]


def changed_paths(repo: str, base: str, head: str) -> list[str] | None:
    """The paths the pull request changes since it left the base branch (old names of moves
    included), so a branch behind main is not charged with main's changes; None when unreadable."""
    r = subprocess.run(
        ["git", "-C", repo, "diff", "--no-renames", "--name-only", "-z", f"{base}...{head}"],
        capture_output=True,
        text=True,
        check=False,
    )
    if r.returncode != 0:
        return None
    return [p for p in r.stdout.split("\0") if p]


def forced_full_suite(paths: list[str] | None) -> list[str]:
    """The guarded paths in a diff; an unreadable diff (None) forces the suite too."""
    if paths is None:
        return ["(the diff could not be read)"]
    return [
        p
        for p in paths
        if p.startswith(FULL_SUITE_PATHS)
        or p.split("/")[0].split(".")[0] in sys.stdlib_module_names
    ]


def judge_shards(check_runs: list[dict], count: int = SHARD_COUNT) -> tuple[str, list[str]]:
    """``("pass"|"fail"|"wait", reasons)`` from the head commit's check runs.

    Pass needs every shard completed with success.  A shard that finished any other way
    (skipped included) fails at once; one missing or still running means wait.  When a shard
    has several runs (a re-run), the newest decides."""
    names = shard_names(count)
    newest: dict[str, dict] = {}
    for run in check_runs:
        app = (run.get("app") or {}).get("slug", ACTIONS_APP)
        name = run.get("name")
        if app != ACTIONS_APP or name not in names:
            continue
        if name not in newest or run.get("id", 0) > newest[name].get("id", 0):
            newest[name] = run
    bad: list[str] = []
    pending: list[str] = []
    for name in names:
        run = newest.get(name)
        if run is None:
            pending.append(f"{name}: no check run yet")
        elif run.get("status") != "completed":
            pending.append(f"{name}: {run.get('status')}")
        elif run.get("conclusion") != "success":
            bad.append(f"{name}: {run.get('conclusion')} (a shard must have run and passed)")
    if bad:
        return "fail", bad
    if pending:
        return "wait", pending
    return "pass", [f"all {count} shards completed with success"]


def wait_for_shards(
    fetch: Fetch,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    timeout: float = WAIT_TIMEOUT_SECONDS,
    poll: float = POLL_SECONDS,
    log: Callable[[str], None] = print,
    count: int = SHARD_COUNT,
) -> tuple[bool, list[str]]:
    """Poll the checks API until the shards are decided or ``timeout`` seconds have passed."""
    start = clock()
    reasons: list[str] = []
    while True:
        try:
            verdict, reasons = judge_shards(fetch(), count)
        except Exception as e:  # a failed read is retried; it never counts as a pass
            verdict, reasons = "wait", [f"the checks API could not be read: {e}"]
        if verdict != "wait":
            return verdict == "pass", reasons
        if clock() - start >= timeout:
            return False, [f"timed out after {int(timeout)} s waiting for the shards", *reasons]
        log(f"waiting: {len(reasons)} shard(s) not finished, next look in {int(poll)} s")
        sleep(poll)


def gh_fetch(repository: str, head: str) -> Fetch:
    """Read the head commit's check runs through ``gh`` (GH_TOKEN is the job's GITHUB_TOKEN)."""

    def fetch() -> list[dict]:
        r = subprocess.run(
            [
                "gh",
                "api",
                "--paginate",
                "--slurp",
                f"repos/{repository}/commits/{head}/check-runs?per_page=100&filter=latest",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip() or f"gh exited {r.returncode}")
        runs: list[dict] = []
        for page in json.loads(r.stdout):
            runs.extend(page.get("check_runs", []))
        return runs

    return fetch


def decide(
    ns: argparse.Namespace, fetch: Fetch | None = None, **wait: object
) -> tuple[bool, list[str]]:
    """The whole judgement for the parsed arguments; ``wait`` overrides the clock for tests."""
    forced = forced_full_suite(changed_paths(ns.repo_dir, ns.base, ns.head))
    if not forced:
        return True, ["nothing that could switch the tests off changed: the required checks decide"]
    out = ["the full suite is required: this diff touches " + ", ".join(forced[:5])]
    ok, why = wait_for_shards(
        fetch or gh_fetch(ns.repository, ns.head),
        count=getattr(ns, "shard_count", SHARD_COUNT),
        **wait,
    )  # type: ignore[arg-type]
    return ok, out + why


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--repo-dir", default=".")
    ap.add_argument("--repository", required=True, help="OWNER/NAME")
    ap.add_argument("--event", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--shard-count", type=int, default=SHARD_COUNT, help="ci's test shard count")
    ns = ap.parse_args(argv)
    ok, reasons = decide(ns)
    for line in reasons:
        print(line)
    print("pr-guard: " + ("pass" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
