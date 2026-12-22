#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ci-flakes
#   kind: tool
#   purpose: After a red ci run on main or in the merge queue, rerun its failed jobs once when every failure is a test or coverage shard, wait for the rerun, and record each test that failed and then passed as a flake issue.
#   owner: maintainers
#   trigger: [ci:ci-rerun/rerun]
#   inputs: the failed run's id and event (GH_TOKEN with actions:write and issues:write; gh)
#   outputs: one `gh run rerun --failed`, a job summary, and one issue labelled `flake` per flaky test id (a comment on a repeat)
#   exit:
#     "0": nothing to rerun, or the rerun passed and its flakes are recorded, or the rerun failed again (a real red, reported)
#     "1": the rerun or the record could not be made
"""One automatic rerun of a failed test shard, and the flake register that keeps the record.

``ci-rerun.yml`` calls this on a ``workflow_run`` of ``ci`` that failed on main or in the merge
queue (attempt 1 only).  The rule is deliberately narrow:

* only when **every** failed job is a test shard, a key-order shard, a coverage part or the
  aggregate that reports them (``test-ok``, ``coverage``): a red precheck, secret scan or build is
  a real finding and is never rerun;
* once: attempt 1 only, so a second red stays red;
* the first attempt's red is never changed: GitHub keeps attempt 1 as it ran.  The record of a
  flake is a GitHub issue per test id, titled ``flake: <id>`` and labelled ``flake``, with a
  comment per sighting (run link, first seen, owner: unassigned).  A pull request would be the
  other choice, and ``GITHUB_TOKEN`` cannot make one that runs the required checks (what it pushes
  triggers no workflow) nor push to main; an issue it can write, and the issues labelled
  ``flake`` are the register.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

LABEL = "flake"
#: failed jobs a rerun may cover: the shards and parts, and the aggregates over them
SHARD = re.compile(r"^(test \(|test-role-keyorder \(|coverage \()")
AGGREGATE = {"test-ok", "coverage"}
BAD = {"failure", "timed_out"}
NOT_GREEN = BAD | {"cancelled"}  # a cancelled job beside a failed shard is not a plain shard red
ANSI = re.compile(r"\x1b\[[0-9;]*m")
#: pytest's `-ra` summary line (pyproject sets it); an id may hold spaces (`test[a b]`): read up to " - "
FAILED_LINE = re.compile(r"^(?:\S+Z )?FAILED (.+?)(?: - .*)?$", re.M)

ISSUES = """
query($owner: String!, $name: String!, $label: String!, $endCursor: String) {
  repository(owner: $owner, name: $name) {
    issues(first: 100, after: $endCursor, labels: [$label], states: [OPEN, CLOSED]) {
      pageInfo { hasNextPage endCursor }
      nodes { number title state } } } }
"""

Gh = Callable[..., str]


def gh(*args: str, check: bool = True) -> str:
    r = subprocess.run(["gh", *args], capture_output=True, text=True, check=False)
    if check and r.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:4])}: {r.stderr.strip()[-300:]}")
    return r.stdout


def failed_jobs(jobs: list[dict]) -> list[dict]:
    return [j for j in jobs if j.get("conclusion") in BAD]


def rerun_decision(jobs: list[dict]) -> tuple[bool, str]:
    """Rerun when something failed and every failed job is a shard, part or their aggregate."""
    bad = failed_jobs(jobs)
    if not bad:
        return False, "no failed job"
    other = [
        j["name"]
        for j in jobs
        if j.get("conclusion") in NOT_GREEN
        and not (SHARD.match(j["name"]) or j["name"] in AGGREGATE)
    ]
    if other:
        return False, f"a failed job is not a test or coverage shard: {', '.join(sorted(other))}"
    if not any(SHARD.match(j["name"]) for j in bad):
        return False, "only an aggregate failed"
    return True, f"{sum(1 for j in bad if SHARD.match(j['name']))} shard(s) failed"


def flaky_ids(job_name: str, log: str) -> list[str]:
    """The test ids a shard's log reports as failed; ``job:<name>`` (no shard number) if none.

    A suite over its time budget is reported by ``test-ok`` (tests.shard_report), not by a shard, so
    it is not a flake here: only the aggregate fails, and an aggregate alone is never rerun."""
    ids = list(dict.fromkeys(FAILED_LINE.findall(ANSI.sub("", log))))
    return ids or ["job:" + re.sub(r" \(.*$", "", job_name)]


def jobs_of(path: str, run: Gh) -> list[dict]:
    """Every job of a run (the API pages at 100 and ci has more), as one list."""
    out = run("api", "--paginate", "--jq", ".jobs[]", path)
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def issue_body(test_id: str, run_url: str, job: str, now: str, first: bool) -> str:
    head = f"First seen: {now}\n" if first else ""
    return (
        f"{head}Test: `{test_id}`\nJob: `{job}`\nFailed on attempt 1 and passed on the automatic rerun: {run_url}\n"
        "Owner: unassigned\n\nAttempt 1 stays red in the run's history; this issue is the record."
    )


def flake_issues(repo: str, run: Gh) -> list[dict]:
    """Every issue labelled ``flake``, open or closed, from the repository's own list.

    Not ``gh issue list --label``: that is GitHub's search, which can answer "none" for issues that
    exist.  A list that cannot be read raises, so nothing is opened."""
    owner, name = repo.split("/", 1)
    out = run(
        "api",
        "graphql",
        "--paginate",
        "-f",
        f"owner={owner}",
        "-f",
        f"name={name}",
        "-f",
        f"label={LABEL}",
        "-f",
        f"query={ISSUES}",
        "--jq",
        ".data.repository.issues.nodes[]",
    )
    return [json.loads(line) for line in out.splitlines() if line.strip()]


def record(repo: str, run_id: str, run_url: str, run: Gh = gh, now: str | None = None) -> list[str]:
    """Open or update the flake issues for the failed shards of attempt 1."""
    now = now or datetime.now(UTC).strftime("%Y-%m-%d %H:%MZ")
    first = jobs_of(f"repos/{repo}/actions/runs/{run_id}/attempts/1/jobs?per_page=100", run)
    shards = [j for j in failed_jobs(first) if SHARD.match(j["name"])]
    seen: dict[str, str] = {}
    for job in shards:
        log = run("api", f"repos/{repo}/actions/jobs/{job['id']}/logs", check=False)
        if not log:
            summary(
                f"ci-rerun: no log for {job['name']} (expired or unreadable): recorded by job name"
            )
        for tid in flaky_ids(job["name"], log):
            seen.setdefault(tid, job["name"])
    if not seen:
        return []
    run(
        "label",
        "create",
        LABEL,
        "--repo",
        repo,
        "--color",
        "FBCA04",
        "--description",
        "a test that failed then passed on rerun",
        check=False,
    )
    existing = flake_issues(repo, run)
    by_title: dict[str, dict] = {}
    for issue in sorted(existing, key=lambda i: i["number"]):
        by_title.setdefault(issue["title"], issue)  # the oldest of a title
    for tid, job in seen.items():
        title = f"flake: {tid}"
        issue = by_title.get(title)
        if issue is None:
            run(
                "issue",
                "create",
                "--repo",
                repo,
                "--title",
                title,
                "--label",
                LABEL,
                "--body",
                issue_body(tid, run_url, job, now, True),
            )
        else:
            if issue["state"] != "OPEN":
                run("issue", "reopen", str(issue["number"]), "--repo", repo)
            run(
                "issue",
                "comment",
                str(issue["number"]),
                "--repo",
                repo,
                "--body",
                issue_body(tid, run_url, job, now, False),
            )
    return sorted(seen)


def wait_for_attempt_two(repo: str, run_id: str, tries: int = 12, pause: float = 10.0) -> bool:
    """The rerun shows as attempt 2 a moment after the call; watching sooner reads attempt 1's end."""
    for _ in range(tries):
        view = json.loads(gh("run", "view", run_id, "--repo", repo, "--json", "attempt"))
        if view["attempt"] >= 2:
            return True
        time.sleep(pause)
    return False


def summary(text: str) -> None:
    """Print a line and add it to the job summary page when the runner gives one."""
    print(text)
    target = os.environ.get("GITHUB_STEP_SUMMARY", "")
    if target:
        with Path(target).open("a", encoding="utf-8") as page:
            page.write(f"{text}\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--run-url", required=True)
    ap.add_argument(
        "--attempt", type=int, required=True, help="the failed run's attempt: only 1 is rerun"
    )
    ap.add_argument("--event", required=True, help="the failed run's event: push or merge_group")
    ap.add_argument("--branch", required=True)
    args = ap.parse_args(argv)

    on_main = args.event == "push" and args.branch == "main"
    in_queue = args.event == "merge_group"
    if args.attempt != 1 or not (on_main or in_queue):
        summary(
            f"ci-rerun: not rerun (attempt {args.attempt}, event {args.event}, branch {args.branch})"
        )
        return 0
    jobs = jobs_of(
        f"repos/{args.repo}/actions/runs/{args.run_id}/jobs?per_page=100&filter=latest", gh
    )
    go, why = rerun_decision(jobs)
    if not go:
        summary(f"ci-rerun: not rerun: {why}")
        return 0
    gh("run", "rerun", args.run_id, "--repo", args.repo, "--failed")
    summary(f"ci-rerun: rerunning the failed jobs of {args.run_url} once ({why})")
    if not wait_for_attempt_two(args.repo, args.run_id):
        summary(
            "ci-rerun: the rerun did not start as attempt 2 within two minutes: nothing recorded"
        )
        return 1
    # waits for the rerun (attempt 2) to finish; a second red is a real red and stays one
    subprocess.run(
        ["gh", "run", "watch", args.run_id, "--repo", args.repo, "--interval", "60"],
        capture_output=True,
        check=False,
    )
    final: dict = {}
    for _ in range(75):  # watch can die on a network error: ask until the run is completed
        final = json.loads(
            gh(
                "run",
                "view",
                args.run_id,
                "--repo",
                args.repo,
                "--json",
                "attempt,status,conclusion",
            )
        )
        if final["status"] == "completed":
            break
        time.sleep(60)
    else:
        summary("ci-rerun: the rerun had not completed after 75 minutes: nothing recorded")
        return 1
    if not (
        final["attempt"] >= 2
        and final["status"] == "completed"
        and final["conclusion"] == "success"
    ):
        summary(
            f"ci-rerun: the rerun ended {final['status']}/{final['conclusion']}: a real red, nothing recorded"
        )
        return 0
    ids = record(args.repo, args.run_id, args.run_url)
    summary(
        "ci-rerun: attempt 2 passed; flakes recorded (issues labelled `flake`):\n"
        + "\n".join(f"- `{i}`" for i in ids)
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
