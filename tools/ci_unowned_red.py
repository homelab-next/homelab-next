#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ci-unowned-red
#   kind: tool
#   purpose: List the open pull requests whose newest commit has a required check that failed over 30 minutes ago with no newer push, keep one issue up to date with them, for the agent seat that owns CI; it pages nobody.
#   owner: maintainers
#   trigger: [ci:ci-unowned-red/alert]
#   inputs: GH_TOKEN with read access to pull requests and checks and write access to issues; .github/rulesets/main.json for the required checks
#   outputs: one alert issue (opened, edited or closed), a job summary
#   exit:
#     "0": the issue matches the list
#     "1": the list could not be read or the issue not written
"""The alert for a red pull request nobody is working on.

A pull request is listed when its newest commit has a **required** check (the contexts of
``.github/rulesets/main.json``) that concluded ``FAILURE`` or ``TIMED_OUT`` at least 30 minutes
ago.  A newer push makes a new commit with new checks, so "no newer push" holds by construction
(the checks read are those of the head commit).  The issue lists the pull requests with the failed
checks and when they failed (never the age: the body must not change when nothing did), is opened
when the list is not empty, edited only when its body changes, and closed when the list is empty.

Nobody is paged and no push address is read: the issue is the whole alarm, and the agent seat that
owns CI reads it on its own recurring check.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

TITLE = "CI: unowned red PRs"
RED = {"FAILURE", "TIMED_OUT", "STARTUP_FAILURE"}
PR_LIMIT = 100
AGE = timedelta(minutes=30)
RULESET = Path(".github/rulesets/main.json")
ISSUES = """
query($owner: String!, $name: String!, $endCursor: String) {
  repository(owner: $owner, name: $name) {
    issues(first: 100, after: $endCursor, states: OPEN) {
      pageInfo { hasNextPage endCursor }
      nodes { number title body author { __typename login } } } } }
"""


def required_contexts(ruleset: dict) -> set[str]:
    out: set[str] = set()
    for rule in ruleset.get("rules", []):
        if rule.get("type") == "required_status_checks":
            for c in rule.get("parameters", {}).get("required_status_checks", []):
                out.add(c["context"])
    return out


def _when(text: str | None) -> datetime | None:
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")) if text else None
    except ValueError:
        return None


def red_prs(prs: list[dict], required: set[str], now: datetime) -> list[dict]:
    """Open pull requests with a required check red for 30 minutes or more on their head commit."""
    out = []
    for pr in prs:
        bad = []
        for chk in pr.get("statusCheckRollup") or []:
            name = chk.get("name") or chk.get("context")
            if "state" in chk and "conclusion" not in chk:  # a commit status, not a check run
                red_now = chk.get("state") in {"FAILURE", "ERROR"}
                done = _when(chk.get("startedAt"))
            else:
                red_now = chk.get("conclusion") in RED
                done = _when(chk.get("completedAt"))
            if name in required and red_now and done is not None and now - done >= AGE:
                bad.append((name, done))
        if bad:
            out.append(
                {
                    "number": pr["number"],
                    "title": pr["title"],
                    "url": pr["url"],
                    "checks": sorted(bad),
                }
            )
    return sorted(out, key=lambda p: p["number"])


def render(red: list[dict]) -> str:
    lines = [
        "Open pull requests whose newest commit has a required check that failed 30 minutes or more ago",
        "and has had no push since. Someone should own each: push a fix, or close it.",
        "",
    ]
    for pr in red:
        checks = ", ".join(f"`{n}` ({d:%Y-%m-%d %H:%MZ})" for n, d in pr["checks"])
        lines.append(f"- #{pr['number']} {pr['title']}: {checks}")
    return "\n".join(lines)


def gh(*args: str) -> str:
    r = subprocess.run(["gh", *args], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:3])}: {r.stderr.strip()[-300:]}")
    return r.stdout


def own_issues(repo: str) -> list[dict]:
    """Our open issues, the oldest first: the title, written by the workflow's own bot.

    Read from the repository's issue list, every page of it, and judged here.  Not with gh's
    ``--author app/...`` filter, which answered "none" for issues that exist, so that a new copy
    was opened on every run.  A list that cannot be read raises."""
    owner, name = repo.split("/", 1)
    out = gh(
        "api",
        "graphql",
        "--paginate",
        "-f",
        f"owner={owner}",
        "-f",
        f"name={name}",
        "-f",
        f"query={ISSUES}",
        "--jq",
        ".data.repository.issues.nodes[]",
    )
    ours = []
    for line in out.splitlines():
        issue = json.loads(line)
        author = issue.get("author") or {}
        bot = (author.get("__typename"), author.get("login")) == ("Bot", "github-actions")
        if bot and issue["title"] == TITLE:
            ours.append(issue)
    return sorted(ours, key=lambda i: i["number"])


def close(repo: str, issue: dict, comment: str) -> None:
    gh("issue", "close", str(issue["number"]), "--repo", repo, "--comment", comment)


def summary(text: str) -> None:
    print(text)
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(text + "\n")


def main() -> int:
    repo = os.environ["REPO"]
    required = required_contexts(json.loads(RULESET.read_text()))
    if not required:
        summary(
            "ci-unowned-red: no required checks found in the ruleset file: cannot judge anything"
        )
        return 1
    prs = json.loads(
        gh(
            "pr",
            "list",
            "--repo",
            repo,
            "--state",
            "open",
            "--limit",
            str(PR_LIMIT),
            "--json",
            "number,title,url,statusCheckRollup",
        )
    )
    if len(prs) >= PR_LIMIT:
        summary(
            f"ci-unowned-red: {PR_LIMIT} or more open pull requests: the oldest are not checked"
        )
        return 1
    if prs and not any(p.get("statusCheckRollup") for p in prs):
        summary("ci-unowned-red: no pull request has any check data: the token cannot read checks?")
        return 1
    red = red_prs(prs, required, datetime.now(UTC))
    issues = own_issues(repo)
    issue = issues[0] if issues else None
    summary(
        f"{len(red)} red PR(s) with no owner: {', '.join('#' + str(p['number']) for p in red) or 'none'}"
    )
    if not red:
        for i in issues:
            close(repo, i, "No red pull request is waiting any more.")
        return 0
    for extra in issues[1:]:
        close(repo, extra, f"Duplicate of #{issue['number']}.")
    body = render(red)
    if issue is None:
        gh("issue", "create", "--repo", repo, "--title", TITLE, "--body", body)
    elif issue["body"].strip() != body.strip():
        gh("issue", "edit", str(issue["number"]), "--repo", repo, "--body", body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
