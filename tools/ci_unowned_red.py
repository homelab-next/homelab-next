#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ci-unowned-red
#   kind: tool
#   purpose: List the open pull requests whose newest commit has a required check that failed over 30 minutes ago with no newer push, keep one issue up to date with them, and page once when a pull request joins the list.
#   owner: maintainers
#   trigger: [ci:ci-unowned-red/alert]
#   inputs: GH_TOKEN with read access to pull requests and checks and write access to issues; .github/rulesets/main.json for the required checks; ALERT_PUSH_URL (optional secret)
#   outputs: one alert issue (opened, edited or closed), a job summary, a push notification when ALERT_PUSH_URL is set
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

Paging: when ``ALERT_PUSH_URL`` is set (a repository secret holding the whole topic URL), one push
notification goes out for the pull requests that were not in the issue before this run.  Without it
nothing is sent and the summary says so.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

TITLE = "CI: unowned red PRs"
RED = {"FAILURE", "TIMED_OUT", "STARTUP_FAILURE"}
PR_LIMIT = 100
AGE = timedelta(minutes=30)
RULESET = Path(".github/rulesets/main.json")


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


def render(red: list[dict], marked: list[dict] | None = None) -> str:
    lines = [
        "Open pull requests whose newest commit has a required check that failed 30 minutes or more ago",
        "and has had no push since. Someone should own each: push a fix, or close it.",
        "",
    ]
    for pr in red:
        checks = ", ".join(f"`{n}` ({d:%Y-%m-%d %H:%MZ})" for n, d in pr["checks"])
        lines.append(f"- #{pr['number']} {pr['title']}: {checks}")
    lines += [
        "",
        "<!-- ci-unowned-red:"
        + ",".join(str(p["number"]) for p in (red if marked is None else marked))
        + " -->",
    ]
    return "\n".join(lines)


def listed_in(body: str) -> set[int]:
    marker = "<!-- ci-unowned-red:"
    if marker not in body:
        return set()
    raw = body.split(marker, 1)[1].split("-->", 1)[0].strip()
    return {int(x) for x in raw.split(",") if x.strip().isdigit()}


def gh(*args: str) -> str:
    r = subprocess.run(["gh", *args], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"gh {' '.join(args[:3])}: {r.stderr.strip()[-300:]}")
    return r.stdout


def page(url: str, red: list[dict]) -> None:
    """One push notification through the shared notify library (the topic is the URL's path)."""
    parts = urlsplit(url)
    topic = parts.path.strip("/")
    if parts.scheme != "https" or not parts.netloc or not topic:
        raise ValueError("ALERT_PUSH_URL must be an https URL with a topic path")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from homelabnext.notify import Message
    from homelabnext.notify.senders import default_sender

    sender = default_sender(endpoint=f"https://{parts.netloc}", default_topic=topic)
    sender.send(
        Message(
            key="ci-unowned-red",
            title="CI: unowned red PRs",
            body="red PRs with no owner: " + ", ".join(f"#{p['number']}" for p in red),
            level="crit",
        )
    )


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
    found = json.loads(
        gh(
            "issue",
            "list",
            "--repo",
            repo,
            "--state",
            "open",
            "--author",
            "app/github-actions",
            "--limit",
            "100",
            "--json",
            "number,title,body",
        )
    )
    issues = [i for i in found if i["title"] == TITLE]
    issue = issues[0] if issues else None
    before = listed_in(issue["body"]) if issue else set()
    summary(
        f"{len(red)} red PR(s) with no owner: {', '.join('#' + str(p['number']) for p in red) or 'none'}"
    )
    if not red:
        for i in issues:
            gh(
                "issue",
                "close",
                str(i["number"]),
                "--repo",
                repo,
                "--comment",
                "No red pull request is waiting any more.",
            )
        return 0
    new = [p for p in red if p["number"] not in before]
    url = os.environ.get("ALERT_PUSH_URL", "")
    failed = ""
    paged = bool(new) and bool(url)
    if paged:
        try:
            page(url, new)
            summary("paged for " + ", ".join(f"#{p['number']}" for p in new))
        except Exception as exc:
            failed = f"the page failed ({type(exc).__name__}): the new pull requests stay unmarked and are paged next run"
    elif new:
        summary("no ALERT_PUSH_URL secret: not paged")
    # a pull request is marked as seen only once it was paged (or there is nothing to page with)
    marked = [p for p in red if p["number"] in before or not (paged and failed)]
    body = render(red, marked)
    if issue is None:
        gh("issue", "create", "--repo", repo, "--title", TITLE, "--body", body)
    elif issue["body"].strip() != body.strip():
        gh("issue", "edit", str(issue["number"]), "--repo", repo, "--body", body)
    if failed:
        summary(failed)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
