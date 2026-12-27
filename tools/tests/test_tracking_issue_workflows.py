# SPDX-License-Identifier: Apache-2.0
"""The workflows that keep one tracking issue find it in the repository's own issue list, never
through ``gh issue list`` filters (which answered "none" for issues that exist), and open no second
one."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.requires_tool("jq")
WORKFLOWS = ["pin-freshness", "image-pin-liveness", "end-of-life"]

# a gh whose search knows nothing and whose own list holds the issues of NODES
FAKE = """#!{python}
import json, os, subprocess, sys
args = sys.argv[1:]
open(os.environ["CALLS"], "a").write(json.dumps(args) + "\\n")
if args[:2] == ["api", "graphql"]:
    if os.environ.get("BROKEN"):
        sys.exit("HTTP 502")
    nodes = json.loads(os.environ["NODES"])
    page = {{"data": {{"repository": {{"issues": {{"nodes": nodes}}}}}}}}
    jq = args[args.index("--jq") + 1]
    sys.exit(subprocess.run(["jq", "-rc", jq], input=json.dumps(page), text=True).returncode)
"""


def node(name, number, login="github-actions", kind="Bot"):
    author = {"__typename": kind, "login": login}
    return {"number": number, "body": f"<!-- hnx:{name} -->\nold", "author": author}


def update(tmp_path, name, nodes, code="1", broken=False):
    """Run the workflow's "update the tracking issue" step; (exit code, issue calls made)."""
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / f"{name}.yml").read_text())
    (job,) = wf["jobs"].values()
    (step,) = [s for s in job["steps"] if s.get("name") == "update the tracking issue"]
    fake = tmp_path / "gh"
    fake.write_text(FAKE.format(python=sys.executable))
    fake.chmod(0o755)
    (tmp_path / "pins.md").write_text("report\n")
    calls = tmp_path / "calls"
    env = {
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "REPO": "o/r",
        "CODE": code,
        "REPORT": str(tmp_path / "pins.md"),
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        "CALLS": str(calls),
        "NODES": json.dumps(nodes),
        **({"BROKEN": "1"} if broken else {}),
    }
    r = subprocess.run(
        ["bash", "-e", "-c", step["run"]], env=env, capture_output=True, text=True, check=False
    )
    made = [json.loads(line) for line in calls.read_text().splitlines()]
    assert not any(c[:2] == ["issue", "list"] for c in made), "read through the search"
    return r.returncode, [c[1:3] for c in made if c[0] == "issue"]


@pytest.mark.parametrize("name", WORKFLOWS)
def test_the_oldest_of_our_issues_is_edited_and_the_others_closed(tmp_path, name):
    nodes = [node(name, 1, "someone", "User"), node(name, 4), node(name, 6)]
    assert update(tmp_path, name, nodes) == (0, [["close", "6"], ["edit", "4"]])


@pytest.mark.parametrize("name", WORKFLOWS)
def test_a_strangers_issue_with_our_marker_is_never_touched(tmp_path, name):
    rc, made = update(tmp_path, name, [node(name, 1, "github-actions", "User")])
    assert rc == 0 and [c[0] for c in made] == ["create"]


@pytest.mark.parametrize("name", WORKFLOWS)
def test_a_list_that_cannot_be_read_fails_and_opens_nothing(tmp_path, name):
    rc, made = update(tmp_path, name, [], broken=True)
    assert rc != 0 and made == []


@pytest.mark.parametrize("name", ["image-pin-liveness", "end-of-life"])
def test_a_pass_closes_every_one_of_our_issues(tmp_path, name):
    nodes = [node(name, 4), node(name, 6)]
    rc, made = update(tmp_path, name, nodes, code="0")
    assert rc == 0 and sorted(made) == [["close", "4"], ["close", "6"]]
