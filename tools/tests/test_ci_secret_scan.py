# SPDX-License-Identifier: Apache-2.0
"""ci.yml's ``secret-scan`` reads the commits under test, not every branch the checkout holds.

The step's own script is run in a throwaway repository, with the pinned gitleaks when one is on
PATH and always with a stand-in that reads ``git log -p`` with the same options.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.suite_policy import require_tool

ROOT = Path(__file__).resolve().parents[2]
JOB = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]["secret-scan"]
(STEP,) = [s for s in JOB["steps"] if "gitleaks git" in s.get("run", "")]
#: never written whole into a file of this repository
MARKER = "-".join(("planted", "value"))

STAND_IN = f"""#!/bin/sh
opts=--all
for a in "$@"; do case "$a" in --log-opts=*) opts=${{a#--log-opts=}} ;; esac; done
log=$(git log -p -U0 $opts) || exit 2
case "$log" in *{MARKER}*) exit 1 ;; esac
"""


def _git(repo: Path, *args: str) -> str:
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    return subprocess.run([*git, *args], capture_output=True, text=True, check=True).stdout.strip()


def _commit(repo: Path, name: str, text: str) -> str:
    (repo / name).write_text(text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", name)
    return _git(repo, "rev-parse", "HEAD")


def _planted() -> str:
    """A line both scanners report: an invented token, made when the test runs (never written here)."""
    value = hashlib.sha256(MARKER.encode()).hexdigest()[:36]
    name = "".join(("to", "ken"))
    return f"{name} = ghp_{value}  # {MARKER}\n"


@pytest.fixture(params=["stand-in", "gitleaks"])
def scanner(request, tmp_path: Path) -> str:
    if request.param == "gitleaks":
        return str(Path(require_tool("gitleaks")).parent)
    fake = tmp_path / "bin" / "gitleaks"
    fake.parent.mkdir()
    fake.write_text(STAND_IN)
    fake.chmod(0o755)
    return str(fake.parent)


@pytest.fixture
def history(tmp_path: Path) -> tuple[Path, dict[str, str]]:
    """main, a clean branch, a branch that adds a key and removes it again, an unrelated branch
    that holds one; the work tree is left on the clean branch."""
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-q", "-b", "main")
    at = {"base": _commit(repo, "a", "a\n")}
    _git(repo, "switch", "-q", "-c", "leaked")
    _commit(repo, "key", _planted())
    at["leaked"] = _commit(repo, "key", "removed\n")
    _git(repo, "switch", "-q", "-c", "other", at["base"])
    _commit(repo, "other", _planted())
    _git(repo, "switch", "-q", "-c", "clean", at["base"])
    at["clean"] = _commit(repo, "b", "b\n")
    return repo, at


def _scan(repo: Path, scanner: str, event: str, base: str = "", tip: str = "") -> int:
    env = {**os.environ, "PATH": f"{scanner}{os.pathsep}{os.environ['PATH']}"}
    env.update(EVENT=event, BASE=base, TIP=tip)
    return subprocess.run(
        ["bash", "-e", "-c", STEP["run"]], cwd=repo, env=env, capture_output=True, check=False
    ).returncode


@pytest.mark.parametrize("event", ["pull_request", "merge_group"])
def test_only_the_commits_of_the_change_are_read(history, scanner, event):
    repo, at = history
    assert _scan(repo, scanner, event, at["base"], at["clean"]) == 0
    # in one commit of the range and gone in the next: still a finding
    assert _scan(repo, scanner, event, at["base"], at["leaked"]) != 0


def test_a_push_to_main_reads_the_whole_history_of_main_and_no_other_branch(history, scanner):
    repo, _ = history
    _git(repo, "switch", "-q", "main")
    assert _scan(repo, scanner, "push") == 0
    _git(repo, "merge", "-q", "--ff-only", "leaked")
    _commit(repo, "c", "c\n")
    assert _scan(repo, scanner, "push") != 0


@pytest.mark.parametrize(
    ("event", "base", "tip"),
    [
        ("pull_request", "", "clean"),
        ("pull_request", "base", ""),
        ("merge_group", "clean", "clean"),  # empty
        ("merge_group", "f" * 40, "clean"),  # not a commit here
        ("workflow_dispatch", "base", "clean"),
    ],
)
def test_a_range_that_is_empty_or_cannot_be_read_fails(history, scanner, event, base, tip):
    repo, at = history
    assert _scan(repo, scanner, event, at.get(base, base), at.get(tip, tip)) != 0


def test_the_step_is_given_the_commits_of_the_event():
    assert STEP["env"] == {
        "EVENT": "${{ github.event_name }}",
        "BASE": "${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha }}",
        "TIP": "${{ github.event.pull_request.head.sha || github.event.merge_group.head_sha }}",
    }
    assert JOB["steps"][0]["with"]["fetch-depth"] == 0
