# SPDX-License-Identifier: Apache-2.0
"""A push to main does not run again what the merge queue ran green on the same commit.

ci.yml's lane job says ``proven`` when every commit of the push has a merge_group run of the
workflow that ended in success; the push then runs only the jobs that save a cache on main.  These tests hold that every
other job but secret-scan, one added later too, is skipped then, that each cache still has a job that saves it, and
that the decision is ``false`` whenever it cannot be known.
"""

from __future__ import annotations

import copy
import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CI = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())
UNPROVEN = "needs.lane.outputs.proven != 'true'"
SKIPS = (
    f"needs.lane.outputs.docs_only != 'true' && {UNPROVEN}",
    f"always() && {UNPROVEN}",
    "${{ !cancelled() && " + UNPROVEN + " }}",
)
#: what runs on a proven push: the decision itself and the jobs that save a cache
RUNS = (
    "lane",
    "go-modules",
    "go",
    "orchestration-conformance",
    "agent-runtime-hermes",
    "agent-runtime-hermes-install",
)
#: runs on every event: the merge queue reads only a group's own commits, so only this push reads main's history
HISTORY = "secret-scan"
#: skipped on a proven push by something else, with the exact condition that does it
SKIPPED_OTHERWISE = {
    "docs-tests": "needs.lane.outputs.docs_only == 'true'",  # never true on a push
    "dependency-review": "github.event_name == 'pull_request'",
    "lab-in-a-box": "needs.lab-paths.outputs.affected == 'true'",  # lab-paths is skipped
    "lab-gateway": "needs.lab-paths.outputs.affected == 'true'",
}


def _needs(job: dict) -> list[str]:
    needs = job.get("needs") or []
    return [needs] if isinstance(needs, str) else list(needs)


def skip_problems(doc: dict) -> list[str]:
    out = []
    jobs = doc["jobs"]
    for name, job in jobs.items():
        if name == HISTORY:
            if "if" in job or "needs" in job:
                out.append(f"{name}: reads main's history, so a proven push must run it")
        elif name in RUNS:
            if "proven" in str(job.get("if", "")):
                out.append(f"{name}: saves a cache, so a proven push must run it")
        elif name in SKIPPED_OTHERWISE:
            if job.get("if") != SKIPPED_OTHERWISE[name]:
                out.append(f"{name}: must run only `if: {SKIPPED_OTHERWISE[name]}`")
        elif job.get("if") not in SKIPS or "lane" not in _needs(job):
            out.append(f"{name}: must need lane and skip a proven push (`{UNPROVEN}` in its if)")
    return out


def test_every_job_is_skipped_on_a_proven_push_or_saves_a_cache():
    assert skip_problems(CI) == []


@pytest.mark.parametrize(
    "edit",
    [
        lambda jobs: jobs.update(new={"runs-on": "ubuntu-latest", "steps": []}),
        lambda jobs: jobs.update(new={"needs": "lane", "if": "always()", "steps": []}),
        lambda jobs: jobs["test"].update({"if": "needs.lane.outputs.docs_only != 'true'"}),
        lambda jobs: jobs["leak-scan"].pop("needs"),
        lambda jobs: jobs["secret-scan"].update({"needs": "lane", "if": SKIPS[2]}),
        lambda jobs: jobs["go-modules"].update({"if": SKIPS[0]}),
        lambda jobs: jobs["lab-gateway"].update({"if": "always()"}),
    ],
)
def test_a_job_that_would_run_again_or_stop_saving_its_cache_is_caught(edit):
    doc = copy.deepcopy(CI)
    edit(doc["jobs"])
    assert skip_problems(doc)


def _caches(job: dict) -> set[tuple[str, str]]:
    """The caches a job saves, as (kind, what its key is made from)."""
    out = set()
    for step in job.get("steps") or []:
        uses, given = step.get("uses", ""), step.get("with") or {}
        if uses.startswith("actions/cache@"):
            out.add(("actions", given["key"]))
        elif uses.startswith("actions/setup-go@") and given.get("cache", True) is not False:
            out.add(("go", given.get("cache-dependency-path") or given["go-version-file"]))
        elif uses == "./.github/actions/python-deps" and given.get("cache", "pip"):
            out.add(("pip", "constraints/ci.txt"))
    return out


def test_every_cache_is_still_saved_by_a_proven_push():
    jobs = CI["jobs"]
    kept = set().union(*(_caches(jobs[name]) for name in RUNS))
    every = set().union(*(_caches(job) for job in jobs.values()))
    # regression-tests' glob names the same go.sum files as the go job's path, so both make one key:
    # the go job is counted as its saver (which of the two stores first is not held here)
    every.discard(("go", "**/go.sum"))
    assert every - kept == set()
    assert ("go", "${{ matrix.module.dir }}/**/go.sum") in kept


def _proven_step() -> dict:
    (step,) = [s for s in CI["jobs"]["lane"]["steps"] if s.get("id") == "proven"]
    return step


def test_only_the_first_attempt_of_a_push_can_be_proven():
    step = _proven_step()
    assert step["if"] == "github.event_name == 'push' && github.run_attempt == 1"
    lane = CI["jobs"]["lane"]
    assert lane["outputs"]["proven"] == "${{ steps.proven.outputs.proven }}"
    assert lane["permissions"] == {"contents": "read", "actions": "read"}
    assert step["env"] == {
        "GH_TOKEN": "${{ github.token }}",
        "BEFORE": "${{ github.event.before }}",
    }
    # the range of the push needs the history
    assert lane["steps"][0]["with"]["fetch-depth"] == 0


def _history(repo: Path, commits: int) -> list[str]:
    """A repository of ``commits`` empty commits; their SHAs, oldest first."""
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run([*git, "init", "-q"], check=True)
    shas = []
    for n in range(commits):
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", str(n)], check=True)
        head = subprocess.run(
            [*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True
        )
        shas.append(head.stdout.strip())
    return shas


def _decide(tmp_path: Path, gh: str, before: str, sha: str) -> str:
    """Run the proven step with ``gh`` faked by a shell snippet; what it wrote as its output."""
    fake = tmp_path / "gh"
    fake.write_text(f'#!/bin/sh\necho "$*" >> "{tmp_path}/asked"\n{gh}\n')
    fake.chmod(0o755)
    output = tmp_path / "output"
    env = {
        **os.environ,
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "GITHUB_REPOSITORY": "example/repo",
        "GITHUB_SHA": sha,
        "BEFORE": before,
        "GITHUB_OUTPUT": str(output),
    }
    # bash -e is the runner's default shell for a step
    ran = subprocess.run(
        ["bash", "-e", "-c", _proven_step()["run"]], cwd=tmp_path / "repo", env=env, check=False
    )
    assert ran.returncode == 0
    return output.read_text()


@pytest.mark.parametrize(
    ("gh", "want"),
    [
        ("echo 1", "true"),
        ("echo 2", "true"),
        ("echo 0", "false"),  # no green merge_group run: red, running or none at all
        ("echo 1; exit 1", "false"),  # the API failed, whatever it printed
        ("echo null", "false"),
        ("true", "false"),  # an empty answer
    ],
)
def test_the_answer_is_true_only_for_a_green_merge_group_run(tmp_path: Path, gh: str, want: str):
    (tmp_path / "repo").mkdir()
    before, sha = _history(tmp_path / "repo", 2)
    assert _decide(tmp_path, gh, before, sha) == f"proven={want}\n"
    asked = (tmp_path / "asked").read_text()
    assert "actions/workflows/ci.yml/runs?" in asked
    for part in (f"head_sha={sha}", "event=merge_group", "status=success"):
        assert part in asked


@pytest.mark.parametrize(("green", "want"), [((1, 2), "true"), ((2,), "false"), ((1,), "false")])
def test_every_commit_of_a_push_needs_its_own_green_run(tmp_path: Path, green, want: str):
    (tmp_path / "repo").mkdir()
    shas = _history(tmp_path / "repo", 3)
    cases = "".join(f"*head_sha={shas[n]}*) echo 1 ;; " for n in green)
    gh = f'case "$*" in {cases}*) echo 0 ;; esac'
    assert _decide(tmp_path, gh, shas[0], shas[2]) == f"proven={want}\n"


@pytest.mark.parametrize("before", ["0" * 40, "f" * 40, "HEAD"])
def test_a_range_that_cannot_be_read_or_is_empty_is_not_proven(tmp_path: Path, before: str):
    (tmp_path / "repo").mkdir()
    (sha,) = _history(tmp_path / "repo", 1)
    assert _decide(tmp_path, "echo 1", before, sha) == "proven=false\n"
