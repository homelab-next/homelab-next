# SPDX-License-Identifier: Apache-2.0
"""tools/pr_guard.py: a diff that could switch the tests off needs the shards to have really run
and passed (the wait is bounded); every other pull request passes without looking at ci."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import pr_guard as pg

FIX = Path(__file__).parent / "fixtures" / "pr_guard"
GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]


def runs(name: str) -> list[dict]:
    out: list[dict] = []
    for page in json.loads((FIX / name).read_text()):
        out.extend(page["check_runs"])
    return out


class Clock:
    """A fake clock whose sleep moves it, so a wait costs no time."""

    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps = 0

    def __call__(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.now += s
        self.sleeps += 1


@pytest.mark.static
def test_the_guard_waits_for_exactly_the_shards_ci_runs():
    """The count is a repository variable (HNX_TEST_SHARDS) with one default, written in ci.yml's select step, in pr-guard.yml and here."""
    import yaml

    test = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]["test"]
    matrix = test["strategy"]["matrix"]
    assert matrix["shard"] == "${{ fromJSON(needs.lane.outputs.shard_matrix) }}"
    assert [p["version"] for p in matrix["python"]] == [pg.SHARD_GROUP]
    want = "test (${{ matrix.python.version }}, ${{ matrix.shard }}/${{ needs.lane.outputs.shard_total }})"
    assert test["name"] == want
    lane = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]["lane"]
    (select,) = [s for s in lane["steps"] if s.get("id") == "budget"]
    assert (
        select["env"]["HNX_TEST_SHARDS"] == f"${{{{ vars.HNX_TEST_SHARDS || '{pg.SHARD_COUNT}' }}}}"
    )
    guard = yaml.safe_load((ROOT / ".github/workflows/pr-guard.yml").read_text())["jobs"]["guard"]
    (step,) = [s for s in guard["steps"] if "pr_guard" in s.get("run", "")]
    assert step["env"]["SHARDS"] == f"${{{{ vars.HNX_TEST_SHARDS || '{pg.SHARD_COUNT}' }}}}"
    assert '--shard-count "$SHARDS"' in step["run"]


def test_all_shards_passed_is_a_pass():
    assert pg.judge_shards(runs("shards_passed.json"), 96)[0] == "pass"


def test_skipped_shards_are_a_failure_at_once():
    verdict, why = pg.judge_shards(runs("shards_skipped.json"), 96)
    assert verdict == "fail" and len(why) == 96 and "skipped" in why[0]


def test_a_running_shard_is_waited_for():
    verdict, why = pg.judge_shards(runs("shards_running.json"), 96)
    assert verdict == "wait" and why == ["test (3.13, 96/96): in_progress"]


def test_the_newest_run_of_a_shard_decides():
    assert pg.judge_shards(runs("shard_rerun.json"), 96)[0] == "pass"


def test_a_run_by_another_app_is_not_a_shard():
    rs = runs("shards_passed.json")
    rs[1]["app"] = {"slug": "someone-else"}
    assert pg.judge_shards(rs, 96)[0] == "wait"


def test_no_runs_at_all_waits():
    assert pg.judge_shards([], 96)[0] == "wait"


def test_wait_ends_when_the_shards_finish():
    clock = Clock()
    seen = iter(
        [runs("shards_running.json"), runs("shards_running.json"), runs("shards_passed.json")]
    )
    ok, _ = pg.wait_for_shards(lambda: next(seen), clock, clock.sleep, log=lambda m: None, count=96)
    assert ok and clock.sleeps == 2


def test_a_timeout_fails_and_names_the_shard():
    clock = Clock()
    ok, why = pg.wait_for_shards(
        lambda: runs("shards_running.json"),
        clock,
        clock.sleep,
        timeout=300,
        poll=60,
        log=lambda m: None,
        count=96,
    )
    assert not ok and clock.sleeps == 5
    assert "timed out" in why[0] and "96/96" in why[1]


def test_an_unreadable_api_never_passes():
    clock = Clock()

    def boom() -> list[dict]:
        raise RuntimeError("HTTP 502")

    ok, why = pg.wait_for_shards(boom, clock, clock.sleep, timeout=120, poll=60, log=lambda m: None)
    assert not ok and "502" in why[1]


def test_the_default_wait_is_two_hours_with_a_minute_between_looks():
    assert pg.WAIT_TIMEOUT_SECONDS == 7200 and pg.POLL_SECONDS == 60


@pytest.mark.parametrize(
    "path",
    [
        ".github/workflows/ci.yml",
        ".github/actions/python-deps/action.yml",
        "tools/docs_lane.py",
        "tests/docs_readers.txt",
        "tools/pr_guard.py",
        "tools/test_selection.py",
        "homelabnext/__init__.py",
        "homelabnext/__init__.abi3.so",
        "homelabnext/__init__.cpython-312-x86_64-linux-gnu.so",
        "homelabnext/gitbase.py",
        "homelabnext/gitbase/__init__.py",
        "homelabnext/_version.py",
        "argparse.py",
        "subprocess/__init__.py",
    ],
)
def test_guarded_paths_force_the_full_suite(path):
    assert pg.forced_full_suite(["docs/a.md", path]) == [path]


def test_ordinary_paths_and_an_unreadable_diff():
    assert (
        pg.forced_full_suite(["docs/a.md", "tools/x.py", "homelabnext/cli.py", "conftest.py"]) == []
    )
    assert pg.forced_full_suite(None)


# --- the whole judgement, on a real throwaway repository ---------------------------------------


def git(repo: Path, *args: str) -> str:
    r = subprocess.run([*GIT, "-C", str(repo), *args], capture_output=True, text=True, check=True)
    return r.stdout.strip()


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "README.md").write_text("one\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "base")
    return tmp_path


def change(repo: Path, rel: str) -> tuple[str, str]:
    base = git(repo, "rev-parse", "HEAD")
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("changed\n")
    git(repo, "add", rel)
    git(repo, "commit", "-q", "-m", "change")
    return base, git(repo, "rev-parse", "HEAD")


def judge(repo: Path, base: str, head: str, fetch, event="pull_request", **wait):
    ns = argparse.Namespace(
        repo_dir=str(repo),
        repository="owner/lab",
        event=event,
        base=base,
        head=head,
        shard_count=96,  # the fixtures are runs of 96 shards
    )
    clock = Clock()
    return pg.decide(ns, fetch, clock=clock, sleep=clock.sleep, log=lambda m: None, **wait)


def decide(repo: Path, rel: str, fixture: str, **kw):
    base, head = change(repo, rel)
    return judge(repo, base, head, lambda: runs(fixture), **kw)


def no_api() -> list[dict]:
    raise AssertionError("the checks API must not be read")


@pytest.mark.parametrize("rel", ["docs/a.md", "tools/x.py"])
@pytest.mark.parametrize("event", ["pull_request", "merge_group"])
def test_an_unguarded_diff_passes_without_looking_at_ci(repo, rel, event):
    """Docs or code, on the pull request or in the merge queue: whatever ci says (failed, still
    running, never started), this check reports at once and is not red for it."""
    base, head = change(repo, rel)
    ok, why = judge(repo, base, head, no_api, event=event)
    assert ok and "required checks decide" in why[0]


def test_a_branch_behind_main_is_not_charged_with_mains_workflow_change(repo):
    git(repo, "checkout", "-q", "-b", "topic")
    _, head = change(repo, "tools/x.py")
    git(repo, "checkout", "-q", "main")
    _, tip = change(repo, ".github/workflows/ci.yml")
    ok, _ = judge(repo, tip, head, no_api)
    assert ok


@pytest.mark.parametrize("event", ["pull_request", "merge_group"])
def test_a_ci_edit_with_the_shards_skipped_is_a_failure(repo, event):
    ok, why = decide(repo, ".github/workflows/ci.yml", "shards_skipped.json", event=event)
    assert not ok and "full suite is required" in why[0] and ".github/workflows/ci.yml" in why[0]
    assert any("skipped" in w for w in why)


@pytest.mark.parametrize("event", ["pull_request", "merge_group"])
def test_a_ci_edit_with_the_shards_passed_is_a_pass(repo, event):
    ok, _ = decide(repo, ".github/workflows/ci.yml", "shards_passed.json", event=event)
    assert ok


def test_a_timeout_fails_the_whole_judgement(repo):
    ok, why = decide(repo, ".github/workflows/ci.yml", "shards_running.json", timeout=120, poll=60)
    assert not ok and any("timed out" in w for w in why)


def test_an_unreadable_diff_needs_the_shards(repo):
    ok, why = judge(repo, "0" * 40, "1" * 40, lambda: runs("shards_skipped.json"))
    assert not ok and "could not be read" in why[0]
