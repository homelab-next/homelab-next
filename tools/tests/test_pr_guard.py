# SPDX-License-Identifier: Apache-2.0
"""tools/pr_guard.py: the shards must have really run and passed, unless the diff is documentation
only and touches no guarded path; the wait is bounded."""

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
    ],
)
def test_guarded_paths_force_the_full_suite(path):
    assert pg.forced_full_suite(["docs/a.md", path]) == [path]


def test_ordinary_paths_and_an_unreadable_diff():
    assert pg.forced_full_suite(["docs/a.md", "tools/x.py"]) == []
    assert pg.forced_full_suite(None)


# --- the whole judgement, on a real throwaway repository ---------------------------------------

LANE = """\
import sys
print("docs_only=" + ("true" if "--base" in sys.argv else "false"))
"""


def git(repo: Path, *args: str) -> str:
    r = subprocess.run([*GIT, "-C", str(repo), *args], capture_output=True, text=True, check=True)
    return r.stdout.strip()


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "README.md").write_text("one\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-q", "-m", "base")
    (tmp_path / "lane.py").write_text(LANE)
    return tmp_path


def change(repo: Path, rel: str) -> tuple[str, str]:
    base = git(repo, "rev-parse", "HEAD")
    target = repo / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("changed\n")
    git(repo, "add", rel)
    git(repo, "commit", "-q", "-m", "change")
    return base, git(repo, "rev-parse", "HEAD")


def decide(repo: Path, rel: str, fixture: str, lane: bool = True, **wait):
    base, head = change(repo, rel)
    ns = argparse.Namespace(
        repo_dir=str(repo),
        repository="owner/lab",
        event="pull_request",
        base=base,
        head=head,
        lane_tool=str(repo / "lane.py") if lane else "",
        labels="",
        shard_count=96,  # the fixtures are runs of 96 shards
    )
    clock = Clock()
    return pg.decide(
        ns, lambda: runs(fixture), clock=clock, sleep=clock.sleep, log=lambda m: None, **wait
    )


def test_docs_only_passes_without_the_shards(repo):
    ok, why = decide(repo, "docs/a.md", "shards_skipped.json")
    assert ok and "documentation only" in why[0]


def test_not_docs_only_with_the_shards_passed_is_a_pass(repo):
    ok, _ = decide(repo, "docs/a.md", "shards_passed.json", lane=False)
    assert ok


def test_not_docs_only_with_the_shards_skipped_is_a_failure(repo):
    ok, why = decide(repo, "docs/a.md", "shards_skipped.json", lane=False)
    assert not ok and any("skipped" in w for w in why)


def test_a_ci_edit_forces_the_full_suite_even_when_the_lane_says_docs(repo):
    ok, why = decide(repo, ".github/workflows/ci.yml", "shards_skipped.json")
    assert not ok and "full suite is required" in why[0] and ".github/workflows/ci.yml" in why[0]


def test_a_ci_edit_with_the_shards_passed_is_a_pass(repo):
    ok, _ = decide(repo, ".github/workflows/ci.yml", "shards_passed.json")
    assert ok


def test_a_timeout_fails_the_whole_judgement(repo):
    ok, why = decide(repo, "code.py", "shards_running.json", lane=False, timeout=120, poll=60)
    assert not ok and any("timed out" in w for w in why)


def test_a_missing_lane_tool_means_not_docs_only(repo):
    base, head = change(repo, "docs/a.md")
    assert not pg.lane_says_docs_only(
        str(repo / "none.py"), str(repo), "pull_request", base, head, ""
    )


def test_the_count_is_a_parameter_and_other_counts_are_not_the_shards():
    names = pg.shard_names(2)
    assert names == ("test (3.13, 1/2)", "test (3.13, 2/2)")
    one = {
        "name": names[0],
        "status": "completed",
        "conclusion": "success",
        "app": {"slug": "github-actions"},
    }
    old = {
        "name": "test (3.13, 2/96)",
        "status": "completed",
        "conclusion": "success",
        "app": {"slug": "github-actions"},
    }
    assert pg.judge_shards([one, old], 2)[0] == "wait"
    two = dict(one, name=names[1], id=2)
    assert pg.judge_shards([one, two], 2)[0] == "pass"


@pytest.mark.parametrize(
    ("value", "want"),
    [
        ("", 48),
        ("12", 12),
        ("048", 48),
        ("0", 48),
        ("257", 48),
        ("256", 256),
        ("x", 48),
        ("99999999999999999999", 48),
    ],
)
def test_ci_and_the_guard_read_the_budget_variable_the_same_way(value, want, tmp_path):
    """Both workflows validate HNX_TEST_SHARDS with the same shell lines; a different count would
    make the guard wait for check names that never come."""
    import yaml

    def script(path: str, picker) -> str:
        doc = yaml.safe_load((ROOT / path).read_text())
        return picker(doc)

    ci = script(
        ".github/workflows/ci.yml",
        lambda d: next(s["run"] for s in d["jobs"]["lane"]["steps"] if s.get("id") == "budget"),
    )
    guard = script(
        ".github/workflows/pr-guard.yml",
        lambda d: d["jobs"]["guard"]["steps"][1]["run"],
    )
    out = tmp_path / "out"
    r = subprocess.run(
        ["bash", "-c", ci],
        env={"HNX_TEST_SHARDS": value or "48", "GITHUB_OUTPUT": str(out), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert f"shard_total={want}\n" in out.read_text(), r.stderr
    lines = [ln for ln in guard.splitlines() if "SHARDS" in ln and "python3" not in ln][:6]
    probe = "\n".join(lines) + '\necho "$SHARDS"'
    probe = probe.replace("--shard-count", "")
    r = subprocess.run(
        ["bash", "-c", probe],
        env={"SHARDS": value or "48", "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=True,
    )
    assert r.stdout.strip().splitlines()[-1] == str(want)
