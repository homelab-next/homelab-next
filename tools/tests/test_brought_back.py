# SPDX-License-Identifier: Apache-2.0
"""tools/brought_back.py on small repositories: a squashed pull request brings a deleted file back, and
nothing else is called that."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

TOOL = Path(__file__).resolve().parents[1] / "brought_back.py"
WHO = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_CONFIG_SYSTEM": os.devnull,
}


class Repo:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")} | WHO
        self.git("init", "-q", "-b", "main")
        self.commit("start", {"kept": "1"})

    def git(self, *args: str, check: bool = True) -> str:
        return subprocess.run(
            ["git", *args], cwd=self.path, env=self.env, check=check, capture_output=True, text=True
        ).stdout.strip()

    def commit(self, message: str, files: dict[str, str | None]) -> None:
        for name, text in files.items():
            if text is None:
                (self.path / name).unlink()
            else:
                (self.path / name).write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def land(self, branch: str) -> None:
        """``branch`` squashed onto main, as the merge queue does it."""
        self.git("switch", "-q", "main")
        self.git("merge", "-q", "--squash", branch)
        self.git("commit", "-q", "-m", f"{branch} (#1)")

    def stacked(self, name: str = "old test") -> None:
        """``second`` stands on ``first``, which lands; ``second`` deletes one of its files."""
        self.git("switch", "-q", "-c", "first")
        self.commit("first adds two", {name: "a", "other": "b"})
        self.git("switch", "-q", "-c", "second")
        self.commit("second replaces one", {name: None, "new test": "c"})
        self.land("first")

    def check(self, base: str = "main") -> tuple[int, str]:
        run = subprocess.run(
            [sys.executable, str(TOOL), "--base", base],
            cwd=self.path,
            env=self.env,
            capture_output=True,
            text=True,
        )
        return run.returncode, run.stdout + run.stderr


@pytest.fixture
def repo(tmp_path):
    return Repo(tmp_path)


def _merge_main_into_second(repo: Repo) -> None:
    repo.git("switch", "-q", "second")
    repo.git("merge", "-q", "--no-edit", "main")


@pytest.mark.parametrize(("name", "said"), [("old test", "'old test'"), ("a\tb", r"'a\tb'")])
def test_a_merge_of_main_brings_a_deleted_file_back(repo, name, said):
    repo.stacked(name)
    _merge_main_into_second(repo)
    assert (repo.path / name).exists()  # git's own merge, without a conflict
    rc, out = repo.check()
    assert rc == 1 and f"{said}: deleted here in" in out and "1 file(s)" in out, out


def test_the_merge_that_ci_makes_of_a_branch_without_main_is_judged_too(repo):
    repo.stacked()  # still on main: the merge commit of the pull request has main first
    repo.git("merge", "-q", "--no-ff", "--no-edit", "second")
    rc, out = repo.check("main~1")
    assert rc == 1, out


def test_deleting_it_again_or_changing_it_settles_it(repo):
    repo.stacked()
    _merge_main_into_second(repo)
    repo.commit("away again", {"old test": None})
    assert repo.check()[0] == 0
    repo.git("reset", "-q", "--hard", "HEAD~1")
    repo.commit("keep it", {"old test": "a, on purpose"})
    assert repo.check()[0] == 0


def test_a_plain_deletion_and_a_rename_are_fine(repo):
    repo.git("switch", "-q", "-c", "plain")
    repo.commit("add", {"x": "1", "y": "some text to move"})
    repo.commit("delete and rename", {"x": None, "y": None, "z": "some text to move"})
    assert repo.check()[0] == 0


def test_mains_own_deletion_is_not_this_changes(repo):
    """The base CI names may be older than the main that was merged since."""
    old = repo.git("rev-parse", "HEAD")
    repo.git("switch", "-q", "-c", "branch")
    repo.commit("change it", {"kept": "2"})
    repo.git("switch", "-q", "main")
    repo.commit("main deletes it", {"kept": None, "more": "m"})
    repo.git("update-ref", "refs/remotes/origin/main", "main")
    repo.git("switch", "-q", "branch")
    repo.git("merge", "-q", "main", check=False)  # a conflict: deleted there, changed here
    repo.commit("merge main, keep the file", {"kept": "2"})
    assert repo.check(old)[0] == 0


def test_an_unknown_base_is_not_a_pass(repo):
    rc, out = repo.check("no-such-commit")
    assert rc == 2 and "cannot judge" in out, out


@pytest.mark.static
def test_the_ratchets_run_it():
    makefile = (TOOL.parents[1] / "Makefile").read_text()
    assert "\t$(if $(BASE),$(PY) tools/brought_back.py --base $(BASE))\n" in makefile
