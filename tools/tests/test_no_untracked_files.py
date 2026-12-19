# SPDX-License-Identifier: Apache-2.0
"""A new file the gates cannot see fails the static run by name (LL-680).

Thirteen of the repository gates list files with ``git ls-files``, so they judge the index: a new
file is checked only once it is staged, and a local static run before ``git add`` passes on a tree
that fails in CI.  This rule fails when git reports an untracked, non-ignored file anywhere in the
work tree, and names each one with the two ways out: ``git add`` it (the gates then see it) or
ignore it.  ``HNX_ALLOW_UNTRACKED=1`` waives it for one run (a scratch file you mean to keep out);
CI's checkout is clean, so the rule never fires there.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def _git_env() -> dict[str, str]:
    """The environment without a hook's GIT_DIR and friends: the pre-push hook runs this file, and
    those would point `git -C path` at the hook's repository instead of path's own (ceiling kept)."""
    return {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("GIT_") or k == "GIT_CEILING_DIRECTORIES"
    }


def untracked_files(root: Path) -> list[str] | None:
    """The untracked, non-ignored paths under ``root``; ``None`` when it is not a git work tree."""
    run = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--others", "--exclude-standard"],
        capture_output=True,
        check=False,
        env=_git_env(),
    )
    if run.returncode != 0:
        return None
    return sorted(p.decode("utf-8", "replace") for p in run.stdout.split(b"\0") if p)


def message(files: list[str]) -> str:
    shown = "\n".join(f"  {f}" for f in files[:20])
    more = f"\n  ... and {len(files) - 20} more" if len(files) > 20 else ""
    return (
        f"{len(files)} untracked file(s) the git-based gates do not see (LL-680); `git add` them "
        "so the gates judge them as CI will, or add them to .gitignore (HNX_ALLOW_UNTRACKED=1 "
        f"waives this for one run):\n{shown}{more}"
    )


@pytest.mark.static
def test_no_untracked_non_ignored_file_in_the_work_tree():
    if os.environ.get("HNX_ALLOW_UNTRACKED") == "1":
        return  # the one-run waiver
    files = untracked_files(ROOT)
    if files is None:
        return  # a source archive has no index to judge
    assert not files, message(files)


def _repo(path: Path) -> Path:
    path.mkdir()
    subprocess.run(["git", "-C", str(path), "init", "-q"], check=True, env=_git_env())
    return path


@pytest.mark.static
def test_the_helper_names_an_untracked_file_and_not_a_staged_or_ignored_one(tmp_path):
    repo = _repo(tmp_path / "r")
    (repo / ".gitignore").write_text("ignored.txt\n")
    (repo / "examples").mkdir()
    (repo / "examples" / "new.json").write_text("{}\n")
    (repo / "ignored.txt").write_text("x\n")
    files = untracked_files(repo)
    assert files == [".gitignore", "examples/new.json"]
    assert "examples/new.json" in message(files)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, env=_git_env())
    assert untracked_files(repo) == []


@pytest.mark.static
def test_the_helper_says_none_outside_a_work_tree(tmp_path):
    outside = tmp_path / "plain"
    outside.mkdir()
    env_ceiling = os.environ.get("GIT_CEILING_DIRECTORIES")
    os.environ["GIT_CEILING_DIRECTORIES"] = str(tmp_path)
    try:
        assert untracked_files(outside) is None
    finally:
        if env_ceiling is None:
            del os.environ["GIT_CEILING_DIRECTORIES"]
        else:
            os.environ["GIT_CEILING_DIRECTORIES"] = env_ceiling
