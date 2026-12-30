# SPDX-License-Identifier: Apache-2.0
import datetime as dt
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import check_changelog as cc


@pytest.mark.static
def test_repo_changelog_matches_version():
    root = Path(__file__).resolve().parents[2]
    assert cc.has_section((root / "CHANGELOG.md").read_text(), cc.current_version(root))


def test_missing_version_section_detected():
    assert not cc.has_section("## [Unreleased]\n\n## [0.0.1] - 2026-01-01\n", "0.1.0")
    assert cc.has_section("## [0.1.0] - 2026-01-01\n", "0.1.0")


def _tree(tmp_path, version_py, changelog):
    (tmp_path / "homelabnext").mkdir(parents=True)
    if version_py is not None:
        (tmp_path / "homelabnext" / "_version.py").write_text(version_py)
    if changelog is not None:
        (tmp_path / "CHANGELOG.md").write_text(changelog)
    return tmp_path


GOOD = "## [Unreleased]\n\n## [0.1.0] - 2026-01-01\n"


def test_exit_codes(tmp_path, capsys):
    assert cc.main(root=_tree(tmp_path / "ok", 'VERSION = "0.1.0"\n', GOOD)) == 0
    assert (
        cc.main(root=_tree(tmp_path / "a", 'VERSION = "0.2.0"\n', GOOD)) == 1
    )  # a missing section
    assert cc.main(root=_tree(tmp_path / "b", 'VERSION = "0.1.0"\n', "## [0.1.0]\n")) == 1


def test_an_unreadable_version_or_changelog_is_exit_2_not_a_failed_check(tmp_path, capsys):
    """docs/interfaces.md: 2 is misconfiguration or bad input; 1 is a failed check."""
    assert cc.main(root=_tree(tmp_path / "a", "VERSION = 1\n", GOOD)) == 2
    assert cc.main(root=_tree(tmp_path / "b", None, GOOD)) == 2
    assert cc.main(root=_tree(tmp_path / "c", 'VERSION = "0.1.0"\n', None)) == 2
    assert "Traceback" not in capsys.readouterr().err


# ---- ADR-0046 step 9: --base judges only added or changed changelog.d/*.md fragments


def _repo(tmp_path: Path, long_bullet: str) -> Path:
    """A fresh repository whose 'base' branch holds one old fragment; a test adds or edits others on HEAD."""
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.test",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.test",
        "HOME": str(tmp_path),
        "PATH": "/usr/bin:/bin",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    subprocess.run(["git", "init", "-q", "-b", "main", str(tmp_path)], check=True, env=env)
    (tmp_path / "changelog.d").mkdir()
    (tmp_path / "changelog.d" / "old.md").write_text(
        f"---\ngroup: Added\n---\n- {long_bullet} [ADR-0046](docs/adr/0046.md)\n"
    )
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True, env=env)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qm", "base"], env=env, check=True)
    subprocess.run(["git", "-C", str(tmp_path), "branch", "base"], check=True, env=env)
    return tmp_path


def _add(root: Path, name: str, text: str) -> None:
    """Write a changelog.d/ fragment on HEAD and stage it (git diff against base sees it)."""
    env = {
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.test",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.test",
        "HOME": str(root),
        "PATH": "/usr/bin:/bin",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    (root / "changelog.d" / name).write_text(text)
    subprocess.run(
        ["git", "-C", str(root), "add", str(root / "changelog.d" / name)], check=True, env=env
    )


def test_an_over_length_bullet_fails(tmp_path, capsys):
    root = _repo(tmp_path, "short")
    # 285 x + space + 15-character pointer + newline = 301 characters joined
    body = "x" * 285 + " [#1](docs/x.md)"
    _add(root, "new.md", f"---\ngroup: Added\n---\n- {body}\n")
    assert len(body) == 301
    assert cc.main(["--base", "base"], root=root) == 1
    assert "301 characters" in capsys.readouterr().err


def test_two_bullets_in_one_fragment_are_judged_one_by_one(tmp_path, capsys):
    root = _repo(tmp_path, "short")
    big = "y" * 285 + " [#1](docs/x.md)"  # 301 characters
    _add(
        root,
        "new.md",
        f"---\ngroup: Added\n---\n- first short note [ADR-0046](docs/adr/0046.md)\n- {big}\n",
    )
    assert cc.main(["--base", "base"], root=root) == 1
    err = capsys.readouterr().err
    assert "bullet 2 is 301 characters long" in err and "bullet 1 is" not in err


def test_an_unchanged_long_entry_passes(tmp_path, capsys):
    # the base fragment has a bullet far over 300 characters, and it is NEVER judged by --base
    root = _repo(tmp_path, "a " * 200)  # ~400 characters long
    _add(root, "new.md", "---\ngroup: Added\n---\n- a tidy note [ADR-0046](docs/adr/0046.md)\n")
    assert cc.main(["--base", "base"], root=root) == 0


def test_a_renamed_fragment_is_judged(tmp_path, capsys):
    root = _repo(tmp_path, "a " * 200)
    old = root / "changelog.d" / "old.md"
    text = old.read_text()
    old.unlink()
    _add(root, "renamed.md", text)
    subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
    assert cc.main(["--base", "base"], root=root) == 1
    assert "renamed.md: bullet 1 is" in capsys.readouterr().err


def test_a_bullet_without_a_pointer_fails(tmp_path, capsys):
    root = _repo(tmp_path, "short")
    _add(root, "new.md", "---\ngroup: Added\n---\n- a tidy note with no link anywhere.\n")
    assert cc.main(["--base", "base"], root=root) == 1
    assert "has no pointer" in capsys.readouterr().err


def test_a_bullet_split_across_lines_is_joined_before_the_300_check(tmp_path):
    root = _repo(tmp_path, "short")
    _add(
        root,
        "new.md",
        "---\ngroup: Added\n---\n- a note across three lines\n  that joins up well under 300\n  characters [ADR-0046](docs/adr/0046.md)\n",
    )
    assert cc.main(["--base", "base"], root=root) == 0


def test_a_base_that_cannot_be_resolved_is_exit_2(tmp_path, capsys):
    root = _repo(tmp_path, "short")
    assert cc.main(["--base", "does-not-exist"], root=root) == 2
    assert "cannot resolve --base 'does-not-exist'" in capsys.readouterr().err


# ---- ADR-0046 step 9: --cadence passes at 28 days, fails at 29


CADENCE_LOG = "## [Unreleased]\n\n## [0.3.0] - 2026-06-01\n\n## [0.2.0] - 2026-01-01\n"


def test_cadence_passes_at_28_days(tmp_path, capsys):
    (tmp_path / "CHANGELOG.md").write_text(CADENCE_LOG)
    assert cc.main(["--cadence"], root=tmp_path, today=dt.date(2026, 6, 29)) == 0  # 28 days
    out = capsys.readouterr().out
    assert "0.3.0" in out and "28 day(s) old" in out


def test_cadence_fails_at_29_days(tmp_path, capsys):
    (tmp_path / "CHANGELOG.md").write_text(CADENCE_LOG)
    assert cc.main(["--cadence"], root=tmp_path, today=dt.date(2026, 6, 30)) == 1  # 29 days
    assert "29 days old" in capsys.readouterr().err


def test_cadence_with_no_released_section_is_exit_2(tmp_path, capsys):
    (tmp_path / "CHANGELOG.md").write_text("## [Unreleased]\n")
    assert cc.main(["--cadence"], root=tmp_path, today=dt.date(2026, 6, 1)) == 2
    assert "no '## [X.Y.Z] - DATE' section" in capsys.readouterr().err


def test_cadence_takes_the_newest_released_section_even_when_the_file_lists_an_older_one_below(
    tmp_path,
):
    (tmp_path / "CHANGELOG.md").write_text(CADENCE_LOG)  # 0.3.0 is newer than 0.2.0 by date
    assert cc.main(["--cadence"], root=tmp_path, today=dt.date(2026, 6, 20)) == 0
