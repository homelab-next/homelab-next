# SPDX-License-Identifier: Apache-2.0
"""The docs-only lane's classifier (tools/docs_lane.py) and what must hold for it to be safe.

A pull request whose whole diff is documentation skips the test shards and the other heavy jobs
(ci.yml, ``docs_only``); these tests hold the classifier's answers (an empty diff, a rename out
of code, an ADR, a prompt under ``modules/``, ``.github/``, a push event: all false), and the two
static rules the brief names: no eligible path is owned beyond CODEOWNERS' ``*`` line, and every
test file that reads an eligible path is in ``tests/docs_readers.txt`` (the ``docs`` marker).
"""

from __future__ import annotations

import ast
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

from homelabnext.modules import review_tier as rt

ROOT = Path(__file__).resolve().parents[2]
_spec = importlib.util.spec_from_file_location(
    "hnx_tools_docs_lane", ROOT / "tools" / "docs_lane.py"
)
lane = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = lane
_spec.loader.exec_module(lane)

_GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
}


def _git(repo: Path, *args: str) -> str:
    env = {**os.environ, **_GIT_ENV, "GIT_CONFIG_GLOBAL": os.devnull}
    r = subprocess.run(
        ["git", "-C", str(repo), "-c", "commit.gpgsign=false", *args],
        capture_output=True,
        text=True,
        check=True,
        env=env,
    )
    return r.stdout.strip()


@pytest.fixture
def repo(tmp_path):
    """A repository with one commit holding code, docs, an ADR, a prompt and a generated page."""
    _git(tmp_path, "init", "-q", "-b", "main")
    files = {
        "README.md": "# top\n",
        "homelabnext/mod.py": "x = 1\n",
        "docs/guide.md": "# guide\n",
        "docs/adr/0001.md": "# adr\n",
        "docs/gen.md": "<!-- hnx:gen:fact:x -->1<!-- /hnx:gen -->\n",
        "modules/a/files/prompts/brief.md": "prompt\n",
        ".github/workflows/ci.yml": "name: ci\n",
        "changelog.d/one.md": "one\n",
    }
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-q", "-m", "base")
    return tmp_path


def _change(repo: Path, edits: dict[str, str | None], *, move: tuple[str, str] | None = None):
    base = _git(repo, "rev-parse", "HEAD")
    if move:
        (repo / move[1]).parent.mkdir(parents=True, exist_ok=True)
        _git(repo, "mv", *move)
    for rel, text in edits.items():
        p = repo / rel
        if text is None:
            p.unlink()
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "change")
    return base


def _answer(repo, base, event="pull_request", labels=()):
    return lane.classify(str(repo), event, base, "HEAD", labels)


def test_an_empty_diff_is_not_docs_only(repo):
    assert _answer(repo, _change(repo, {})) is False


def test_a_readme_line_is_docs_only(repo):
    assert _answer(repo, _change(repo, {"README.md": "# top\nvideo\n"})) is True


def test_a_changelog_fragment_and_a_readme_line_are_docs_only(repo):
    base = _change(repo, {"changelog.d/two.md": "two\n", "README.md": "# top\nmore\n"})
    assert _answer(repo, base) is True


def test_a_rename_out_of_code_into_docs_counts_the_old_path(repo):
    base = _change(repo, {}, move=("homelabnext/mod.py", "docs/mod.md"))
    assert _answer(repo, base) is False


def test_an_adr_change_is_not_docs_only(repo):
    assert _answer(repo, _change(repo, {"docs/adr/0001.md": "# changed\n"})) is False


def test_a_prompt_markdown_under_modules_is_not_docs_only(repo):
    base = _change(repo, {"modules/a/files/prompts/brief.md": "other\n"})
    assert _answer(repo, base) is False


def test_a_github_change_is_not_docs_only(repo):
    base = _change(repo, {".github/workflows/ci.yml": "name: other\n", "README.md": "# x\n"})
    assert _answer(repo, base) is False


def test_a_generated_page_is_not_docs_only(repo):
    assert _answer(repo, _change(repo, {"docs/gen.md": "plain\n"})) is False
    base = _change(repo, {"docs/guide.md": "<!-- hnx:gen:fact:x -->1<!-- /hnx:gen -->\n"})
    assert _answer(repo, base) is False


def test_a_push_event_is_never_docs_only(repo):
    base = _change(repo, {"README.md": "# top\nvideo\n"})
    assert _answer(repo, base, event="push") is False
    assert _answer(repo, base, event="") is False


def test_the_full_ci_label_forces_the_whole_suite(repo):
    base = _change(repo, {"README.md": "# top\nvideo\n"})
    assert _answer(repo, base, labels=("full-ci",)) is False
    assert _answer(repo, base, labels=("other",)) is True


def test_a_media_file_under_docs_video_is_docs_only(repo):
    assert _answer(repo, _change(repo, {"docs/video/clip.svg": "<svg/>\n"})) is True


def test_an_unreadable_base_is_false_never_an_error(repo):
    assert _answer(repo, "0" * 40) is False
    assert _answer(repo, "") is False


def test_the_command_prints_one_line(repo, capsys):
    base = _change(repo, {"README.md": "# top\nvideo\n"})
    assert lane.main(["--repo", str(repo), "--event", "pull_request", "--base", base]) == 0
    assert capsys.readouterr().out == "docs_only=true\n"
    assert lane.main(["--repo", str(repo), "--event", "push", "--base", base]) == 0
    assert capsys.readouterr().out == "docs_only=false\n"


@pytest.mark.parametrize(
    "path",
    [
        "CHANGELOG.md",
        "SECURITY.md",
        "CONTRIBUTING.md",
        "Makefile",
        ".github/CODEOWNERS",
        "tools/README.md",
        "homelabnext/README.md",
        "modules/x/README.md",
        "examples/registers/a.md",
        "schemas/records/a.md",
        "tests/fixtures/a.md",
        "orchestrator/README.md",
        "ansible/README.md",
        "conformance/README.md",
        "constraints/README.md",
        "docs/adr/0001.md",
        "docs/systems/dns.md",
        "docs/capabilities/x.md",
        "docs/strategy/x.md",
        "docs/README.md",
        "docs/terms.md",
        "docs/status/sources.md",
        "docs/notes.txt",
        "docs/../tools/x.md",
        "changelog.d/x.txt",
        "changelog.d/sub/x.md",
    ],
)
def test_a_path_outside_the_allowlist_is_not_eligible(path):
    assert not lane.eligible(path), path


@pytest.mark.parametrize(
    "path",
    [
        "README.md",
        "docs/guide.md",
        "docs/sub/page.md",
        "docs/video/a.mp4",
        "docs/explorer/x.html",
        "changelog.d/x.md",
    ],
)
def test_an_allowlisted_path_is_eligible(path):
    assert lane.eligible(path), path


# --- the two static rules --------------------------------------------------------------------


def _tracked() -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True, text=True, check=True
    ).stdout
    return [p for p in out.split("\0") if p]


@pytest.mark.static
def test_no_eligible_path_is_owned_beyond_the_catch_all_in_codeowners():
    """An operator-tier path (a CODEOWNERS line after ``*``) never rides the lane."""
    rules = rt.parse_codeowners((ROOT / ".github" / "CODEOWNERS").read_text())
    narrow = [r for r in rules if r[0] != "*"]
    bad = [
        f"{p} is owned by {pat}"
        for p in _tracked()
        if lane.eligible(p)
        for pat, who in narrow
        if rt.codeowners_for([(pat, who or ["x"])], p)
    ]
    assert bad == []


_EXCLUDED_FROM_READERS = ("docs/adr/", "docs/systems/", "docs/capabilities/", "docs/strategy/")


def docs_readers(root: Path = ROOT, files: list[str] | None = None) -> dict[str, list[str]]:
    """The test files (under tests/, tools/tests/, conformance/) whose source names an eligible
    tracked file, builds one under ``docs`` with a name, or walks ``docs``/``changelog.d``: the
    tests a docs-only change can break.  A test file that names ``README.md`` counts too (the
    repository's own, or a module's: it costs a run, never a miss)."""
    files = files if files is not None else _tracked()
    elig = {f for f in files if f.endswith(".md") and lane.eligible(f)}
    out: dict[str, list[str]] = {}
    for t in files:
        if not t.endswith(".py") or not t.startswith(("tests/", "tools/tests/", "conformance/")):
            continue
        try:
            tree = ast.parse((root / t).read_text())
        except (OSError, SyntaxError):
            continue
        consts = {
            n.value
            for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
        }
        walks = any(
            isinstance(n, ast.Attribute) and n.attr in ("rglob", "glob", "iterdir")
            for n in ast.walk(tree)
        ) or any(isinstance(n, ast.Name) and n.id == "glob" for n in ast.walk(tree))
        why: set[str] = set()
        for c in consts:
            c = c.removeprefix("./")
            if c in elig:
                why.add(c)
            if "docs" in consts and f"docs/{c}" in elig:
                why.add(f"docs/{c}")
            if c == "README.md":
                why.add(c)
            if c in ("docs", "docs/", "changelog.d") and walks:
                why.add(f"{c} (walked)")
            if c.startswith("docs/") and c.endswith("/*.md"):
                why.add(c)
        if why:
            out[t] = sorted(why)
    return out


@pytest.mark.static
def test_every_test_that_reads_an_eligible_path_carries_the_docs_marker():
    """``tests/docs_readers.txt`` is the list tests/docs_marker.py marks ``docs`` from; the docs
    lane runs only those tests, so a reader missing from it would be skipped there."""
    listed = {
        ln.strip()
        for ln in (ROOT / "tests" / "docs_readers.txt").read_text().splitlines()
        if ln.strip() and not ln.lstrip().startswith("#")
    }
    found = set(docs_readers())
    assert sorted(found - listed) == [], "add these to tests/docs_readers.txt"
    tracked = set(_tracked())
    assert sorted(listed - tracked) == [], "these listed test files are gone"
    assert sorted(listed - found) == [], "these listed files no longer read a docs-lane path"


def test_a_reader_is_found_by_the_detector(tmp_path):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text('P = "docs/guide.md"\n')
    (tmp_path / "tests" / "test_b.py").write_text('P = "other.txt"\n')
    files = ["docs/guide.md", "tests/test_a.py", "tests/test_b.py"]
    assert list(docs_readers(tmp_path, files)) == ["tests/test_a.py"]


def test_the_docs_marker_comes_from_the_list():
    """``-m docs`` selects a listed file's tests and none of an unlisted one."""
    listed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            "-p",
            "no:cacheprovider",
            "-m",
            "docs",
            "tools/tests/test_docs_lane.py",
            "tools/tests/test_fix_has_test.py",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    ).stdout
    assert "test_fix_has_test.py::" in listed
    assert "test_ci_runs_tests.py::" not in listed
