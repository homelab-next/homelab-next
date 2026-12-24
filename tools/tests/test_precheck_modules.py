# SPDX-License-Identifier: Apache-2.0
"""tools/precheck_modules.py: which files of tests/modules `make precheck` runs, on a made repository."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "precheck_modules.py"


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    """Two modules with a test each, and shared code."""
    files = {
        "modules/alpha/module.yml": "name: alpha\n",
        "modules/beta/module.yml": "name: beta\n",
        "homelabnext/loader.py": "X = 1\n",
        "docs/page.md": "a page\n",
        "tools/coverage_floor.py": 'UNITS = {"homelabnext/x.py": ("tests/x",)}\n',
        "tests/modules/test_alpha.py": 'M = "modules/alpha"\n\n\ndef test_a():\n    assert True\n',
        "tests/modules/test_beta.py": 'M = "modules/beta"\n\n\ndef test_b():\n    assert True\n',
    }
    for path, text in files.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_text(text)
    _git(tmp_path, "init", "-q")
    _git(tmp_path, "add", "-A")
    _git(tmp_path, "commit", "-qm", "c")
    return tmp_path


def _run(repo: Path, *extra: str, base: str = "HEAD", ci: str = "") -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "CI"} | ({"CI": ci} if ci else {})
    command = [sys.executable, str(TOOL), "--repo", str(repo), "--base", base, *extra]
    return subprocess.run(command, env=env, capture_output=True, text=True, check=False)


def _listed(run: subprocess.CompletedProcess) -> list[str]:
    assert run.returncode == 0, run.stdout + run.stderr
    return [x.split()[1] for x in run.stdout.splitlines() if x.startswith("module-tests:   ")]


def test_a_changed_module_runs_its_tests_and_no_others(repo):
    (repo / "modules/alpha/module.yml").write_text("name: alpha # changed\n")
    run = _run(repo)  # not --list: the selected test really runs
    assert _listed(run) == ["tests/modules/test_alpha.py"]
    assert "1 of 2 files of tests/modules" in run.stdout and "1 passed" in run.stdout


def test_a_red_module_test_fails_it(repo):
    (repo / "tests/modules/test_alpha.py").write_text("def test_a():\n    assert False\n")
    run = _run(repo)
    assert run.returncode == 1, run.stdout + run.stderr


def test_shared_code_is_left_to_ci_and_said(repo):
    (repo / "homelabnext/loader.py").write_text("X = 2\n")
    run = _run(repo, "--list")
    assert _listed(run) == []
    assert "homelabnext/loader.py is shared: CI runs the rest" in run.stdout
    (repo / "modules/beta/module.yml").write_text("name: beta # changed\n")
    run = _run(repo, "--list")  # the touched module still runs beside it
    assert _listed(run) == ["tests/modules/test_beta.py"] and "CI runs the rest" in run.stdout


def test_a_document_or_nothing_runs_nothing(repo):
    assert "no role, module or test changed" in _run(repo).stdout
    (repo / "docs/page.md").write_text("another page\n")
    assert _listed(_run(repo)) == []


def test_ci_no_base_and_a_bad_base(repo):
    (repo / "homelabnext/loader.py").write_text("X = 2\n")
    assert "left to CI's test shards" in _run(repo, ci="true").stdout
    assert "SKIPPED, no base" in _run(repo, base="").stdout
    assert _run(repo, base="no-such-rev").returncode == 2


@pytest.mark.static
def test_precheck_runs_it():
    makefile = (ROOT / "Makefile").read_text()
    assert '\t$(PY) tools/precheck_modules.py --base "$(BASE)"\n' in makefile
    assert any(
        line.startswith("precheck-run:") and "module-tests" in line.split()
        for line in makefile.splitlines()
    )
