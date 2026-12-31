# SPDX-License-Identifier: Apache-2.0
"""tools/precheck_modules.py: which test files `make precheck` runs for a change, on a made repository."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "precheck_modules.py"
sys.path.insert(0, str(TOOL.parent))
import precheck_modules

ci_local = precheck_modules.ci_local  # the copy the tool uses


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path):
    """Two modules and a role, tests that name them in each way, and shared code."""
    ok = "def test_it():\n    assert True\n"
    files = {
        "modules/alpha/module.yml": "provides: {slots: {s: {adapter: a.b.some_server:make}}}\n",
        "modules/alpha/roles/alpha/templates/alpha-notify.py.j2": "x\n",
        "modules/alpha/roles/alpha/tasks/main.yml": "[]\n",
        "modules/alpha/roles/alpha/files/__init__.py": "",
        "modules/beta/module.yml": "name: beta\n",
        "modules/beta/roles/beta/tasks/main.yml": "[]\n",
        "homelabnext/loader.py": "X = 1\n",
        "docs/page.md": "a page\n",
        "tests/modules/test_alpha_module.py": ok,  # by its name
        "tests/modules/test_beta.py": ok,
        "tests/roles/test_sender.py": 'S = "alpha-notify"\n\n' + ok,  # by a script's name
        "tests/roles/test_some_server_role.py": ok,  # by the adapter
        "tests/status/test_page.py": 'D = "modules/alpha"\n\n' + ok,  # by the path
        "tests/status/test_other.py": 'W = ("main", "alpha", __import__("os").__init__)\n\n' + ok,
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


ALPHA = [
    "tests/modules/test_alpha_module.py",
    "tests/roles/test_sender.py",
    "tests/roles/test_some_server_role.py",
    "tests/status/test_page.py",
]


def test_a_changed_module_runs_the_tests_that_name_it_from_every_folder(repo):
    (repo / "modules/alpha/roles/alpha/tasks/main.yml").write_text("[] # changed\n")
    run = _run(repo)  # not --list: the selected tests really run
    assert _listed(run) == ALPHA
    assert "4 test file(s) that name alpha; CI runs the rest" in run.stdout
    assert "4 passed" in run.stdout and "file(s) took" in run.stdout


def test_a_red_role_test_fails_it(repo):
    (repo / "modules/alpha/roles/alpha/templates/alpha-notify.py.j2").write_text("y\n")
    (repo / "tests/roles/test_sender.py").write_text(
        'S = "alpha-notify"\n\n\ndef test_it():\n    assert False\n'
    )
    run = _run(repo)
    assert run.returncode == 1, run.stdout + run.stderr


def test_shared_code_is_left_to_ci_and_said(repo):
    (repo / "homelabnext/loader.py").write_text("X = 2\n")
    run = _run(repo, "--list")
    assert _listed(run) == []
    assert "homelabnext/loader.py is neither: CI runs what that can affect" in run.stdout
    (repo / "modules/beta/module.yml").write_text("name: beta # changed\n")
    run = _run(repo, "--list")  # the touched module still runs beside it
    assert _listed(run) == ["tests/modules/test_beta.py"] and "CI runs" in run.stdout


def test_a_changed_test_file_runs_alone(repo):
    (repo / "tests/status/test_other.py").write_text("def test_it():\n    assert True\n")
    assert _listed(_run(repo, "--list")) == ["tests/status/test_other.py"]


def test_the_tests_run_as_on_a_runner_and_no_secret_gets_on_the_command_line(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setattr(ci_local.Host, "_probe_netns", staticmethod(lambda: True))
    monkeypatch.setattr(ci_local, "seat_dirs", lambda keep: ([f"{tmp_path}/hnx-installed"], []))
    monkeypatch.setenv("PATH", "/home/someone/.local/bin:/usr/bin")
    monkeypatch.setenv("GH_TOKEN", "made-up-value")
    monkeypatch.setenv("PYTEST_XDIST_AUTO_NUM_WORKERS", "3")
    argv, _ = precheck_modules.as_on_a_runner(["pytest", "tests/x.py"], tmp_path / "work")
    assert argv[-2:] == ["pytest", "tests/x.py"] and "--net" in argv and "--mount" in argv
    assert f"none {tmp_path}/hnx-installed" in argv[argv.index("-c") + 1]
    assert "PYTEST_XDIST_AUTO_NUM_WORKERS=3" in argv  # this run's share of the machine
    assert not [a for a in argv if "made-up-value" in a or "/home/someone" in a]
    assert f"{tmp_path}/hnx-installed" in capsys.readouterr().out


def test_without_the_right_to_hide_anything_the_tests_run_as_they_are_and_it_says_so(
    monkeypatch, tmp_path, capsys
):
    monkeypatch.setattr(ci_local.Host, "_probe_netns", staticmethod(lambda: False))
    assert precheck_modules.as_on_a_runner(["pytest"], tmp_path) == (["pytest"], None)
    assert "CI's do not" in capsys.readouterr().out


@pytest.mark.static
def test_precheck_runs_it():
    makefile = (ROOT / "Makefile").read_text()
    assert '\t$(PY) tools/precheck_modules.py --base "$(BASE)"\n' in makefile
    assert any(
        line.startswith("precheck-run:") and "module-tests" in line.split()
        for line in makefile.splitlines()
    )
