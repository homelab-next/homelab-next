# SPDX-License-Identifier: Apache-2.0
"""``tests/tmp_guard.py``: a session that leaves a temporary directory behind fails."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

LEAKY = """
import tempfile

def test_leaks():
    tempfile.mkdtemp()
"""
TIDY = """
import subprocess
import sys
import tempfile

import pytest

@pytest.fixture(scope="session")
def shared():
    with tempfile.TemporaryDirectory() as d:
        yield d

def test_cleans_up(shared, tmp_path):
    with tempfile.TemporaryDirectory():
        pass
"""
SUBPROCESS_LEAK = """
import subprocess
import sys

def test_a_child_leaks():
    subprocess.run([sys.executable, "-c", "import tempfile; tempfile.mkdtemp()"], check=True)
"""


def session(tmp_path: Path, body: str, *args: str) -> tuple[subprocess.CompletedProcess, Path]:
    """Runs ``body`` as a test file under the guard, with ``system`` as the system's directory."""
    system = tmp_path / "system"
    system.mkdir()
    (tmp_path / "test_inner.py").write_text(body)
    drop = ("HNX_TMP_GUARD_PARENT", "PYTEST_DEBUG_TEMPROOT", "PYTEST_ADDOPTS")
    env = {
        k: v for k, v in os.environ.items() if k not in drop and not k.startswith("PYTEST_XDIST")
    }
    path = os.pathsep.join(filter(None, (str(ROOT), os.environ.get("PYTHONPATH"))))
    env |= {"TMPDIR": str(system), "PYTHONPATH": path}
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "tests.tmp_guard", "-p", "no:cacheprovider",
         "--rootdir", str(tmp_path), "-c", os.devnull, *args, str(tmp_path / "test_inner.py")],
        cwd=tmp_path, env=env, capture_output=True, text=True,
    )  # fmt: skip
    return r, system


def private_dirs(system: Path) -> list[str]:
    return [p.name for p in system.iterdir() if p.name.startswith(("hnx-s-", "tmp"))]


@pytest.mark.parametrize("body", [LEAKY, SUBPROCESS_LEAK], ids=["in-process", "subprocess"])
def test_a_directory_left_behind_fails_the_run_and_is_removed(tmp_path, body):
    r, system = session(tmp_path, body)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "temporary directories left behind" in r.stdout
    assert "first seen after" in r.stdout and "test_inner.py::test_" in r.stdout
    assert private_dirs(system) == []


def test_a_tidy_session_passes_and_tmp_path_stays_where_it_was(tmp_path):
    r, system = session(tmp_path, TIDY)
    assert r.returncode == 0, r.stdout + r.stderr
    assert private_dirs(system) == []
    assert list(system.glob("pytest-of-*"))


def test_an_xdist_workers_leak_fails_the_run(tmp_path):
    pytest.importorskip("xdist")
    r, system = session(tmp_path, LEAKY, "-n", "2")
    assert r.returncode == 1, r.stdout + r.stderr
    assert "temporary directories left behind" in r.stdout
    assert private_dirs(system) == []
