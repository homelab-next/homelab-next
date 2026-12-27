# SPDX-License-Identifier: Apache-2.0
"""``tests/path_guard.py``: another copy of the repository's packages that a test put on the import
path is gone for the next test; anything else a test added stays."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

INNER = f"""
import sys
from pathlib import Path

import pytest

ROOT = {str(ROOT)!r}

@pytest.fixture
def copy(tmp_path):
    (tmp_path / "homelabnext").mkdir()
    return str(tmp_path)

def copies():
    return [p for p in sys.path if (Path(p or ".") / "homelabnext").is_dir()
            and Path(p).resolve() != Path(ROOT)]

def test_first(copy):
    sys.path.insert(0, copy)
    assert copies() == [copy]

def test_last(copy):
    assert copies() == []
    sys.path.append(copy)

@pytest.fixture
def leaky_fixture(copy):
    sys.path.insert(0, copy)

def test_through_a_fixture(leaky_fixture):
    assert len(copies()) == 1

def test_other_entries(tmp_path):
    assert copies() == []
    sys.path.insert(0, ROOT)
    sys.path.insert(0, str(tmp_path / "plain"))

def test_other_entries_stay():
    assert ROOT in sys.path
    assert Path(sys.path[0]).name == "plain"
"""


def _run(tmp_path, *plugins):
    (tmp_path / "test_inner.py").write_text(INNER)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST_")}
    env["PYTHONPATH"] = os.pathsep.join(filter(None, (str(ROOT), env.get("PYTHONPATH"))))
    return subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-rf", *plugins, "-p", "no:cacheprovider",
         "-p", "no:randomly", "--rootdir", str(tmp_path), "-c", os.devnull,
         str(tmp_path / "test_inner.py")],
        cwd=tmp_path, env=env, capture_output=True, text=True,
    )  # fmt: skip


def test_a_copy_is_gone_for_the_next_test_and_the_rest_stays(tmp_path):
    r = _run(tmp_path, "-p", "tests.path_guard")
    assert r.returncode == 0 and "5 passed" in r.stdout, r.stdout + r.stderr


def test_without_the_guard_the_next_test_sees_it(tmp_path):
    r = _run(tmp_path)
    assert r.returncode == 1 and "FAILED test_inner.py::test_last" in r.stdout, r.stdout + r.stderr


def test_this_suite_runs_under_the_guard(pytestconfig):
    assert pytestconfig.pluginmanager.has_plugin("tests.path_guard")
