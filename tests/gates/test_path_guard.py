# SPDX-License-Identifier: Apache-2.0
"""``tests/path_guard.py``: a test that leaves another copy of the repository's packages on the
import path is in error."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

INNER = f"""
import sys

import pytest

ROOT = {str(ROOT)!r}

@pytest.fixture
def copy(tmp_path):
    (tmp_path / "homelabnext").mkdir()
    return str(tmp_path)

def test_first(copy):
    sys.path.insert(0, copy)

def test_last(copy):
    sys.path.append(copy)

@pytest.fixture
def leaky_fixture(copy):
    sys.path.insert(0, copy)

def test_through_a_fixture(leaky_fixture):
    pass

def test_monkeypatch_is_fine(copy, monkeypatch):
    monkeypatch.setattr(sys, "path", list(sys.path))
    sys.path.insert(0, copy)

def test_this_repository_and_other_folders_are_fine(tmp_path):
    sys.path.insert(0, ROOT)
    sys.path.insert(0, str(tmp_path))

def test_sees_no_copy():
    from pathlib import Path
    assert [p for p in sys.path if (Path(p or ".") / "homelabnext").is_dir()
            and Path(p).resolve() != Path(ROOT)] == []
"""


def test_each_leaking_test_is_named(tmp_path):
    (tmp_path / "test_inner.py").write_text(INNER)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTEST_")}
    env["PYTHONPATH"] = os.pathsep.join(filter(None, (str(ROOT), env.get("PYTHONPATH"))))
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-rE", "-p", "tests.path_guard",
         "-p", "no:cacheprovider", "-p", "no:randomly", "--rootdir", str(tmp_path),
         "-c", os.devnull, str(tmp_path / "test_inner.py")],
        cwd=tmp_path, env=env, capture_output=True, text=True,
    )  # fmt: skip
    out = r.stdout + r.stderr
    assert r.returncode == 1, out
    # every test passes its own body; the three leaking ones are then in error
    assert "6 passed, 3 errors" in out, out
    errors = {x.split("::")[1].split(" ")[0] for x in out.splitlines() if x.startswith("ERROR ")}
    assert errors == {"test_first", "test_last", "test_through_a_fixture"}
    assert "tests/path_guard.py" in out
