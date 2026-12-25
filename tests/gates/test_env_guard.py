# SPDX-License-Identifier: Apache-2.0
"""``tests/env_guard.py``: a test that leaves an ``HNX_SECRET_*`` variable behind is in error."""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
VALUE = "zz-value-that-must-not-be-printed"

INNER = f"""
import os

import pytest

def test_sets():
    os.environ["HNX_SECRET_SET"] = "{VALUE}"

def test_sets_the_same_again():
    os.environ["HNX_SECRET_SET"] = "{VALUE}"

def test_changes():
    os.environ["HNX_SECRET_HELD"] = "{VALUE}"

def test_removes():
    del os.environ["HNX_SECRET_HELD"]

@pytest.fixture
def leaky_fixture():
    os.environ["HNX_SECRET_FIXTURE"] = "{VALUE}"

def test_through_a_fixture(leaky_fixture):
    pass

def test_monkeypatch_is_fine(monkeypatch):
    monkeypatch.setenv("HNX_SECRET_HELD", "{VALUE}")
    monkeypatch.setenv("HNX_SECRET_NEW", "{VALUE}")

def test_undone_although_the_code_sets_it(monkeypatch):
    monkeypatch.setenv("HNX_SECRET_CODE", "x")  # records the old state
    monkeypatch.delenv("HNX_SECRET_CODE")
    os.environ["HNX_SECRET_CODE"] = "{VALUE}"

def test_sees_the_old_state():
    assert os.environ.get("HNX_SECRET_HELD") == "before"
    assert not {{"HNX_SECRET_SET", "HNX_SECRET_FIXTURE", "HNX_SECRET_CODE"}} & set(os.environ)
"""


def test_each_leaking_test_is_named_without_the_value(tmp_path):
    (tmp_path / "test_inner.py").write_text(INNER)
    env = {k: v for k, v in os.environ.items() if not k.startswith(("HNX_SECRET_", "PYTEST_"))}
    env["HNX_SECRET_HELD"] = "before"
    env["PYTHONPATH"] = os.pathsep.join(filter(None, (str(ROOT), env.get("PYTHONPATH"))))
    r = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-rE", "-p", "tests.env_guard",
         "-p", "no:cacheprovider", "-p", "no:randomly", "--rootdir", str(tmp_path),
         "-c", os.devnull, str(tmp_path / "test_inner.py")],
        cwd=tmp_path, env=env, capture_output=True, text=True,
    )  # fmt: skip
    out = r.stdout + r.stderr
    assert r.returncode == 1, out
    # every test passes its own body; the five leaking ones are then in error
    assert "8 passed, 5 errors" in out, out
    errors = {
        line.split("::")[1].split(" ")[0]: line
        for line in out.splitlines()
        if line.startswith("ERROR ")
    }
    assert sorted(errors) == [
        "test_changes",
        "test_removes",
        "test_sets",
        "test_sets_the_same_again",
        "test_through_a_fixture",
    ]
    for name in ("HNX_SECRET_SET", "HNX_SECRET_HELD", "HNX_SECRET_FIXTURE"):
        assert name in out
    assert VALUE not in out
