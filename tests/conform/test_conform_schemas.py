# SPDX-License-Identifier: Apache-2.0
"""ADR-0041 decision 8: every schema a suite's run loads is declared in its ``SCHEMAS``."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from homelabnext.conform.registry import find_root, names

ROOT = find_root(None)

# a fresh interpreter, so nothing was read and cached before the recording starts
PROBE = """
import sys
from homelabnext.conform import surface
from homelabnext.conform.runner import run
cap, root = sys.argv[1], sys.argv[2]
with surface.record_schema_loads() as seen:
    declared = getattr(surface.load_module(cap, root), "SCHEMAS", {})
    run(cap, {"fake": True}, root)
# conform/ is the harness's own: it validates the binding, no contract exchanges it
print(*sorted(n for n in seen if n not in declared and not n.startswith("conform/")))
"""


def undeclared(capability: str, root: Path) -> list[str]:
    r = subprocess.run(
        [sys.executable, "-c", PROBE, capability, str(root)],
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
        cwd=ROOT,
    )
    assert r.returncode == 0, r.stderr
    return r.stdout.strip().splitlines()[-1].split() if r.stdout.strip() else []


@pytest.mark.parametrize("cap", names(True))
def test_a_suite_declares_every_schema_it_loads(cap):
    assert undeclared(cap, ROOT) == []


def test_a_suite_that_loads_an_undeclared_schema_is_found(tmp_path):
    suite = tmp_path / "conformance" / "suites" / "secrets.py"
    suite.parent.mkdir(parents=True)
    for package in (suite.parent, suite.parent.parent):  # or the real one would win
        (package / "__init__.py").write_text("")
    suite.write_text(
        "from homelabnext.conform.core import Suite\n"
        "from homelabnext.schema_registry import validator\n"
        "SUITE = Suite('secrets', 'a fixture')\n"
        "make_fake = object\n"
        "@SUITE.check('loads', 'loads a schema')\n"
        "def _(s):\n"
        "    validator('runner', 'session.schema.json')\n"
    )
    assert undeclared("secrets", tmp_path) == ["runner/session"]
    suite.write_text(suite.read_text() + "SCHEMAS = {'runner/session': 1}\n")
    assert undeclared("secrets", tmp_path) == []
