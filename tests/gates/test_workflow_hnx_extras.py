# SPDX-License-Identifier: Apache-2.0
"""A workflow job that runs ``hnx`` installs what it needs.

The project has no dependencies of its own, so ``python-deps`` without ``extras`` gives an ``hnx``
that cannot read YAML.  A scheduled job shows that only when it runs (end-of-life, 2026-12-28)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DEPS = "./.github/actions/python-deps"
#: hnx, or the package by its module name, as a command of a shell step
HNX = re.compile(r"(?m)(?:^|[|&;(]|\$\()\s*(?:hnx\s|python3? -m homelabnext)")

pytestmark = pytest.mark.static


def bare(workflow: dict) -> list[str]:
    """The jobs that run hnx after an install that names no extras and no packages."""
    out = []
    for name, job in workflow.get("jobs", {}).items():
        steps = job.get("steps") or []
        given = [s.get("with") or {} for s in steps if s.get("uses") == DEPS]
        installed = any(w.get("extras") or w.get("packages") for w in given)
        if given and not installed and any(HNX.search(s.get("run") or "") for s in steps):
            out.append(name)
    return out


def test_every_job_that_runs_hnx_names_its_extras():
    files = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    found = {f.name: bare(yaml.safe_load(f.read_text(encoding="utf-8"))) for f in files}
    assert len(found) > 3 and {n: jobs for n, jobs in found.items() if jobs} == {}


@pytest.mark.parametrize(
    ("given", "run", "red"),
    [
        ({}, "set +e\nhnx invariants run x.yml", True),
        ({}, "x=$(hnx facts show)", True),
        ({}, "python -m homelabnext.cli docs", True),
        ({"extras": "core"}, "hnx invariants run x.yml", False),
        ({}, "echo no command of ours: hnx", False),
    ],
)
def test_it_sees_a_bare_install(given, run, red):
    steps = [{"uses": DEPS, "with": {"python-version": "3.13", **given}}, {"run": run}]
    assert bare({"jobs": {"check": {"steps": steps}}}) == (["check"] if red else [])
