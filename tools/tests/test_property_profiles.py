# SPDX-License-Identifier: Apache-2.0
"""The Python property tests (ADR-0048 decision 1): the two profiles, and the nightly run that
picks the files up by their name."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
import yaml

from tests.hypothesis_profiles import PROFILES

ROOT = Path(__file__).resolve().parents[2]


def test_ci_repeats_itself_and_nightly_searches_ten_times_as_much():
    ci, nightly = PROFILES["ci"], PROFILES["nightly"]
    assert ci.derandomize and ci.database is None and ci.deadline is None
    assert not nightly.derandomize and nightly.database is not None and nightly.deadline is None
    assert nightly.max_examples == 10 * ci.max_examples


def _imports_hypothesis(path: Path) -> bool:
    return _source_imports_hypothesis(path.read_text(encoding="utf-8"))


def _source_imports_hypothesis(source: str) -> bool:
    for n in ast.walk(ast.parse(source)):
        if isinstance(n, ast.ImportFrom):
            modules = [n.module or ""]
        elif isinstance(n, ast.Import):
            modules = [a.name for a in n.names]
        else:
            continue
        if any(m.split(".")[0] == "hypothesis" for m in modules):
            return True
    return False


@pytest.mark.parametrize(
    "source",
    [
        "from hypothesis import given",
        "import hypothesis",
        "import hypothesis.strategies as st",
        "import os, hypothesis",
    ],
)
def test_every_way_of_importing_it_is_seen(source):
    assert _source_imports_hypothesis(source)


@pytest.mark.static
def test_every_property_test_is_named_so_the_nightly_run_finds_it():
    found = [p for p in (ROOT / "tests").rglob("test_*.py") if _imports_hypothesis(p)]
    assert found
    assert [p.name for p in found if not p.name.endswith("_properties.py")] == []
    package = (ROOT / "homelabnext").rglob("*.py")
    assert [p.name for p in package if _imports_hypothesis(p)] == [], "a test dependency only"


@pytest.mark.static
def test_the_nightly_workflow_runs_them_and_keeps_what_fails():
    wf = yaml.safe_load((ROOT / ".github/workflows/fuzz.yml").read_text(encoding="utf-8"))
    job = wf["jobs"]["properties"]
    assert job["permissions"] == {"contents": "read"}
    run, keep = job["steps"][-2], job["steps"][-1]
    assert run["env"]["HNX_HYPOTHESIS_PROFILE"] == "nightly"
    assert "git ls-files 'tests/*_properties.py'" in run["run"]
    assert keep["if"] == "failure()" and keep["with"]["name"] == "property-failures"
    assert wf["jobs"]["report"]["needs"] == ["fuzz", "properties"]
