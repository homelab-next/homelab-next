# SPDX-License-Identifier: Apache-2.0
"""The ups module's criteria (ADR-0042 decisions 4 and 9): each control fails for its own
reason, and what cannot be measured is never a pass."""

from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

from homelabnext.invariants.modules import load_module_criteria
from homelabnext.modules.rules import criterion_problems

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "recovery" / "fixtures"
_SPEC = importlib.util.spec_from_file_location(
    "hnx_ups_criteria", ROOT / "modules" / "ups" / "checks" / "ups-criteria.py"
)
CHECK = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(CHECK)
CRITERIA = load_module_criteria(ROOT / "modules", "ups")


def test_the_two_criteria_have_a_cadence_and_a_control():
    assert [c["id"] for c in CRITERIA] == ["ups/power-declared", "ups/shutdown-plan-current"]
    for c in CRITERIA:
        assert not criterion_problems(c, "ups", set())
        assert c["cadence"] and (ROOT / c["positive_control"]["fixture"]).is_dir()


@pytest.mark.parametrize(
    ("criterion", "fixture", "why"),
    [
        ("power", "ups-undeclared", "no power declaration"),
        ("plan", "ups-stale-plan", "is not the plan of these files"),
    ],
)
def test_each_control_fails_for_its_own_reason(capsys, criterion, fixture, why):
    assert CHECK.main(["--criterion", criterion, "--fixture", str(FIXTURES / fixture)]) == 1
    assert why in capsys.readouterr().out


def test_good_files_pass_and_missing_ones_could_not_be_measured(tmp_path, capsys):
    good = tmp_path / "good"
    shutil.copytree(FIXTURES / "ups-stale-plan", good)
    plan = json.loads((good / "plan.json").read_text())
    hosts = plan["ups"][0]["hosts"]
    hosts[0], hosts[1] = hosts[1], hosts[0]
    (good / "plan.json").write_text(json.dumps(plan))
    for criterion in ("power", "plan"):
        assert CHECK.main(["--criterion", criterion, "--fixture", str(good)]) == 0, (
            capsys.readouterr()
        )
    for criterion in ("power", "plan"):
        assert CHECK.main(["--criterion", criterion, "--fixture", str(tmp_path)]) == 100


def test_a_plan_that_does_not_stop_the_fleet_first_is_named():
    plan = json.loads((FIXTURES / "ups-stale-plan" / "plan.json").read_text())
    main = next(e for e in plan["ups"][0]["hosts"] if e["host"] == "main-1")
    main["steps"].insert(1, main["steps"].pop(0))
    assert CHECK.stop_files_first(plan) == ["main-1: its plan does not create the stop files first"]


def test_a_stop_point_nothing_declares_any_more_fails(tmp_path, capsys):
    good = tmp_path / "good"
    shutil.copytree(FIXTURES / "ups-stale-plan", good)
    plan = json.loads((good / "plan.json").read_text())
    hosts = plan["ups"][0]["hosts"]
    hosts[0], hosts[1] = hosts[1], hosts[0]
    (good / "plan.json").write_text(json.dumps(plan))
    (good / "stop-points").unlink()
    assert CHECK.main(["--criterion", "plan", "--fixture", str(good)]) == 1
    assert "is not the plan of these files" in capsys.readouterr().out


def test_the_check_judges_the_file_the_runner_reads():
    role = ROOT / "modules" / "ups" / "roles" / "ups_shutdown" / "vars" / "main.yml"
    assert 'ups_shutdown_plan_file: "{{ ups_shutdown_config_dir }}/plan.json"' in role.read_text()
    assert 'default=config / "plan.json"' in Path(CHECK.__file__).read_text()
