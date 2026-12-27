# SPDX-License-Identifier: Apache-2.0
"""The source-census and endpoint-forensics criteria fail on their recorded bad inputs, pass on the good
ones, and a recorded run cannot be taken for a live one (ADR-0049 decision 7)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from homelabnext import cli as hnx
from homelabnext.invariants.controls import run_controls
from homelabnext.lake import cli as lcli
from homelabnext.scripts.catalog import build
from homelabnext.scripts.run import fixture_target

ROOT = Path(__file__).resolve().parents[2]
CENSUS = ROOT / "modules" / "source-census"
# found by its fixture: the module is named for its product, which a test outside it does not say
FORENSICS = next(ROOT.glob("modules/*/fixtures/no-clients.json")).parents[1]
CHECK = next(FORENSICS.glob("roles/*/files/hnx_*_check.py"))
FORENSICS_CRITERIA = yaml.safe_load((FORENSICS / "invariants/criteria.yml").read_text())["criteria"]
CRITERIA = (
    yaml.safe_load((CENSUS / "criteria/criteria.yml").read_text())["criteria"] + FORENSICS_CRITERIA
)
INSTALLED = FORENSICS_CRITERIA[0]["observable"].split()[0]


@pytest.fixture(scope="module")
def catalog():
    return build(ROOT)


def test_every_control_is_caught(catalog):
    report = run_controls(CRITERIA, catalog, ROOT)
    assert sorted(report.caught) == sorted(c["id"] for c in CRITERIA)
    assert report.passed == [] and report.cannot_run == {} and report.exit_code == 0


def census(capsys, fixture, criterion, *extra):
    code = hnx.main(
        [
            *["lake", "source-census", "--config", "/nonexistent/census.yml", "--no-notify"],
            *["--criterion", criterion, "--control", str(fixture), *extra],
        ]
    )
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.mark.parametrize(
    "fixture, criterion, code, line",
    [
        ("flowing", "sources-flowing", 0, "CONTROL pass  source-census/sources-flowing"),
        ("flowing", "all-classes-dark", 0, "CONTROL pass  source-census/all-classes-dark"),
        ("silent-source", "sources-flowing", 1, "CONTROL FAIL  source-census/sources-flowing"),
        ("all-dark", "all-classes-dark", 1, "CONTROL FAIL  source-census/all-classes-dark"),
    ],
)
def test_the_census_judges_a_recorded_input(capsys, fixture, criterion, code, line):
    got, out, _ = census(capsys, CENSUS / f"fixtures/{fixture}.json", criterion)
    assert got == code and line in out
    assert "not the live lake" in out


def test_a_recorded_census_never_pages_or_writes_state(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(lcli, "page", lambda *a, **k: pytest.fail("paged"))
    state = tmp_path / "state.json"
    code, _, _ = census(capsys, CENSUS / "fixtures/all-dark.json", "all", "--state", str(state))
    assert code == 1 and not state.exists()


@pytest.mark.parametrize(
    "doc", ["not json {", '{"rows": []}', '{"now": "soon", "rows": []}', '{"now": 1}']
)
def test_a_recorded_census_that_cannot_be_judged_is_never_a_verdict(tmp_path, capsys, doc):
    bad = tmp_path / "bad.json"
    bad.write_text(doc)
    code, out, err = census(capsys, bad, "all")
    assert code == 100 and "FAIL" not in out and "could not judge" in err


def test_the_census_still_needs_a_source(capsys):
    assert hnx.main(["lake", "source-census"]) == 2
    assert "--config, --fixture or --control" in capsys.readouterr().err


@pytest.fixture(scope="module")
def check():
    ns: dict = {"__name__": "forensics_check"}
    exec(compile(CHECK.read_text(), str(CHECK), "exec"), ns)
    return ns["main"]


@pytest.mark.parametrize(
    "name, fixture, code",
    [
        ("service-up", "healthy", 0),
        ("clients-enrolled", "healthy", 0),
        ("clients-fresh", "healthy", 0),
        ("service-up", "service-down", 1),
        ("clients-enrolled", "no-clients", 1),
        ("clients-fresh", "stale-clients", 1),
    ],
)
def test_the_forensics_check_judges_a_recorded_status(check, capsys, name, fixture, code):
    assert check([name, "--control", str(FORENSICS / f"fixtures/{fixture}.json")]) == code
    assert capsys.readouterr().out.startswith("CONTROL (recorded input ")


def test_the_live_form_still_ages_and_says_nothing_of_a_control(check, capsys):
    """The recorded status is old by the clock: only --control judges it at its own time."""
    assert check(["service-up", str(FORENSICS / "fixtures/healthy.json")]) == 100
    assert "CONTROL" not in capsys.readouterr().out


def test_a_recorded_status_that_cannot_be_read_is_never_a_verdict(check, tmp_path, capsys):
    bad = tmp_path / "bad.json"
    healthy = json.loads((FORENSICS / "fixtures/healthy.json").read_text())
    bad.write_text(json.dumps({"schema": healthy["schema"]}))
    assert check(["service-up", "--control", str(bad)]) == 100


@pytest.mark.parametrize(
    "observable",
    [
        f"{INSTALLED} service-up | cat",
        f"{INSTALLED}-other service-up",
        "/opt/hnx/bin/hnx lake blue-planner run",
        "/opt/hnx/bin/other lake source-census",
    ],
)
def test_no_other_command_is_given_a_fixture(catalog, observable):
    assert fixture_target(catalog, observable) is None
