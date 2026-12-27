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
from homelabnext.scripts import reality
from homelabnext.scripts.catalog import Catalog, build
from homelabnext.scripts.run import Refused, fixture_target, recorded_input_option

ROOT = Path(__file__).resolve().parents[2]
CENSUS = ROOT / "modules" / "source-census"
# found by its fixture: the module is named for its product, which a test outside it does not say
FORENSICS = next(ROOT.glob("modules/*/fixtures/no-clients.json")).parents[1]
CHECK = next(FORENSICS.glob("roles/*/files/hnx_*_check.py"))
FORENSICS_CRITERIA = yaml.safe_load((FORENSICS / "invariants/criteria.yml").read_text())["criteria"]
CRITERIA = (
    yaml.safe_load((CENSUS / "criteria/criteria.yml").read_text())["criteria"] + FORENSICS_CRITERIA
)
#: where the server role installs the same check: a form an observable may still be judged in
INSTALLED = "/usr/local/libexec/homelabnext/hnx-" + FORENSICS.name + "-check"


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
    settings = tmp_path / "census.yml"
    settings.write_text(yaml.safe_dump({"state": str(state), "notify": {"topic": "t"}}))
    fixture = str(CENSUS / "fixtures/all-dark.json")
    code = hnx.main(["lake", "source-census", "--config", str(settings), "--control", fixture])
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


# ----------------------------------------------------------------- what a second reader found
def one_check(tmp_path, *, path="roles/x/files/c.sh", installs="/usr/local/bin/c", **more):
    head = {"id": "c", "kind": "check", "path": path, "installs_to": installs, **more}
    return Catalog(entries=[head], problems=[])


def test_a_module_criterion_with_plugin_evidence_loads_the_registry(catalog, tmp_path):
    put = tmp_path / "modules/demo"
    put.mkdir(parents=True)
    (put / "module.yml").write_text("contributes: {invariants: [{file: c.yml}]}\n")
    (put / "c.yml").write_text("criteria: [{id: demo/x, evidence: plugin, plugin: nothing}]\n")
    real = reality.Reality()
    idx = reality._Index(tmp_path, catalog, ["modules/demo/module.yml"])
    reality._invariants(real, idx, reality.Allow(registers=[]))
    assert real.criterion_ids == {"demo/x"}


@pytest.mark.parametrize(
    "observable",
    [
        f"{INSTALLED} service-up --control x.json",
        f"{INSTALLED} service-up --cont=x.json",
        f"{INSTALLED} service-up --control x.json || true",
        "/opt/hnx/bin/hnx lake source-census --control x.json",
        "/opt/hnx/bin/hnx lake source-census --fixture x.json",
    ],
)
def test_an_observable_that_gives_a_recorded_input_is_refused(catalog, observable):
    real = reality.Reality()
    real.criteria = [("r.yml", {"id": "a/b", "evidence": "auto", "observable": observable})]
    allow = reality.Allow(registers=[])
    (line,) = reality.control_problems(catalog, real, allow)
    assert "a recorded input" in line


def test_every_catalogued_check_with_a_fixture_option_is_held(tmp_path):
    cat = one_check(tmp_path, fixture_arg="-i")
    for observable in (
        "/usr/local/bin/c -ifile",
        "bash roles/x/files/c.sh -i f",
        "hnx scripts run roles/c -i f",
    ):
        assert recorded_input_option(cat, observable), observable
    assert recorded_input_option(cat, "/usr/local/bin/c --input") is None
    assert recorded_input_option(cat, "/usr/local/bin/other -i f") is None


@pytest.mark.parametrize(
    "extra",
    [["--fixture", "f"], ["--now", "2026-01-01T00:00:00Z"], ["--settings", "s"], ["--state", "s"]],
)
def test_control_takes_no_other_input(capsys, extra):
    argv = ["lake", "source-census", "--control", str(CENSUS / "fixtures/flowing.json"), *extra]
    try:
        code = hnx.main(argv)
    except SystemExit as exc:  # argparse's own refusal
        code = exc.code
    got = capsys.readouterr()
    assert code == 2 and got.err.startswith("usage: ") and "CONTROL" not in got.out


def test_the_right_half_of_service_up_fails_by_itself(check, capsys):
    assert check(["service-up", "--control", str(FORENSICS / "fixtures/rights-refused.json")]) == 1


@pytest.mark.parametrize(
    "comparison, fixture",
    [
        ('s.get("service_up") is True and ', "service-down"),
        (' and not s.get("problems")', "rights-refused"),
    ],
)
def test_each_half_of_service_up_is_what_fails_its_fixture(capsys, comparison, fixture):
    """With the comparison deleted the check passes the fixture: nothing else was failing it."""
    source = CHECK.read_text()
    assert source.count(comparison) == 1
    ns: dict = {"__name__": "mutated_check"}
    exec(compile(source.replace(comparison, ""), str(CHECK), "exec"), ns)
    assert ns["main"](["service-up", "--control", str(FORENSICS / f"fixtures/{fixture}.json")]) == 0


@pytest.mark.parametrize(
    "path, more", [("roles/x/files/c.sh.j2", {}), ("roles/x/files/c.sh", {"kind": "job"})]
)
def test_an_installed_path_passes_the_refusals_of_scripts_run(tmp_path, path, more):
    cat = one_check(tmp_path, path=path, **more)
    with pytest.raises(Refused):
        fixture_target(cat, "/usr/local/bin/c")


def test_two_scripts_at_one_installed_path_are_refused_and_a_catalog_problem(tmp_path):
    for name in ("a", "b"):
        f = tmp_path / f"tools/{name}.sh"
        f.parent.mkdir(exist_ok=True)
        f.write_text(
            f"#!/bin/sh\n# hnx-script:\n#   id: {name}-check\n#   kind: tool\n"
            "#   purpose: An example that is installed.\n#   owner: platform\n"
            "#   trigger: [manual]\n#   inputs: none\n#   outputs: none\n"
            '#   installs_to: /usr/local/bin/same\n#   exit: {"0": ok}\n'
        )
    cat = build(tmp_path, ["tools/a.sh", "tools/b.sh"])
    assert any("installs_to /usr/local/bin/same" in p for p in cat.problems)
    with pytest.raises(Refused, match="more than one"):
        fixture_target(cat, "/usr/local/bin/same")
