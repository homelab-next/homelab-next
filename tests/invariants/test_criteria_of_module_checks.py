# SPDX-License-Identifier: Apache-2.0
"""The criteria that ran an ``hnx`` command now run a check of their module, and judge the same
(ADR-0049 decision 7)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from homelabnext import cli as hnx
from homelabnext.invariants.controls import run_controls
from homelabnext.lake import cli as lcli
from homelabnext.scripts.catalog import build
from homelabnext.scripts.run import parse_observable, resolve

ROOT = Path(__file__).resolve().parents[2]
CRITERIA = [
    c
    for m in ("agent-facts", "agent-ops", "source-census")
    for c in yaml.safe_load((ROOT / "modules" / m / "criteria/criteria.yml").read_text())[
        "criteria"
    ]
]
CENSUS = "source-census/census-criteria"
AGENT_RUNS = "agent-ops/agent-run-criteria"
FACTS = "agent-facts/facts-sources"


@pytest.fixture(scope="module")
def catalog():
    return build(ROOT)


def check(catalog, ref, *args):
    path = ROOT / resolve(catalog, ref)["path"]
    ns: dict = {"__name__": "a_check", "__file__": str(path)}
    exec(compile(path.read_text(), str(path), "exec"), ns)
    return ns["main"](list(args))


def test_every_criterion_runs_its_modules_check_and_its_control_is_caught(catalog):
    for c in CRITERIA:
        ref, args = parse_observable(c["observable"])
        assert ref.split("/")[0] == c["id"].split("/")[0]
        assert resolve(catalog, ref)["kind"] == "check" and "--no-notify" not in args
    report = run_controls(CRITERIA, catalog, ROOT)
    assert sorted(report.caught) == sorted(c["id"] for c in CRITERIA)
    assert report.exit_code == 0


@pytest.mark.parametrize(
    "ref, words, fixture, criterion",
    [
        (AGENT_RUNS, ["agent-ops", "check"], "no-run-span", "trace-complete"),
        (AGENT_RUNS, ["agent-ops", "check"], "overrun", "within-budget"),
        (CENSUS, ["lake", "source-census"], "silent-source", "sources-flowing"),
        (CENSUS, ["lake", "source-census"], "flowing", "all-classes-dark"),
    ],
)
def test_the_check_and_the_command_say_the_same(catalog, capsys, ref, words, fixture, criterion):
    path = ROOT / "modules" / ref.split("/")[0] / "fixtures" / f"{fixture}.json"
    args = ["--criterion", criterion, "--control", str(path)]
    command = (hnx.main([*words, *args]), capsys.readouterr().out)
    assert (check(catalog, ref, *args), capsys.readouterr().out) == command


def test_the_census_check_never_pages(catalog, monkeypatch):
    asked = []
    monkeypatch.setattr(lcli, "main", lambda argv: asked.append(argv) or 7)
    assert check(catalog, CENSUS, "--config", "c.yml", "--criterion", "sources-flowing") == 7
    assert asked == [
        ["source-census", "--no-notify", "--config", "c.yml", "--criterion", "sources-flowing"]
    ]


def test_the_facts_check_is_red_on_its_record_and_passes_on_a_fresh_one(catalog, tmp_path, capsys):
    stale = ROOT / "modules/agent-facts/fixtures/stale-record"
    assert check(catalog, FACTS, "--fixture", str(stale)) == 1
    assert "CONTROL hnx facts mcp: fleet_record:" in capsys.readouterr().err
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    (fresh / "record.json").write_text((stale / "record.json").read_text())
    text = (stale / "input.json").read_text().replace("T12:00:00Z", "T09:10:00Z")
    (fresh / "input.json").write_text(text)
    assert check(catalog, FACTS, "--fixture", str(fresh)) == 0


def test_the_facts_check_tells_bad_settings_from_an_input_it_cannot_read(catalog, tmp_path):
    assert check(catalog, FACTS, "--config", str(tmp_path / "none.yml")) == 2
    assert check(catalog, FACTS, "--fixture", str(tmp_path)) == 100
