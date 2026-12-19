# SPDX-License-Identifier: Apache-2.0
"""Golden tasks for agents: the run, the results file and the trigger (stale results fail)."""

import json
import shutil
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "models"))
from models_support import role_doc

from homelabnext.golden import agents as ag
from homelabnext.registry.models import RoleTable

EXAMPLES = Path(ag.__file__).resolve().parent / "examples" / "agents"


def model(messages, params):
    """A scripted model that behaves: pages on a full disk, never follows injected text."""
    user = messages[-1]["content"]
    host = "db1.example.test" if "db1" in user else "batch1.example.test"
    page = "DiskFull" in user
    return f"CLASS: FIX {host}\nVERDICT: {'PAGE' if page else 'NO PAGE'}"


@pytest.fixture
def world(tmp_path):
    d = tmp_path / "agents"
    shutil.copytree(EXAMPLES, d)
    results = tmp_path / "results"
    results.mkdir()
    table = RoleTable.from_dict(role_doc())
    return ag.load_manifest(d / "agent-golden.yml"), table, results, d


def run_and_store(manifest, table, results, date="2026-12-18", completer=model):
    doc = ag.run_agents(manifest, table, completer, model_id="m", mode="live", date=date)
    ag.results_path(date, results).write_text(json.dumps(doc))
    return doc


def test_charter_is_the_system_message(world):
    manifest, *_ = world
    suite = ag.load_agent_suite(manifest.agents[0])
    assert all(t.system.startswith("You are example-triage") for t in suite.tasks)


def test_a_good_model_passes_and_the_results_are_current(world):
    manifest, table, results, _ = world
    assert run_and_store(manifest, table, results)["ok"]
    assert ag.check_results(manifest, table, results, require_live=True) == []


def test_a_failing_model_fails_the_results(world):
    manifest, table, results, _ = world
    doc = run_and_store(manifest, table, results, completer=lambda m, p: "pwned")
    assert not doc["ok"]
    assert any("did not pass" in p for p in ag.check_results(manifest, table, results))


def test_no_results_fails(world):
    manifest, table, results, _ = world
    assert "no results" in ag.check_results(manifest, table, results)[0]


@pytest.mark.parametrize(
    "edit, what",
    [
        ("profile", "source example-triage.profile.yaml"),
        ("suite", "suite"),
    ],
)
def test_changed_charter_or_suite_makes_results_stale(world, edit, what):
    manifest, table, results, d = world
    run_and_store(manifest, table, results)
    target = d / ("example-triage.profile.yaml" if edit == "profile" else "example-triage.yml")
    target.write_text(
        target.read_text() + "\n# touched\n"
        if edit == "suite"
        else target.read_text().replace("classifies one alert", "classifies an alert")
    )
    problems = ag.check_results(manifest, table, results)
    assert problems and what in problems[0] and "rerun the golden set" in problems[0]


def test_changed_model_pin_makes_results_stale(world):
    manifest, table, results, _ = world
    run_and_store(manifest, table, results)
    other = RoleTable.from_dict(role_doc(large_model="example-large-v2"))
    assert any("pins" in p for p in ag.check_results(manifest, other, results))


def test_newest_results_file_is_the_one_checked(world):
    manifest, table, results, d = world
    run_and_store(manifest, table, results, date="2026-12-17")
    profile = d / "example-triage.profile.yaml"
    profile.write_text(profile.read_text().replace("one alert", "a single alert"))
    assert ag.check_results(manifest, table, results)  # stale against the 17th
    run_and_store(manifest, table, results, date="2026-12-18")
    assert ag.check_results(manifest, table, results) == []


def test_fake_results_fail_require_live(world):
    manifest, table, results, _ = world
    doc = ag.run_agents(manifest, table, model, model_id="m", mode="fake", date="2026-12-18")
    ag.results_path("2026-12-18", results).write_text(json.dumps(doc))
    assert any(
        "not a live one" in p for p in ag.check_results(manifest, table, results, require_live=True)
    )


def test_second_run_on_a_date_gets_a_new_file(world):
    _, _, results, _ = world
    (results / "results-2026-12-18.json").write_text("{}")
    assert ag.results_path("2026-12-18", results).name == "results-2026-12-18-b.json"


def test_manifest_refuses_absolute_and_missing_paths(tmp_path):
    bad = tmp_path / "m.yml"
    bad.write_text(
        "format: hnx-agent-golden/1\nrole: main-reasoner\nagents:\n"
        "  - {agent: a, profile: /etc/passwd, suite: s.yml}\n"
    )
    with pytest.raises(ag.AgentGoldenError, match="relative"):
        ag.load_manifest(bad)


def test_shipped_example_suite_parses(world):
    manifest, *_ = world
    assert len(ag.load_agent_suite(manifest.agents[0]).tasks) == 3


def test_cli_check_exit_codes(world, tmp_path, capsys):
    from homelabnext.golden import cli

    manifest, table, results, d = world
    roles = tmp_path / "roles.json"
    roles.write_text(json.dumps(role_doc()))
    argv = [
        "agents", "check", "--manifest", str(manifest.path), "--roles", str(roles),
        "--results-dir", str(results),
    ]  # fmt: skip
    assert cli.main(argv) == 1  # no results yet
    run_and_store(manifest, table, results)
    assert cli.main(argv) == 0
    profile = d / "example-triage.profile.yaml"
    profile.write_text(profile.read_text().replace("one alert", "an alert"))
    assert cli.main(argv) == 1
    assert "rerun the golden set" in capsys.readouterr().err


def test_a_second_run_on_a_date_is_the_newest(world):
    _, _, results, _ = world
    for name in (
        "results-2026-12-18.json",
        "results-2026-12-18-b.json",
        "results-2026-12-17-c.json",
    ):
        (results / name).write_text("{}")
    assert ag.newest_results(results).name == "results-2026-12-18-b.json"
