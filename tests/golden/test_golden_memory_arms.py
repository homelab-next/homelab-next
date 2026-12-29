# SPDX-License-Identifier: Apache-2.0
"""The memory arms of the task evals (ADR-0050 decision 7, plan step 8), against the fake."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext import paths
from homelabnext.golden import evals, evals_cli, memory_arms
from homelabnext.registry.models import RoleTable

pytestmark = pytest.mark.static

DATA = Path(__file__).resolve().parent / "data" / "memory_arms"
KEY = "core-staff-scorecard"
AGENT = "core-staff/agents/core-staff-scorecard"
ROLE = "main-reasoner"
ARMS = ["off", "unconsolidated", "consolidated/own-role", "consolidated/model_role"]
CONSOLIDATION = """\
memory_scopes: [core-staff-scorecard]
memory_consolidation:
  model_role: mdl:fast-classifier
  budgets: {max_input_tokens: 16000, max_output_tokens: 2000, max_runtime_s: 600, max_tool_calls: 0}
"""
#: a scorecard note with the wrong figure: the task's ``finding`` grader fails it
WRONG = [
    {"tool": "cases.list", "arguments": {}},
    {"tool": "records.write_note",
     "arguments": {"path": "findings/core-staff/week.md", "body": "Time to close 9 h."}},
    {"answer": "One note filed."},
]  # fmt: skip


def _append(path, text):
    path.write_text(path.read_text(encoding="utf-8") + text, encoding="utf-8")


def _edit(path, old, new):
    text = path.read_text(encoding="utf-8")
    assert old in text, (path.name, old)
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


@pytest.fixture
def plain(tmp_path):
    """The example modules with the scorecard agent consolidating memory, and no arms yet."""
    shutil.copytree(paths.examples_dir() / "modules", tmp_path / "modules")
    _append(tmp_path / "modules" / (AGENT + ".spec.yml"), CONSOLIDATION)
    return tmp_path / "modules"


@pytest.fixture
def tree(plain):
    shutil.copytree(DATA, plain / "core-staff/agents/memory_arms")
    _append(plain / (AGENT + ".evals.yml"), (DATA / "memory.block.yml").read_text("utf-8"))
    return plain


def _table():
    return RoleTable.load(paths.example_file("model_roles.json"))


def _agents(tree):
    agents, problems = evals.discover([tree])
    assert not problems, problems
    return agents


def _run(tree):
    return evals.run_evals(
        _agents(tree), _table(), evals.fake_completers(), evals.default_corpus(),
        model_name="fake", fake=True,
    )  # fmt: skip


def _check(tree, report, **kw):
    agents, problems = evals.discover([tree])
    return problems + evals.check_report(report, agents, _table(), evals.default_corpus(), **kw)


def _cli(tree, report, cmd):
    return evals_cli.main([cmd, "--modules", str(tree), "--report", str(report)])


def _arms(report):
    return report["agents"][KEY]["memory"]["roles"][ROLE]


def test_a_consolidated_profile_without_arms_fails_the_check(plain, tmp_path, capsys):
    report = tmp_path / "r.json"
    report.write_text("{}", encoding="utf-8")
    assert _cli(plain, report, "check") == 1
    assert "needs a memory block" in capsys.readouterr().err
    assert _cli(plain, report, "run") == 1


def test_the_report_records_each_arm_per_model_role(tree, tmp_path, capsys):
    report = tmp_path / "r.json"
    assert _cli(tree, report, "run") == 0, capsys.readouterr()
    out = capsys.readouterr().out
    assert "consolidated/model_role  score 1.0" in out
    assert "(model=fake-scripted ok=True)" in out
    assert _cli(tree, report, "check") == 0, capsys.readouterr().err
    doc = json.loads(report.read_text(encoding="utf-8"))
    memory = doc["agents"][KEY]["memory"]
    assert memory["pass_roles"] == {"own-role": ROLE, "model_role": "fast-classifier"}
    assert list(memory["roles"]) == [ROLE]
    assert sorted(_arms(doc)["arms"]) == sorted(ARMS)
    for arm in _arms(doc)["arms"].values():
        assert arm["score"] == 1.0 and arm["unmeasured"] == [] and len(arm["tasks"]) == 3
    assert set(_arms(doc)["gains"]) == {name for name, _, _ in memory_arms.GAINS}
    others = [a for k, a in doc["agents"].items() if k != KEY]
    assert others and not any("memory" in a for a in others)


def test_each_arm_shows_the_model_its_own_memory(tree):
    agent = next(a for a in _agents(tree) if a.key == KEY)
    fake = evals.fake_completers()
    seen: dict[str | None, str] = {}

    def completer_for(a, task, arm=None):
        inner = fake(a, task, arm)

        def complete(messages, params):
            if a.key == KEY and task["id"] == "weekly-scorecard":
                seen.setdefault(arm, messages[1]["content"])
            return inner(messages, params)

        return complete

    evals.run_evals([agent], _table(), completer_for, evals.default_corpus(),
                    model_name="fake", fake=True)  # fmt: skip
    off, raw = seen["off"], seen["unconsolidated"]
    own, other = seen["consolidated/own-role"], seen["consolidated/model_role"]
    assert off == seen[None] and "note-path" not in off
    assert "close-time-guess" in raw and "empty-store" not in raw
    assert "close-time-guess" not in own and '"rung": "index"' in own
    assert "close-time-guess" in other and "empty-store" in other and "in hours" in other


def test_a_negative_gain_is_reported_and_fails_nothing(tree, tmp_path, capsys):
    _append(tree / (AGENT + ".evals.script.yml"), yaml.safe_dump(
        {"arms": {"consolidated/model_role": {"weekly-scorecard": WRONG}}}
    ))  # fmt: skip
    report = tmp_path / "r.json"
    assert _cli(tree, report, "run") == 0
    assert _cli(tree, report, "check") == 0, capsys.readouterr().err
    doc = json.loads(report.read_text(encoding="utf-8"))
    assert doc["ok"] is True
    got = _arms(doc)
    assert got["arms"]["consolidated/model_role"]["score"] == 0.6667
    assert got["gains"]["model_role-over-off"] == -0.3333
    assert got["gains"]["model_role-over-unconsolidated"] == -0.3333
    assert got["gains"]["own-role-over-off"] == 0.0


def test_a_changed_fixture_makes_the_report_stale(tree):
    report = _run(tree)
    assert _check(tree, report) == []
    for path, old, new in (
        ("memory_arms/scorecard.memory.yml", "triage wait", "triage queue"),
        ("memory_arms/scorecard.own-role.pass.yml", "Fictional.", "Invented."),
        ("memory_arms/scorecard.model-role.pass.yml", "in hours", "in whole hours"),
    ):
        _edit(tree / "core-staff/agents" / path, old, new)
        problems = _check(tree, report)
        assert any("stale" in p and KEY in p for p in problems), (path, problems)
        _edit(tree / "core-staff/agents" / path, new, old)
    assert _check(tree, report) == []


def test_a_new_pin_for_the_consolidation_role_makes_the_report_stale(tree, tmp_path):
    report = _run(tree)
    doc = json.loads(paths.example_file("model_roles.json").read_text(encoding="utf-8"))
    doc["roles"]["fast-classifier"]["bindings"][0]["version"] = "2099.1.1"
    other = tmp_path / "roles.json"
    other.write_text(json.dumps(doc), encoding="utf-8")
    problems = evals.check_report(
        report, _agents(tree), RoleTable.load(other), evals.default_corpus()
    )
    assert any("stale" in p and KEY in p for p in problems)


def _as_live(report):
    """The report as a live run would have written it: not reproduced, so read row by row."""
    doc = json.loads(json.dumps(report))
    doc["model"] = {"name": "live", "fake": False}
    for entry in doc["inputs"]["agents"].values():
        del entry["script"]
    body = {k: v for k, v in doc["inputs"].items() if k != "digest"}
    doc["inputs"]["digest"] = evals.digest_of(body)
    return doc


def _memory(doc):
    return doc["agents"][KEY]["memory"]


#: what a live report may not say, and the reason it is refused with
FORGERIES = [
    (lambda d: d["agents"][KEY].pop("memory"), "missing or not the suite's"),
    (lambda d: _arms(d)["arms"].pop("off"), "missing or not the suite's"),
    (lambda d: _memory(d)["roles"].clear(), "missing or not the suite's"),
    (lambda d: _memory(d)["pass_roles"].pop("model_role"), "missing or not the suite's"),
    (lambda d: _arms(d)["arms"]["off"]["tasks"].pop(), "do not add up"),
    (lambda d: _arms(d)["arms"]["off"].update(score=0.5), "do not add up"),
    (lambda d: _arms(d)["arms"]["off"]["tasks"][0].update(passed=False), "do not add up"),
    (lambda d: _arms(d)["arms"]["off"].update(unmeasured=["weekly-scorecard"]), "not measured"),
    (lambda d: _arms(d)["arms"]["off"].update(score=True), "do not add up"),
    (lambda d: _arms(d)["arms"]["off"]["tasks"][0].update(backend_failed=True), "not measured"),
    (lambda d: _arms(d)["gains"].update({"own-role-over-off": 0.5}), "gains are not"),
    (lambda d: d["agents"]["external-collector-analyst"].update(memory={}), "does not"),
]


def test_a_live_reports_arms_are_recomputed(tree):
    """One report for every forgery: computing it is the slow part."""
    agents, corpus = _agents(tree), evals.default_corpus()

    def check(report):
        return evals.check_report(report, agents, _table(), corpus, require_live=True)

    live = _as_live(_run(tree))
    assert check(live) == []
    for n, (forge, why) in enumerate(FORGERIES):
        doc = json.loads(json.dumps(live))
        forge(doc)
        assert json.dumps(doc) != json.dumps(live), (n, why)  # not !=: True equals 1.0
        problems = check(doc)
        assert any(why in p for p in problems), (n, why, problems)
    assert check(live) == []


def test_a_backend_failure_in_an_arm_is_not_a_measurement(tree):
    fake = evals.fake_completers()

    def completer_for(a, task, arm=None):
        if arm == "consolidated/own-role" and task["id"] == "weekly-scorecard":

            def down(messages, params):
                raise OSError("backend down")

            return down
        return fake(a, task, arm)

    report = evals.run_evals(_agents(tree), _table(), completer_for, evals.default_corpus(),
                             model_name="live", fake=False)  # fmt: skip
    got = _arms(report)
    assert got["arms"]["consolidated/own-role"]["unmeasured"] == ["weekly-scorecard"]
    assert got["gains"]["own-role-over-off"] is None
    assert report["ok"] is False
    assert any("not measured" in p for p in _check(tree, report))


@pytest.mark.parametrize(
    "arms",
    [
        "[off]",
        "off",
        "{consolidated/own-role: [a]}",
        "{consolidated/own-role: {weekly-scorecard: done}}",
    ],
)
def test_a_malformed_script_arm_is_refused(tree, arms):
    _append(tree / (AGENT + ".evals.script.yml"), f"arms: {arms}\n")
    with pytest.raises(evals.EvalError, match="arms are not"):
        _run(tree)


def test_a_table_without_the_consolidation_role_is_reported(tree):
    doc = json.loads(paths.example_file("model_roles.json").read_text(encoding="utf-8"))
    del doc["roles"]["fast-classifier"]
    for role in doc["roles"].values():
        if role.get("fallback") == "mdl:fast-classifier":
            del role["fallback"]
    agents = _agents(tree)
    with pytest.raises(evals.EvalError, match="has no 'fast-classifier'"):
        evals.inputs_of(agents, RoleTable.from_dict(doc), evals.default_corpus(), fake=True)


def test_a_misspelt_script_arm_is_refused(tree):
    _append(tree / (AGENT + ".evals.script.yml"), "arms: {consolidated: {}}\n")
    with pytest.raises(evals.EvalError, match="names no arm: consolidated"):
        _run(tree)


@pytest.mark.parametrize(
    "path,old,new,why",
    [
        ("memory_arms/scorecard.own-role.pass.yml", "mdl:main-reasoner", "mdl:fast-classifier",
         "record it again"),
        ("memory_arms/scorecard.memory.yml", "scope: core-staff-scorecard, key: note-path",
         "scope: other, key: note-path", "not a memory scope"),
        ("memory_arms/scorecard.memory.yml", "key: note-path", "key: close-time", "twice"),
        ("memory_arms/scorecard.memory.yml", "rung: hypothesis", "rung: guess", "rung is one of"),
        ("memory_arms/scorecard.own-role.pass.yml", "key: close-time-guess", "key: nothing",
         "not in the fixture state"),
        ("memory_arms/scorecard.model-role.pass.yml", "key: empty-store", "key: note-path",
         "already in the fixture state"),
        ("memory_arms/scorecard.own-role.pass.yml", "rung: index", "rung: note",
         "changes nothing"),
        ("memory_arms/scorecard.own-role.pass.yml", "op: retire", "op: purge", "op is add"),
        ("memory_arms/scorecard.own-role.pass.yml", "key: close-time,", "key: close-time-guess,",
         "once"),
        ("memory_arms/scorecard.own-role.pass.yml", "rung: index", "rank: index", "may have"),
    ],
)  # fmt: skip
def test_a_bad_fixture_is_refused(tree, path, old, new, why):
    _edit(tree / "core-staff/agents" / path, old, new)
    _, problems = evals.discover([tree])
    assert any(why in p for p in problems), problems


@pytest.mark.parametrize(
    "new,why",
    [
        ("memory_arms/absent.yml", "absent.yml"),
        ("/etc/hostname.yml", "fixture"),
        ("../x.yml", "fixture"),
    ],
)
def test_a_fixture_that_cannot_be_read_is_refused(tree, new, why):
    _edit(tree / (AGENT + ".evals.yml"), "memory_arms/scorecard.memory.yml", new)
    _, problems = evals.discover([tree])
    assert any(why in p for p in problems), problems


def test_a_linked_fixture_outside_the_suite_directory_is_refused(tree, tmp_path):
    outside = tmp_path / "outside.yml"
    outside.write_text((DATA / "scorecard.memory.yml").read_text("utf-8"), encoding="utf-8")
    inside = tree / "core-staff/agents/memory_arms/scorecard.memory.yml"
    inside.unlink()
    inside.symlink_to(outside)
    _, problems = evals.discover([tree])
    assert any("outside the suite's directory" in p for p in problems), problems


def test_memory_arms_on_a_profile_without_consolidation_are_refused(tree):
    _edit(tree / (AGENT + ".spec.yml"), CONSOLIDATION, "")
    _, problems = evals.discover([tree])
    assert any("no memory_consolidation" in p for p in problems), problems
