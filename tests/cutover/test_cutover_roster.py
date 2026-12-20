# SPDX-License-Identifier: Apache-2.0
"""The agent roster of record check (ADR-0043 decision 9, plan step 7)."""

import yaml

from homelabnext.cutover.cli import main
from homelabnext.cutover.roster import check_roster, load_roster
from tests.cutover.test_cutover import A, B, row, write

AGENT = {
    "charter": "charters/x.md",
    "profile": "profiles/x.yml",
    "schedule": "on-demand",
    "row": A,
}
ROSTER = {
    "agents": [
        {"key": "triage", **AGENT},
        {"key": "digest", **AGENT},
        {"key": "old-helper", "status": "dropped", "reason": "replaced by the digest agent"},
    ]
}


def write_roster(tmp_path, doc=None):
    p = tmp_path / "roster-of-record.yml"
    p.write_text(yaml.safe_dump(doc or ROSTER))
    return p


def names(tmp_path, label, *items):
    p = tmp_path / f"{label}.txt"
    p.write_text("# names only\n" + "\n".join(items) + "\n")
    return p


def run(tmp_path, **lists):
    argv = ["roster", "check", str(write_roster(tmp_path))]
    for label, items in lists.items():
        argv += [f"--{label}", str(names(tmp_path, label, *items))]
    return main(argv)


def test_every_source_agrees_with_the_roster(tmp_path, capsys):
    every = {
        k: ["triage", "digest"] for k in ("charters", "profiles", "deployed", "hub", "keyring")
    }
    assert run(tmp_path, **every) == 0
    assert "3 agents, 0 problems" in capsys.readouterr().out


def test_a_name_only_one_source_has_fails(tmp_path, capsys):
    assert run(tmp_path, charters=["triage"], deployed=["triage", "stray"]) == 1
    out = capsys.readouterr().out
    assert "deployed: 'stray'" in out
    assert "charters" not in out


def test_a_dropped_name_with_a_reason_passes(tmp_path):
    assert run(tmp_path, hub=["old-helper", "triage"]) == 0


def test_a_dropped_name_without_a_reason_fails_the_schema(tmp_path):
    doc = {"agents": [{"key": "triage", **AGENT}, {"key": "old-helper", "status": "dropped"}]}
    assert main(["roster", "check", str(write_roster(tmp_path, doc))]) == 1


def test_a_renamed_key_is_refused_when_job_rows_cite_the_old_one(tmp_path, capsys):
    doc = {"agents": [{"key": "triage-v2", **AGENT}]}
    argv = ["roster", "check", str(write_roster(tmp_path, doc))]
    assert main([*argv, "--jobs", str(names(tmp_path, "jobs", "triage-v2"))]) == 0
    assert main([*argv, "--jobs", str(names(tmp_path, "jobs", "triage"))]) == 1
    assert "jobs: 'triage'" in capsys.readouterr().out


def test_a_keyring_name_the_roster_lacks_fails(tmp_path, capsys):
    assert run(tmp_path, keyring=["triage", "digest", "ghost"]) == 1
    assert "keyring: 'ghost'" in capsys.readouterr().out


def test_a_duplicate_key_and_an_unknown_ledger_row(tmp_path, capsys):
    doc = {"agents": [{"key": "triage", **AGENT}, {"key": "triage", **AGENT}]}
    _, probs = load_roster(write_roster(tmp_path, doc))
    assert any("listed twice" in p for p in probs)
    led = tmp_path / "ledger"
    led.mkdir()
    write(led, row(B))  # the roster's row A is not in this ledger
    argv = ["roster", "check", str(write_roster(tmp_path)), "--ledger", str(led)]
    assert main(argv) == 1
    assert f"row {A} is not a ledger row" in capsys.readouterr().out
    assert check_roster(ROSTER, {}, {A}) == []


def test_usage_errors(tmp_path):
    assert main(["roster", "check", str(tmp_path / "missing.yml")]) == 1
    assert main(["roster", "nope", "x"]) == 2
