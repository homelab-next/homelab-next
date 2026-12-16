# SPDX-License-Identifier: Apache-2.0
"""``hnx risk``: the commands, their exit codes, what they print, and what they must not touch."""

from __future__ import annotations

import ast
import json
import re
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

from homelabnext import cli as hnx
from homelabnext.risk import cli as rcli
from homelabnext.risk.settings import SettingsError, settings_from
from tests.risk.rig import DAY1, H, Lake, expected_file, settings_file


def call(capsys, args, lake=None, clock=None):
    code = rcli.main(
        args,
        open_lake=lambda s: lake if lake is not None else pytest.fail("the lake was opened"),
        clock=clock or (lambda: DAY1),
    )
    out = capsys.readouterr()
    return code, out.out, out.err


@pytest.fixture
def env(tmp_path):
    expected_file(tmp_path, "host-a", "host-b", "host-c")
    return tmp_path, str(settings_file(tmp_path))


def world():
    lake = Lake()
    lake.archive("host-a", DAY1 - H)
    lake.archive("host-b", DAY1 - H)
    lake.archive("host-c", DAY1 - timedelta(hours=20))
    lake.finding("host-a", DAY1 - 2 * H, rule="r1", title="brute force")
    lake.finding("host-a", DAY1 - H, rule="r2", techs=("T1059",), title="shell")
    return lake


def test_run_prints_one_json_summary_and_the_read_commands_never_open_the_lake(env, capsys):
    _, cfg = env
    code, out, _ = call(capsys, ["run", "--config", cfg, "--now", DAY1.isoformat()], world())
    summary = json.loads(out)
    assert code == 0 and summary["ok"] and summary["scored"] == 2
    assert summary["blind"] == ["host-c"] and summary["coverage"]["dark"] == 1
    assert set(summary["highest"]) == {"24", "168"} and summary["attack_version"]
    for args in (["top"], ["explain", "host-a"], ["coverage"]):
        call(capsys, [*args, "--config", cfg])  # a lake open here would fail the test


def test_top_lists_blind_hosts_first_then_scores(env, capsys):
    _, cfg = env
    call(capsys, ["run", "--config", cfg], world())
    code, out, _ = call(capsys, ["top", "--config", cfg])
    assert code == 0
    assert out.index("host-c") < out.index("host-a") < out.index("host-b")
    assert "NO SCORE (this is not zero)" in out and "seen, no finding in the window" in out
    code, out, _ = call(capsys, ["top", "--config", cfg, "--window", "168", "--json"])
    doc = json.loads(out)
    by = {s["entity"]: s for s in doc["scores"]}
    assert doc["window_hours"] == 168 and [b["entity"] for b in doc["blind"]] == ["host-c"]
    assert set(by) == {"host-a", "host-b"} and by["host-b"]["value"] == 0.0
    assert by["host-a"]["breadth"] == 2 and by["host-a"]["factor"] == 1.5
    assert {c["rule"] for c in by["host-a"]["contributions"]} == {"siem:r1", "siem:r2"}


def test_explain_prints_a_tree_that_adds_up(env, capsys):
    _, cfg = env
    call(capsys, ["run", "--config", cfg], world())
    code, out, _ = call(capsys, ["explain", "HOST-A", "--config", cfg, "--window", "24"])
    assert code == 0 and "brute force" in out and "T1110" in out and "credential-access" in out
    assert "(the same)" in out
    head = re.search(r"score ([\d.]+) = points ([\d.]+) x breadth factor ([\d.]+)", out)
    value, points, factor = map(float, head.groups())
    assert abs(points * factor - value) < 0.02
    tactic_lines = [ln for ln in out.splitlines() if re.match(r"  \S", ln)]
    assert abs(sum(float(ln.split()[-1]) for ln in tactic_lines) - points) < 0.02
    rule_points = [float(m) for m in re.findall(r"siem:\S+\s+([\d.]+) pts", out)]
    assert abs(sum(rule_points) - points) < 0.02


def test_explain_of_a_dark_host_says_no_score_and_exits_one(env, capsys):
    _, cfg = env
    call(capsys, ["run", "--config", cfg], world())
    code, out, err = call(capsys, ["explain", "host-c", "--config", cfg])
    assert code == 1 and out == "" and "no score" in err and "never a score of zero" in err
    code, _, err = call(capsys, ["explain", "nobody", "--config", cfg])
    assert code == 1 and "no such entity" in err


def test_coverage_exits_one_when_a_host_is_blind(env, capsys):
    _tmp, cfg = env
    call(capsys, ["run", "--config", cfg], world())
    code, out, _ = call(capsys, ["coverage", "--config", cfg])
    assert code == 1 and "dark" in out and out.index("host-c") < out.index("host-a")
    code, out, _ = call(capsys, ["coverage", "--config", cfg, "--json"])
    assert code == 1 and json.loads(out)["blind"] == ["host-c"]
    lake = world()
    lake.archive("host-c", DAY1 - H)
    call(capsys, ["run", "--config", cfg], lake)
    code, _, _ = call(capsys, ["coverage", "--config", cfg])
    assert code == 0


def test_nothing_run_yet_is_a_finding_not_a_clean_bill(env, capsys):
    _, cfg = env
    for args in (["coverage"], ["top"], ["explain", "host-a"]):
        code, _out, err = call(capsys, [*args, "--config", cfg])
        assert code == 1 and "nothing has run yet" in err


def test_a_failed_run_exits_one_and_a_second_start_exits_zero(env, capsys):
    _, cfg = env
    lake = world()
    lake.fail_findings = True
    code, out, err = call(capsys, ["run", "--config", cfg], lake)
    assert code == 1 and json.loads(out)["ok"] is False and "NOT ok" in err
    from homelabnext.risk.ledger import Ledger
    from homelabnext.risk.settings import load_settings

    with Ledger(load_settings(cfg).ledger_path).lock():
        code, out, err = call(capsys, ["run", "--config", cfg], world())
    assert code == 0 and "another run" in err


def test_backfill_command(env, capsys):
    _, cfg = env
    code, out, _ = call(capsys, ["backfill", "--config", cfg, "--hours", "30"], world())
    assert code == 0 and json.loads(out)["snapshots_by_window"]["168"] == 0
    code, _, err = call(capsys, ["backfill", "--config", cfg, "--hours", "5000"], world())
    assert code == 2 and "--hours" in err


def test_output_from_a_log_is_free_of_control_characters(env, capsys):
    _, cfg = env
    lake = world()
    lake.finding(
        "host-a", DAY1 - H, rule="r\x1b[2Jx", title="\x1b]0;owned\x07red\x1b[31m text\x85 here"
    )
    lake.archive("evil\x1b[1;31mname", DAY1 - H)
    call(capsys, ["run", "--config", cfg], lake)
    outputs = [
        call(capsys, ["top", "--config", cfg])[1],
        call(capsys, ["explain", "host-a", "--config", cfg, "--window", "168"])[1],
        call(capsys, ["coverage", "--config", cfg])[1],
    ]
    assert "red" in outputs[1] and "owned" in outputs[1]  # the words stay; only the controls go
    for text in outputs:
        assert not [ch for ch in text if ch != "\n" and (ord(ch) < 32 or 0x7F <= ord(ch) < 0xA0)]


def test_hnx_dispatches_risk(env, capsys):
    _, cfg = env
    assert hnx.main(["risk", "coverage", "--config", cfg]) == 1  # no ledger yet


# ------------------------------------------------------------------------------ settings
GOOD = {
    "lake": {
        "domain": "lake.example.com",
        "warehouse": "w",
        "catalog": "c",
        "credential_file": "/x/y",
    },
    "state_dir": "/var/lib/x",
    "expected": "/etc/x/expected.yml",
}


def test_defaults_come_from_the_dataclasses():
    from homelabnext.risk.intake import IntakeConfig
    from homelabnext.risk.score import Settings

    s = settings_from(GOOD)
    assert s.intake == IntakeConfig(catalog="c") and s.score == Settings()
    assert (s.silence_hours, s.stale_minutes, s.max_unlisted) == (6, 60, 50)
    assert s.ledger_path == Path("/var/lib/x/ledger.db")


def test_the_whole_file_is_read(tmp_path):
    doc = {
        **GOOD,
        "intake": {"min_severity": 3, "span_hours": 4, "unattributed_rules": ["siem:noise"]},
        "coverage": {"silence_hours": 12, "stale_minutes": 30, "max_unlisted": 5},
        "score": {
            "confidence": 0.3,
            "rule_confidence": {"siem:r1": 0.9},
            "rule_weight": {"siem:r1": 7},
            "weights": {"1": 1, 4: 100},
            "half_life_hours": {"discovery": 6},
            "tactic_cap": 50,
        },
    }
    path = tmp_path / "s.json"
    path.write_text(json.dumps(doc))
    s = rcli.load_settings(path)
    assert s.intake.min_severity == 3 and s.intake.unattributed_rules == {"siem:noise"}
    assert s.score.weight_by_severity[1] == 1 and s.score.weight_by_severity[4] == 100
    assert s.score.weight_by_severity[2] == 15  # merged over the defaults
    assert s.score.half_life_hours["discovery"] == 6 and s.score.half_life_hours["impact"] == 48
    assert s.score.rule_weight == {"siem:r1": 7} and s.score.tactic_cap == 50
    assert s.score_digest != settings_from(GOOD).score_digest


@pytest.mark.parametrize(
    "change, message",
    [
        ({"typo": 1}, "unknown key(s): typo"),
        ({"intake": {"min_sev": 2}}, "unknown key(s) in intake: min_sev"),
        ({"coverage": {"silence": 2}}, "in coverage: silence"),
        ({"score": {"tactic_capp": 2}}, "in score: tactic_capp"),
        ({"lake": {**GOOD["lake"], "pasword": "x"}}, "in lake: pasword"),
        ({"score": {"half_life_hours": {"dicovery": 3}}}, "not a tactic: dicovery"),
        ({"score": {"weights": {"9": 3}}}, "severity 1 to 5"),
        ({"score": {"confidence": 2}}, "between 0 and 1"),
        ({"intake": {"span_hours": 7}}, "span_hours"),
        ({"intake": {"span_hours": "6"}}, "is a number"),
        ({"intake": {"min_severity": True}}, "is a number"),
        ({"coverage": {"stale_minutes": 0}}, "positive"),
        ({"state_dir": None}, "state_dir"),
    ],
)
def test_an_unknown_or_bad_setting_is_refused(change, message):
    with pytest.raises(SettingsError, match=re.escape(message)):
        settings_from({**GOOD, **change})


def test_a_required_key_missing_is_refused():
    with pytest.raises(SettingsError, match="expected is required"):
        settings_from({k: v for k, v in GOOD.items() if k != "expected"})
    with pytest.raises(SettingsError, match=re.escape("lake.credential_file is required")):
        settings_from(
            {**GOOD, "lake": {k: v for k, v in GOOD["lake"].items() if k != "credential_file"}}
        )


def test_the_command_refuses_an_unknown_setting_with_exit_two(tmp_path, capsys):
    path = tmp_path / "s.yml"
    path.write_text(yaml.safe_dump({**GOOD, "surprise": 1}))
    code, _, err = call(capsys, ["top", "--config", str(path)])
    assert code == 2 and "surprise" in err


# ------------------------------------------------------------------------------ boundaries
FORBIDDEN = re.compile(
    r"notify|webhook|publish|event|sender|push|smtp|slack|mail|urllib|requests|http", re.I
)


def test_nothing_in_the_package_can_notify_or_publish():
    root = Path(rcli.__file__).parent
    bad = []
    for path in sorted(root.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names: list[str] = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or "", *(a.name for a in node.names)]
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names = [node.name]
            bad += [f"{path.name}: {n}" for n in names if FORBIDDEN.search(n)]
    assert not bad, bad


# ------------------------------------------------------------------------------ the ledger hooks
def test_check_loads_the_settings_and_the_list_and_touches_nothing(env, capsys):
    tmp, cfg = env
    code, out, _ = call(capsys, ["check", "--config", cfg])
    assert code == 0 and out.startswith("ok: 3 expected hosts (0 declared without a sensor)")
    assert not (tmp / "state").exists()  # no ledger was made
    (tmp / "expected.yml").write_text("[]")
    code, _, err = call(capsys, ["check", "--config", cfg])
    assert code == 2 and "empty" in err


def test_export_and_restore_round_trip_through_a_consistent_copy(env, capsys):
    tmp, cfg = env
    code, _, err = call(capsys, ["export", "--config", cfg, "--out", str(tmp / "copy.db")])
    assert code == 0 and "no ledger yet" in err and not (tmp / "copy.db").exists()
    call(capsys, ["run", "--config", cfg], world())
    code, out, _ = call(capsys, ["export", "--config", cfg, "--out", str(tmp / "copy.db")])
    info = json.loads(out)
    assert code == 0 and info["runs"] == 1 and len(info["sha256"]) == 64
    assert (tmp / "copy.db").stat().st_mode & 0o777 == 0o600
    # a ledger that holds runs is never overwritten; an empty one takes the copy
    code, _, err = call(capsys, ["restore", "--config", cfg, "--from", str(tmp / "copy.db")])
    assert code == 2 and "would lose them" in err
    for f in (tmp / "state").glob("ledger.db*"):
        f.unlink()
    code, out, _ = call(capsys, ["restore", "--config", cfg, "--from", str(tmp / "copy.db")])
    assert code == 0 and json.loads(out) == {"restored_runs": 1}
    code, out, _ = call(capsys, ["top", "--config", cfg, "--json"])
    assert {s["entity"] for s in json.loads(out)["scores"]} == {"host-a", "host-b"}
    (tmp / "bad.db").write_text("this is not a database")
    for f in (tmp / "state").glob("ledger.db*"):
        f.unlink()
    code, _, err = call(capsys, ["restore", "--config", cfg, "--from", str(tmp / "bad.db")])
    assert code == 2 and "not a usable ledger" in err
