# SPDX-License-Identifier: Apache-2.0
"""The network-sensor modules' health criteria (ADR-0049 step 10): a stopped capture fails its
criterion, a quiet network does not, and what cannot be measured is neither.  The modules are found
by the slot they fill."""

from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from homelabnext.compute.baselines import role_options
from tests.modules import network_monitor_module as monitor
from tests.modules import network_sensor_module as sensor

pytestmark = pytest.mark.static

ROOT = Path(__file__).resolve().parents[2]
NOW = 1_767_225_600.0
SETTINGS = {
    "stopped_minutes": 30,
    "drop_minutes": 60,
    "min_packets": 1000,
    "max_drop_ratio": 0.05,
}


def _check(module):
    path = module.MODULE / "checks" / f"{module.MID}-criteria.py"
    spec = importlib.util.spec_from_file_location(f"{module.MID}_criteria", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


IDS, MON = _check(sensor), _check(monitor)
RULES = f"{sensor.MID}.rules"


def _stamp(at: float) -> str:
    return dt.datetime.fromtimestamp(at, dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")


def _record(minutes_ago, packets, drops=0, uptime=None, loaded=100, failed=0):
    """One stats record of the engine's log, as it writes it (compact, cumulative counters)."""
    stats = {
        "uptime": 100_000 - minutes_ago * 60 if uptime is None else uptime,
        "capture": {"kernel_packets": packets, "kernel_drops": drops},
        "detect": {"engines": [{"rules_loaded": loaded, "rules_failed": failed}]},
    }
    doc = {"timestamp": _stamp(NOW - minutes_ago * 60), "event_type": "stats", "stats": stats}
    return json.dumps(doc, separators=(",", ":"))


def _ids(tmp_path, criterion, live, rotated=None, **over):
    eve = tmp_path / "eve.json"
    eve.write_text("".join(f"{line}\n" for line in live))
    if rotated is not None:
        (tmp_path / "eve.json.1").write_text("".join(f"{line}\n" for line in rotated))
    cfg = {
        **SETTINGS,
        "eve": str(eve),
        "rules": str(tmp_path / "rules" / RULES),
        "max_rules_age_hours": 72,
        "max_rules_failed": 0,
        **over,
    }
    (tmp_path / "criteria.json").write_text(json.dumps(cfg))
    args = ["--criterion", criterion, "--config", str(tmp_path / "criteria.json")]
    return IDS.main([*args, "--now", str(NOW)])


AGES = range(70, -1, -5)  # a record every five minutes, the last one now


def test_a_stopped_capture_fails_and_the_evidence_says_so(tmp_path, capsys):
    """The ADR's test.  The heartbeat goes on and the counter stands still."""
    assert _ids(tmp_path, "capture", [_record(m, 500) for m in AGES]) == 1
    assert "the capture stopped" in capsys.readouterr().out


def test_a_quiet_night_is_not_a_stopped_capture(tmp_path):
    # one packet in half an hour is a capture that sees
    assert _ids(tmp_path, "capture", [_record(m, 500 if m > 10 else 501) for m in AGES]) == 0


def test_a_log_that_stopped_being_written_is_a_stopped_capture(tmp_path):
    assert _ids(tmp_path, "capture", [_record(m, 900 - m) for m in range(90, 34, -5)]) == 1
    assert _ids(tmp_path, "capture", [_record(m, 900 - m) for m in range(90, 24, -5)]) == 0


def test_no_packet_yet_after_a_start_cannot_be_judged(tmp_path):
    lines = [_record(m, 0, uptime=600 - m * 60) for m in (10, 5, 0)]
    assert _ids(tmp_path, "capture", lines) == 100
    # but a first record that already counted packets is a capture that works
    assert _ids(tmp_path, "capture", [_record(0, 40, uptime=60)]) == 0


def test_a_counter_that_restarted_is_counted_from_nothing(tmp_path):
    lines = [_record(40, 9000, uptime=5000), _record(20, 7, uptime=60), _record(0, 7, uptime=1260)]
    assert _ids(tmp_path, "capture", lines) == 0


def test_the_rotated_log_is_read_when_the_live_one_is_new(tmp_path):
    old = [_record(m, 500) for m in range(70, 9, -5)]
    assert _ids(tmp_path, "capture", [_record(5, 500), _record(0, 500)], rotated=old) == 1


def test_reading_from_the_end_holds_across_blocks(tmp_path, monkeypatch):
    monkeypatch.setattr(IDS, "BLOCK", 7)
    assert _ids(tmp_path, "capture", [_record(m, 500) for m in AGES]) == 1


def test_no_log_cannot_be_measured(tmp_path):
    cfg = {**SETTINGS, "eve": str(tmp_path / "none"), "rules": "x"}
    (tmp_path / "criteria.json").write_text(json.dumps(cfg))
    args = ["--criterion", "capture", "--config", str(tmp_path / "criteria.json")]
    assert IDS.main([*args, "--now", str(NOW)]) == 100


@pytest.mark.parametrize(("minutes", "code"), [(1, 100), (31, 1)])
def test_a_log_without_a_record_is_judged_by_when_it_was_written(tmp_path, minutes, code):
    _ids(tmp_path, "capture", ["{half a li"])
    now = (tmp_path / "eve.json").stat().st_mtime + minutes * 60
    args = ["--criterion", "capture", "--config", str(tmp_path / "criteria.json")]
    assert IDS.main([*args, "--now", str(now)]) == code


def test_records_without_the_capture_counter_cannot_be_measured(tmp_path):
    lines = []
    for m in AGES:  # the whole window: it is not the short history that stops the judgement
        line = json.loads(_record(m, 1))
        del line["stats"]["capture"]
        lines.append(json.dumps(line, separators=(",", ":")))
    assert _ids(tmp_path, "capture", lines) == 100


def test_drops_are_judged_over_the_window_not_on_one_sample(tmp_path):
    # one heartbeat interval lost half its packets; the hour as a whole lost 2 %
    burst = [_record(m, (70 - m) * 2000, 0 if m > 5 else 2500) for m in AGES]
    assert _ids(tmp_path, "drops", burst) == 0
    steady = [_record(m, (70 - m) * 2000, (70 - m) * 200) for m in AGES]
    assert _ids(tmp_path, "drops", steady) == 1


def test_a_few_drops_of_a_few_packets_are_not_a_share(tmp_path):
    assert _ids(tmp_path, "drops", [_record(m, (70 - m) * 2, (70 - m)) for m in AGES]) == 0


def test_drops_need_a_recent_record_and_half_the_window(tmp_path):
    assert _ids(tmp_path, "drops", [_record(m, 90_000, 9000) for m in range(90, 39, -5)]) == 100
    short = [_record(m, 90_000 - m, 9000, uptime=900 - m * 60) for m in (10, 5, 0)]
    assert _ids(tmp_path, "drops", short) == 100


def test_old_and_missing_rules_fail_and_a_fetch_the_site_turned_off_does_not(tmp_path):
    rules = tmp_path / "rules"
    assert _ids(tmp_path, "rules-age", []) == 100  # no rules directory: the engine is not there
    rules.mkdir()
    assert _ids(tmp_path, "rules-age", []) == 1  # no ruleset
    (rules / RULES).write_text("alert\n")
    mtime = (rules / RULES).stat().st_mtime
    cfg = str(tmp_path / "criteria.json")
    for hours, code in ((71, 0), (73, 1)):
        args = ["--criterion", "rules-age", "--config", cfg, "--now", str(mtime + hours * 3600)]
        assert IDS.main(args) == code
    assert _ids(tmp_path, "rules-age", [], max_rules_age_hours=0) == 0


@pytest.mark.parametrize(("loaded", "failed", "code"), [(100, 0, 0), (100, 1, 1), (0, 0, 1)])
def test_rules_the_engine_could_not_load(tmp_path, loaded, failed, code):
    assert _ids(tmp_path, "rules-load", [_record(0, 1, loaded=loaded, failed=failed)]) == code


def test_the_rule_load_needs_a_recent_record_that_names_an_engine(tmp_path):
    assert _ids(tmp_path, "rules-load", [_record(45, 1, failed=3)]) == 100
    line = json.loads(_record(0, 1))
    del line["stats"]["detect"]
    assert _ids(tmp_path, "rules-load", [json.dumps(line, separators=(",", ":"))]) == 100


def _mon(tmp_path, criterion, captures):
    for slug, rows in captures.items():
        (tmp_path / slug).mkdir(exist_ok=True)
        if rows is not None:
            (tmp_path / slug / "stats.log").write_text(
                "".join(
                    json.dumps({"ts": NOW - m * 60, "pkts_proc": p, "pkts_dropped": d}) + "\n"
                    for m, p, d in rows
                )
            )
    cfg = {**SETTINGS, "log_root": str(tmp_path), "captures": list(captures)}
    (tmp_path / "criteria.json").write_text(json.dumps(cfg))
    args = ["--criterion", criterion, "--config", str(tmp_path / "criteria.json")]
    return MON.main([*args, "--now", str(NOW)])


BUSY = [(m, 500, 0) for m in AGES]
QUIET = [(m, 1 if m == 10 else 0, 0) for m in AGES]
DEAD = [(m, 500 if m > 35 else 0, 0) for m in AGES]


def test_a_stopped_monitor_capture_fails_and_a_quiet_one_does_not(tmp_path):
    assert _mon(tmp_path, "capture", {"a": QUIET}) == 0
    assert _mon(tmp_path, "capture", {"a": DEAD}) == 1
    assert _mon(tmp_path, "capture", {"a": [(m, 500, 0) for m in range(90, 34, -5)]}) == 1


def test_one_blind_capture_is_red_whatever_the_others_say(tmp_path, capsys):
    assert _mon(tmp_path, "capture", {"a": BUSY, "b": DEAD, "c": None}) == 1
    assert "b: no packet was counted" in capsys.readouterr().out
    assert _mon(tmp_path, "capture", {"a": BUSY, "c": None}) == 100


def test_a_monitor_that_has_just_started_cannot_be_judged(tmp_path):
    assert _mon(tmp_path, "capture", {"a": [(5, 0, 0), (0, 0, 0)]}) == 100
    assert _mon(tmp_path, "drops", {"a": [(5, 9000, 900), (0, 9000, 900)]}) == 100
    assert _mon(tmp_path, "drops", {"b": [(m, 9000, 900) for m in range(90, 39, -5)]}) == 100


def test_monitor_drops_over_the_window(tmp_path):
    burst = [(m, 2000, 1000 if m == 0 else 0) for m in AGES]
    assert _mon(tmp_path, "drops", {"a": burst}) == 0
    assert _mon(tmp_path, "drops", {"a": [(m, 1000, 100) for m in AGES]}) == 1
    assert _mon(tmp_path, "drops", {"a": [(m, 2, 1) for m in AGES]}) == 0


@pytest.mark.parametrize("module", [sensor, monitor], ids=["ids", "monitor"])
def test_the_module_contributes_its_criteria_and_its_role_writes_the_settings(module):
    manifest = yaml.safe_load((module.MODULE / "module.yml").read_text())
    assert {"file": "criteria/criteria.yml"} in manifest["contributes"]["invariants"]
    criteria = yaml.safe_load((module.MODULE / "criteria" / "criteria.yml").read_text())
    assert {c["runs_on"] for c in criteria["criteria"]} == {"sensor"}
    assert f"{module.MID}/capture-running" in {c["id"] for c in criteria["criteria"]}
    tasks = yaml.safe_load((module.ROLE_DIR / "tasks" / "criteria.yml").read_text())
    (written,) = [t["ansible.builtin.copy"] for t in tasks if "ansible.builtin.copy" in t]
    check = _check(module)
    assert written["dest"].endswith("/criteria.json")
    defaults = yaml.safe_load((module.ROLE_DIR / "defaults" / "main.yml").read_text())
    assert defaults[module.P + "criteria_config_dir"] == str(Path(check.CONFIG).parent)


def test_a_bound_role_a_module_ships_still_has_its_settings_checked():
    enroll = f"{sensor.MID}_enroll"
    assert "guests" in role_options(enroll, ROOT / "ansible" / "roles")


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("module", [sensor, monitor], ids=["ids", "monitor"])
def test_the_settings_the_role_writes_are_the_ones_the_check_reads(module, tmp_path):
    """The role's settings task, run; then the check on them: nothing is missing or mistyped."""
    given = {module.P + "criteria_config_dir": str(tmp_path / "cfg")}
    given[module.P + "criteria_manage_account"] = False
    if module is sensor:
        given[module.P + "log_dir"] = str(tmp_path / "log")
        given[module.P + "lib_dir"] = str(tmp_path / "lib")
        beat, rows = tmp_path / "log" / "eve.json", [_record(m, 5000 - m) for m in AGES]
        (tmp_path / "lib" / "rules").mkdir(parents=True)
        (tmp_path / "lib" / "rules" / RULES).write_text("alert\n")
    else:
        given[module.P + "log_root"] = str(tmp_path / "log")
        given[module.P + "capture_interfaces"] = [{"slug": "a", "interface": "mirror0"}]
        beat = tmp_path / "log" / "a" / "stats.log"
        rows = [json.dumps({"ts": NOW - m * 60, "pkts_proc": 500}) for m in AGES]
    beat.parent.mkdir(parents=True)
    beat.write_text("".join(f"{row}\n" for row in rows))
    play = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "tasks": [
                {"ansible.builtin.include_role": {"name": module.MID, "tasks_from": "criteria"}}
            ],
        }
    ]
    (tmp_path / "p.yml").write_text(yaml.safe_dump(play))
    (tmp_path / "v.json").write_text(json.dumps(given))
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-e", f"@{tmp_path / 'v.json'}", "p.yml"],
        capture_output=True,
        text=True,
        cwd=tmp_path,
        env={**os.environ, "ANSIBLE_ROLES_PATH": str(module.ROLE_DIR.parent)},
    )
    assert r.returncode == 0, r.stdout + r.stderr
    check = _check(module)
    criteria = sorted(check.CRITERIA)
    for criterion in criteria:
        args = ["--criterion", criterion, "--config", str(tmp_path / "cfg" / "criteria.json")]
        now = beat.stat().st_mtime if criterion == "rules-age" else NOW
        assert check.main([*args, "--now", str(now)]) == 0, criterion
