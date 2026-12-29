# SPDX-License-Identifier: Apache-2.0
"""``hnx recovery drills check``: stale, failing, never-drilled and overdue records."""

from __future__ import annotations

import copy
import datetime
import json
from pathlib import Path

import pytest
import yaml

from homelabnext.recovery import drills

ROOT = Path(__file__).resolve().parents[2]
NOW = "2026-11-22T12:00:00Z"
D30, D90 = datetime.timedelta(days=30), datetime.timedelta(days=90)


def now():
    return drills._ts(NOW)


def ago(days):
    return (now() - datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def states(doc, **kw):
    return {i: s for i, s, _ in drills.check(doc, now(), D30, D90, **kw)}


def test_recent_overdue_stale_and_never_verified_are_ok_warn_fail_fail():
    doc = {
        "guests": {
            "a": {"last_verified": ago(3)},
            "b": {"last_verified": ago(45)},
            "c": {"last_verified": ago(120)},
            "d": {"last_failure": ago(1)},
        }
    }
    assert states(doc) == {"a": "ok", "b": "warn", "c": "fail", "d": "fail"}


def test_a_failure_after_the_last_verified_drill_fails_and_a_verified_one_after_a_failure_recovers():
    assert states(
        {"guests": {"a": {"last_verified": ago(5), "last_failure": ago(1), "failure": "x"}}}
    ) == {"a": "fail"}
    assert states({"guests": {"a": {"last_verified": ago(1), "last_failure": ago(5)}}}) == {
        "a": "ok"
    }


def test_a_required_guest_with_no_record_fails():
    assert states({"guests": {}}, require=["guest:x"]) == {"guest:x": "fail"}


def test_export_restores_are_required_and_a_stale_one_is_a_warning_not_a_fail():
    doc = {
        "guests": {"a": {"last_verified": ago(1)}},
        "services": {"db": {"last_verified": ago(2)}, "old": {"last_verified": ago(200)}},
    }
    got = states(doc, require_export=1)
    assert got["export:db"] == "ok" and got["export:old"] == "warn" and "export-restores" not in got
    assert (
        states({"guests": {"a": {"last_verified": ago(1)}}}, require_export=1)["export-restores"]
        == "fail"
    )


@pytest.mark.parametrize("doc", [[], {}, {"guests": []}, "x"])
def test_records_with_no_guests_mapping_are_an_error_not_a_pass(doc):
    with pytest.raises(ValueError):
        drills.check(doc, now(), D30, D90)


def run(tmp_path, doc, *extra):
    p = tmp_path / "drills.json"
    p.write_text(json.dumps(doc))
    return drills.main(["check", "--records", str(p), "--now", NOW, *extra])


def test_the_command_exits_by_the_worst_row_and_strict_counts_warnings(tmp_path, capsys):
    ok = {"guests": {"a": {"last_verified": ago(2)}}}
    assert run(tmp_path, ok) == 0
    warn = {"guests": {"a": {"last_verified": ago(40)}}}
    assert run(tmp_path, warn) == 0 and run(tmp_path, warn, "--strict") == 1
    assert run(tmp_path, {"guests": {"a": {"last_verified": ago(95)}}}) == 1
    assert "FAIL" in capsys.readouterr().out


def test_a_missing_file_a_bad_duration_or_a_bad_time_is_a_usage_error(tmp_path):
    assert drills.main(["check", "--records", str(tmp_path / "no.json")]) == 2
    assert run(tmp_path, {"guests": {}}, "--max-age", "90") == 2
    assert drills.main(["check", "--records", str(tmp_path / "x"), "--now", "yesterday"]) == 2


def _registry(tmp_path, dump=True, entry=True):
    doc = yaml.safe_load((ROOT / "examples/services.yml").read_text())
    for row in doc["services"].values():
        row.pop("recovery", None)
    if entry:
        rec = {"engine": "sql", "method": "pg-dump", "schedule": "24h", "retain": 14}
        rec |= {"rto": "1h", "rpo": "24h"}
        if dump:
            rec["dump"] = {"app": "catalog", "job": "postgres"}
        doc["services"]["lake-catalog"]["recovery"] = {"catalog-db": rec}
    path = tmp_path / "services.yml"
    path.write_text(yaml.safe_dump(doc))
    return path


def _records(took=600, **guest):
    export = {"kind": "export", "source": "export", "guest": "vm:1", "snapshot": "s1"}
    row = {"last_verified": ago(3), "snapshot": "s1", "duration_s": took, **guest}
    return {"guests": {"vm:1": row}, "services": {"catalog": {**export, "last_verified": ago(3)}}}


def _run(tmp_path, flag, doc, **kw):
    records = tmp_path / "drills.json"
    records.write_text(json.dumps(doc))
    argv = ["check", "--records", str(records), flag, str(_registry(tmp_path, **kw))]
    return drills.main(argv, clock=now)


def test_records_with_no_guest_are_not_a_pass(tmp_path):
    records = tmp_path / "drills.json"
    records.write_text('{"guests": {}, "services": {}}')
    assert drills.main(["check", "--records", str(records)], clock=now) == 1


@pytest.mark.parametrize("flag", ["--rto", "--exports"])
def test_a_drilled_export_within_its_rto_passes(tmp_path, flag):
    assert _run(tmp_path, flag, _records()) == 0


def _with_service(doc, **record):
    rec = {"kind": "service", "verified": True, "last_verified": ago(3), "duration": 900, **record}
    doc["services"]["lake-catalog"] = {"service": rec}
    return doc


def test_the_time_of_a_service_drill_counts_before_the_guest_restores(tmp_path, capsys):
    assert _run(tmp_path, "--rto", _with_service(_records(took=3601))) == 0
    assert "the service drill's restore took 900 s (rto 1h)" in capsys.readouterr().out
    assert _run(tmp_path, "--rto", _with_service(_records(took=5), duration=3601)) == 1
    assert "the drill took 3601 s (rto 1h)" in capsys.readouterr().out


@pytest.mark.parametrize(
    "record",
    [
        {"duration": None},
        {"duration": True},
        {"last_failure": ago(1), "failure": "rto-exceeded: it took longer", "verified": False},
        {"last_verified": ago(400)},
        {"last_verified": ago(-3)},
    ],
    ids=["no-time", "a-boolean", "failed-later", "too-old", "from-the-future"],
)
def test_a_service_drill_that_gives_no_good_answer_is_not_replaced_by_the_floor(tmp_path, record):
    assert _run(tmp_path, "--rto", _with_service(_records(), **record)) == 1


def test_a_service_drill_that_proved_nothing_leaves_the_floor(tmp_path, capsys):
    record = {"outcome": "not-proven", "last_not_proven": ago(1), "verified": False}
    assert _run(tmp_path, "--rto", _with_service(_records(), **record)) == 0
    assert "restore and checks took 600 s (rto 1h)" in capsys.readouterr().out


def test_a_service_drill_answers_f14_for_an_entry_without_an_export_job_and_not_x07(tmp_path):
    doc = _with_service(_records())
    assert _run(tmp_path, "--rto", doc, dump=False) == 0
    assert _run(tmp_path, "--exports", doc, dump=False) == 1


def test_a_drill_longer_than_the_rto_fails_f14_and_not_x07(tmp_path, capsys):
    assert _run(tmp_path, "--rto", _records(took=3601)) == 1
    assert "took 3601 s (rto 1h)" in capsys.readouterr().out
    assert _run(tmp_path, "--exports", _records(took=3601)) == 0


@pytest.mark.parametrize(
    "guest",
    [{"duration_s": None}, {"duration_s": "5"}, {"duration_s": True}, {"snapshot": "s0"}],
)
def test_an_rto_with_no_measured_time_is_not_judged_and_fails(tmp_path, capsys, guest):
    doc = _records()
    doc["guests"]["vm:1"].update(guest)
    assert _run(tmp_path, "--rto", doc) == 1
    assert "not judged" in capsys.readouterr().out


@pytest.mark.parametrize("flag", ["--rto", "--exports"])
def test_nothing_to_read_fails(tmp_path, flag):
    none = _records()
    none["services"] = {}
    assert _run(tmp_path, flag, none) == 1
    assert _run(tmp_path, flag, _records(), dump=False) == 1
    assert _run(tmp_path, flag, _records(), entry=False) == 1


@pytest.mark.parametrize("flag", ["--rto", "--exports"])
def test_a_later_failed_drill_of_the_guest_or_a_stale_one_fails(tmp_path, flag):
    assert _run(tmp_path, flag, _records(last_failure=ago(1), failure="bad checksum")) == 1
    stale = _records()
    stale["services"]["catalog"]["last_verified"] = ago(120)
    assert _run(tmp_path, flag, stale) == 1


@pytest.mark.parametrize("flag", ["--rto", "--exports"])
@pytest.mark.parametrize(
    "change",
    [
        {"snapshot": "s0"},
        {"snapshot": None},
        {"guest": ["1"]},
        {"guest": "vm:2"},
        {"guest": None},
    ],
)
def test_an_export_record_of_another_drill_or_of_no_known_guest_fails(tmp_path, flag, change):
    doc = _records()
    doc["services"]["catalog"].update(change)
    assert _run(tmp_path, flag, doc) == 1


@pytest.mark.parametrize("flag", ["--rto", "--exports"])
def test_two_rows_naming_one_export_are_not_judged(tmp_path, capsys, flag):
    path = _registry(tmp_path)
    doc = yaml.safe_load(path.read_text())
    other = doc["services"]["lake-query"]
    other["recovery"] = copy.deepcopy(doc["services"]["lake-catalog"]["recovery"])
    other["host"] = "mon-core"
    path.write_text(yaml.safe_dump(doc))
    records = tmp_path / "drills.json"
    records.write_text(json.dumps(_records()))
    assert drills.main(["check", "--records", str(records), flag, str(path)], clock=now) == 1
    assert capsys.readouterr().out.count("cannot tell them apart") == 2
