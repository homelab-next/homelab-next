# SPDX-License-Identifier: Apache-2.0
"""The baseline of which parent starts which child (invented hosts and programs only)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from rig import CAT, H, Lake, expected, expected_file, settings, settings_file

from homelabnext._sqlite import transaction
from homelabnext.risk.cli import main
from homelabnext.risk.ledger import Ledger
from homelabnext.risk.pairs import (
    PairsConfig,
    normalise,
    pairs_view,
    read_day_sql,
    render_pairs,
    update_pairs,
)
from homelabnext.risk.run import run_once

DAY = datetime(2026, 3, 1, tzinfo=UTC)
D = timedelta(days=1)
CFG = PairsConfig(learn_days=2, backfill_days=4, days_per_run=10)


def linux(lake, host, when, *, pid, ppid, exe, key="user_exec", serial=1):
    audit = {"pid": str(pid), "ppid": str(ppid), "exe": exe, "key": key, "id": str(serial)}
    if key:
        audit["execve"] = {"a0": exe.rsplit("/", 1)[-1]}
    lake.archive(host, when, json.dumps({"data": {"audit": audit}}))


def windows(lake, host, when, parent, child):
    win = {"eventdata": {"parentImage": parent, "image": child}}
    lake.archive(host, when, json.dumps({"data": {"win": win}}), "windows_eventchannel")


def arrived(lake, when):
    """Something else in the archive at ``when``: the days before it are complete."""
    lake.archive("host-z", when)


def update(lake, ledger, now, cfg=CFG, applies=None, change=None):
    arrived(lake, now - timedelta(minutes=1))
    return update_pairs(ledger, lake.query, lake, CAT, cfg, applies, change, now)


def one(view, host):
    return next(h for h in view["hosts"] if h["host"] == host)


def shell(lake, host, when, *children):
    """A shell (pid 10) that starts each child."""
    linux(lake, host, when, pid=10, ppid=1, exe="/usr/bin/bash")
    for i, child in enumerate(children):
        linux(lake, host, when + timedelta(seconds=i + 1), pid=20 + i, ppid=10, exe=child)


@pytest.mark.parametrize(
    ("path", "name"),
    [
        ("/usr/bin/python3.13", "python<n>"),
        ("/var/lib/docker/overlay2/0a1b2c3d4e5f6a7b/merged/usr/bin/curl", "curl"),
        (r"C:\\Program Files\\App\\12.0.1\\Tool.exe", "tool.exe"),
        (r"C:\Temp\is-A1B2C.tmp", "<tmp>.tmp"),
        ("/opt/app/worker-9f8e7d6c5b4a", "worker-<id>"),
        ("/memfd:runc_cloned:/proc/self/exe (deleted)", "memfd"),
        ("/usr/bin/deadbeef", "deadbeef"),
        ("", "?"),
        (None, "?"),
    ],
)
def test_normalise(path, name):
    assert normalise(path) == name


def test_learning_then_only_the_new_pair(tmp_path):
    lake, ledger = Lake(), Ledger(tmp_path / "l.db")
    for d in range(3):
        shell(lake, "host-a", DAY + d * D + 9 * H, "/usr/bin/ls")
    shell(lake, "host-a", DAY + 3 * D + 9 * H, "/usr/bin/ls", "/usr/bin/nc")
    out = update(lake, ledger, DAY + 4 * D + 3 * H)
    assert out["ok"], out["error"]
    assert out["days_read"] == ["2026-03-01", "2026-03-02", "2026-03-03", "2026-03-04"]
    host = one(pairs_view(ledger, CFG, []), "host-a")
    assert host["state"] == "measured"
    assert [(p["parent"], p["child"], p["day"]) for p in host["new"]] == [
        ("bash", "nc", "2026-03-04")
    ]
    # the day itself is not read twice
    assert update(lake, ledger, DAY + 4 * D + 4 * H)["days_read"] == []


def test_a_day_is_read_only_after_it_is_closed(tmp_path):
    lake, ledger = Lake(), Ledger(tmp_path / "l.db")
    out = update(lake, ledger, DAY + 4 * D + H)
    assert out["days_read"][-1] == "2026-03-03"


def test_the_parent_may_be_of_the_day_before_and_an_unknown_one_makes_no_pair(tmp_path):
    lake, ledger = Lake(), Ledger(tmp_path / "l.db")
    linux(lake, "host-a", DAY + 23 * H, pid=10, ppid=1, exe="/usr/bin/bash")
    linux(lake, "host-a", DAY + D + H, pid=11, ppid=10, exe="/usr/bin/id")
    linux(lake, "host-a", DAY + D + H, pid=12, ppid=999, exe="/usr/bin/nc")
    update(lake, ledger, DAY + 4 * D + 3 * H)
    cfg = PairsConfig(learn_days=1, backfill_days=4)
    pairs = one(pairs_view(ledger, cfg, [], days=4), "host-a")["new"]
    assert [(p["parent"], p["child"]) for p in pairs] == [("bash", "id")]


def test_a_host_that_records_only_single_programs_is_not_measured(tmp_path):
    lake, ledger = Lake(), Ledger(tmp_path / "l.db")
    linux(lake, "host-b", DAY + H, pid=5, ppid=4, exe="/usr/bin/sudo", key="hnx-privilege")
    windows(lake, "win-a", DAY + H, r"C:\\x\\explorer.exe", r"C:\\x\\cmd.exe")
    update(lake, ledger, DAY + D + 3 * H, PairsConfig(learn_days=1, backfill_days=1))
    view = pairs_view(ledger, CFG, ["host-b", "win-a"])
    assert one(view, "host-b")["state"] == "not measured"
    assert one(view, "win-a")["state"] == "learning"
    text = render_pairs(view)
    assert "not measured (1): host-b" in text
    assert "host-b: 0 new" not in text


def test_a_start_inside_a_rollout_is_not_new_until_it_happens_outside_one(tmp_path):
    lake = Lake()
    now = DAY + 5 * D + 3 * H
    when = DAY + 3 * D + 9 * H
    applies = tmp_path / "applies.jsonl"
    applies.write_text(
        json.dumps(
            {
                "host": "host-a",
                "started": (when - timedelta(minutes=5)).isoformat(),
                "finished": (when + timedelta(minutes=5)).isoformat(),
                "id": "1",
            }
        )
    )
    for d in range(3):
        shell(lake, "host-a", DAY + d * D + 9 * H, "/usr/bin/ls")
    shell(lake, "host-a", when, "/usr/bin/nc")
    cfg = settings(
        tmp_path,
        expected_change={"applies_file": str(applies)},
        process_pairs={"learn_days": 2, "backfill_days": 5, "days_per_run": 10},
    )
    ledger = Ledger(tmp_path / "l.db")
    arrived(lake, now - H)
    result = run_once(cfg, ledger, lake, expected("host-a"), now=now)
    assert result.summary["process_pairs"]["ok"], result.summary["process_pairs"]
    assert one(pairs_view(ledger, cfg.process_pairs, [], days=5), "host-a")["new"] == []
    shell(lake, "host-a", DAY + 5 * D + 9 * H, "/usr/bin/nc")
    arrived(lake, now + D - H)
    run_once(cfg, ledger, lake, expected("host-a"), now=now + D)
    new = one(pairs_view(ledger, cfg.process_pairs, [], days=1), "host-a")["new"]
    assert [p["child"] for p in new] == ["nc"]


def test_the_pair_limit_is_said(tmp_path):
    lake, ledger = Lake(), Ledger(tmp_path / "l.db")
    cfg = PairsConfig(learn_days=1, backfill_days=2, days_per_run=10, max_pairs_per_host=100)
    for d in range(2):
        shell(lake, "host-a", DAY + d * D + H, *(f"/bin/p{'x' * i}{'y' * d}" for i in range(120)))
    update(lake, ledger, DAY + 2 * D + 3 * H, cfg)
    host = one(pairs_view(ledger, cfg, []), "host-a")
    assert host["state"] == "capped"
    assert "at the pair limit" in render_pairs(pairs_view(ledger, cfg, []))


def test_a_read_that_fails_fails_the_run_and_is_read_again(tmp_path):
    lake = Lake()
    cfg = settings(tmp_path, process_pairs={"backfill_days": 1})
    ledger = Ledger(tmp_path / "l.db")
    real = lake.query

    def query(sql, params=None):
        if "row_number" in sql:
            raise RuntimeError("the engine said no")
        return real(sql, params)

    lake.query = query
    arrived(lake, DAY + D + 2 * H)
    result = run_once(cfg, ledger, lake, expected("host-a"), now=DAY + D + 3 * H)
    assert not result.ok
    assert "the engine said no" in result.summary["process_pairs"]["error"]
    lake.query = real
    again = run_once(cfg, ledger, lake, expected("host-a"), now=DAY + D + 4 * H)
    assert again.summary["process_pairs"]["days_read"] == ["2026-03-01"]


def test_switched_off_reads_nothing(tmp_path):
    lake = Lake()
    cfg = settings(tmp_path)
    result = run_once(cfg, Ledger(tmp_path / "l.db"), lake, expected("host-a"), now=DAY)
    assert "process_pairs" not in result.summary
    assert not any("row_number" in s for s in lake.statements)


def test_the_command(tmp_path, capsys):
    expected_file(tmp_path, "host-a")
    lake = Lake()
    shell(lake, "host-a", DAY + H, "/usr/bin/ls")
    off = settings_file(tmp_path)
    assert main(["pairs", "--config", str(off)]) == 2
    path = settings_file(tmp_path, process_pairs={"backfill_days": 1})
    args = ["--config", str(path), "--now", (DAY + D + 3 * H).isoformat()]
    arrived(lake, DAY + D + H)
    main(["run", *args], open_lake=lambda s: lake)
    capsys.readouterr()
    assert main(["pairs", "--config", str(path)]) == 0
    assert "host-a: learning, 1 of 7 days" in capsys.readouterr().out


@pytest.mark.parametrize("bad", [{"process_keys": []}, {"process_keys": ["a'b"]}, {"learns": 1}])
def test_bad_settings_are_refused(tmp_path, bad):
    with pytest.raises(ValueError):
        settings(tmp_path, process_pairs=bad)


def test_the_later_of_two_records_of_one_millisecond_is_the_parent(tmp_path):
    lake, ledger = Lake(), Ledger(tmp_path / "l.db")
    linux(lake, "host-a", DAY + H, pid=10, ppid=1, exe="/usr/bin/python3", serial=8)
    linux(lake, "host-a", DAY + H, pid=10, ppid=1, exe="/usr/bin/env", serial=7)
    linux(lake, "host-a", DAY + 2 * H, pid=11, ppid=10, exe="/usr/bin/id")
    update(lake, ledger, DAY + D + 3 * H, PairsConfig(learn_days=1, backfill_days=1))
    with transaction(ledger.path) as db:
        assert db.execute("SELECT parent, child FROM process_pair").fetchall()[0][0] == "python<n>"


def test_a_host_with_no_known_parent_is_not_measured_and_4688_is_read(tmp_path):
    lake, ledger = Lake(), Ledger(tmp_path / "l.db")
    cfg = PairsConfig(learn_days=1, backfill_days=2, days_per_run=2)
    for d in range(2):
        linux(lake, "host-a", DAY + d * D + H, pid=11, ppid=999, exe="/usr/bin/id")
        win = {"parentProcessName": r"C:\\x\\a.exe", "newProcessName": r"C:\\x\\b.exe"}
        event = json.dumps({"data": {"win": {"eventdata": win}}})
        lake.archive("win-a", DAY + d * D + H, event, "windows_eventchannel")
    update(lake, ledger, DAY + 2 * D + 3 * H, cfg)
    view = pairs_view(ledger, cfg, [])
    assert one(view, "host-a")["state"] == "not measured"
    assert one(view, "win-a")["state"] == "measured"
    assert "win-a: 0 new; 0 of 1 starts without a known parent" in render_pairs(view)


def test_a_day_the_archive_has_nothing_after_is_left_for_later(tmp_path):
    lake, ledger = Lake(), Ledger(tmp_path / "l.db")
    shell(lake, "host-a", DAY + H, "/usr/bin/ls")
    cfg = PairsConfig(backfill_days=1)
    out = update_pairs(ledger, lake.query, lake, CAT, cfg, None, None, DAY + D + 3 * H)
    assert out["ok"] and out["days_read"] == [] and out["days_left"] == 1
    assert update(lake, ledger, DAY + D + 4 * H, cfg)["days_read"] == ["2026-03-01"]


def test_an_audit_serial_that_is_no_number_does_not_fail_the_day(tmp_path):
    class Engine:
        sql_dialect = "struct"

    # the engine of the lake refuses CAST of a text that is no number, and with it the whole day
    sql = read_day_sql(Engine(), CAT, CFG)
    assert """TRY_CAST(json_extract_scalar("raw", '$.data.audit.id') AS bigint)""" in sql
    lake, ledger = Lake(), Ledger(tmp_path / "l.db")
    linux(lake, "host-a", DAY + H, pid=10, ppid=1, exe="/usr/bin/bash", serial="none")
    linux(lake, "host-a", DAY + 2 * H, pid=11, ppid=10, exe="/usr/bin/id")
    out = update(lake, ledger, DAY + D + 3 * H, PairsConfig(learn_days=1, backfill_days=1))
    assert out["ok"] and out["days_read"] == ["2026-03-01"]
