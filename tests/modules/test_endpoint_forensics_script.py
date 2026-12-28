# SPDX-License-Identifier: Apache-2.0
"""The endpoint-forensics role's host script (the server role's files):

* the allow-list catalog loads, and a catalog (or a running server's definition) that would hand
  the module's hunt principal an EXECVE artifact, a write, an artifact upload or an
  administrative permission is refused;
* the gate refuses an artifact that is not on the list and every kind of upload or execution;
* the hunt cycle starts one hunt per interval, collects it once, writes JSONL for the log
  pipeline atomically, and a failing server stops it with a non-zero exit;
* the export is a listed copy, the import refuses a tampered, linked or foreign source and never
  deletes what it replaces;
* the check reads the status file and tells could-not-measure (100) from fail (1).
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.modules.endpoint_forensics_module import MID
from tests.modules.endpoint_forensics_script import (
    CATALOG,
    CHECK,
    CYCLE,
    FILES,
    FakeServer,
    catalog_doc,
    catalog_names,
    load,
)

vr = load("hnx_cycle", CYCLE)
chk = load("hnx_check", CHECK)

NOW = 1_800_000_000.0
HUNT_ARTIFACTS = {
    "Linux.Sys.Crontab/CronTabs": [{"ClientId": "C.1", "Fqdn": "host-a", "User": "root"}]
}


def write_catalog(tmp_path: Path, doc: dict) -> Path:
    p = tmp_path / "catalog.yml"
    p.write_text(yaml.safe_dump(doc))
    return p


def cfg(tmp_path: Path, **kw) -> dict:
    c = {
        "docker_cli": "docker",
        "compose_file": str(tmp_path / "app" / "docker-compose.yml"),
        "service": MID,
        "api_config": f"/etc/{MID}/hunt.api.config.yaml",
        "server_config": f"/etc/{MID}/server.config.yaml",
        "principal": "hnx-hunt",
        "catalog": str(CATALOG),
        "state_dir": str(tmp_path / "state"),
        "results_dir": str(tmp_path / "results" / "hunts"),
        "status_file": str(tmp_path / "status" / "fleet.json"),
        "stale_after_minutes": 15,
        "min_clients": 1,
        "hunt_interval_hours": 24,
        "collect_after_minutes": 60,
    }
    c.update(kw)
    return c


# --- the catalog ---------------------------------------------------------------------------


def test_the_shipped_catalog_loads_and_names_only_collectable_artifacts():
    doc = vr.load_catalog(CATALOG)
    assert set(doc["principal"]["permissions"]) == {
        "ANY_QUERY", "COLLECT_CLIENT", "READ_RESULTS", "START_HUNT",
    }  # fmt: skip
    assert catalog_names() and len(catalog_names()) == len(set(catalog_names()))
    for entry in doc["artifacts"]:
        assert entry["required_permissions"] == []


@pytest.mark.parametrize(
    "mutate, why",
    [
        (lambda d: d["principal"]["permissions"].append("EXECVE"), "EXECVE"),
        (lambda d: d["principal"]["permissions"].append("FILESYSTEM_WRITE"), "FILESYSTEM_WRITE"),
        (lambda d: d["principal"]["permissions"].append("ARTIFACT_WRITER"), "ARTIFACT_WRITER"),
        (lambda d: d["principal"]["permissions"].append("SERVER_ADMIN"), "SERVER_ADMIN"),
        (lambda d: d["principal"]["permissions"].append("MADE_UP"), "MADE_UP"),
        (lambda d: d["artifacts"][0].update(required_permissions=["EXECVE"]), "EXECVE"),
        (lambda d: d["artifacts"].append(dict(d["artifacts"][0])), "twice"),
        (lambda d: d["artifacts"][0].update(name="not a name; rm -rf"), "name"),
        (lambda d: d["artifacts"][0].update(sources=["bad source'"]), "source"),
        (lambda d: d.update(schema="other/1"), "schema"),
        (lambda d: d.update(artifacts=[]), "artifacts"),
    ],
)
def test_a_catalog_that_widens_the_principal_is_refused(tmp_path, mutate, why):
    doc = copy.deepcopy(catalog_doc())
    mutate(doc)
    with pytest.raises(vr.CatalogError) as e:
        vr.load_catalog(write_catalog(tmp_path, doc))
    assert why in str(e.value)


def test_a_catalog_that_is_not_a_regular_file_is_refused(tmp_path):
    link = tmp_path / "link.yml"
    link.symlink_to(CATALOG)
    with pytest.raises(vr.CatalogError):
        vr.load_catalog(link)
    with pytest.raises(vr.CatalogError):
        vr.load_catalog(tmp_path / "missing.yml")


# --- the gate: collect only ------------------------------------------------------------------


def test_the_gate_allows_a_listed_artifact_and_refuses_everything_else():
    doc = vr.load_catalog(CATALOG)
    assert vr.gate(doc, "Linux.Sys.Crontab", "collect") == (True, "")
    assert vr.gate(doc, "Linux.Sys.Crontab", "hunt")[0] is True
    ok, why = vr.gate(doc, "Linux.Sys.BashShell", "collect")  # an EXECVE artifact, not listed
    assert not ok and "allow-list" in why
    for op in ("upload", "define", "exec", "write", "admin", "anything-else"):
        ok, why = vr.gate(doc, "Linux.Sys.Crontab", op)
        assert not ok, op


def test_the_live_definitions_must_not_need_more_than_the_principal_holds():
    doc = vr.load_catalog(CATALOG)
    clean = [
        {"name": n, "required_permissions": [], "implied_permissions": []} for n in catalog_names()
    ]
    assert vr.live_problems(doc, clean) == []
    exec_def = [dict(r) for r in clean]
    exec_def[0]["required_permissions"] = ["EXECVE"]
    assert any("EXECVE" in p for p in vr.live_problems(doc, exec_def))
    implied = [dict(r) for r in clean]
    implied[1]["implied_permissions"] = ["FILESYSTEM_WRITE"]
    assert any("FILESYSTEM_WRITE" in p for p in vr.live_problems(doc, implied))
    missing = clean[1:]
    assert any(
        catalog_names()[0] in p and "not defined" in p for p in vr.live_problems(doc, missing)
    )
    assert vr.live_problems(doc, []) and "no definitions" in vr.live_problems(doc, [])[0]


# --- the fleet --------------------------------------------------------------------------------


def test_summarize_counts_enrolled_and_recently_seen_clients():
    rows = [
        {"client_id": "C.1", "last_seen_at": int((NOW - 60) * 1e6)},
        {"client_id": "C.2", "last_seen_at": int((NOW - 7200) * 1e6)},
        {"client_id": "C.3", "last_seen_at": 0},
    ]
    s = vr.summarize_clients(rows, NOW, 15 * 60)
    assert s["clients_total"] == 3 and s["clients_fresh"] == 1
    assert s["newest_seen_age_s"] == 60
    assert vr.summarize_clients([], NOW, 900) == {
        "clients_total": 0, "clients_fresh": 0, "newest_seen_age_s": None,
    }  # fmt: skip


# --- the cycle ---------------------------------------------------------------------------------


def run_cycle(tmp_path, srv, now, **kw):
    return vr.cycle(cfg(tmp_path, **kw), srv, now)


def test_the_cycle_starts_one_hunt_and_records_the_fleet(tmp_path):
    srv = FakeServer(clients=[{"client_id": "C.1", "last_seen_at": int((NOW - 30) * 1e6)}])
    rc = run_cycle(tmp_path, srv, NOW)
    assert rc == 0
    status = json.loads((tmp_path / "status" / "fleet.json").read_text())
    assert status["schema"] == vr.STATUS_SCHEMA
    assert status["clients_total"] == 1 and status["clients_fresh"] == 1
    assert status["checked_at"] == NOW
    assert srv.hunts == 1
    hunt_vql = next(c for c in srv.calls if "hunt(description" in c)
    for name in catalog_names():
        assert name in hunt_vql
    # a second cycle inside the interval starts no hunt
    assert run_cycle(tmp_path, srv, NOW + 600) == 0
    assert srv.hunts == 1
    # one after the interval does
    assert run_cycle(tmp_path, srv, NOW + 25 * 3600) == 0
    assert srv.hunts == 2


def test_the_cycle_collects_a_finished_hunt_once_into_atomic_jsonl(tmp_path):
    srv = FakeServer(
        clients=[{"client_id": "C.1", "last_seen_at": int(NOW * 1e6)}],
        hunt_rows=HUNT_ARTIFACTS,
    )
    assert run_cycle(tmp_path, srv, NOW) == 0
    out = tmp_path / "results" / "hunts"
    assert not list(out.glob("*.jsonl"))  # not collectable yet
    assert run_cycle(tmp_path, srv, NOW + 61 * 60, hunt_interval_hours=240) == 0
    (f,) = sorted(out.glob("*.jsonl"))
    assert f.name == "hunts-H.TEST1.jsonl"
    rows = [json.loads(line) for line in f.read_text().splitlines()]
    assert rows and all(r["hunt_id"] == "H.TEST1" for r in rows)
    r = next(r for r in rows if r["artifact"] == "Linux.Sys.Crontab")
    assert r["client_id"] == "C.1" and r["hostname"] == "host-a" and r["row"]["User"] == "root"
    assert oct(f.stat().st_mode & 0o777) == "0o640"
    assert not [p for p in out.iterdir() if p.name.startswith(".")]  # no temp file left
    before = f.read_text()
    calls = len(srv.calls)
    assert run_cycle(tmp_path, srv, NOW + 120 * 60, hunt_interval_hours=240) == 0
    assert f.read_text() == before
    assert not any("FROM hunt_results" in c for c in srv.calls[calls:])  # collected once


def test_a_hunt_is_refused_when_the_server_defines_an_artifact_that_needs_exec(tmp_path):
    defs = [
        {"name": n, "required_permissions": [], "implied_permissions": []} for n in catalog_names()
    ]
    defs[0]["required_permissions"] = ["EXECVE"]
    srv = FakeServer(definitions=defs, clients=[])
    assert run_cycle(tmp_path, srv, NOW) == 1
    assert srv.hunts == 0
    status = json.loads((tmp_path / "status" / "fleet.json").read_text())
    assert any("EXECVE" in p for p in status["problems"])


def test_a_failing_server_is_a_failing_cycle_and_the_status_says_so(tmp_path):
    srv = FakeServer(fail=True)
    assert run_cycle(tmp_path, srv, NOW) == 1
    status = json.loads((tmp_path / "status" / "fleet.json").read_text())
    assert status["service_up"] is False and status["clients_total"] is None


def test_the_cycle_never_writes_through_a_link(tmp_path):
    srv = FakeServer(clients=[])
    target = tmp_path / "elsewhere.json"
    target.write_text("{}")
    (tmp_path / "status").mkdir()
    (tmp_path / "status" / "fleet.json").symlink_to(target)
    assert run_cycle(tmp_path, srv, NOW) == 1
    assert target.read_text() == "{}"


def status_of(tmp_path):
    return json.loads((tmp_path / "status" / "fleet.json").read_text())


def state_of(tmp_path):
    return json.loads((tmp_path / "state" / "hunts.json").read_text())["hunts"]


def mark_of(tmp_path, hunt="H.TEST1"):
    return json.loads((tmp_path / "state" / "marks" / f"{hunt}.json").read_text())


USERS, CRON = "Linux.Sys.Users", "Linux.Sys.Crontab/CronTabs"


def two_parts():
    return FakeServer(
        clients=[],
        hunt_rows={
            USERS: [{"ClientId": "C.1", "User": "root"}],
            CRON: [{"ClientId": "C.1", "Command": "a"}, {"ClientId": "C.1", "Command": "b"}],
        },
    )


def collect(tmp_path, srv, minutes, **kw):
    kw.setdefault("hunt_interval_hours", 240)
    return run_cycle(tmp_path, srv, NOW + minutes * 60, **kw)


def read_file(tmp_path, hunt="H.TEST1"):
    text = (tmp_path / "results" / "hunts" / f"hunts-{hunt}.jsonl").read_text()
    return text, [(r["artifact"], r["source"]) for r in map(json.loads, text.splitlines())]


def test_a_source_is_asked_by_its_full_name_and_its_rows_arrive(tmp_path):
    srv = two_parts()
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0
    _, parts = read_file(tmp_path)
    assert parts.count(("Linux.Sys.Crontab", "CronTabs")) == 2
    assert parts.count((USERS, "")) == 1
    assert not any("source=" in c for c in srv.calls)
    assert (
        mark_of(tmp_path).items()
        >= {"done": True, "tries": 0, "missing": [], "started": NOW}.items()
    )


def test_one_part_that_cannot_be_read_keeps_the_others_and_the_hunt_open(tmp_path):
    srv = two_parts()
    assert collect(tmp_path, srv, 0) == 0
    broken = f"artifact='{USERS}'"
    srv.broken[broken] = "hunt_results: the datastore is gone"
    assert collect(tmp_path, srv, 61) == 0
    first, parts = read_file(tmp_path)
    assert (USERS, "") not in parts and len(parts) == 2
    assert state_of(tmp_path)[0]["collected"] is False
    status = status_of(tmp_path)
    assert status["problems"] == [] and status["reading"]["try"] == 1
    assert USERS in status["reading"]["missing"][0]
    del srv.broken[broken]
    assert collect(tmp_path, srv, 66) == 0
    text, parts = read_file(tmp_path)
    assert text.startswith(first) and parts.count((USERS, "")) == 1 and len(parts) == 3
    assert state_of(tmp_path)[0]["collected"] is True and status_of(tmp_path)["reading"] is None


def test_a_failed_read_of_a_part_the_server_counts_nothing_for_is_still_a_failure(tmp_path):
    srv = two_parts()
    srv.broken["artifact='Linux.Sys.SUID'"] = "hunt_results: broken"
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0  # a try, not yet a problem
    assert mark_of(tmp_path)["done"] is False


def test_fewer_rows_than_the_server_holds_is_not_complete(tmp_path):
    srv = two_parts()
    srv.says[CRON] = 5
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0  # a try, not yet a problem
    assert "says 5 rows and 2 were read" in status_of(tmp_path)["reading"]["missing"][0]
    assert mark_of(tmp_path)["done"] is False


def test_a_source_with_results_and_no_row_read_is_not_complete(tmp_path):
    srv = two_parts()
    srv.says["Linux.Sys.SUID"] = 1
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0  # a try, not yet a problem
    assert "Linux.Sys.SUID" in status_of(tmp_path)["reading"]["missing"][0]


def red(tmp_path, minutes):
    path = tmp_path / "status" / "fleet.json"
    return chk.criterion("service-up", path, NOW + minutes * 60)[0] != 0


def give_up(tmp_path, srv):
    """The first hunt with a part that never reads, tried to the bound."""
    srv.broken[f"artifact='{USERS}'"] = "hunt_results: broken"
    assert collect(tmp_path, srv, 0) == 0
    for n in range(vr.COLLECT_TRIES - 1):
        assert collect(tmp_path, srv, 61 + 5 * n) == 0 and not red(tmp_path, 61 + 5 * n)
    assert collect(tmp_path, srv, 130) == 1


def next_hunt(tmp_path, srv, hours):
    """A cycle at which the next hunt is started, and not yet due to be read."""
    return run_cycle(tmp_path, srv, NOW + hours * 3600)


def test_the_newest_hunt_is_a_problem_once_given_up_until_a_newer_one_is_read_whole(tmp_path):
    srv = two_parts()
    give_up(tmp_path, srv)
    assert mark_of(tmp_path)["alarm"] is True and red(tmp_path, 130)
    assert "given up" in status_of(tmp_path)["problems"][0]
    srv.broken.clear()
    assert next_hunt(tmp_path, srv, 25) == 1  # the next one is started
    assert collect(tmp_path, srv, 25 * 60 + 5) == 1 and red(tmp_path, 25 * 60 + 5)
    srv.broken[f"hunt_id='H.TEST2', artifact='{USERS}'"] = "hunt_results: broken"
    assert collect(tmp_path, srv, 27 * 60) == 1  # due, and still being read: still red
    assert status_of(tmp_path)["reading"]["hunt_id"] == "H.TEST2"
    srv.broken.clear()
    assert collect(tmp_path, srv, 27 * 60 + 5) == 0 and not red(tmp_path, 27 * 60 + 5)
    assert list(status_of(tmp_path)["repair"]["given_up"]) == ["H.TEST1"]


def test_the_next_hunt_given_up_too_is_one_line_and_each_accept_counts(tmp_path):
    srv = two_parts()
    give_up(tmp_path, srv)
    assert next_hunt(tmp_path, srv, 25) == 1
    for n in range(vr.COLLECT_TRIES):
        assert collect(tmp_path, srv, 27 * 60 + 5 * n) == 1
    (line,) = status_of(tmp_path)["problems"]
    assert line.startswith("hunt H.TEST2: given up") and "(and 1 more)" in line
    vr.accept(cfg(tmp_path), "H.TEST2", "known")
    assert collect(tmp_path, srv, 30 * 60) == 1
    assert status_of(tmp_path)["problems"][0].startswith("hunt H.TEST1: given up")
    vr.accept(cfg(tmp_path), "H.TEST1", "known")
    assert collect(tmp_path, srv, 30 * 60 + 5) == 0


def test_a_hunt_the_repair_gave_up_is_never_red_even_as_the_newest_one_done(tmp_path):
    srv = two_parts()
    old_site(tmp_path, srv)
    broken_old(srv)
    srv.broken[f"hunt_id='H.TEST3', artifact='{USERS}'"] = "hunt_results: broken"
    for n in range(vr.COLLECT_TRIES - 1):  # one try short for the newest and for H.TEST2
        assert collect(tmp_path, srv, 5 * n) == 0
    (tmp_path / "state" / "marks" / "H.TEST3.json").unlink()  # the newest starts over
    assert collect(tmp_path, srv, 100) == 0 and not red(tmp_path, 100)
    assert mark_of(tmp_path, "H.TEST2")["done"] is True
    assert "alarm" not in mark_of(tmp_path, "H.TEST2")


def test_an_accepted_hunt_is_reported_no_more(tmp_path):
    srv = two_parts()
    give_up(tmp_path, srv)
    c = cfg(tmp_path)
    for bad, why in (("H.NEVER01", "gone"), ("../x", "gone"), ("H.TEST1", " ")):
        with pytest.raises(ValueError):
            vr.accept(c, bad, why)
    assert "accepted H.TEST1" in vr.accept(c, "H.TEST1", "the client was wiped")
    calls = len(srv.calls)
    assert collect(tmp_path, srv, 140) == 0 and not red(tmp_path, 140)
    assert mark_of(tmp_path)["accepted"] == "the client was wiped"
    assert status_of(tmp_path)["repair"]["given_up"] == {}
    assert not any("hunt_results" in c for c in srv.calls[calls:])


def test_a_hunt_is_not_asked_for_what_it_did_not_run(tmp_path):
    srv = two_parts()
    assert collect(tmp_path, srv, 0) == 0
    srv.listed["H.TEST1"].update(artifacts=[USERS], artifact_sources=[USERS])
    calls = len(srv.calls)
    assert collect(tmp_path, srv, 61) == 0
    (asked,) = [c for c in srv.calls[calls:] if "hunt_results" in c]
    assert USERS in asked


def test_a_listed_source_the_hunt_does_not_have_is_named_and_its_rows_still_counted(tmp_path):
    renamed = "Linux.Sys.Crontab/Renamed"
    for hidden, short in (({renamed: [{"n": 1}] * 2}, False), ({}, True)):
        where = tmp_path / str(short)
        where.mkdir()
        srv = FakeServer(clients=[], hunt_rows=hidden)
        if short:
            srv.says[renamed] = 2  # counted, and no row read
        assert collect(where, srv, 0) == 0
        have = srv.listed["H.TEST1"]
        have["artifact_sources"] = [renamed if n == CRON else n for n in have["artifact_sources"]]
        assert collect(where, srv, 61) == 0
        missing = status_of(where)["reading"]["missing"]
        assert f"the catalogue lists {CRON}, the hunt has {renamed}" in missing[0]
        assert any("counts 2 rows over its sources and 0" in m for m in missing) is short


def test_rows_counted_for_an_artifact_with_nothing_to_read_are_missed(tmp_path):
    srv = FakeServer(clients=[], hunt_rows={})
    srv.says[CRON] = 2
    assert collect(tmp_path, srv, 0) == 0
    have = srv.listed["H.TEST1"]
    have["artifact_sources"] = [n for n in have["artifact_sources"] if "Crontab" not in n]
    assert collect(tmp_path, srv, 61) == 0
    *named, counted = status_of(tmp_path)["reading"]["missing"]
    assert len(named) == 2 and all(n.endswith("the hunt has none of it") for n in named)
    assert "counts 2 rows over its sources and 0 were read" in counted


def test_a_server_row_that_names_no_sources_has_every_listed_one_asked(tmp_path):
    srv = two_parts()
    assert collect(tmp_path, srv, 0) == 0
    srv.listed["H.TEST1"].update(artifacts=[USERS, "Linux.Sys.Crontab"], artifact_sources=[])
    assert collect(tmp_path, srv, 61) == 0
    assert mark_of(tmp_path)["done"] is True and mark_of(tmp_path)["missing"] == []


@pytest.mark.parametrize("newer", ["by hand", "no rows", "whole"])
def test_only_a_newer_hunt_that_proves_something_ends_the_alarm(tmp_path, newer):
    srv = two_parts()
    give_up(tmp_path, srv)
    srv.broken.clear()
    assert next_hunt(tmp_path, srv, 25) == 1
    if newer == "by hand":
        srv.listed["H.TEST2"].update(artifacts=[USERS], artifact_sources=[USERS])
    if newer == "no rows":
        srv.hunt_rows = {}
    ends = newer == "whole"
    assert collect(tmp_path, srv, 27 * 60) == (0 if ends else 1)
    assert mark_of(tmp_path, "H.TEST2")["done"] is True
    assert mark_of(tmp_path, "H.TEST2")["proves"] is ends


def test_the_repair_giving_up_a_hunt_once_the_newest_raises_the_alarm_at_once(tmp_path):
    srv = two_parts()
    srv.broken[f"artifact='{USERS}'"] = "hunt_results: broken"  # the newer one proves nothing
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0  # tried once, as the newest
    assert next_hunt(tmp_path, srv, 240) == 0
    for n in range(2 * vr.COLLECT_TRIES):
        code = collect(tmp_path, srv, 242 * 60 + 5 * n)
        if mark_of(tmp_path)["done"]:
            break
        assert code == 0
    assert mark_of(tmp_path)["alarm"] is True and not mark_of(tmp_path, "H.TEST2")["done"]
    assert code == 1 and "H.TEST1" in status_of(tmp_path)["problems"][0]


def test_the_status_is_written_before_the_newest_hunt_is_read(tmp_path, monkeypatch):
    srv = two_parts()
    give_up(tmp_path, srv)
    srv.broken.clear()
    assert next_hunt(tmp_path, srv, 25) == 1

    def cut_off(*a, **kw):
        raise KeyboardInterrupt

    monkeypatch.setattr(vr, "read_hunt", cut_off)
    with pytest.raises(KeyboardInterrupt):
        collect(tmp_path, srv, 27 * 60)
    status = status_of(tmp_path)
    assert status["checked_at"] == NOW + 27 * 3600
    assert status["reading"]["hunt_id"] == "H.TEST2" and status["reading"]["try"] == 1
    assert status["problems"][0].startswith("hunt H.TEST1: given up")
    assert list(status["repair"]["given_up"]) == ["H.TEST1"]


# --- hunts read before a source's rows arrived are read again ---------------------------------


def old_site(tmp_path, srv, hunts=3):
    """``hunts`` hunts as the earlier code left them: collected, the file without the source's
    rows, no mark. The state file keeps only the newest."""
    out = tmp_path / "results" / "hunts"
    out.mkdir(parents=True)
    for n in range(1, hunts + 1):
        hunt_id = f"H.TEST{n}"
        srv(["query", f"SELECT hunt(description='hnx-baseline {n}', "
            f"artifacts=['{USERS}', 'Linux.Sys.Crontab']) AS r FROM scope()", "--format"])  # fmt: skip
        line = {"artifact": USERS, "source": "", "time": "old", "row": {}}
        (out / f"hunts-{hunt_id}.jsonl").write_text(json.dumps(line, sort_keys=True) + "\n")
    (tmp_path / "state").mkdir()
    last = {"hunt_id": f"H.TEST{hunts}", "started": NOW - 3600, "collected": True}
    (tmp_path / "state" / "hunts.json").write_text(json.dumps({"hunts": [last]}))
    srv.listed["H.BYHAND"] = {
        "hunt_id": "H.BYHAND",
        "hunt_description": "mine",
        "create_time": 99_000_000,
    }


def broken_old(srv):
    srv.broken[f"hunt_id='H.TEST2', artifact='{USERS}'"] = "hunt_results: broken"


def test_a_gap_in_old_hunts_is_reported_and_not_a_problem(tmp_path, capsys):
    srv = two_parts()
    old_site(tmp_path, srv)
    broken_old(srv)
    for n in range(vr.COLLECT_TRIES + 2):
        assert collect(tmp_path, srv, 5 * n) == 0 and not red(tmp_path, 5 * n)
    repair = status_of(tmp_path)["repair"]
    assert repair["to_read"] == 0 and list(repair["given_up"]) == ["H.TEST2"]
    assert "repair: 0 older hunt(s) still to read, given up: H.TEST2" in capsys.readouterr().err


@pytest.mark.parametrize("how", ["no creation time", "a link", "a directory"])
def test_a_hunt_that_cannot_be_read_counts_its_tries_and_does_not_hold_up_the_others(tmp_path, how):
    srv = two_parts()
    old_site(tmp_path, srv, hunts=4)
    f = tmp_path / "results" / "hunts" / "hunts-H.TEST3.jsonl"
    if how == "no creation time":
        srv.listed["H.TEST3"]["create_time"] = 0
    else:
        f.unlink()
        f.symlink_to(tmp_path / "x") if how == "a link" else f.mkdir()
    assert collect(tmp_path, srv, 0, repair_per_cycle=1) == 0
    for n in range(1, 5):
        assert collect(tmp_path, srv, 5 * n, repair_per_cycle=1) == 0
    for hunt in ("H.TEST1", "H.TEST2"):
        assert mark_of(tmp_path, hunt) == {**mark_of(tmp_path, hunt), "done": True, "missing": []}
    assert mark_of(tmp_path, "H.TEST3")["tries"] >= 1


def test_a_reading_that_is_cut_off_has_already_counted(tmp_path, monkeypatch):
    srv = two_parts()
    assert collect(tmp_path, srv, 0) == 0

    def killed(*a):
        raise KeyboardInterrupt

    monkeypatch.setattr(vr, "read_hunt", killed)
    for n in range(vr.COLLECT_TRIES):
        with pytest.raises(KeyboardInterrupt):
            collect(tmp_path, srv, 61 + n)
        assert mark_of(tmp_path)["tries"] == n + 1
    assert collect(tmp_path, srv, 100) == 1  # given up without another reading
    assert "cut off" in status_of(tmp_path)["problems"][0]


def test_a_line_that_is_no_row_is_counted_and_left_out(tmp_path):
    srv = two_parts()
    old_site(tmp_path, srv, hunts=1)
    f = tmp_path / "results" / "hunts" / "hunts-H.TEST1.jsonl"
    good = f.read_bytes()
    f.write_bytes(good + b'{"artifact": "trunc\n\xff\xfe\n[1]\n')
    assert collect(tmp_path, srv, 0) == 0
    _, parts = read_file(tmp_path)
    assert len(parts) == 3 and parts.count((USERS, "")) == 1
    assert status_of(tmp_path)["bad_lines"] == {"H.TEST1": 3}


def test_a_row_with_a_line_separator_inside_is_one_row(tmp_path):
    odd = "a\u2028b\u0085c\u2029d"

    class Raw(FakeServer):
        def __call__(self, argv):
            rc, out, err = super().__call__(argv)
            return rc, out.replace("\\u2028", "\u2028").replace("\\u0085", "\u0085")\
                .replace("\\u2029", "\u2029"), err  # fmt: skip

    srv = Raw(clients=[], hunt_rows={USERS: [{"ClientId": "C.1", "User": odd}]})
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0
    (line,) = (
        (tmp_path / "results" / "hunts" / "hunts-H.TEST1.jsonl").read_bytes().split(b"\n")[:-1]
    )
    assert json.loads(line)["row"]["User"] == odd
    (tmp_path / "state" / "marks" / "H.TEST1.json").unlink()
    assert collect(tmp_path, srv, 66) == 0 and status_of(tmp_path)["bad_lines"] == {}


def test_a_second_cycle_beside_the_first_does_nothing(tmp_path, capsys):
    srv = two_parts()
    fd = vr._lock(cfg(tmp_path))
    try:
        assert collect(tmp_path, srv, 0) == 0
        with pytest.raises(RuntimeError, match="running"):
            vr.accept(cfg(tmp_path), "H.TEST1", "x")
    finally:
        os.close(fd)
    assert srv.calls == [] and "another cycle is running" in capsys.readouterr().err
    assert collect(tmp_path, srv, 0) == 0 and srv.calls


def test_the_status_is_written_before_the_repair_and_the_repair_stops_at_a_third(
    tmp_path, monkeypatch
):
    srv = two_parts()
    old_site(tmp_path, srv, hunts=4)
    clock = [0.0]
    monkeypatch.setattr(vr.time, "monotonic", lambda: clock[0])
    seen = []
    real = vr._try_hunt

    def slow(c, run, catalog, hunt_id, *a, **kw):
        seen.append((hunt_id, (status_of(tmp_path).get("reading") or {}).get("hunt_id")))
        clock[0] += vr.UNIT_LIMIT_S / 3 + 1 if hunt_id != "H.TEST4" else 0
        return real(c, run, catalog, hunt_id, *a, **kw)

    monkeypatch.setattr(vr, "_try_hunt", slow)
    assert collect(tmp_path, srv, 0) == 0
    # the newest, then one old one; before each, the status says what is being read
    assert seen == [("H.TEST4", "H.TEST4"), ("H.TEST3", None)]


def test_the_limits_agree_with_the_unit():
    unit = (FILES.parent / "templates" / "cycle.service.j2").read_text()
    assert f"TimeoutStartSec={vr.UNIT_LIMIT_S}" in unit
    assert vr.QUERY_TIMEOUT_S < vr.UNIT_LIMIT_S


def test_a_query_that_runs_out_of_time_counts_and_the_rest_of_the_hunt_is_not_asked(tmp_path):
    srv = two_parts()
    assert collect(tmp_path, srv, 0) == 0

    def slow(argv):
        if "FROM hunt_results" in argv[argv.index("query") + 1] and "SUID" in str(argv):
            raise subprocess.TimeoutExpired(argv, vr.QUERY_TIMEOUT_S)
        return srv(argv)

    assert vr.cycle(cfg(tmp_path, hunt_interval_hours=240), slow, NOW + 61 * 60) == 0
    mark = mark_of(tmp_path)
    assert mark["tries"] == 1 and "not asked" in mark["missing"][-1]
    _, parts = read_file(tmp_path)
    assert ("Linux.Sys.Crontab", "CronTabs") in parts  # what was read is kept


def test_the_command_runner_has_a_time_limit(monkeypatch):
    seen = {}

    def run(argv, **kw):
        seen.update(kw)
        return subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(vr.subprocess, "run", run)
    vr.docker_runner(["x"])
    assert seen["timeout"] == vr.QUERY_TIMEOUT_S


@pytest.mark.parametrize("junk", ["[1]", '"x"', "null", '{"tries": "3", "done": true}'])
def test_a_mark_that_is_not_an_object_is_no_mark(tmp_path, junk):
    srv = two_parts()
    assert collect(tmp_path, srv, 0) == 0
    (tmp_path / "state" / "marks").mkdir(parents=True)
    (tmp_path / "state" / "marks" / "H.TEST1.json").write_text(junk)
    assert collect(tmp_path, srv, 61) == 0
    assert mark_of(tmp_path)["done"] is True and read_file(tmp_path)[1]


def test_a_server_that_lists_no_hunt_while_results_are_held_is_a_problem(tmp_path):
    srv = two_parts()
    old_site(tmp_path, srv)
    srv.listed.clear()
    assert collect(tmp_path, srv, 0) == 1
    assert "lists no hunt" in status_of(tmp_path)["problems"][0]
    assert not (tmp_path / "state" / "marks").exists()
    assert collect(tmp_path / "fresh", FakeServer(), 0) == 0  # nothing held: nothing to say


def test_a_source_cut_short_under_a_query_of_several_is_not_complete(tmp_path):
    a, b = (f"Custom.Linux.Persistence.ConfigHunt/{s}" for s in ("Sudoers", "PAMConfig"))
    srv = FakeServer(clients=[], hunt_rows={a: [{"n": 1}] * 3, b: [{"n": 2}]})
    srv.says[a] = 8  # the one query counts 9 over both, 4 are read
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0
    (missing,) = status_of(tmp_path)["reading"]["missing"]
    assert "counts 9 rows over its sources and 4 were read" in missing
    # which of them is short cannot be told: neither counts as read
    assert not {a, b} & set(mark_of(tmp_path)["sources"])


@pytest.mark.parametrize("cut", [False, True])
def test_sources_the_catalogue_does_not_list_are_counted_and_not_written(tmp_path, cut):
    extra = "Linux.Sys.Crontab/Uploaded"
    srv = FakeServer(clients=[], hunt_rows={CRON: [{"n": 1}], extra: [{"n": 2}]})
    if cut:
        srv.says[extra] = 5
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0
    assert read_file(tmp_path)[1] == [("Linux.Sys.Crontab", "CronTabs")]
    assert mark_of(tmp_path)["done"] is not cut


def test_the_mark_and_the_status_say_how_the_hunts_clients_stand(tmp_path):
    srv = two_parts()
    srv.states = ["FINISHED", "ERROR", "IN_PROGRESS"]
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0
    want = {"finished": 2, "error": 1, "unfinished": 1, "error_ids": ["C.x1"]}
    assert mark_of(tmp_path)["clients"] == want
    assert status_of(tmp_path)["hunt_clients"] == {"H.TEST1": want}


def test_old_hunts_are_read_again_a_few_a_cycle_newest_first(tmp_path):
    srv = two_parts()
    old_site(tmp_path, srv, hunts=4)
    before, _ = read_file(tmp_path)
    assert collect(tmp_path, srv, 0) == 0
    assert status_of(tmp_path)["repair"]["to_read"] == 1
    assert read_file(tmp_path, "H.TEST1")[0] == before  # the oldest waits
    text, parts = read_file(tmp_path, "H.TEST4")
    assert len(parts) == 3  # the old row kept, the source's added
    kept = json.loads(text.splitlines()[0])
    assert kept == {**json.loads(before), "hunt_started": "1970-01-01T00:00:04Z"}
    assert collect(tmp_path, srv, 5) == 0
    assert status_of(tmp_path)["repair"]["to_read"] == 0
    assert len(read_file(tmp_path, "H.TEST1")[1]) == 3
    calls = len(srv.calls)
    assert collect(tmp_path, srv, 10) == 0
    assert not any("hunt_results" in c for c in srv.calls[calls:])  # each once
    assert not (tmp_path / "results" / "hunts" / "hunts-H.BYHAND.jsonl").exists()


def test_hunt_started_is_the_servers_time_on_every_line_and_every_reading(tmp_path):
    srv = two_parts()
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0
    first, _ = read_file(tmp_path)
    (tmp_path / "results" / "hunts" / "hunts-H.TEST1.jsonl").unlink()
    (tmp_path / "state" / "marks" / "H.TEST1.json").unlink()
    assert collect(tmp_path, srv, 120) == 0
    again, _ = read_file(tmp_path)
    rows = [json.loads(x) for x in (first + again).splitlines()]
    assert {r["hunt_started"] for r in rows} == {"1970-01-01T00:00:01Z"}
    assert len({r["time"] for r in rows}) == 2


def test_a_file_whose_counts_agree_gets_hunt_started_once_and_is_not_rewritten_again(tmp_path):
    srv = FakeServer(clients=[], hunt_rows={USERS: [{"ClientId": "C.1"}]})
    old_site(tmp_path, srv, hunts=1)
    f = tmp_path / "results" / "hunts" / "hunts-H.TEST1.jsonl"
    before = json.loads(f.read_text())
    assert collect(tmp_path, srv, 0) == 0
    assert json.loads(f.read_text()) == {**before, "hunt_started": "1970-01-01T00:00:01Z"}
    assert mark_of(tmp_path)["done"] is True
    inode = f.stat().st_ino
    (tmp_path / "state" / "marks" / "H.TEST1.json").unlink()
    assert collect(tmp_path, srv, 5) == 0
    assert f.stat().st_ino == inode


def test_a_reading_never_leaves_less_than_the_file_held(tmp_path):
    srv = FakeServer(clients=[], hunt_rows={CRON: [{"ClientId": "C.1"}]})
    old_site(tmp_path, srv, hunts=1)
    assert collect(tmp_path, srv, 0) == 0
    _, parts = read_file(tmp_path)
    assert (USERS, "") in parts and len(parts) == 2  # the server has no Users row any more


def test_no_repair_when_the_setting_is_zero(tmp_path, capsys):
    """Only the newest due hunt is read then."""
    srv = two_parts()
    old_site(tmp_path, srv)
    assert collect(tmp_path, srv, 0, repair_per_cycle=0) == 0
    assert [p.name for p in (tmp_path / "state" / "marks").iterdir()] == ["H.TEST3.json"]
    # the older ones are counted as unread with the repair off, not as still to read
    status = status_of(tmp_path)
    assert status["repair"] == {"off": True, "unread": 2, "given_up": {}}
    assert status["problems"] == []
    assert "repair: 2 older hunt(s) unread (the repair is off)" in capsys.readouterr().err


@pytest.mark.parametrize(
    "piece, message",
    [
        ("FROM clients()", "clients: broken"),
        ("FROM artifact_definitions", "artifact_definitions: broken"),
        ("hunt(description", "ERROR:hunt: broken"),
        ("FROM hunts(", "hunts: broken"),
        ("FROM hunt_flows(", "hunt_flows: broken"),
    ],
)
def test_a_failed_read_is_a_named_problem_and_marks_nothing(tmp_path, piece, message):
    srv = two_parts()
    assert collect(tmp_path, srv, 0) == 0
    srv.broken[piece] = message
    starting = piece == "hunt(description"
    minutes = 25 * 60 if starting else 61
    rc = collect(tmp_path, srv, minutes, hunt_interval_hours=24 if starting else 240)
    assert rc == (0 if piece == "FROM hunt_flows(" else 1)
    status = status_of(tmp_path)
    if piece == "FROM hunt_flows(":  # one hunt's reading: a counted try, named, not yet a problem
        assert status["reading"]["try"] == 1
        return
    assert status["problems"]
    if piece == "FROM clients()":
        assert status["clients_total"] is None and status["service_up"] is False
        path = tmp_path / "status" / "fleet.json"
        assert chk.criterion("clients-enrolled", path, NOW + minutes * 60)[0] == 100
    if piece == "FROM hunts(":
        assert state_of(tmp_path)[0]["collected"] is False
        assert not (tmp_path / "state" / "marks").exists()


def test_a_hunt_that_started_is_recorded_though_its_reading_fails(tmp_path):
    srv = two_parts()
    srv.broken["FROM hunts("] = "hunts: broken"
    for _ in range(3):
        run_cycle(tmp_path, srv, NOW, collect_after_minutes=0)
    assert srv.hunts == 1


# --- the probes of what the principal is refused ----------------------------------------------

DENIED = {
    "execve(": "execve: PermissionDenied: Permission denied: [EXECVE]",
    "artifact_set(": "artifact_set: PermissionDenied: Permission denied: [ARTIFACT_WRITER]",
}


def principal(tmp_path, broken):
    class Server(FakeServer):
        def __call__(self, argv):
            if "gui_users()" in argv[argv.index("query") + 1]:
                policy = {p.lower(): True for p in catalog_doc()["principal"]["permissions"]}
                return 0, json.dumps({"effective_policy": policy}) + "\n", ""
            return super().__call__(argv)

    srv = Server()
    srv.broken.update(broken)
    return vr.principal_problems(cfg(tmp_path, principal="hnx-hunt"), srv, catalog_doc())


def test_a_refusal_the_server_states_is_a_refusal(tmp_path):
    assert principal(tmp_path, DENIED) == []


@pytest.mark.parametrize("said", ["execve: exec: no such file", "Time 0: : Sending response"])
def test_no_rows_for_another_reason_is_not_a_refusal(tmp_path, said):
    (problem,) = principal(tmp_path, {**DENIED, "execve(": said})
    assert problem.startswith("could not measure") and "a command" in problem


# --- the probe the health hook runs ----------------------------------------------------------


def _listeners(pem="-----BEGIN CERTIFICATE-----", pem_status=200, gui_status=401):
    calls = []

    def run(argv):
        calls.append(argv)
        doc = (
            {"Response": pem_status, "Content": pem}
            if "server.pem" in argv[-3]
            else {"Response": gui_status}
        )
        return 0, json.dumps(doc) + "\n", ""

    return run, calls


def test_the_probe_asks_both_ports_from_inside_the_container_against_its_own_authority(tmp_path):
    run, calls = _listeners()
    c = cfg(tmp_path, frontend_port=8100, gui_port=8200, server_config="/etc/server.yaml")
    assert vr.probe(c, run) == []
    assert [":8100/server.pem'" in calls[0][-3], len(calls)] == [True, 2]
    assert ":8200/'" in calls[1][-3]
    for argv in calls:
        assert "root_ca=config.Client.ca_certificate" in argv[-3]
        assert argv[argv.index("--config") + 1] == "/etc/server.yaml" and "exec" in argv


@pytest.mark.parametrize(
    ("kw", "said"),
    [
        ({"gui_status": 200}, "sign-in"),
        ({"pem_status": 404}, "certificate"),
        ({"pem": "not one"}, "certificate"),
    ],
)
def test_the_probe_faults_an_open_gui_and_a_missing_certificate(tmp_path, kw, said):
    run, _ = _listeners(**kw)
    (problem,) = vr.probe(cfg(tmp_path, server_config="/etc/server.yaml"), run)
    assert said in problem


def test_a_hunt_of_the_contract_is_none_of_the_cycles_and_its_calls_take_no_lock(tmp_path, capsys):
    srv = two_parts()
    assert collect(tmp_path, srv, 0) == 0
    held = vr._lock(cfg(tmp_path))  # a cycle is running
    try:
        called = vr.api_hunt_start(cfg(tmp_path), srv, vr.load_catalog(CATALOG), [USERS], "k", NOW)
    finally:
        os.close(held)
    assert srv.listed[called["hunt_id"]]["hunt_description"].startswith("hnx-call ")
    for n in range(vr.COLLECT_TRIES + 2):
        assert collect(tmp_path, srv, 61 + 5 * n) == 0
    assert [h["hunt_id"] for h in state_of(tmp_path)] == ["H.TEST1"]
    assert [p.name for p in (tmp_path / "state" / "marks").iterdir()] == ["H.TEST1.json"]


# --- the criteria --------------------------------------------------------------------------------


def status(**kw) -> dict:
    s = {"schema": chk.STATUS_SCHEMA, "checked_at": NOW - 60, "service_up": True,
         "clients_total": 3, "clients_fresh": 3, "newest_seen_age_s": 30, "problems": [],
         "stale_after_s": 900, "min_clients": 1, "max_age_s": 1800}  # fmt: skip
    s.update(kw)
    return s


@pytest.mark.parametrize(
    "name, st, rc",
    [
        ("service-up", status(), 0),
        ("service-up", status(service_up=False), 1),
        ("clients-enrolled", status(), 0),
        ("clients-enrolled", status(clients_total=0), 1),
        ("clients-fresh", status(), 0),
        ("clients-fresh", status(newest_seen_age_s=901), 1),
        ("clients-fresh", status(clients_total=0, newest_seen_age_s=None, clients_fresh=0), 1),
        ("service-up", status(checked_at=NOW - 7200), 100),  # the cycle stopped: cannot measure
        ("clients-enrolled", status(clients_total=None), 100),
        ("clients-fresh", status(schema="other"), 100),
    ],
)
def test_the_check_tells_fail_from_could_not_measure(tmp_path, name, st, rc):
    p = tmp_path / "fleet.json"
    p.write_text(json.dumps(st))
    assert chk.criterion(name, p, NOW)[0] == rc


def test_the_check_cannot_measure_without_a_status_file(tmp_path):
    assert chk.criterion("service-up", tmp_path / "none.json", NOW)[0] == 100
    p = tmp_path / "bad.json"
    p.write_text("{not json")
    assert chk.criterion("service-up", p, NOW)[0] == 100
    assert chk.criterion("no-such-criterion", p, NOW)[0] == 2


# --- the export and the import -----------------------------------------------------------------


def tree(root: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root


def test_the_export_is_a_listed_copy_and_the_import_restores_it_without_deleting(tmp_path):
    etc = tree(
        tmp_path / "var" / "lib" / "etc",
        {"server.config.yaml": "ca: one\n", "hunt.api.config.yaml": "k: v\n"},
    )
    ds = tree(
        tmp_path / "var" / "lib" / "ds", {"clients/C.1/ping.json": "{}", "users/admin.db": "x"}
    )
    dest = tmp_path / "out" / "export" / "20261122T000000Z"
    listing = vr.export_tree({"etc": etc, "datastore": ds}, dest)
    assert {r["key"] for r in listing} == {
        "etc/server.config.yaml", "etc/hunt.api.config.yaml",
        "datastore/clients/C.1/ping.json", "datastore/users/admin.db",
    }  # fmt: skip
    assert (dest / "listing.jsonl").is_file()
    with pytest.raises(vr.TreeError):  # a second export never overwrites
        vr.export_tree({"etc": etc, "datastore": ds}, dest)
    vr.check_export(dest, ("etc", "datastore"))
    new_etc = tmp_path / "var" / "lib" / "new-etc"
    new_ds = tmp_path / "var" / "lib" / "new-ds"
    vr.import_tree(
        dest, {"etc": new_etc, "datastore": new_ds}, uid=os.getuid(), gid=os.getgid(), stamp="s1"
    )
    assert (new_etc / "server.config.yaml").read_text() == "ca: one\n"
    assert (new_ds / "clients" / "C.1" / "ping.json").read_text() == "{}"
    # a populated target is moved aside, never deleted
    (new_etc / "server.config.yaml").write_text("ca: two\n")
    vr.import_tree(
        dest, {"etc": new_etc, "datastore": new_ds}, uid=os.getuid(), gid=os.getgid(), stamp="s2"
    )
    assert (new_etc / "server.config.yaml").read_text() == "ca: one\n"
    aside = tmp_path / "var" / "lib" / "new-etc.replaced-s2"
    assert (aside / "server.config.yaml").read_text() == "ca: two\n"


def test_the_import_refuses_a_source_that_is_not_the_listed_export(tmp_path):
    etc = tree(tmp_path / "var" / "lib" / "etc", {"server.config.yaml": "ca: one\n"})
    ds = tree(tmp_path / "var" / "lib" / "ds", {"a": "1"})
    dest = tmp_path / "out" / "export" / "x"
    vr.export_tree({"etc": etc, "datastore": ds}, dest)
    targets = {
        "etc": tmp_path / "var" / "lib" / "t-etc",
        "datastore": tmp_path / "var" / "lib" / "t-ds",
    }

    def refused(sub):
        with pytest.raises(vr.TreeError):
            vr.check_export(sub, ("etc", "datastore"))
        with pytest.raises(vr.TreeError):
            vr.import_tree(sub, targets, uid=os.getuid(), gid=os.getgid(), stamp="s")
        assert not any(t.exists() for t in targets.values())

    tampered = tmp_path / "tampered"
    vr.export_tree({"etc": etc, "datastore": ds}, tampered)
    (tampered / "etc" / "server.config.yaml").write_text("ca: evil\n")
    refused(tampered)
    extra = tmp_path / "extra"
    vr.export_tree({"etc": etc, "datastore": ds}, extra)
    (extra / "datastore" / "unlisted").write_text("x")
    refused(extra)
    linked = tmp_path / "linked"
    vr.export_tree({"etc": etc, "datastore": ds}, linked)
    (linked / "datastore" / "a").unlink()
    (linked / "datastore" / "a").symlink_to("/etc/hostname")
    refused(linked)
    nolisting = tmp_path / "nolisting"
    (nolisting / "etc").mkdir(parents=True)
    refused(nolisting)
    empty = tmp_path / "empty"
    empty_etc = tmp_path / "var" / "lib" / "empty-etc"
    empty_etc.mkdir()
    with pytest.raises(vr.TreeError):  # an export of nothing is an error, not a pass
        vr.export_tree({"etc": empty_etc, "datastore": empty_etc}, empty)


@pytest.mark.parametrize("bad", ["/", "/etc", "relative/dir", "/var/lib/../etc/x", "/a/b"])
def test_paths_that_could_reach_outside_the_data_root_are_refused(tmp_path, bad):
    with pytest.raises(vr.TreeError):
        vr.safe_path(bad)


def test_a_source_with_no_file_is_still_a_directory_of_the_export_and_round_trips(tmp_path):
    etc = tree(tmp_path / "var" / "lib" / "etc", {"server.config.yaml": "ca: one\n"})
    ds = tmp_path / "var" / "lib" / "ds"
    ds.mkdir(parents=True)
    dest = tmp_path / "out" / "export" / "x"
    rows = vr.export_tree({"etc": etc, "datastore": ds}, dest)
    assert [r["key"] for r in rows] == ["etc/server.config.yaml"]
    assert (dest / "datastore").is_dir()
    vr.check_export(dest, ("etc", "datastore"))
    targets = {
        "etc": tmp_path / "var" / "lib" / "n-etc",
        "datastore": tmp_path / "var" / "lib" / "n-ds",
    }
    vr.import_tree(dest, targets, uid=os.getuid(), gid=os.getgid(), stamp="s")
    assert (targets["datastore"]).is_dir() and not list(targets["datastore"].iterdir())


# --- the cron folders' scripts -------------------------------------------------------------------

SCRIPTS = "Linux.Sys.Crontab/CronScripts"


def with_scripts():
    srv = two_parts()
    srv.hunt_rows[SCRIPTS] = [{"ClientId": "C.1", "OSPath": "/e/one", "Content": "true"}]
    srv.hunt_rows["Linux.Sys.Crontab/Uploaded"] = [{"ClientId": "C.1", "Upload": "x"}]
    return srv


def test_the_cron_folders_scripts_are_read_and_the_uploads_only_counted(tmp_path):
    srv = with_scripts()
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0
    _, parts = read_file(tmp_path)
    assert parts.count(("Linux.Sys.Crontab", "CronScripts")) == 1
    assert ("Linux.Sys.Crontab", "Uploaded") not in parts
    held = mark_of(tmp_path)
    assert held["done"] and held["missing"] == []
    # every source read is listed, those with no row too; the uploads are not one of them
    assert {SCRIPTS, CRON, "Linux.Sys.SUID"} <= set(held["sources"])
    assert "Linux.Sys.Crontab/Uploaded" not in held["sources"]


def test_a_source_that_cannot_be_read_is_not_listed_as_read(tmp_path):
    srv = with_scripts()
    srv.broken[f"artifact='{SCRIPTS}'"] = "hunt_results: broken"
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0
    held = mark_of(tmp_path)
    assert SCRIPTS not in held["sources"] and CRON in held["sources"]


def test_a_source_read_whole_and_short_in_a_later_try_is_off_the_list_again(tmp_path):
    srv = with_scripts()
    srv.broken["artifact='Linux.Sys.SUID'"] = "hunt_results: broken"  # so that it is tried again
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0
    first = mark_of(tmp_path)
    assert not first["done"] and SCRIPTS in first["sources"]
    srv.says[SCRIPTS] = 9  # a machine came back: the server counts more rows than it hands out
    srv.broken[f"artifact='{USERS}'"] = "hunt_results: broken"
    assert collect(tmp_path, srv, 122) == 0
    held = mark_of(tmp_path)
    assert held["tries"] == first["tries"] + 1
    assert SCRIPTS not in held["sources"]
    assert USERS in held["sources"]  # no answer this time: what was read whole then is still held


@pytest.mark.parametrize("done", [True, False])
def test_a_hunt_read_before_the_catalogue_listed_the_scripts(tmp_path, done):
    srv = with_scripts()
    assert collect(tmp_path, srv, 0) == 0
    assert collect(tmp_path, srv, 61) == 0
    # as the earlier code left it: no list, no script in the file
    path = tmp_path / "results" / "hunts" / "hunts-H.TEST1.jsonl"
    kept = [x for x in path.read_text().splitlines(True) if '"CronScripts"' not in x]
    path.write_text("".join(kept))
    old = {k: v for k, v in mark_of(tmp_path).items() if k != "sources"} | {"done": done}
    (tmp_path / "state" / "marks" / "H.TEST1.json").write_text(json.dumps(old))
    srv.calls.clear()
    assert collect(tmp_path, srv, 66) == 0
    asked = [c for c in srv.calls if "hunt_results(hunt_id='H.TEST1'" in c]
    held = mark_of(tmp_path)
    assert held["done"] and held["missing"] == []
    if done:  # a whole hunt stays as it was: it is not read again
        assert not asked and held == old
        assert ("Linux.Sys.Crontab", "CronScripts") not in read_file(tmp_path)[1]
    else:  # one still being read gets them: the server collected the source all along
        assert asked and SCRIPTS in held["sources"]
        assert ("Linux.Sys.Crontab", "CronScripts") in read_file(tmp_path)[1]
