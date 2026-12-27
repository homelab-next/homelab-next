# SPDX-License-Identifier: Apache-2.0
"""The lake query for planted values (ADR-0047 decision 10), against a fake lake.

Every value here is drawn at run time: none is in the tree.
"""

from __future__ import annotations

import datetime
import json
import logging

import pytest
import yaml

from homelabnext import honeytokens as ht
from homelabnext.events.envelope import validate_event
from homelabnext.events.forwarder import FakeForwarder
from homelabnext.events.publisher import Publisher, PublishResult
from homelabnext.honeytokens import cli, drill, drill_lake, lake
from homelabnext.notify import FakeSender, Notifier
from homelabnext.state import StateStore, file_lock

ZONE = "canary.example.com"
KEY = "k" * 40
NOW = datetime.datetime(2026, 12, 1, 12, tzinfo=datetime.UTC)


class Lake:
    """Distinct values by ``table.column``; an exception there is raised."""

    def __init__(self, columns=None):
        self.columns = columns or {}
        self.sql: list[str] = []

    def reader(self, live, deadline):
        def read(sql, most):
            self.sql.append(sql)
            column = sql.split("CAST(", 1)[1].split(" AS ", 1)[0].replace('"', "")
            table = sql.split("FROM ", 1)[1].split(" ", 1)[0].replace('"', "")
            values = self.columns.get(f"{table.removeprefix('lake.')}.{column}", [])
            if isinstance(values, Exception):
                raise values
            return [{"v": v} for v in values[:most]], len(values) > most

        return read


class Site:
    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.store = drill._Memory()
        self.records = [
            ht.new(self.store, k, "lake-row", "soc.planted:note", zone=ZONE)
            for k in ("credential", "hostname", "record")
        ]
        values = [self.store.read(r["secret"].removeprefix("secret:")) for r in self.records]
        self.cred, self.host = values[0], values[1]
        self.fields = sorted(json.loads(values[2]).values())
        self.tag = json.loads(values[2])["asset_tag"]
        self.digests = ht.digest_set(self.records, self.store, KEY.encode(), "lake")
        self.store.create("key", KEY)
        self.lake = Lake()
        self.sent: list[dict] = []
        self.pages = FakeSender()
        self.state = StateStore(tmp_path / "state.json")
        self.cfg = {
            "enabled": True,
            "lake": {"domain": "d", "warehouse": "w", "catalog": "lake", "credential_file": "f"},
            "canary_zone": ZONE,
            "digest_key": "secret:key",
            "digests": str(tmp_path / "digests.json"),
            "placements": str(tmp_path / "placements.yml"),
            "tables": [
                {"table": "soc.planted", "columns": ["note", "other"]},
                {"table": "soc.seen", "columns": ["query"]},
            ],
        }

    def publish(self, event):
        validate_event(event)
        self.sent.append(event)
        return PublishResult(event["id"], "sent", 1)

    def run(self, *, now=NOW, publish=None, notify=False):
        (self.tmp / "digests.json").write_text(json.dumps(self.digests))
        (self.tmp / "placements.yml").write_text(yaml.safe_dump({"honeytokens": self.records}))
        (self.tmp / "lake.yml").write_text(yaml.safe_dump(self.cfg))
        return lake.run(
            str(self.tmp / "lake.yml"),
            store=lambda: self.store,
            publish=publish or self.publish,
            state=self.state,
            notifier=Notifier(self.pages, self.state) if notify else None,
            since_s=3600,
            now=now,
            reader=self.lake.reader,
        )

    def secrets(self):
        return [self.cred, self.host, *self.fields, KEY] + [
            d["digest"] for d in self.digests["digests"]
        ]


@pytest.fixture
def site(tmp_path):
    return Site(tmp_path)


def test_a_planted_value_in_another_table_or_column_trips(site, capsys):
    site.lake.columns = {
        "soc.planted.other": [f"use {site.cred} now"],
        "soc.seen.query": [f"q {site.host.upper()}", site.tag],
    }
    assert site.run() == 0
    found = {(e["data"]["action"], e["data"]["decoy_id"]) for e in site.sent}
    ids = [r["id"] for r in site.records]
    assert found == {("soc.planted", ids[0]), ("soc.seen", ids[1]), ("soc.seen", ids[2])}
    assert {e["data"]["component"] for e in site.sent} == {"svc:lake-query"}
    assert "3 find(s), 3 new" in capsys.readouterr().out


def test_the_table_and_column_a_token_was_planted_in_do_not_count(site, capsys):
    site.lake.columns = {"soc.planted.note": [site.cred, site.host, site.tag]}
    assert site.run() == 0 and not site.sent
    assert "clean" in capsys.readouterr().out
    # a record's other fields, in the further columns its ref names
    site.records[2]["planted_in"]["ref"] = "soc.planted:note:other"
    site.lake.columns = {"soc.planted.other": [site.tag, site.cred]}
    site.run()
    assert [e["data"]["decoy_id"] for e in site.sent] == [site.records[0]["id"]]


def test_a_retired_token_is_filed_from_a_stale_set_and_never_paged(site):
    site.lake.columns = {"soc.seen.query": [site.cred, site.host]}
    site.records[0]["state"] = "retired"
    site.run(notify=True)
    assert len(site.sent) == 2 and len(site.pages.sent) == 1
    # a set made after the retirement does not hold it
    site.digests = ht.digest_set(site.records, site.store, KEY.encode(), "lake")
    assert site.records[0]["id"] not in {d["id"] for d in site.digests["digests"]}


def test_the_same_find_twice_files_and_pages_once(site, capsys):
    site.lake.columns = {"soc.seen.query": [site.cred]}
    site.run(notify=True)
    later = NOW + datetime.timedelta(hours=1)
    assert site.run(now=later, notify=True) == 0
    assert len(site.sent) == 1 and len(site.pages.sent) == 1
    assert "1 find(s), 0 new" in capsys.readouterr().out


def test_an_event_not_accepted_is_owed_and_retried_as_the_same_event(site, tmp_path):
    site.lake.columns = {"soc.seen.query": [site.cred]}
    forwarder = FakeForwarder()
    publisher = Publisher(forwarder, site.state, clock=NOW.timestamp, sleep=lambda s: None)
    tried: list[dict] = []

    def down(event):
        tried.append(event)
        return PublishResult(event["id"], "pending", 1)

    assert site.run(publish=down) == 1
    assert site.run(now=NOW + datetime.timedelta(hours=1), publish=publisher.publish) == 0
    assert list(forwarder.accepted.values()) == tried[:1]


def test_no_value_digest_or_key_leaves_the_process(site, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    secret = f"cannot cast {site.cred} {KEY}"
    site.lake.columns = {
        "soc.planted.other": [site.cred, site.host, *site.fields],
        "soc.seen.query": ValueError(secret),
    }
    assert site.run(notify=True) == 100
    out = capsys.readouterr()
    text = "\n".join(
        [
            out.out,
            out.err,
            caplog.text,
            *site.lake.sql,
            json.dumps(site.sent),
            (site.tmp / "state.json").read_text(),
            *(f"{m.title} {m.body}" for m in site.pages.sent),
        ]
    )
    assert site.sent and site.pages.sent and site.lake.sql
    for word in site.secrets():
        assert word not in text and word.lower() not in text
    assert ZONE not in "".join(site.lake.sql)


@pytest.mark.parametrize(
    ("columns", "bounds", "said"),
    [
        ({"soc.seen.query": ["a", "b", "c"]}, {"max_values": 2}, "more than 2 distinct values"),
        ({"soc.seen.query": ["x" * 11]}, {"max_chars": 10}, "longer than 10 characters"),
        ({"soc.seen.query": KeyError("v")}, {}, "could not measure soc.seen.query (KeyError)"),
    ],
)
def test_a_cut_or_failed_read_is_not_clean(site, capsys, columns, bounds, said):
    site.lake.columns = columns
    site.cfg.update(bounds)
    assert site.run() == 100
    out = capsys.readouterr().out
    assert said in out and "NOT clean" in out and "clean: no planted" not in out


def test_an_unreadable_table_does_not_hide_a_find_elsewhere(site, capsys):
    class Gone(Exception):
        error_name = "TABLE_NOT_FOUND"

    site.lake.columns = {"soc.planted.other": Gone(), "soc.seen.query": [site.cred]}
    assert site.run() == 100 and len(site.sent) == 1
    assert "could not measure soc.planted.other (TABLE_NOT_FOUND)" in capsys.readouterr().out


@pytest.mark.parametrize(
    "table",
    [
        {"table": 'soc.seen" --', "columns": ["query"]},
        {"table": "seen", "columns": ["query"]},
        {"table": "soc.seen", "columns": ['query" FROM x --']},
        {"table": "soc.seen", "columns": ["query\n"]},
        {"table": "soc.seen", "columns": ["query"], "time_column": "time) OR (1=1"},
    ],
)
def test_injection_through_a_name_is_refused_before_anything_is_read(site, table):
    site.cfg["tables"] = [table]
    with pytest.raises(ht.HoneytokenError, match=r"tables\[0\]"):
        site.run()
    assert not site.lake.sql


def test_an_injected_catalog_or_planted_ref_is_refused(site):
    site.cfg["lake"]["catalog"] = 'lake"."x'
    with pytest.raises(ht.HoneytokenError, match="catalog"):
        site.run()
    site.cfg["lake"]["catalog"] = "lake"
    # an older row name must not be read as a column: that would hide what is there
    for ref in ("soc.planted", "soc.planted.note", "soc.planted:note soc.seen"):
        site.records[0]["planted_in"]["ref"] = ref
        with pytest.raises(ht.HoneytokenError, match=r"namespace\.table:column"):
            site.run()
    assert not site.lake.sql


def test_the_statement_is_bounded_in_time_rows_and_length():
    table = lake.Table("soc.seen", ("a.b",))
    sql = lake.statement("lake", table, "a.b", NOW - datetime.timedelta(hours=1), NOW, 5, 9)
    assert sql.startswith('SELECT DISTINCT substr(CAST("a"."b" AS varchar), 1, 10) AS v ')
    assert 'FROM "lake"."soc"."seen" WHERE "time" >= TIMESTAMP ' in sql
    assert sql.endswith("LIMIT 6")


def test_off_unless_enabled(site, capsys):
    del site.cfg["enabled"]
    assert site.run() == 100 and not site.lake.sql
    assert "off" in capsys.readouterr().out


def test_a_set_of_another_verifier_or_key_is_refused(site):
    for digests in (
        ht.digest_set(site.records, site.store, KEY.encode(), "broker"),
        ht.digest_set(site.records, site.store, b"o" * 40, "lake"),
    ):
        site.digests = digests
        with pytest.raises(ht.HoneytokenError, match="--verifier lake"):
            site.run()
    assert not site.lake.sql


def test_the_command_reads_publishes_and_exits(site, monkeypatch, capsys):
    site.lake.columns = {"soc.seen.query": [site.cred]}
    forwarder = FakeForwarder()
    monkeypatch.setattr(cli, "_store", lambda: site.store)
    monkeypatch.setattr(lake, "_reader", site.lake.reader)
    monkeypatch.setattr("homelabnext.events.cli._forwarder", lambda a: forwarder)
    site.run()  # writes the files
    site.state = None
    args = ["lake", "--config", str(site.tmp / "lake.yml"), "--forwarder", "https://example.com/i"]
    args += ["--state", str(site.tmp / "cli.json")]
    assert cli.main(args, clock=NOW.timestamp) == 0
    assert [e["data"]["action"] for e in forwarder.accepted.values()] == ["soc.seen"]


def test_the_lake_detector_fires_in_the_drill():
    checks = drill_lake.drill_lake(drill._Memory())
    assert all(checks.values()), checks
    assert {"planted-row-is-quiet", "cut-is-not-clean", "no-value-sent"} <= set(checks)


def test_the_lake_drill_fails_when_the_detector_is_off(monkeypatch):
    monkeypatch.setattr(lake.Decoys, "found", lambda self, texts: [])
    checks = drill_lake.drill_lake(drill._Memory())
    assert not checks["record-field"] and not checks["events"]


def test_the_reader_bounds_rows_and_time_and_signs_in_from_the_file(tmp_path, monkeypatch):
    made, asked = {}, []

    class Engine:
        def execute(self, sql, *, max_rows, deadline):
            asked.append((sql, max_rows, deadline))
            return type("R", (), {"rows": [{"v": "a"}], "truncated": True})()

    def make_clients(**kw):
        made.update(kw)
        return Engine(), None

    monkeypatch.setattr("homelabnext.conform.adapters.lake.make_clients", make_clients)
    password = tmp_path / "password"
    password.write_text("p" * 20)
    password.chmod(0o600)
    live = {"domain": "d", "warehouse": "w", "credential_file": str(password)}
    read = lake._reader(live, 30.0)
    assert read("SELECT 1", 7) == ([{"v": "a"}], True)
    assert asked == [("SELECT 1", 7, 30.0)]
    assert made["password_reader"]() == "p" * 20 and made["credential"] == lake.CREDENTIAL_REF


def test_a_placement_names_every_place_it_was_planted_in(site):
    site.records[0]["planted_in"]["ref"] = "soc.planted:note soc.seen:query"
    site.lake.columns = {"soc.planted.note": [site.cred], "soc.seen.query": [site.cred]}
    assert site.run() == 0 and not site.sent


def test_a_later_find_in_another_table_pages_again_and_retiring_clears_both(site):
    token = site.records[0]["id"]
    site.lake.columns = {"soc.seen.query": [site.cred]}
    site.run(notify=True)
    site.lake.columns["soc.planted.other"] = [site.cred]
    site.run(now=NOW + datetime.timedelta(hours=1), notify=True)
    assert len(site.pages.sent) == 2
    notifier = Notifier(site.pages, site.state)
    keys = [f"honeytoken:{token}:{t}" for t in ("soc.seen", "soc.planted")]
    assert all(notifier.state_of(k) != "ok" for k in keys)
    site.records[0]["state"] = "retired"
    site.lake.columns = {}
    site.run(now=NOW + datetime.timedelta(hours=2), notify=True)
    assert all(notifier.state_of(k) == "ok" for k in keys)


def _starts(site):
    """``{table: where its last read started}``."""
    out = {}
    for sql in site.lake.sql:
        table = sql.split("FROM ", 1)[1].split(" ", 1)[0].replace('"', "").removeprefix("lake.")
        out[table] = sql.split("TIMESTAMP '", 1)[1][:19]
    return out


def _at(hours=0):
    return NOW + datetime.timedelta(hours=hours)


def test_the_next_run_starts_at_the_last_whole_read_less_the_overlap(site, capsys):
    assert site.run() == 0
    assert _starts(site)["soc.seen"] == "2026-12-01 11:00:00"  # the lookback of one hour
    assert "soc.seen: no earlier read recorded" in capsys.readouterr().out
    site.cfg["overlap_s"] = 600
    assert site.run(now=_at(0.5)) == 0
    assert _starts(site)["soc.seen"] == "2026-12-01 11:50:00"
    del site.cfg["overlap_s"]
    assert site.run(now=_at(1.5)) == 0
    assert _starts(site)["soc.seen"] == "2026-12-01 11:30:00"  # an hour before 12:30
    assert "no earlier read" not in capsys.readouterr().out


def test_a_gap_longer_than_the_lookback_is_said_and_not_clean(site, capsys):
    site.run()
    capsys.readouterr()
    assert site.run(now=_at(3)) == 100
    out = capsys.readouterr().out
    assert "soc.seen: not read from 2026-12-01T12:00:00Z to 2026-12-01T14:00:00Z" in out
    assert "clean: no planted" not in out
    assert site.run(now=_at(3.5)) == 0


def test_a_table_not_read_whole_keeps_its_mark(site):
    site.run()
    site.lake.columns = {"soc.seen.query": OSError("gone")}
    assert site.run(now=_at(0.5)) == 100
    site.lake.columns = {}
    site.run(now=_at(0.75))
    # soc.planted moved to 12:30; soc.seen still stands at 12:00
    assert _starts(site) == {
        "soc.planted": "2026-12-01 11:30:00",
        "soc.seen": "2026-12-01 11:00:00",
    }


def test_a_table_whose_event_is_owed_keeps_its_mark(site):
    site.run()
    site.lake.columns = {"soc.seen.query": [site.cred]}
    site.run(now=_at(0.5), publish=lambda e: PublishResult(e["id"], "pending", 1))
    site.run(now=_at(0.75))
    assert _starts(site)["soc.seen"] == "2026-12-01 11:00:00"


@pytest.mark.parametrize("since", ["0", "-5"])
def test_a_window_of_nothing_is_a_usage_error(since, capsys):
    args = ["lake", "--config", "c", "--forwarder", "u", "--state", "s", "--since-s", since]
    with pytest.raises(SystemExit) as exc:
        cli.main(args)
    assert exc.value.code == 2 and "above 0" in capsys.readouterr().err


def test_a_second_run_on_the_state_file_waits_and_does_nothing(site, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_store", lambda: site.store)
    monkeypatch.setattr(lake, "_reader", site.lake.reader)
    monkeypatch.setattr(cli, "LAKE_LOCK_S", 0.1)
    site.run()
    site.lake.sql.clear()
    state = site.tmp / "cli.json"
    args = ["lake", "--config", str(site.tmp / "lake.yml"), "--forwarder", "https://example.com/i"]
    with file_lock(state.with_name("cli.json.run.lock")):
        assert cli.main([*args, "--state", str(state)], clock=NOW.timestamp) == 1
    assert not site.lake.sql and "locked" in capsys.readouterr().err
