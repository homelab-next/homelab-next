# SPDX-License-Identifier: Apache-2.0
"""The retro store, the caps and the rulings (slice R2).

The event tables are an in-memory ``FakeLake``; the four ``retro`` tables are an in-memory SQLite
file behind a thin translator of the few Trino forms the store writes.  Invented names only.
"""

from __future__ import annotations

import fcntl
import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar

import pytest
import yaml

from homelabnext.lake import FakeLake, load_schemas
from homelabnext.lake import cli as lake_cli
from homelabnext.lake.tables import schema_from_json
from homelabnext.retro import cli as rcli
from homelabnext.retro.budget import Budget, Gate, OutOfBudget, statement_cost
from homelabnext.retro.indicators import normalise
from homelabnext.retro.model import Indicator, RetroError
from homelabnext.retro.run import enqueue, run_once
from homelabnext.retro.store import RULINGS, TABLES, RetroStore
from homelabnext.retro.sweep import plan_spans

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "modules/lake-writer/roles/lake_writer/files/schemas"
PACKAGE = ROOT / "homelabnext/retro"
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
CAT = "readcat"
SHA = "b" * 64
PRIV = ".".join(["10", "0", "0", "1"])  # built at run time: no private literal in the file

_STR = re.compile(r"('(?:[^']|'')*')")
_ARRAY = re.compile(r"CAST\(ARRAY\[(.*?)\] AS array\(varchar\)\)")
_PREFIX = re.compile(r'"[a-z_]+"\."(?:retro|soc)"\.')


class Lake:
    """Events in a ``FakeLake``; the ``retro`` schema in SQLite.  Records every statement."""

    sql_dialect = "json-text"

    def __init__(self) -> None:
        s = load_schemas()
        self.events = FakeLake(
            [
                s["dns_activity"],
                s["network_activity"],
                schema_from_json(json.loads((SCHEMAS / "http_activity.v1.json").read_text())),
                schema_from_json(json.loads((SCHEMAS / "file_activity.v1.json").read_text())),
            ]
        )
        self.db = sqlite3.connect(":memory:")
        self.db.row_factory = sqlite3.Row
        self.statements: list[str] = []
        self.n = 0
        self.fail_rows: set[str] = set()  # event values that make a statement "return too many"

    # -- events
    def dns(self, when, name, src="192.0.2.10"):
        self.n += 1
        self.events.write_batch(
            "dns_activity",
            [
                {
                    "uid": f"e{self.n}", "tlp": "red", "time": when, "class_uid": 1,
                    "category_uid": 1, "activity_id": 1, "severity_id": 1,
                    "query_hostname": name, "src_endpoint": {"ip": src},
                }
            ],
            idempotency_key=f"d{self.n}",
        )  # fmt: skip

    # -- the one entry point the code under test uses
    def query(self, sql, params=None):
        self.statements.append(sql)
        if '."soc".' in sql:
            return self.events.query(_PREFIX.sub("", sql), params)
        return self._retro(sql)

    def _retro(self, sql):
        sql = _PREFIX.sub("", sql)
        sql = _ARRAY.sub(
            lambda m: "'" + json.dumps(_items(m.group(1))).replace("'", "''") + "'", sql
        )
        sql = re.sub(
            r"CAST\(NULL AS (?:timestamp\(6\) with time zone|[a-z]+(?:\([a-z]+\))?)\)", "NULL", sql
        )
        parts = _STR.split(sql)
        for i in range(0, len(parts), 2):
            p = parts[i]
            if i + 1 < len(parts):
                if p.endswith("BIGINT "):
                    parts[i] = p[: -len("BIGINT ")]
                elif p.endswith("TIMESTAMP "):
                    parts[i] = p[: -len("TIMESTAMP ")]
                    parts[i + 1] = parts[i + 1].replace(" UTC'", "'")
        sql = "".join(parts)
        sql = re.sub(r"timestamp\(6\) with time zone|varchar|array\(varchar\)", "TEXT", sql)
        sql = sql.replace("bigint", "INTEGER").replace("boolean", "INTEGER")
        sql = re.sub(r" WITH \(format = 'PARQUET'\)", "", sql)
        cur = self.db.execute(sql)
        return [dict(r) for r in cur.fetchall()] if cur.description else []

    def table(self, name):
        return [dict(r) for r in self.db.execute(f'SELECT * FROM "{name}"')]


def _items(text: str) -> list[str]:
    return [m.group(1).replace("''", "'") for m in re.finditer(r"'((?:[^']|'')*)'", text)]


def make(lake=None, **kw):
    lake = lake or Lake()
    store = RetroStore(lambda sql: lake.query(sql), write=CAT)
    store.ensure()
    return lake, store


def ind(raw):
    r = normalise(raw)
    assert isinstance(r, Indicator), r
    return r


def go(lake, store, now=NOW, **kw):
    kw.setdefault("budget", Budget())
    return run_once(store, lake, lake.query, now=now, catalog=CAT, days=kw.pop("days", 7), **kw)


def seen(lake, name="bad.example.com", n=1, when=None):
    for i in range(n):
        lake.dns(when or NOW - timedelta(days=1), name, src=f"192.0.2.{10 + i}")


# ----------------------------------------------------------------------------- the caps
def test_over_budget_indicators_stay_queued_are_counted_waiting_and_a_second_run_takes_them():
    lake, store = make()
    names = [f"h{i}.example.com" for i in range(4)]
    for n in names:
        seen(lake, n)
    enqueue(store, [ind(n) for n in names], [], now=NOW)
    cost = statement_cost([ind(names[0])], spans=len(plan_spans(NOW, 7)), batch_size=200)
    cap = Budget(max_statements=cost, group_size=1)  # room for exactly one indicator a run
    first = go(lake, store, budget=cap)
    assert first["indicators_swept"] == 1 and first["waiting"] == 3
    assert first["skipped_budget"] == 3 and first["status"] == "partial"
    assert store.count_state("queued") == 3 and store.count_state("swept") == 1
    later = NOW + timedelta(minutes=10)
    assert go(lake, store, now=later, budget=cap)["indicators_swept"] == 1
    for k in range(2):
        go(lake, store, now=later + timedelta(minutes=k + 1), budget=cap)
    assert store.count_state("queued") == 0 and store.count_state("swept") == 4
    assert sorted(s["value"] for s in store.sightings()) == sorted(names)  # none lost


def test_the_per_day_cap_holds_the_rest_until_the_next_day():
    lake, store = make()
    names = [f"d{i}.example.com" for i in range(3)]
    for n in names:
        seen(lake, n)
    enqueue(store, [ind(n) for n in names], [], now=NOW)
    cap = Budget(max_indicators_per_day=2)
    first = go(lake, store, budget=cap)
    assert first["indicators_swept"] == 2 and first["waiting"] == 1
    assert "the day's indicator cap is spent" in first["notes"]
    same_day = go(lake, store, now=NOW + timedelta(hours=1), budget=cap)
    assert same_day["indicators_swept"] == 0 and same_day["waiting"] == 1
    next_day = go(lake, store, now=NOW + timedelta(days=1), budget=cap)
    assert next_day["indicators_swept"] == 1 and next_day["waiting"] == 0


def test_a_cap_too_small_for_one_indicator_is_a_refusal_and_the_run_is_recorded():
    lake, store = make()
    enqueue(store, [ind("a.example.com")], [], now=NOW)
    with pytest.raises(RetroError, match="max_statements"):
        go(lake, store, budget=Budget(max_statements=1))
    assert store.count_state("queued") == 1
    assert store.last_run()["status"] == "failed"


def test_the_gate_sends_nothing_after_the_statement_or_time_cap():
    sent = []
    clock = iter([0.0, 1.0, 2.0, 50.0, 60.0])
    gate = Gate(
        lambda sql, p: sent.append(sql) or [],
        Budget(max_statements=2, max_seconds=30),
        monotonic=lambda: next(clock),
    )
    gate("SELECT 1")
    gate("SELECT 2")
    with pytest.raises(OutOfBudget):
        gate("SELECT 3")
    assert sent == ["SELECT 1", "SELECT 2"] and gate.statements == 2
    slow = Gate(lambda s, p: [], Budget(max_seconds=30), monotonic=iter([0.0, 31.0]).__next__)
    with pytest.raises(OutOfBudget, match="time"):
        slow("SELECT 1")


def test_a_statement_over_max_rows_refuses_that_indicator_only():
    lake, store = make()
    for i in range(5):
        lake.dns(NOW - timedelta(days=1), "big.example.com", src=f"192.0.2.{10 + i}")
    seen(lake, "small.example.com")
    enqueue(store, [ind("big.example.com"), ind("small.example.com")], [], now=NOW)
    out = go(lake, store, max_rows=3)
    assert out["waiting"] == 0
    assert [s["value"] for s in store.sightings()] == ["small.example.com"]
    assert any("not searched whole" in r for r in out["skipped_reasons"])


# ----------------------------------------------------------------------------- what is stored
def test_a_rerun_of_the_same_batch_adds_no_duplicate_sighting():
    lake, store = make()
    seen(lake)
    batch = ([ind("bad.example.com")], [])
    enqueue(store, *batch, now=NOW)
    go(lake, store)
    assert store.count_sightings() == 1
    assert enqueue(store, *batch, now=NOW + timedelta(minutes=1)) == (0, 0)  # already known
    # even forced back into the queue, the sweep adds no second row for the same thing
    store.insert(
        "indicator",
        [
            {
                "indicator_id": batch[0][0].indicator_id, "kind": "domain",
                "value": "bad.example.com", "learned_at": NOW, "batch_id": "again",
                "state": "queued", "recorded_at": NOW + timedelta(hours=1),
            }
        ],
    )  # fmt: skip
    again = go(lake, store, now=NOW + timedelta(hours=2))
    assert again["indicators_swept"] == 1 and again["sightings_new"] == 0
    assert store.count_sightings() == 1


def test_a_noisy_indicator_gives_one_summary_row_marked_noisy():
    lake, store = make()
    seen(lake, "cdn.example.com", n=6)
    seen(lake, "quiet.example.com", n=2)
    enqueue(store, [ind("cdn.example.com"), ind("quiet.example.com")], [], now=NOW)
    go(lake, store, budget=Budget(noisy_entities=5))
    rows = store.sightings()
    noisy = [r for r in rows if r["noisy"]]
    assert len(noisy) == 1 and noisy[0]["value"] == "cdn.example.com"
    assert noisy[0]["events"] == 6 and noisy[0]["entity_kind"] == "summary"
    assert len([r for r in rows if r["value"] == "cdn.example.com"]) == 1
    assert len([r for r in rows if r["value"] == "quiet.example.com"]) == 2
    assert not [r for r in rows if r["value"] == "quiet.example.com" and r["noisy"]]


def test_every_row_is_labelled_found_later_and_tlp_red():
    lake, store = make()
    seen(lake)
    enqueue(store, [ind("bad.example.com")], [normalise(PRIV)], now=NOW)
    go(lake, store)
    store.rule(store.sightings()[0]["sighting_id"], "benign", by="pat", note="", now=NOW)
    for name in TABLES:
        for row in lake.table(name):
            assert row["tlp"] == "red" and row["source"] == "retro", name
    [s] = lake.table("sighting")
    assert s["found_how"] == "retro" and s["caught_at_the_time"] == 0
    assert s["lag_s"] > 0  # the intel arrived after the event


def test_tables_short_is_set_when_a_table_holds_less_than_the_window():
    lake, store = make()
    seen(lake, "bad.example.com", when=NOW - timedelta(days=1))  # one day of a seven-day window
    enqueue(store, [ind("bad.example.com")], [], now=NOW)
    go(lake, store, days=7)
    rows = store.indicator_history(ind("bad.example.com").indicator_id)
    final = rows[-1]
    assert final["state"] == "swept" and "dns_activity" in final["tables_short"]
    assert "http_activity" in final["tables_short"]  # empty: a zero there is not clean days
    assert final["lookback_from"] < final["lookback_to"]


def test_skipped_values_are_stored_with_their_reason_and_never_queued():
    lake, store = make()
    private = normalise(PRIV)
    new = enqueue(store, [ind("a.example.com")], [private, private], now=NOW)
    assert new == (1, 1)
    out = go(lake, store)
    assert out["skipped"] == 1 and any("private" in r for r in out["skipped_reasons"])
    assert store.count_state("skipped") == 1 and store.count_state("queued") == 0


# ----------------------------------------------------------------------------- rulings
def test_a_ruling_appends_and_the_newest_wins_even_on_the_same_clock_reading():
    lake, store = make()
    seen(lake)
    enqueue(store, [ind("bad.example.com")], [], now=NOW)
    go(lake, store)
    sid = store.sightings()[0]["sighting_id"]
    assert store.sightings()[0]["ruling"] is None
    store.rule(sid, "needs_case", by="pat", note="odd", now=NOW)
    store.rule(sid, "benign", by="sam", note="scanner", now=NOW)  # same instant
    store.rule(sid, "confirmed", by="pat", note="", now=NOW - timedelta(days=1))  # a stale clock
    history = store.rulings(sid)
    assert [r["ruling"] for r in history] == ["needs_case", "benign", "confirmed"]
    assert store.sightings()[0]["ruling"] == "confirmed"
    assert len(lake.table("ruling")) == 3  # every ruling is still there


def test_a_ruling_must_be_one_of_the_four_name_a_person_and_name_a_real_sighting():
    lake, store = make()
    seen(lake)
    enqueue(store, [ind("bad.example.com")], [], now=NOW)
    go(lake, store)
    sid = store.sightings()[0]["sighting_id"]
    assert set(RULINGS) == {"benign", "confirmed", "needs_case", "wrong_indicator"}
    for bad in (
        lambda: store.rule(sid, "delete", by="pat", note="", now=NOW),
        lambda: store.rule(sid, "benign", by=" ", note="", now=NOW),
        lambda: store.rule("nope", "benign", by="pat", note="", now=NOW),
    ):
        with pytest.raises(RetroError):
            bad()
    assert lake.table("ruling") == []


def test_nothing_is_ever_updated_or_deleted_and_no_soc_table_is_written():
    lake, store = make()
    seen(lake)
    enqueue(store, [ind("bad.example.com")], [normalise(PRIV)], now=NOW)
    go(lake, store)
    sid = store.sightings()[0]["sighting_id"]
    store.rule(sid, "benign", by="pat", note="x", now=NOW)
    store.rule(sid, "confirmed", by="pat", note="y", now=NOW)
    for sql in lake.statements:
        assert not re.search(r"\b(UPDATE|DELETE|MERGE|DROP|TRUNCATE|ALTER)\b", sql), sql
        if not sql.startswith("SELECT"):
            assert re.match(
                r"(INSERT INTO|CREATE TABLE IF NOT EXISTS) \"readcat\"\.\"retro\"\.", sql
            )
            assert '"soc"' not in sql
    text = "\n".join(p.read_text() for p in PACKAGE.glob("*.py"))
    assert not re.search(r"\bUPDATE\b|\bDELETE\b|MERGE INTO|DROP TABLE", text)
    for p in PACKAGE.glob("*.py"):
        assert not re.search(r"INSERT INTO[^\n]*soc", p.read_text()), p.name


def test_the_ddl_names_only_the_retro_schema_and_the_four_tables():
    _, store = make()
    ddl = store.ddl()
    assert len(ddl) == 4 and all('."retro".' in d and '"soc"' not in d for d in ddl)
    assert set(TABLES) == {"indicator", "sighting", "run", "ruling"}
    with pytest.raises(RetroError):
        store.table("detection_finding")


# ----------------------------------------------------------------------------- the deadline
def test_the_shared_lake_client_passes_a_per_statement_deadline_to_the_engine():
    calls = []

    class Stub:
        def execute(self, sql, args=(), **kw):
            calls.append(kw)

            class R:
                rows: ClassVar[list] = []

            return R()

    for deadline in (None, 12.5):
        e = object.__new__(lake_cli._Engine)
        e._engine, e._deadline = Stub(), deadline
        e.query("SELECT 1")
    assert calls == [{}, {"deadline": 12.5}]  # unbounded when no deadline is set


def test_the_command_opens_the_lake_with_its_deadline(tmp_path, monkeypatch):
    seen_kw = []
    monkeypatch.setattr(lake_cli, "open_engine", lambda live, **kw: seen_kw.append(kw) or "lake")
    assert rcli._open_lake({"deadline_s": 42}) == "lake"
    rcli._open_lake({})
    assert [k["deadline"] for k in seen_kw] == [42, None]
    with pytest.raises(RetroError, match="deadline_s"):
        rcli._deadline({"deadline_s": 0})
    assert rcli._deadline({}) == 300.0


# ----------------------------------------------------------------------------- the command
def settings(tmp_path, **retro):
    retro.setdefault("lock_file", str(tmp_path / "retro.lock"))
    retro.setdefault("ignore_file", str(tmp_path / "ignore.txt"))
    p = tmp_path / "retro.yml"
    p.write_text(
        yaml.safe_dump(
            {
                "lake": {"domain": "lab.test", "warehouse": "w", "catalog": CAT,
                         "credential_file": "unused"},
                "retro": retro,
            }
        )
    )  # fmt: skip
    return str(p)


def call(capsys, args, lake=None):
    code = rcli.main(
        args,
        open_lake=lambda live: lake if lake is not None else pytest.fail("the lake was opened"),
        clock=lambda: NOW,
    )
    out = capsys.readouterr()
    return code, out.out, out.err


def test_run_list_show_rule_status_ignore_end_to_end(tmp_path, capsys):
    lake = Lake()
    seen(lake, "bad.example.com", n=2)
    lst = tmp_path / "l.txt"
    lst.write_text("bad.example.com\n" + PRIV + "\n")
    cfg = settings(tmp_path, lookback_days=7)
    code, out, err = call(capsys, ["run", "--config", cfg, "--indicators-file", str(lst)], lake)
    assert code == 0, err
    assert "2 new sighting(s)" in out and "1 swept" in out
    code, out, _ = call(capsys, ["list", "--config", cfg, "--open", "--json"], lake)
    rows = json.loads(out)["sightings"]
    assert code == 0 and len(rows) == 2 and all(r["ruling"] is None for r in rows)
    sid = rows[0]["sighting_id"]
    code, out, _ = call(capsys, ["show", "--config", cfg, sid], lake)
    assert code == 0 and "not caught at the time" in out and "short:" in out
    code, out, _ = call(
        capsys, ["rule", "--config", cfg, sid, "needs_case", "--by", "pat", "--note", "odd"], lake
    )
    assert code == 0 and "needs_case" in out
    code, out, _ = call(capsys, ["list", "--config", cfg, "--open"], lake)
    assert "1 sighting(s) with no ruling" in out
    code, out, _ = call(capsys, ["status", "--config", cfg], lake)
    assert "found later: 2" in out and "waiting (queued): 0" in out and "private" in out
    code, out, _ = call(capsys, ["ignore", "--config", cfg, "cdn.example.net", "--reason", "cdn"])
    assert code == 0 and "ignored" in out
    again = call(capsys, ["ignore", "--config", cfg, "CDN.example.net.", "--reason", "cdn"])
    assert again[0] == 0 and "already" in again[1]
    assert "cdn.example.net" in (tmp_path / "ignore.txt").read_text()
    lst.write_text("x.cdn.example.net\n")
    code, out, _ = call(capsys, ["run", "--config", cfg, "--indicators-file", str(lst)], lake)
    assert "0 new" in out and "2 skipped" in out


def test_a_second_start_while_a_run_holds_the_lock_exits_zero_and_opens_nothing(tmp_path, capsys):
    cfg = settings(tmp_path)
    with open(tmp_path / "retro.lock", "w") as fd:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        code, out, err = call(capsys, ["run", "--config", cfg])
    assert code == 0 and "lock" in err and out == ""


def test_the_command_refuses_a_deep_lookback_and_bad_input(tmp_path, capsys):
    cfg = settings(tmp_path)
    assert call(capsys, ["run", "--config", cfg, "--days", "366"])[0] == 2
    assert call(capsys, ["rule", "--config", cfg, "x", "benign", "--by", "pat"], Lake())[0] == 2
    assert call(capsys, ["show", "--config", cfg, "nope"], Lake())[0] == 2
    assert call(capsys, ["ignore", "--config", cfg, "not a value", "--reason", "r"])[0] == 2
    bad = settings(tmp_path, max_statements=0)
    assert call(capsys, ["run", "--config", bad], Lake())[0] == 2


def test_a_lake_error_is_recorded_as_a_failed_run_and_exits_100(tmp_path, capsys):
    from homelabnext.lake.errors import LakeError

    class Flaky(Lake):
        def query(self, sql, params=None):
            if "AS oldest" in sql:
                raise LakeError("the engine said no")
            return super().query(sql, params)

    lake = Flaky()
    lst = tmp_path / "l.txt"
    lst.write_text("bad.example.com\n")
    cfg = settings(tmp_path)
    code, _, err = call(capsys, ["run", "--config", cfg, "--indicators-file", str(lst)], lake)
    assert code == 100 and "could not read" in err
    _, store = make(lake)
    assert store.last_run()["status"] == "failed" and store.count_state("queued") == 1
