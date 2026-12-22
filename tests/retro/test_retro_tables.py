# SPDX-License-Identifier: Apache-2.0
"""The job's tables: version-1 DDL pinned by golden files, and every write statement held to the
``retro`` namespace.  Invented names only."""

from __future__ import annotations

import os
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from retro_rig import NOW, READ, WRITE, FakeEngine

from homelabnext.lake.ddl import engine_ddl
from homelabnext.retro import tables
from homelabnext.retro.model import IndicatorRow, RetroError
from homelabnext.retro.tables import Store

GOLDEN = Path(__file__).parent / "golden"
DAY = (datetime(2026, 12, 18, tzinfo=UTC), datetime(2026, 12, 19, tzinfo=UTC))


def _golden(name: str, actual: str) -> None:
    path = GOLDEN / name
    if os.environ.get("HNX_UPDATE_GOLDEN") == "1":
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(actual, encoding="utf-8")
    assert path.exists(), f"missing golden {path}; run with HNX_UPDATE_GOLDEN=1 to create it"
    assert actual == path.read_text(encoding="utf-8"), f"{name} differs from its golden"


def _row(i=0, **kw) -> IndicatorRow:
    return IndicatorRow(
        f"id{i}", "domain", f"a{i}.example.com", "domain", i, "b1", "search", NOW, "r1", **kw
    )


@pytest.mark.parametrize("name", sorted(tables.TABLE_VERSIONS))
def test_the_ddl_matches_the_golden_files(name):
    assert tables.TABLE_VERSIONS[name] == 1
    sch = tables.schema(name)
    assert sch.schema_id.endswith(f"/retro/{name}/1.0")
    _golden(f"{name}.v1.engine.sql", engine_ddl(sch, catalog="lake", schema_name="retro"))


def test_the_tables_are_pinned():
    assert (
        set(tables.TABLES)
        == set(tables.TABLE_VERSIONS)
        == {"indicator", "sighting", "self_test", "ingress_pair", "ingress_new", "rare_domain"}
    )


def test_ddl_creates_the_namespace_then_the_tables_and_nothing_else():
    out = tables.ddl(WRITE)
    assert out[0] == f'CREATE SCHEMA IF NOT EXISTS "{WRITE}"."retro"'
    assert len(out) == 1 + len(tables.TABLES)
    for sql, name in zip(out[1:], tables.TABLES, strict=True):
        assert sql.startswith(f'CREATE TABLE IF NOT EXISTS "{WRITE}"."retro"."{name}"')
        assert not re.search(r"\b(DROP|ALTER|DELETE|INSERT)\b", sql)


def test_only_a_derived_table_is_replaced():
    with pytest.raises(RetroError):
        tables.delete_range_sql("sighting", catalog=WRITE)


def test_every_write_statement_names_the_retro_namespace_only():
    eng = FakeEngine()
    store = Store(eng.query, write=WRITE, read=READ)
    store.ensure()
    store.write_indicators([_row(1), _row(2)], day=DAY)
    store.write_sightings("b1", [], since=DAY[0], until=DAY[1])
    store.write_self_test(
        {"uid": "u", "time": NOW, "query_hostname": "x.example.com",
         "src_endpoint": {"ip": "x"}, "run_id": "r", "tlp": "red"}
    )  # fmt: skip
    store.delete_self_test_run("r", lo=DAY[0], hi=DAY[1])
    store.delete_self_test_old(lo=DAY[0], hi=DAY[1])
    store.delete_indicator_batch("b1", lo=DAY[0], hi=DAY[1])
    assert eng.statements
    for sql, _ in eng.statements:
        assert f'"{WRITE}"."retro"' in sql
        assert '"soc"' not in sql and READ not in sql


def test_the_store_refuses_a_table_that_is_not_its_own():
    store = Store(FakeEngine().query, write=WRITE)
    for bad in ("dns_activity", "detection_finding", "ruling", "indicator; DROP", ""):
        with pytest.raises(RetroError):
            store.table(bad)
        with pytest.raises(RetroError):
            tables.insert_sql(bad, [], catalog=WRITE)
    assert store.table("sighting") == f'"{WRITE}"."retro"."sighting"'


def test_values_are_bound_and_a_quote_cannot_change_an_insert():
    nasty = "x'); DROP TABLE y; --"
    eng = FakeEngine()
    store = Store(eng.query, write=WRITE)
    store.write_indicators([_row(1, reason=nasty)], day=DAY)
    sql, params = eng.statements[-1]
    assert nasty not in sql and nasty in params.values()
    assert "DROP" not in sql and sql.count(";") == 0
    assert eng.rows("indicator")[0]["reason"] == nasty


def test_inserts_split_under_the_size_bound_and_keep_every_row():
    rows = [_row(i).as_row() for i in range(40)]
    stmts = tables.insert_sql("indicator", rows, catalog=WRITE, max_chars=700)
    assert len(stmts) > 3
    assert all(len(sql) <= 700 for sql, _ in stmts)
    eng = FakeEngine()
    store = Store(eng.query, write=WRITE, max_chars=700)
    store.write_indicators([_row(i) for i in range(40)], day=DAY)
    assert len(eng.rows("indicator")) == 40
    # a row alone over the bound is still one statement, never dropped
    assert len(tables.insert_sql("indicator", rows[:1], catalog=WRITE, max_chars=10)) == 1


def test_a_retried_batch_is_deleted_before_it_is_written_again():
    eng = FakeEngine()
    store = Store(eng.query, write=WRITE)
    store.write_indicators([_row(1), _row(2)], day=DAY)
    store.write_indicators([_row(1), _row(2)], day=DAY)  # the retry
    assert len(eng.rows("indicator")) == 2
    kinds = [s.split()[0] for s, _ in eng.statements]
    assert kinds == ["DELETE", "INSERT", "DELETE", "INSERT"]
    assert "batch_id" in eng.statements[0][0] and '"seen_at" >=' in eng.statements[0][0]


def test_a_row_with_a_column_that_is_not_in_the_table_is_refused():
    with pytest.raises(RetroError):
        tables.insert_sql("indicator", [{**_row(1).as_row(), "surprise": 1}], catalog=WRITE)
    with pytest.raises(RetroError):  # an aware time only
        tables.insert_sql(
            "indicator", [{**_row(1).as_row(), "seen_at": NOW.replace(tzinfo=None)}], catalog=WRITE
        )


def test_the_indicator_table_has_no_column_an_event_table_is_read_by():
    # the join reads event columns unqualified: none may be ambiguous
    names = set(tables.schema("indicator").column_names)
    assert not names & {
        "time", "query_hostname", "host_name", "src_endpoint", "dst_endpoint", "url",
        "file_hash_sha256",
    }  # fmt: skip


def test_a_day_is_the_whole_utc_day():
    assert DAY[1] - DAY[0] == timedelta(days=1)
