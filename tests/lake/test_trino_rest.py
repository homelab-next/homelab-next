# SPDX-License-Identifier: Apache-2.0
"""``TrinoRestLake`` (Trino client protocol + Iceberg REST catalog) against a loopback fake."""

from __future__ import annotations

import json
import math
from datetime import UTC, date, datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

import pytest
from fake_lab import FakeLab, ParseError, parse_using

from homelabnext.conform.core import run_checks
from homelabnext.conform.registry import load_suite
from homelabnext.conform.target import load_target
from homelabnext.lake import LakeError, SchemaMismatch, UnknownTable
from homelabnext.lake.rest_catalog import RestCatalog
from homelabnext.lake.trino_http import Row, TrinoHTTP, decode_value, execute_immediate, literal
from homelabnext.lake.trino_rest import _ENSURED, BATCH_TAG, TrinoRestLake, _digest

ROOT = Path(__file__).resolve().parents[2]
DOC_URL = "http://192.0.2.8:8080"  # no-raw-endpoint: allow RFC 5737 documentation address
NEVER = "http://localhost:1"  # no-raw-endpoint: allow never contacted
HOSTILE = (
    "x' OR '1'='1",
    "\\' OR 1=1 --",
    "x'; DELETE FROM authentication; --",
    ":q",
    "?",
    "x\nOR 1=1",
    "日本'語",
    "",
)


def _lake(lab, ns="t_ns", *, cls=TrinoRestLake, fresh=True, **kw):
    """An adapter on ``lab``; ``fresh`` forgets this process's setups first (so it runs again)."""
    if fresh:
        _ENSURED.clear()
    return cls(
        TrinoHTTP(lab.url, user="tester", sleep=lambda s: None),
        RestCatalog(lab.url, warehouse="lab"),
        namespace=ns,
        **kw,
    )


@pytest.fixture
def lab():
    with FakeLab() as fl:
        yield fl


# ---------------------------------------------------------------- the suites, end to end
@pytest.mark.parametrize("cap", ["lake-query", "lake-catalog"])
def test_the_lake_suites_pass_through_the_adapter(lab, cap):
    suite = load_suite(cap, ROOT)
    _lake(lab)  # creates the namespace and tables once, as the first subject of a run does
    res = run_checks(suite, lambda: _lake(lab, fresh=False))
    bad = [(r.check, r.evidence) for r in res if r.status != "pass"]
    assert not bad, bad


class _SplicingLake(TrinoRestLake):
    """Defect: values spliced into the text (quotes doubled) instead of bound."""

    def query(self, sql, params=None):
        from homelabnext.lake.sqlparams import check_params

        check_params(sql, params)
        for k, v in (params or {}).items():
            sql = sql.replace(":" + k, "'" + str(v).replace("'", "''") + "'")
        return self._trino.execute(sql).rows


def test_the_query_suite_fails_an_adapter_that_splices_values(lab):
    suite = load_suite("lake-query", ROOT)
    _lake(lab)
    res = run_checks(suite, lambda: _lake(lab, cls=_SplicingLake, fresh=False))
    failed = {r.check for r in res if not r.ok}
    assert "hostile-values-roundtrip-verbatim" in failed


# ---------------------------------------------------------------- binding
def test_every_hostile_value_is_one_literal_that_parses_back_verbatim():
    values = [*HOSTILE, None, True, False, 0, -(2**63), 2**63 - 1, 1.5, 1e-300, Decimal("1.10")]
    values += [datetime(2026, 3, 1, 8, 15, tzinfo=UTC), date(2026, 3, 1), b"\x00'\xff"]
    values += [["a'", None], Row(("ip'", 5, None))]
    stmt = execute_immediate("SELECT " + ", ".join("?" for _ in values), values)
    sql, got = parse_using(stmt)
    assert sql.count("?") == len(values)
    assert got == [tuple(v) if isinstance(v, Row) else v for v in values]
    _, (nan, inf, ninf) = parse_using(
        execute_immediate("SELECT ?, ?, ?", [math.nan, math.inf, -math.inf])
    )
    assert math.isnan(nan) and inf == math.inf and ninf == -math.inf


def test_the_statement_text_itself_is_quoted_too():
    sql = "SELECT 'it''s' AS a, ? AS b"
    back, args = parse_using(execute_immediate(sql, ["x"]))
    assert back == sql and args == ["x"]


def test_values_without_a_literal_are_refused():
    for bad in ({"a": 1}, object(), 2**64, Decimal("nan")):
        with pytest.raises(LakeError):
            literal(bad)
    assert literal(datetime(2026, 3, 1, 9, 15, tzinfo=timezone(timedelta(hours=1)))) == (
        "TIMESTAMP '2026-03-01 08:15:00.000000 UTC'"
    )


def test_the_fake_rejects_a_spliced_using_list():
    with pytest.raises(ParseError):
        parse_using("EXECUTE IMMEDIATE 'SELECT ?' USING 'a' OR 1=1")


# ---------------------------------------------------------------- decoding
def test_decode_by_type_signature():
    row_sig = {
        "rawType": "row",
        "arguments": [
            {
                "kind": "NAMED_TYPE",
                "value": {"fieldName": {"name": "ip"}, "typeSignature": {"rawType": "varchar"}},
            },
            {
                "kind": "NAMED_TYPE",
                "value": {"fieldName": {"name": "port"}, "typeSignature": {"rawType": "bigint"}},
            },
        ],
    }
    assert decode_value(["a", 22], row_sig) == {"ip": "a", "port": 22}
    assert decode_value({"port": 22, "ip": "x"}, row_sig) == {"ip": "x", "port": 22}
    tz = {"rawType": "timestamp with time zone"}
    want = datetime(2026, 3, 1, 8, 15, 0, 123456, tzinfo=UTC)
    assert decode_value("2026-03-01 08:15:00.123456789 UTC", tz) == want
    assert decode_value("2026-03-01 09:15:00.123456 +01:00", tz) == want
    assert decode_value("2026-03-01 09:15:00.123456 Europe/Paris", tz) == want
    assert decode_value("2026-03-01 08:15:00", {"rawType": "timestamp"}) == datetime(
        2026, 3, 1, 8, 15
    )
    arr = {"rawType": "array", "arguments": [{"kind": "TYPE", "value": {"rawType": "double"}}]}
    got = decode_value([1, "NaN", "Infinity"], arr)
    assert got[0] == 1.0 and math.isnan(got[1]) and got[2] == math.inf
    assert decode_value("1.10", {"rawType": "decimal"}) == Decimal("1.10")
    assert decode_value("AAE=", {"rawType": "varbinary"}) == b"\x00\x01"
    assert decode_value("2026-03-01", {"rawType": "date"}) == date(2026, 3, 1)
    with pytest.raises(LakeError):
        decode_value("yesterday", tz)


# ---------------------------------------------------------------- protocol behaviour
def test_results_are_paged_and_assembled(lab):
    lake = _lake(lab)
    from conformance.suites._lake import auth_row

    lake.write_batch("authentication", [auth_row(f"p-{i}") for i in range(5)], idempotency_key="k")
    rows = lake.query("SELECT uid FROM authentication ORDER BY uid")
    assert [r["uid"] for r in rows] == [f"p-{i}" for i in range(5)]  # 3 pages of 2


def test_unknown_table_and_schema_are_unknown_table_errors(lab):
    lake = _lake(lab)
    with pytest.raises(UnknownTable, match="TABLE_NOT_FOUND"):
        lake.query("SELECT uid FROM no_such_table_zz")
    with pytest.raises(UnknownTable):
        lake.describe("no_such_table_zz")
    t = TrinoHTTP(lab.url, user="u", schema="ghost")
    with pytest.raises(UnknownTable, match="SCHEMA_NOT_FOUND"):
        t.execute("SELECT 1 FROM authentication")


def test_a_next_uri_to_another_origin_is_not_followed(lab):
    t = TrinoHTTP(lab.url, user="u")
    t._request = _redirecting(t._request)  # type: ignore[method-assign]
    with pytest.raises(LakeError, match="another origin"):
        t.execute("SELECT 1")


def _redirecting(real):
    def call(url, body, **kw):
        doc = real(url, body, **kw)
        if body is not None:
            doc["nextUri"] = (
                "http://198.51.100.9:8080/v1/statement/x"  # no-raw-endpoint: allow RFC 5737 documentation address
            )
        return doc

    return call


def test_server_errors_and_unreachable_servers_are_lake_errors(lab):
    url = lab.url
    with pytest.raises(LakeError, match="HTTP 404"):
        TrinoHTTP(url + "/nope", user="u").execute("SELECT 1")
    lab.__exit__()
    with pytest.raises(LakeError, match="cannot reach"):
        TrinoHTTP(url, user="u", timeout=1).execute("SELECT 1")
    with pytest.raises(LakeError, match="cannot reach"):
        RestCatalog(url, warehouse="lab", timeout=1).list_tables("x")


# ---------------------------------------------------------------- catalog side
def test_list_tables_follows_page_tokens(lab):
    lake = _lake(lab)
    assert lake.list_tables() == sorted(lake._schemas)  # five tables, pages of two


def test_namespace_listing_pages_and_both_listings_are_capped(lab):
    _lake(lab, ns="a_ns")
    _lake(lab, ns="b_ns")
    _lake(lab, ns="c_ns")  # three namespaces, pages of two
    cat = RestCatalog(lab.url, warehouse="lab")
    assert cat.list_namespaces() == [["a_ns"], ["b_ns"], ["c_ns"]]
    with pytest.raises(LakeError, match="over 2 namespaces"):
        cat.list_namespaces(limit=2)
    with pytest.raises(LakeError, match="over 4 tables"):
        cat.list_tables("a_ns", limit=4)


def test_a_malformed_listing_is_a_lake_error(lab):
    cat = RestCatalog(lab.url, warehouse="lab")
    lab._rest = lambda h, path, body: lab._json(
        h, 200, {"defaults": {"prefix": "p"}, "namespaces": ["ocsf"], "identifiers": [{}]}
    )
    with pytest.raises(LakeError, match="not a list of text"):
        cat.list_namespaces()  # a bare string would read as one namespace per character
    with pytest.raises(LakeError, match="names no table"):
        cat.list_tables("x")


def test_a_drifted_table_is_refused(lab):
    lab.schema_override["dns_activity"] = [
        {"id": 1, "name": "uid", "required": True, "type": "long"}
    ]
    with pytest.raises(SchemaMismatch, match="uid"):
        _lake(lab)


def _all_but(lab, table, name):
    import itertools

    from fake_lab import _ice

    ids = itertools.count(1)
    return [_ice(c, ids, True) for c in lab.schemas[table].columns if c.name != name]


def _optional_column(lab, table):
    return next(c.name for c in lab.schemas[table].columns if not c.required)


def test_additive_evolution_adds_a_missing_optional_column_and_nothing_else(lab):
    col = _optional_column(lab, "dns_activity")
    lab.schema_override["dns_activity"] = _all_but(lab, "dns_activity", col)
    with pytest.raises(SchemaMismatch, match=col):
        _lake(lab)  # without the opt-in, a missing column is refused as before
    lake = _lake(lab, evolve_additive=True)
    assert any(s.startswith("ALTER TABLE") and f'"{col}"' in s for s in lab.statements)
    assert "dns_activity" in lake.list_tables()


def test_additive_evolution_never_adds_a_required_column(lab):
    req = next(c.name for c in lab.schemas["dns_activity"].columns if c.required)
    lab.schema_override["dns_activity"] = _all_but(lab, "dns_activity", req)
    with pytest.raises(SchemaMismatch, match=req):
        _lake(lab, evolve_additive=True)
    assert not any(s.startswith("ALTER TABLE") for s in lab.statements)


def test_marks_and_ledger_survive_a_commit_conflict(lab):
    from conformance.suites._lake import auth_row

    lake = _lake(lab)
    lab.conflicts = 2
    res = lake.write_batch(
        "authentication", [auth_row("c-1")], idempotency_key="b1", source="s1", high_water="hw"
    )
    mark = lake.describe("authentication").committed["s1"]
    assert (mark.batch_id, mark.high_water, mark.snapshot_id) == ("b1", "hw", res.snapshot_id)
    again = lake.write_batch("authentication", [auth_row("c-1")], idempotency_key="b1", source="s1")
    assert again.replayed and again.snapshot_id == res.snapshot_id


@pytest.mark.parametrize("code", [502, 504])
def test_a_proxy_error_on_an_insert_is_not_sent_again(lab, code):
    # the coordinator behind the proxy took the INSERT: posting it again would append the rows a
    # second time, past the content-key lookup made before the first post
    from conformance.suites._lake import auth_row

    lake = _lake(lab)
    lab.statements.clear()
    lab.proxy_errors["INSERT"] = [code]
    with pytest.raises(LakeError, match=f"HTTP {code}"):
        lake.write_batch("authentication", [auth_row("p-1")], idempotency_key="b1", source="s")
    assert len([t for t in lab.statements if "INSERT INTO" in t]) == 1


def test_a_busy_coordinator_and_a_proxy_error_on_a_page_read_are_retried(lab):
    from conformance.suites._lake import auth_row

    lake = _lake(lab)
    lab.statements.clear()
    lab.proxy_errors.update({"INSERT": [503], "GET": [502, 504]})
    res = lake.write_batch("authentication", [auth_row("p-2")], idempotency_key="b2", source="s")
    assert res.rows_written == 1
    assert not lab.proxy_errors["INSERT"] and not lab.proxy_errors["GET"], "every error was met"
    assert len([t for t in lab.statements if "INSERT INTO" in t]) == 1  # the 503 was not run
    assert lake.query("SELECT count(*) AS n FROM authentication") == [{"n": 1}]


def _engine(lake):
    return lake._trino


def _post(lake, sql, args=(), **kw):
    """One statement sent straight to the engine, past the adapter's own key lookup."""
    return _engine(lake).execute(sql, args, **kw)


def test_an_insert_run_twice_appends_its_rows_once(lab):
    # a coordinator that took the INSERT and lost the reply, and a client that sent it again: the
    # statement itself skips the rows whose content key is already there
    from homelabnext.lake import load_schemas

    lake = _lake(lab)
    (stmt,) = lake._inserts(load_schemas()["authentication"], _example_rows(3))
    assert [_post(lake, *stmt).update_count for _ in range(2)] == [3, 0]
    assert lake.query("SELECT count(*) AS n FROM authentication") == [{"n": 3}]


def test_a_plain_insert_appends_a_duplicate_key_in_the_stand_in(lab):
    # the stand-in is faithful to the engine: only the guard keeps a duplicate out
    from homelabnext.lake import load_schemas

    lake = _lake(lab)
    (stmt,) = lake._inserts(load_schemas()["authentication"], _example_rows(1))
    head, _, rest = stmt[0].partition(" SELECT * FROM (VALUES ")
    plain = head + " VALUES " + rest.partition(') AS "v" ')[0]
    for _ in range(2):
        _post(lake, plain, stmt[1])
    assert lake.query("SELECT count(*) AS n FROM authentication") == [{"n": 2}]


def test_every_insert_of_a_write_carries_its_batch_tag(lab):
    from conformance.suites._lake import auth_row

    lake = _lake(lab)
    lab.statements.clear()
    lab.client_tags.clear()
    lake.write_batch("authentication", [auth_row("g-1")], idempotency_key="b-tag")
    tags = [t for t, sql in zip(lab.client_tags, lab.statements, strict=True) if "INSERT" in sql]
    assert tags == [BATCH_TAG + _digest("b-tag", 32)]
    with pytest.raises(LakeError, match="client tag"):
        _post(lake, "SELECT 1", client_tags=["a,b"])


def _example_rows(n):
    import json

    from homelabnext.lake import load_schemas

    s = load_schemas()["authentication"]
    doc = json.loads((ROOT / "schemas/ocsf/examples/authentication.v1.valid1.json").read_text())
    return [dict({k: doc.get(k) for k in s.column_names}, uid=f"big-{i:05d}") for i in range(n)]


def _inserts(lab):
    return [t for t in lab.statements if "INSERT INTO" in t]


def test_a_large_batch_is_split_into_inserts_under_the_query_length_limit():
    with FakeLab(max_query_length=300_000) as lab:
        lake = _lake(lab, max_query_length=250_000)
        rows = _example_rows(1000)  # about 807,000 characters as one INSERT
        lab.statements.clear()
        res = lake.write_batch("authentication", rows, idempotency_key="big", source="s", high_water="1000")  # fmt: skip
        assert (res.rows_written, res.rows_skipped) == (1000, 0)
        sent = _inserts(lab)
        assert len(sent) > 1 and all(len(t) <= 250_000 for t in sent)
        assert lake.query("SELECT count(*) AS n FROM authentication") == [{"n": 1000}]
        assert lake.describe("authentication").committed["s"].batch_id == "big"
        assert lake.write_batch("authentication", rows, idempotency_key="big", source="s").replayed


def test_the_default_limit_is_below_trinos_default_max_length():
    with FakeLab() as lab:  # Trino's default query.max-length: 1,000,000 characters
        lake = _lake(lab)
        res = lake.write_batch("authentication", _example_rows(1300), idempotency_key="b")
        assert res.rows_written == 1300
        assert all(len(t) <= 1_000_000 for t in _inserts(lab))


def test_a_retry_after_a_crash_between_inserts_writes_only_the_rest():
    with FakeLab(max_query_length=60_000) as lab:
        lake = _lake(lab, max_query_length=50_000)
        rows = _example_rows(200)
        first = rows[:80]  # the INSERTs that landed before the crash; no ledger entry
        lake.write_batch("authentication", first, idempotency_key="other")
        res = lake.write_batch("authentication", rows, idempotency_key="big")
        assert (res.rows_written, res.rows_skipped) == (120, 80)
        assert lake.query("SELECT count(*) AS n FROM authentication") == [{"n": 200}]


def test_the_key_lookups_stay_under_the_query_length_limit_too():
    with FakeLab(max_query_length=4096) as lab:
        lake = _lake(lab, max_query_length=4096)
        rows = [{**r, "message": "m"} for r in _example_rows(300)]
        lab.statements.clear()
        res = lake.write_batch("authentication", rows, idempotency_key="b")
        assert res.rows_written == 300
        selects = [t for t in lab.statements if "SELECT" in t and "IN (" in t]
        assert len(selects) > 1 and all(len(t) <= 4096 for t in lab.statements)


def test_composite_key_lookups_are_split_by_length():
    import dataclasses

    from homelabnext.lake import load_schemas
    from homelabnext.lake.validate import normalize_rows

    s = dataclasses.replace(load_schemas()["authentication"], key=("uid", "user_name"))
    lake = object.__new__(TrinoRestLake)
    lake._cat, lake._ns, lake.max_query_length = "iceberg", "t_ns", 5000
    rows = normalize_rows(s, _example_rows(200))
    chunks = lake._key_lookups(s, rows)
    assert len(chunks) > 1 and sum(len(a) for _, a in chunks) == 400
    assert all(len(execute_immediate(q, a)) <= 5000 for q, a in chunks)
    assert all(" OR " in q for q, _ in chunks)


def test_a_row_longer_than_the_limit_is_refused_before_anything_is_sent(lab):
    lake = _lake(lab, max_query_length=2048)
    [row] = _example_rows(1)
    row["message"] = "x" * 4096
    before = len(_inserts(lab))
    with pytest.raises(LakeError, match="max_query_length"):
        lake.write_batch("authentication", [row], idempotency_key="b")
    assert len(_inserts(lab)) == before


def _ledger_keys(lab, ns="t_ns"):
    meta = lab.tables[(ns, "authentication")]
    return sorted(k for k in meta["properties"] if k.startswith("hnx.batch."))


def test_the_batch_ledger_keeps_only_the_newest_entries(lab):
    from conformance.suites._lake import auth_row

    lake = _lake(lab, ledger_size=3)
    for i in range(8):
        lake.write_batch("authentication", [auth_row(f"l-{i}")], idempotency_key=f"b{i}", source="s")  # fmt: skip
    assert len(_ledger_keys(lab)) == 3
    assert lake.write_batch(
        "authentication", [auth_row("l-7")], idempotency_key="b7", source="s"
    ).replayed
    old = lake.write_batch("authentication", [auth_row("l-0")], idempotency_key="b0")
    assert not old.replayed and old.rows_written == 0  # dropped entry: content-key dedup holds
    assert lake.describe("authentication").committed["s"].batch_id == "b7"  # the mark is kept
    assert lake.query("SELECT count(*) AS n FROM authentication") == [{"n": 8}]


def test_unnumbered_ledger_entries_are_removed_first(lab):
    from conformance.suites._lake import auth_row

    lake = _lake(lab, ledger_size=2)
    meta = lab.tables[("t_ns", "authentication")]
    meta["properties"]["hnx.batch.legacy"] = '{"batch_id": "legacy", "snapshot_id": null}'
    lake.write_batch("authentication", [auth_row("u-1")], idempotency_key="n1")
    lake.write_batch("authentication", [auth_row("u-2")], idempotency_key="n2")
    assert "hnx.batch.legacy" not in _ledger_keys(lab) and len(_ledger_keys(lab)) == 2


def test_without_a_query_id_the_current_snapshot_is_recorded():
    from conformance.suites._lake import auth_row

    with FakeLab(trino_query_id=False) as lab:
        lake = _lake(lab)
        res = lake.write_batch("authentication", [auth_row("q-1")], idempotency_key="b")
        assert res.snapshot_id == lake.describe("authentication").snapshot_id


def test_bad_namespace_and_base_urls_are_refused():
    with pytest.raises(LakeError):
        TrinoHTTP("ftp://x", user="u")
    with pytest.raises(LakeError):
        RestCatalog("nope", warehouse="w")
    with pytest.raises(LakeError, match="namespace"):
        TrinoRestLake(
            TrinoHTTP(NEVER, user="u"),
            RestCatalog(NEVER, warehouse="w"),
            namespace="Bad-Name",
        )


# ---------------------------------------------------------------- setup cache
def test_ensure_tables_is_redone_for_other_tables_and_after_a_drop(lab):
    """The setup cache is keyed by catalog, Trino catalog, namespace and table definitions, and
    an explicit ensure_tables() always runs: the remedy UnknownTable names actually works."""
    from homelabnext.lake.tables import load_schemas

    every = load_schemas()
    one = {"authentication": every["authentication"]}
    _lake(lab, ns="t_cache", schemas=one)
    assert set(lab.tables) == {("t_cache", "authentication")}
    later = TrinoRestLake(  # same process, same namespace, more tables: they are created
        TrinoHTTP(lab.url, user="tester", sleep=lambda s: None),
        RestCatalog(lab.url, warehouse="lab"),
        namespace="t_cache",
    )
    assert later.list_tables() == sorted(every)
    del lab.tables[("t_cache", "authentication")]  # dropped behind the lake's back
    with pytest.raises(UnknownTable, match=r"call ensure_tables\(\)"):
        later.describe("authentication")
    later.ensure_tables()
    assert later.describe("authentication").row_count == 0


# ---------------------------------------------------------------- the target factory
def test_factory_and_target_files(lab, monkeypatch):
    from homelabnext.conform.adapters.lake import make_lake

    _ENSURED.clear()
    monkeypatch.setenv("HNX_ENDPOINT_LAKE_QUERY", lab.url)
    monkeypatch.setenv("HNX_ENDPOINT_LAKE_CATALOG", lab.url)
    monkeypatch.setenv("LAB_WAREHOUSE", "lab")
    lake = make_lake(domain="example.internal")
    assert lake._ns.startswith("hnx_conform_") and "authentication" in lake.list_tables()
    monkeypatch.setenv("HNX_ENDPOINT_LAKE_QUERY", DOC_URL)
    with pytest.raises(LakeError, match="plaintext"):
        make_lake(domain="example.internal")
    monkeypatch.delenv("LAB_WAREHOUSE")
    with pytest.raises(LookupError, match="LAB_WAREHOUSE"):
        make_lake(domain="example.internal")
    for cap in ("lake-query", "lake-catalog"):
        t = load_target(str(ROOT / "compose" / "lab-in-a-box" / "targets" / f"{cap}.yml"))
        assert t.binding(cap).adapter == "homelabnext.conform.adapters.lake:make_lake"


# ---------------------------------------------------------------- the write without the lookup
class _Crash(Exception):
    pass


def _crashing(lake, after, *, lost_reply=False):
    """Make ``lake``'s engine fail once ``after`` INSERTs have landed: the next INSERT is not run
    (a crash before it) or, with ``lost_reply``, is run and its reply lost (the coordinator took it)."""
    real = _engine(lake).execute
    n = {"inserts": 0}

    def execute(sql, args=(), **kw):
        if "INSERT INTO" in sql:
            if n["inserts"] == after:
                if lost_reply:
                    real(sql, args, **kw)
                raise _Crash("process died")
            n["inserts"] += 1
        return real(sql, args, **kw)

    _engine(lake).execute = execute
    return n


def _count(lake):
    return lake.query("SELECT count(*) AS n, count(DISTINCT uid) AS u FROM authentication")[0]


def _statements(lab):
    return [t for t in lab.statements if "INSERT INTO" in t]


def test_without_the_lookup_a_write_makes_no_key_lookup_and_the_counts_come_from_the_engine():
    with FakeLab(max_query_length=60_000) as lab:
        lake = _lake(lab, max_query_length=50_000, dedupe_lookup_off=("authentication",))
        rows = _example_rows(200)
        lab.statements.clear()
        res = lake.write_batch("authentication", rows, idempotency_key="a", source="s")
        assert (res.rows_written, res.rows_skipped) == (200, 0)
        assert not [t for t in lab.statements if "IN (" in t], "no key lookup was sent"
        # 30 rows already stored, 5 repeated inside the batch: written 170-ish by the engine's count
        res = lake.write_batch(
            "authentication", [*rows[:30], *_example_rows(205)[200:], rows[0]], idempotency_key="b"
        )
        assert (res.rows_written, res.rows_skipped) == (5, 31)
        assert _count(lake) == {"n": 205, "u": 205}


def test_the_lookup_stays_the_default():
    with FakeLab() as lab:
        assert _lake(lab).dedupe_lookup_off == frozenset()
        lake = _lake(lab)
        lab.statements.clear()
        lake.write_batch("authentication", _example_rows(5), idempotency_key="d")
        assert [t for t in lab.statements if "IN (" in t], "the default still looks the keys up"


@pytest.mark.parametrize("lost_reply", [False, True], ids=["died-before", "reply-lost"])
@pytest.mark.parametrize("k", range(0, 5))
def test_a_crash_after_statement_k_then_a_replay_leaves_every_row_once(k, lost_reply):
    # n = 4 statements; the process dies after k landed (k = 0: before the first, k = n: after the
    # last, before the ledger entry), with or without the next one having reached the table; the
    # replay (no lookup, the same batch id) ends with exactly the batch, each row once, writes
    # exactly the rows the crash left out, and records the ledger entry
    with FakeLab(max_query_length=60_000) as lab:
        lake = _lake(lab, max_query_length=50_000, dedupe_lookup_off=("authentication",))
        rows = _example_rows(200)
        n = len(lake._inserts(lake._schema("authentication"), rows))
        assert n == 4, "the sizing of this test: four statements"
        _crashing(lake, k, lost_reply=lost_reply)
        kw = {"idempotency_key": "b", "source": "s", "high_water": "h"}
        if k < n:
            with pytest.raises(_Crash):
                lake.write_batch("authentication", rows, **kw)
        else:  # all n landed: the crash is the ledger write's (no statement is left to fail)
            lake._record = lambda *a, **k: (_ for _ in ()).throw(_Crash("died before the ledger"))
            with pytest.raises(_Crash):
                lake.write_batch("authentication", rows, **kw)
        stored = _count(lake)
        assert stored["n"] == stored["u"] <= 200
        assert (stored["n"] > 0) == (k > 0 or (lost_reply and k < n))
        fresh = _lake(
            lab, max_query_length=50_000, dedupe_lookup_off=("authentication",), fresh=False
        )
        res = fresh.write_batch("authentication", rows, **kw)
        assert _count(fresh) == {"n": 200, "u": 200}
        assert (res.rows_written, res.rows_skipped) == (200 - stored["n"], stored["n"])
        assert res.replayed is False  # no ledger entry existed: the crash came before it
        assert fresh.describe("authentication").committed["s"].batch_id == "b"
        again = fresh.write_batch("authentication", rows, **kw)
        assert again.replayed and _count(fresh)["n"] == 200


def test_a_replay_with_different_statement_boundaries_still_adds_no_duplicate():
    # the second run cuts the same rows at other places (another limit, a reversed order): the
    # guard matches on the content key within each statement's time range, so nothing doubles
    with FakeLab(max_query_length=60_000) as lab:
        a = _lake(lab, max_query_length=50_000, dedupe_lookup_off=("authentication",))
        rows = _example_rows(200)
        _crashing(a, 3)
        with pytest.raises(_Crash):
            a.write_batch("authentication", rows, idempotency_key="b")
        b = _lake(lab, max_query_length=30_000, dedupe_lookup_off=("authentication",), fresh=False)
        res = b.write_batch("authentication", list(reversed(rows)), idempotency_key="b")
        assert _count(b) == {"n": 200, "u": 200}
        assert res.rows_written + res.rows_skipped == 200 and res.rows_skipped > 0


def test_rows_with_spread_times_replay_without_the_lookup():
    # the guard's own time range is per statement: rows hours apart, a crash in the middle
    import datetime as dt

    with FakeLab(max_query_length=60_000) as lab:
        lake = _lake(lab, max_query_length=50_000, dedupe_lookup_off=("authentication",))
        base = _example_rows(200)
        t0 = dt.datetime(2026, 11, 20, tzinfo=dt.UTC)
        rows = [{**r, "time": t0 + dt.timedelta(minutes=37 * i)} for i, r in enumerate(base)]
        _crashing(lake, 2, lost_reply=True)
        with pytest.raises(_Crash):
            lake.write_batch("authentication", rows, idempotency_key="b")
        fresh = _lake(
            lab, max_query_length=50_000, dedupe_lookup_off=("authentication",), fresh=False
        )
        fresh.write_batch("authentication", rows, idempotency_key="b")
        assert _count(fresh) == {"n": 200, "u": 200}


def test_a_second_object_that_repeats_rows_of_the_first_adds_none_without_the_lookup():
    with FakeLab() as lab:
        lake = _lake(lab, dedupe_lookup_off=("authentication",))
        rows = _example_rows(50)
        lake.write_batch("authentication", rows, idempotency_key="o1")
        res = lake.write_batch("authentication", rows[10:] + _example_rows(60)[50:], idempotency_key="o2")  # fmt: skip
        assert (res.rows_written, res.rows_skipped) == (10, 40)
        assert _count(lake) == {"n": 60, "u": 60}


def test_statement_text_per_row_is_measured():
    # the size of the rows' statement text, for the record (README "Throughput"): bytes per row and
    # rows per 900,000-character statement for the pinned authentication row
    with FakeLab() as lab:
        lake = _lake(lab)
        rows = _example_rows(2000)
        stmts = lake._inserts(lake._schema("authentication"), rows)
        sizes = [len(execute_immediate(q, a)) for q, a in stmts]
        per_row = sum(sizes) / len(rows)
        assert max(sizes) <= 900_000
        assert 100 < per_row < 2000
        # the repeated per-row "(CAST(? AS type), ...)" template is part of every row's text
        one_row_template = len(literal(stmts[0][0].split("VALUES ", 1)[1].split("), (", 1)[0] + ")"))  # fmt: skip
        assert one_row_template > 0.3 * per_row


def test_a_larger_limit_makes_fewer_statements():
    with FakeLab(max_query_length=8_000_000) as lab:
        small = _lake(lab, max_query_length=900_000)
        big = _lake(lab, max_query_length=8_000_000, fresh=False)
        rows = _example_rows(2000)
        s = small._schema("authentication")
        assert len(big._inserts(s, rows)) < len(small._inserts(s, rows))
        assert len(big._inserts(s, rows)) == 1


# ------------------------------------------------- the lookup is off per table, never globally
def _replay(lake, row, minutes, key):
    """The same event (same uid) re-delivered ``minutes`` later: only its time changed."""
    t = datetime.fromisoformat(row["time"]) + timedelta(minutes=minutes)
    return lake.write_batch("authentication", [{**row, "time": t}], idempotency_key=key)


def test_the_same_uid_replayed_with_a_changed_time_is_caught_by_the_lookup_not_by_the_guard():
    # the documented limitation of a table without the lookup: the guard sees a stored copy only
    # within the statement's own time range (+/- 1 s), so a re-delivered event whose receive time
    # moved is stored twice. With the lookup (the default) it is found whatever its time.
    with FakeLab() as lab:
        on = _lake(lab)
        row = _example_rows(1)[0]
        on.write_batch("authentication", [row], idempotency_key="first")
        res = _replay(on, row, 90, "again")
        assert (res.rows_written, res.rows_skipped) == (0, 1)
        assert _count(on) == {"n": 1, "u": 1}
        off = _lake(lab, dedupe_lookup_off=("authentication",), fresh=False)
        res = _replay(off, row, 90, "again-off")
        assert (res.rows_written, res.rows_skipped) == (1, 0)
        assert _count(off) == {"n": 2, "u": 1}, "documented: same uid stored twice, no lookup"
        # a replay with the SAME time (what raw_archive's content key guarantees) is still skipped
        res = _replay(off, row, 0, "same-time")
        assert (res.rows_written, res.rows_skipped) == (0, 1)
        assert _count(off) == {"n": 2, "u": 1}


def test_a_table_not_on_the_allow_list_keeps_its_lookup():
    with FakeLab() as lab:
        lake = _lake(lab, dedupe_lookup_off=("detection_finding",))
        assert lake.dedupe_lookup_off == frozenset({"detection_finding"})
        lab.statements.clear()
        lake.write_batch("authentication", _example_rows(5), idempotency_key="a")
        assert [t for t in lab.statements if "IN (" in t], "authentication still looks its keys up"
        lab.statements.clear()
        res = lake.write_batch("authentication", _example_rows(5), idempotency_key="b")
        assert (res.rows_written, res.rows_skipped) == (0, 5)
        assert not _statements(lab), "the lookup found them all: no INSERT was sent"


# ------------------------------------- one writer host per table: observed, never refused
def test_a_batch_from_another_host_is_counted_and_logged_never_refused(caplog):
    now = {"t": 1_000_000.0}
    with FakeLab() as lab:
        a = _lake(lab, host="host-a", clock=lambda: now["t"])
        a.write_batch("authentication", _example_rows(3), idempotency_key="a1")
        props = lab.tables[("t_ns", "authentication")]["properties"]
        entry = json.loads(props[next(k for k in props if k.startswith("hnx.batch."))])
        assert entry["host"] == "host-a" and entry["at"] == 1_000_000
        b = _lake(lab, host="host-b", fresh=False, clock=lambda: now["t"])
        now["t"] += 599
        with caplog.at_level("WARNING"):
            res = b.write_batch("authentication", _example_rows(6)[3:], idempotency_key="b1")
        assert res.rows_written == 3 and _count(b)["n"] == 6, (
            "observation only: the write went through"
        )
        assert b.foreign_batches == 1 and "host-a" in caplog.text
        res = b.write_batch("authentication", _example_rows(8)[6:], idempotency_key="b2")
        assert b.foreign_batches == 1, "its own batch is the newest now"
        a.write_batch("authentication", _example_rows(9)[8:], idempotency_key="a2")
        assert a.foreign_batches == 1
        now["t"] += 3601  # past the window: not a foreign batch any more
        c = _lake(lab, host="host-c", fresh=False, clock=lambda: now["t"])
        c.write_batch("authentication", _example_rows(10)[9:], idempotency_key="c1")
        assert c.foreign_batches == 0


def test_without_a_host_nothing_is_recorded_or_observed_and_a_bad_entry_never_raises():
    with FakeLab() as lab:
        lake = _lake(lab)
        lake.write_batch("authentication", _example_rows(2), idempotency_key="x")
        props = lab.tables[("t_ns", "authentication")]["properties"]
        key = next(k for k in props if k.startswith("hnx.batch."))
        assert "host" not in json.loads(props[key])
        props[key] = "{not json"  # a damaged entry
        h = _lake(lab, host="h", fresh=False)
        h.write_batch("authentication", _example_rows(4)[2:], idempotency_key="y")
        assert h.foreign_batches == 0


# --------------------------------------------------- the engine's own query cap is below ours
def test_a_statement_the_engine_refuses_as_too_long_halves_the_cap_and_the_write_completes():
    with FakeLab(max_query_length=60_000) as lab:  # the engine's cap is below the client's
        lake = _lake(lab, max_query_length=200_000, dedupe_lookup_off=("authentication",))
        res = lake.write_batch("authentication", _example_rows(200), idempotency_key="big")
        assert res.rows_written == 200 and res.counts_exact is False, (
            "a halving retry is marked inexact"
        )
        assert _count(lake) == {"n": 200, "u": 200}
        assert lake.query_cap_reductions == [(200_000, 100_000), (100_000, 50_000)]
        assert lake.max_query_length == 50_000
        # not blocked forever: the next object goes straight at the lower cap
        res = lake.write_batch("authentication", _example_rows(300)[200:], idempotency_key="next")
        assert res.rows_written == 100 and len(lake.query_cap_reductions) == 2


def test_the_lookup_query_halves_the_cap_too_and_another_error_is_not_swallowed():
    with FakeLab(max_query_length=20_000) as lab:
        lake = _lake(lab, max_query_length=200_000)
        res = lake.write_batch("authentication", _example_rows(60), idempotency_key="k")
        assert res.rows_written == 60 and lake.query_cap_reductions
    with FakeLab(max_query_length=1_000) as lab:  # no cap >= 1024 can help: it ends in an error
        lake = _lake(lab, max_query_length=4_096)
        with pytest.raises(LakeError, match="more than max_query_length"):
            lake.write_batch("authentication", _example_rows(5), idempotency_key="z")
        assert lake.max_query_length == 1024, "halved to the floor, never below it"


class _TooLong(LakeError):
    """The engine's refusal of a statement as too long: what the client reads is its error name."""

    error_name = "QUERY_TEXT_TOO_LARGE"


def test_a_halving_retry_keeps_written_plus_skipped_equal_to_rows_in_with_a_missing_count():
    # the first statement's count is missing, the cap is then halved and the same rows are cut again:
    # the totals of the attempts are never accumulated over the same rows
    with FakeLab(max_query_length=60_000) as lab:
        lake = _lake(lab, max_query_length=200_000, dedupe_lookup_off=("authentication",))
        real = _engine(lake).execute
        n = {"first": True}

        def execute(sql, args=(), **kw):
            res = real(sql, args, **kw)
            if "INSERT INTO" in sql and n["first"]:
                n["first"] = False
                res.update_count = None
            return res

        _engine(lake).execute = execute
        res = lake.write_batch("authentication", _example_rows(200), idempotency_key="m")
        assert res.rows_written + res.rows_skipped == res.rows_in == 200
        assert res.rows_skipped >= 0 and res.rows_written <= 200
        assert res.counts_exact is False
        assert _count(lake) == {"n": 200, "u": 200}


def test_a_statement_that_landed_but_was_refused_as_too_long_still_sums_to_rows_in():
    # the engine took the statement and the reply was the too-large error: the retry's guard skips
    # what landed, and the totals still add up (inexact, honestly marked)
    with FakeLab(max_query_length=1_000_000) as lab:
        lake = _lake(lab, max_query_length=60_000, dedupe_lookup_off=("authentication",))
        real = _engine(lake).execute
        n = {"first": True}

        def execute(sql, args=(), **kw):
            res = real(sql, args, **kw)
            if "INSERT INTO" in sql and n["first"]:
                n["first"] = False
                raise _TooLong("Query text length exceeds the maximum length")
            return res

        _engine(lake).execute = execute
        res = lake.write_batch("authentication", _example_rows(200), idempotency_key="l")
        assert res.rows_written + res.rows_skipped == res.rows_in == 200
        assert 0 <= res.rows_written <= 200 and res.counts_exact is False
        assert _count(lake) == {"n": 200, "u": 200}


def test_the_cap_reaches_the_floor_from_a_value_that_is_not_a_power_of_two():
    with FakeLab() as lab:
        lake = _lake(lab, max_query_length=3_000)
        s = lake._schema("authentication")
        steps = []
        while lake._halve_cap(s, _TooLong("too long")):
            steps.append(lake.max_query_length)
        assert steps == [1500, 1024], "the viable floor is tried, then it stops"


def test_a_timestampless_event_redelivered_later_is_stored_twice_without_the_lookup():
    # DOCUMENTED, ACCEPTED (ADR-0053): raw_archive's uid is a digest of the event, and an event with no
    # parseable timestamp takes its receive time as `time`, which the uid does not include. Re-delivered
    # later it has the same uid and another time, and the bounded guard does not see the stored copy.
    # The bound is not widened (that would read every partition); the duplicate is measurable:
    # count(*) - count(DISTINCT uid). With the lookup (the default) it is found.
    with FakeLab() as lab:
        row = _example_rows(1)[0]
        off = _lake(lab, dedupe_lookup_off=("authentication",))
        off.write_batch("authentication", [row], idempotency_key="r1")
        _replay(off, row, 120, "r2")
        stored = _count(off)
        assert stored == {"n": 2, "u": 1}
        assert stored["n"] - stored["u"] == 1, "the duplicate count the operator can measure"
        on = _lake(lab, fresh=False)
        assert _replay(on, row, 240, "r3").rows_written == 0


# ------------------------------------------------------------------- the engine's update count
def _strip_counts(lake, value):
    real = _engine(lake).execute

    def execute(sql, args=(), **kw):
        res = real(sql, args, **kw)
        if "INSERT INTO" in sql:
            res.update_count = value
        return res

    _engine(lake).execute = execute


def test_no_update_count_marks_the_result_inexact_and_keeps_the_sum():
    with FakeLab() as lab:
        lake = _lake(lab, dedupe_lookup_off=("authentication",))
        rows = _example_rows(20)
        lake.write_batch("authentication", rows[:10], idempotency_key="a")
        _strip_counts(lake, None)
        res = lake.write_batch("authentication", [*rows, rows[0]], idempotency_key="b")
        # 10 were stored (the guard skipped them) but the engine did not say so: the rows offered are
        # counted written (an upper bound) and the result says it is not exact; the one in-batch repeat
        # is known skipped
        assert res.counts_exact is False
        assert (res.rows_written, res.rows_skipped) == (20, 1)
        assert res.rows_written + res.rows_skipped == res.rows_in
        assert _count(lake) == {"n": 20, "u": 20}


def test_a_count_above_the_rows_offered_is_clamped_logged_and_inexact(caplog):
    with FakeLab() as lab:
        lake = _lake(lab, dedupe_lookup_off=("authentication",))
        _strip_counts(lake, 10_000)
        with caplog.at_level("WARNING"):
            res = lake.write_batch("authentication", _example_rows(5), idempotency_key="c")
        assert res.counts_exact is False and (res.rows_written, res.rows_skipped) == (5, 0)
        assert res.rows_skipped >= 0
        assert "not within 0.." in caplog.text


def test_an_engine_count_in_range_is_exact():
    with FakeLab() as lab:
        res = _lake(lab).write_batch("authentication", _example_rows(5), idempotency_key="d")
        assert res.counts_exact is True
