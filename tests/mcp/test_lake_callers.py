# SPDX-License-Identifier: Apache-2.0
"""``hnx lake mcp --http`` with ``callers``: each OS user that connects reads only its own tables.

What is pinned: who is a caller (the socket owner, the shared helper), what a caller sees in
``list_tables`` and ``describe_table``, and that ``query`` refuses a table outside the caller's
list however the statement names it (a join, a CTE, a subquery, a quoted name) before a byte
reaches the engine. And that settings without ``callers`` behave exactly as before.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import urllib.error
import urllib.request
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from homelabnext.lake import cli as lake_cli
from homelabnext.lake import mcp_http
from homelabnext.lake.mcp_tools import Allow, Caller, LakeReader, SettingsError, load_settings
from homelabnext.lake.readonly import QueryRefused, select_only
from homelabnext.lake.tablerefs import Relation, referenced_tables

LOOP = str(ipaddress.IPv4Address(0x7F000001))
LISTEN = str(ipaddress.IPv4Address(0xC000020B))  # documentation range
CATALOG = "lake_ro"
ALL = {
    "soc": ["alerts", "events"],
    "cti": ["indicators", "reports"],
    "blue": ["plans"],
}
USERS = {1001: "soc-agent", 1002: "cti-agent", 1003: "one-table-agent", 1004: "stranger"}


class Engine:
    """The tables above; records every statement sent to it."""

    def __init__(self):
        self.sent: list[tuple[str, list]] = []

    def execute(self, sql, args=(), *, client_tags=(), max_rows=None, deadline=None):
        self.sent.append((sql, list(args)))
        if "information_schema.tables" in sql:
            rows = [
                {"table_schema": s, "table_name": t}
                for s in sorted(ALL)
                if s in args
                for t in ALL[s]
            ]
            return SimpleNamespace(query_id="q0", columns=[], rows=rows, truncated=False)
        if "information_schema.columns" in sql:
            bare, schemas = args[0], args[1:]
            rows = [
                {"table_schema": s, "column_name": "id", "data_type": "bigint", "is_nullable": "NO"}
                for s in schemas
                if bare in ALL.get(s, [])
            ]
            return SimpleNamespace(query_id="q2", columns=[], rows=rows, truncated=False)
        return SimpleNamespace(
            query_id="q1", columns=[{"name": "n"}], rows=[{"n": 1}], truncated=False
        )

    def reads(self):
        return [s for s, _ in self.sent if "information_schema" not in s]


def doc(tmp_path: Path, **over) -> Path:
    cred = tmp_path / "reader-password"
    cred.write_text("pw" * 4 + "\n")
    cred.chmod(0o600)
    d = {
        "endpoint": "https://lake-query.example.internal",
        "user": "lake-mcp",
        "catalog": CATALOG,
        "schemas": ["soc", "cti", "blue"],
        "credential_file": str(cred),
        "max_rows": 4,
        "listen_host": LOOP,
        "listen_port": 9811,
        "callers": [
            {"user": "soc-agent", "schemas": ["soc"]},
            {"user": "cti-agent", "schemas": ["cti"], "tables": ["soc.alerts"]},
            {"user": "one-table-agent", "tables": ["blue.plans"]},
        ],
    }
    d.update(over)
    p = tmp_path / "s.yml"
    p.write_text(json.dumps({k: v for k, v in d.items() if v is not None}))
    return p


class Served:
    def __init__(self, tmp_path, **over):
        # port 0 is a free one: two runs on one machine must not meet
        self.settings = replace(load_settings(doc(tmp_path, **over)), listen_port=0)
        self.engine = Engine()
        self.uid = 1001
        self.srv = mcp_http.make_server(
            self.settings,
            LakeReader(self.engine, self.settings),
            lookup=lambda peer, local: self.uid,
            user_of=USERS.get,
        )
        threading.Thread(
            target=self.srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True
        ).start()
        self.url = f"http://{LOOP}:{self.srv.server_address[1]}/mcp"

    def post(self, msg):
        req = urllib.request.Request(
            self.url,
            data=json.dumps(msg).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                body = r.read()
                return r.status, json.loads(body) if body else None
        except urllib.error.HTTPError as e:
            return e.code, None

    def call(self, name, args, uid=None):
        if uid is not None:
            self.uid = uid
        msg = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": name, "arguments": args},
        }
        code, body = self.post(msg)
        assert code == 200, code
        res = body["result"]
        text = res["content"][0]["text"]
        return res["isError"], (text if res["isError"] else json.loads(text))

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


@pytest.fixture
def served(tmp_path):
    made = []

    def start(**over):
        s = Served(tmp_path, **over)
        made.append(s)
        return s

    yield start
    for s in made:
        s.close()


# ---------------------------------------------------------------- settings


def test_settings_without_callers_have_none_and_the_http_server_has_no_login(tmp_path):
    s = replace(load_settings(doc(tmp_path, callers=None)), listen_port=0)
    assert s.callers is None
    engine = Engine()
    srv = mcp_http.make_server(s, LakeReader(engine, s), lookup=lambda p, lo: pytest.fail("lookup"))
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    try:
        req = urllib.request.Request(
            f"http://{LOOP}:{srv.server_address[1]}/mcp",
            data=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "query",
                        "arguments": {"sql": "SELECT n FROM blue.plans, cti.reports"},
                    },
                }
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 200 and not json.loads(r.read())["result"]["isError"]
        assert engine.reads() == ["SELECT n FROM blue.plans, cti.reports"]
    finally:
        srv.shutdown()
        srv.server_close()


def test_good_callers_load(tmp_path):
    s = load_settings(doc(tmp_path))
    assert s.callers == (
        Caller("soc-agent", ("soc",), ()),
        Caller("cti-agent", ("cti",), ("soc.alerts",)),
        Caller("one-table-agent", (), ("blue.plans",)),
    )
    assert s.callers[1].allow == Allow(frozenset({"cti"}), frozenset({("soc", "alerts")}))
    assert s.callers[1].allow.visible_schemas == {"cti", "soc"}


@pytest.mark.parametrize(
    ("callers", "needle"),
    [
        ([], "non-empty list"),
        ("soc-agent", "non-empty list"),
        ([{"schemas": ["soc"]}], "caller is"),
        ([{"user": "a", "schemas": ["soc"], "extra": 1}], "caller is"),
        (["soc-agent"], "caller is"),
        ([{"user": "bad user", "schemas": ["soc"]}], "OS user name"),
        ([{"user": 5, "schemas": ["soc"]}], "OS user name"),
        ([{"user": "a", "schemas": ["soc"]}, {"user": "a", "schemas": ["cti"]}], "twice"),
        ([{"user": "a"}], "lists no schema and no table"),
        ([{"user": "a", "schemas": [], "tables": []}], "lists no schema and no table"),
        ([{"user": "a", "schemas": ["nope"]}], "not one of the settings' schemas"),
        ([{"user": "a", "schemas": "soc"}], "list of names"),
        ([{"user": "a", "schemas": [1]}], "list of names"),
        ([{"user": "a", "tables": ["events"]}], "not schema.table"),
        ([{"user": "a", "tables": ["soc.events.x"]}], "not schema.table"),
        ([{"user": "a", "tables": ["soc.Events"]}], "not schema.table"),
        ([{"user": "a", "tables": ["nope.events"]}], "not in one of the settings' schemas"),
    ],
)
def test_callers_settings_refusals(tmp_path, callers, needle):
    with pytest.raises(SettingsError, match=needle):
        load_settings(doc(tmp_path, callers=callers))


def test_callers_without_http_is_a_usage_error_and_check_names_them(tmp_path, monkeypatch, capsys):
    cfg = doc(tmp_path)
    monkeypatch.setattr("homelabnext.lake.mcp_tools.engine_for", lambda s, **k: Engine())
    # not an import of the SDK under capsys: a later test would keep this test's stderr
    monkeypatch.setattr("homelabnext.mcp.server.sdk_missing", lambda: True)
    assert lake_cli.main(["mcp", "--config", str(cfg)]) == 2
    assert "callers" in capsys.readouterr().err
    assert lake_cli.main(["mcp", "--config", str(cfg), "--check"]) == 2
    assert lake_cli.main(["mcp", "--config", str(cfg), "--http", "--check"]) == 0
    assert "3 caller(s)" in capsys.readouterr().out


# ---------------------------------------------------------------- who may connect


def test_a_caller_that_is_not_listed_or_cannot_be_named_gets_a_bare_403(served):
    s = served()
    msg = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
    s.uid = 1004  # an OS user that is not a caller
    assert s.post(msg) == (403, None)
    s.uid = 9999  # a uid with no user name
    assert s.post(msg) == (403, None)
    s.uid = 1001
    assert s.post(msg)[0] == 200
    s.uid = None  # no socket table entry (a remote peer)
    assert s.post(msg) == (403, None)
    assert s.engine.sent == []


# ---------------------------------------------------------------- list_tables and describe_table


def test_list_tables_shows_only_the_callers_tables(served):
    s = served()
    err, out = s.call("list_tables", {}, uid=1001)
    assert not err and out["tables"] == ["soc.alerts", "soc.events"] and out["schemas"] == ["soc"]
    err, out = s.call("list_tables", {}, uid=1002)
    assert out["tables"] == ["cti.indicators", "cti.reports", "soc.alerts"]
    assert out["schemas"] == ["soc", "cti"] or out["schemas"] == ["cti", "soc"]
    err, out = s.call("list_tables", {}, uid=1003)
    assert out["tables"] == ["blue.plans"] and out["schemas"] == ["blue"]
    err, out = s.call("list_tables", {"schema": "soc"}, uid=1002)
    assert out["tables"] == ["soc.alerts"]  # events is in the same schema but not on the list


def test_list_tables_refuses_a_schema_the_caller_has_no_table_in(served):
    s = served()
    err, text = s.call("list_tables", {"schema": "cti"}, uid=1001)
    assert err and text.startswith("refused:") and "'cti'" in text
    sent = len(s.engine.sent)
    err, text = s.call("list_tables", {"schema": "information_schema"}, uid=1001)
    assert err and len(s.engine.sent) == sent  # nothing was sent for it


def test_describe_table_is_for_the_callers_tables_only(served):
    s = served()
    err, out = s.call("describe_table", {"table": "soc.events"}, uid=1001)
    assert not err and out["table"] == "soc.events"
    err, out = s.call("describe_table", {"table": "soc.alerts"}, uid=1002)
    assert not err and out["table"] == "soc.alerts"
    for who, table in ((1001, "cti.indicators"), (1002, "soc.events"), (1003, "blue.other"),
                       (1003, "soc.events"), (1001, "events_x.y")):  # fmt: skip
        sent = len(s.engine.sent)
        err, text = s.call("describe_table", {"table": table}, uid=who)
        assert err and ("you may read" in text or "schema" in text), (who, table)
        assert len(s.engine.sent) == sent, (who, table)  # refused before the engine


def test_a_bare_table_name_is_looked_up_only_among_the_callers_tables(served):
    s = served()
    err, out = s.call("describe_table", {"table": "events"}, uid=1001)
    assert not err and out["table"] == "soc.events"
    err, text = s.call("describe_table", {"table": "events"}, uid=1002)  # soc.events is not theirs
    assert err and "you may read" in text
    err, text = s.call("describe_table", {"table": "indicators"}, uid=1001)
    assert err and "you may read" in text


# ---------------------------------------------------------------- query: every way to name a table

ALLOWED_FOR_SOC = [
    "SELECT n FROM soc.events",
    "SELECT n FROM soc.events e JOIN soc.alerts a ON e.id = a.id",
    f'SELECT n FROM {CATALOG}."soc"."events"',
    'SELECT n FROM "SOC"."Events"',
    "SELECT n FROM soc . events",
    "SELECT n FROM soc/**/./**/events",
    "SELECT n FROM soc.events, soc.alerts",
    "WITH x AS (SELECT n FROM soc.events) SELECT n FROM x",
    "WITH x(n) AS (SELECT 1), y AS (SELECT n FROM x) SELECT n FROM y JOIN x ON true",
    "SELECT n FROM (SELECT n FROM soc.events) t",
    "SELECT n FROM soc.events UNION TABLE soc.alerts",
    "SELECT n FROM soc.events WHERE n IN (SELECT n FROM soc.alerts)",
    "SELECT (SELECT max(n) FROM soc.alerts) AS m FROM soc.events",
    "SELECT n FROM (soc.events JOIN soc.alerts ON true)",
    "SELECT n FROM soc.events CROSS JOIN UNNEST(ARRAY[1, 2]) AS u(v)",
    "SELECT extract(year FROM ts), trim(BOTH ' ' FROM name) FROM soc.events",
    "SELECT n FROM soc.events WHERE a IS DISTINCT FROM b",
    # text that merely mentions another table is data, not a table
    "SELECT n FROM soc.events WHERE note = 'copied from cti.indicators'",
    "SELECT n FROM soc.events -- cti.indicators\n",
    "SELECT n FROM soc.events /* join cti.indicators */",
    'SELECT "cti.indicators" FROM soc.events',
    "SELECT n FROM soc.events WHERE note = 'it''s FROM cti.indicators'",
    "SELECT 1",
]

REFUSED_FOR_SOC = [
    "SELECT n FROM cti.indicators",
    "SELECT n FROM soc.events e JOIN cti.indicators i ON e.id = i.id",
    "SELECT n FROM soc.events e LEFT JOIN cti.indicators i ON e.id = i.id",
    "SELECT n FROM soc.events, cti.indicators",
    "SELECT n FROM soc.events AS e, soc.alerts AS a, cti.indicators AS i",
    "WITH x AS (SELECT n FROM cti.indicators) SELECT n FROM x",
    "WITH x AS (SELECT 1), y AS (SELECT n FROM cti.indicators) SELECT n FROM x",
    "WITH RECURSIVE x(n) AS (SELECT 1 UNION ALL SELECT n FROM cti.indicators) SELECT n FROM x",
    "SELECT n FROM (SELECT n FROM cti.indicators) t",
    "SELECT n FROM soc.events WHERE n IN (SELECT n FROM cti.indicators)",
    "SELECT n FROM soc.events WHERE EXISTS (SELECT 1 FROM cti.indicators)",
    "SELECT (SELECT max(n) FROM cti.indicators) AS m FROM soc.events",
    "SELECT n FROM soc.events UNION ALL SELECT n FROM cti.indicators",
    "SELECT n FROM (soc.events JOIN cti.indicators ON true)",
    "SELECT n FROM ((cti.indicators))",
    "SELECT n FROM (TABLE cti.indicators)",
    "WITH x AS (TABLE cti.indicators) SELECT n FROM x",
    "SELECT n FROM soc.events UNION TABLE cti.indicators",
    "SELECT n FROM soc.events WHERE n IN (TABLE cti.indicators)",
    "SELECT n FROM soc.events, LATERAL (SELECT n FROM cti.indicators) l",
    "SELECT extract(year FROM (SELECT max(ts) FROM cti.indicators)) FROM soc.events",
    # a quoted name, any case, any spacing, a comment in the middle, a catalog in front
    'SELECT n FROM "cti"."indicators"',
    'SELECT n FROM "CTI"."Indicators"',
    'SELECT n FROM cti."indicators"',
    "SELECT n FROM cti . indicators",
    "SELECT n FROM cti/**/./**/indicators",
    "SELECT n FROM cti--x\n.indicators",
    f'SELECT n FROM "{CATALOG}"."cti"."indicators"',
    f"SELECT n FROM {CATALOG}.cti.indicators",
    "SELECT n FROM CTI.INDICATORS",
    # a table of the caller's own schema that is not the caller's, another catalog, the system
    "SELECT n FROM other_catalog.soc.events",
    f"SELECT n FROM {CATALOG}.information_schema.tables",
    "SELECT n FROM information_schema.tables",
    "SELECT n FROM system.runtime.queries",
    "SELECT n FROM soc.events.extra.part",
    # a name that is not schema.table, a CTE that hides a real table, a table function
    "SELECT n FROM indicators",
    "SELECT n FROM events",
    "WITH indicators AS (SELECT 1) SELECT n FROM cti.indicators",
    "SELECT n FROM TABLE(system.query(query => 'x'))",
    "SELECT n FROM soc.events, TABLE(f())",
    # spellings the checker does not read: refused, never guessed
    'SELECT n FROM U&"cti"."indicators"',
    "SELECT n FROM `cti`.`indicators`",
    "SELECT n FROM soc.events WHERE x = é",
    "SELECT n FROM soc.events )",
    "SELECT n FROM (soc.events",
    "SELECT n FROM",
]


def direct(tmp_path):
    """A reader and engine with no listener: the same checks `query` makes behind the HTTP call
    (the HTTP path itself is covered by the tests above and below)."""
    settings = load_settings(doc(tmp_path))
    engine = Engine()
    return LakeReader(engine, settings), engine, settings.callers[0].allow


@pytest.mark.parametrize("sql", ALLOWED_FOR_SOC)
def test_query_allows_what_names_only_the_callers_tables(tmp_path, sql):
    reader, engine, allow = direct(tmp_path)
    reader.query(sql, None, None, allow)
    assert engine.reads() == [sql.strip()]


@pytest.mark.parametrize("sql", REFUSED_FOR_SOC)
def test_query_refuses_a_table_outside_the_callers_list_before_the_engine(tmp_path, sql):
    reader, engine, allow = direct(tmp_path)
    with pytest.raises(QueryRefused):
        reader.query(sql, None, None, allow)
    assert engine.sent == [], sql


def test_the_http_call_refuses_the_same_way(served):
    s = served()
    for sql in (REFUSED_FOR_SOC[1], REFUSED_FOR_SOC[5], REFUSED_FOR_SOC[9], REFUSED_FOR_SOC[17]):
        err, text = s.call("query", {"sql": sql}, uid=1001)
        assert err and text.startswith("refused:"), (sql, text)
    assert s.engine.sent == []
    for sql in ALLOWED_FOR_SOC[:3]:
        assert not s.call("query", {"sql": sql}, uid=1001)[0]


def test_each_caller_has_its_own_list(served):
    s = served()
    both = "SELECT n FROM soc.alerts a JOIN cti.reports r ON a.id = r.id"
    assert s.call("query", {"sql": both}, uid=1002)[0] is False
    assert s.call("query", {"sql": both}, uid=1001)[0] is True
    assert s.call("query", {"sql": "SELECT n FROM soc.events"}, uid=1002)[0] is True  # not theirs
    assert s.call("query", {"sql": "SELECT n FROM blue.plans"}, uid=1003)[0] is False
    assert s.call("query", {"sql": "SELECT n FROM blue.plans"}, uid=1002)[0] is True
    assert s.call("query", {"sql": "SELECT n FROM soc.alerts"}, uid=1003)[0] is True


def test_the_refusal_names_the_table_not_the_statement(served):
    s = served()
    err, text = s.call("query", {"sql": "SELECT secret_col FROM cti.indicators"}, uid=1001)
    assert err and "cti.indicators" in text and "secret_col" not in text


def test_the_other_read_checks_still_come_first(served):
    s = served()
    for sql in ("DELETE FROM soc.events", "SELECT 1; SELECT 2", "", "INSERT INTO cti.x VALUES (1)"):
        err, text = s.call("query", {"sql": sql}, uid=1001)
        assert err and text.startswith("refused:"), sql
    assert s.engine.sent == []


# ---------------------------------------------------------------- the extractor on its own


def rels(sql):
    return [(r.catalog, r.schema, r.table) for r in referenced_tables(select_only(sql))]


def test_the_extractor_lists_every_relation_in_order():
    assert rels("SELECT 1") == []
    assert rels('SELECT * FROM a.b x JOIN "C"."D" y ON 1=1, lk.e.f') == [
        (None, "a", "b"),
        (None, "c", "d"),
        ("lk", "e", "f"),
    ]
    assert rels("WITH w AS (SELECT * FROM a.b) SELECT * FROM w JOIN c.d ON true") == [
        (None, "a", "b"),
        (None, "c", "d"),
    ]
    assert rels(
        "SELECT x FROM a.b WHERE y IN (SELECT y FROM c.d WHERE z > (SELECT 1 FROM e.f))"
    ) == [
        (None, "a", "b"),
        (None, "c", "d"),
        (None, "e", "f"),
    ]
    assert Relation(None, "a", "b") == referenced_tables("SELECT * FROM a.b")[0]


def test_the_extractor_ignores_text_that_is_not_a_relation():
    assert rels("SELECT 'FROM x.y', \"from\", extract(day FROM d) FROM a.b -- FROM c.d") == [
        (None, "a", "b")
    ]
    assert rels("SELECT substring(s FROM 2 FOR 3), a IS NOT DISTINCT FROM b FROM a.b") == [
        (None, "a", "b")
    ]
    assert rels("SELECT * FROM a.b, UNNEST(arr) WITH ORDINALITY AS t(v, i), c.d") == [
        (None, "a", "b"),
        (None, "c", "d"),
    ]  # a comma after WITH ORDINALITY still starts a relation


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT * FROM a",
        "SELECT * FROM a.b.c.d",
        "SELECT * FROM TABLE(f())",
        "SELECT * FROM a.b, f(x)",
        'SELECT * FROM U&"a"."b"',
        "SELECT * FROM `a`.`b`",
        "SELECT * FROM a.b WHERE x = é",
        "SELECT * FROM a.b WHERE x = 1abc",
        "SELECT * FROM ()",
        "SELECT * FROM a.b )",
        "SELECT * FROM (a.b",
        "SELECT * FROM :p",
    ],
)
def test_the_extractor_refuses_what_it_cannot_be_sure_of(sql):
    try:
        text = select_only(sql)
    except QueryRefused:
        return
    with pytest.raises(QueryRefused):
        referenced_tables(text)
