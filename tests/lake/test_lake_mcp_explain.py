# SPDX-License-Identifier: Apache-2.0
"""``explain``: what a query would read, against a fake engine.

Where the fake's form comes from. **Measured** on the engine (version 484, plans only): the one row
of one column; the top keys ``estimate`` and ``inputTableColumnInfos``; per scan ``table``,
``constraint`` (``none``, ``columnConstraints``) and ``estimate`` with float values and
``cpuCost``, ``maxMemory``, ``networkCost``; an open side of a range without ``value``; that
``EXPLAIN`` written inside ``EXECUTE IMMEDIATE`` with parameters is refused and ``EXPLAIN ...
EXECUTE IMMEDIATE`` works; that the estimate per scan under a filter not on time is about the whole
table and the one at the top of the plan is after the filter. **From the documentation, not met on
the engine**: ``"NaN"`` for a missing estimate, anything about a view, and the older form with
``columnConstraints`` directly on the entry.

What is pinned: it refuses what ``query`` refuses, it never names or sizes a table or column the
caller is not shown, a missing estimate is "unknown" and not 0, sizes are off unless set, the hint
about time, and that a timed-out ``query`` names the tool.
"""

from __future__ import annotations

import json
from functools import partial
from pathlib import Path
from types import SimpleNamespace

import pytest

from homelabnext.lake import mcp_http
from homelabnext.lake.client_errors import EngineUnreachable, QueryTimeout
from homelabnext.lake.errors import LakeError
from homelabnext.lake.explain import HINT, HINT_UNSIZED
from homelabnext.lake.mcp_tools import (
    TOOLS,
    Allow,
    LakeReader,
    Settings,
    SettingsError,
    build_server,
    engine_for,
    load_settings,
)
from homelabnext.lake.readonly import QueryRefused

CATALOG = "lake_ro"
PLAN = "EXPLAIN (TYPE IO, FORMAT JSON) "
TABLES = {
    ("soc", "events"): "BASE TABLE",
    ("soc", "authentication"): "BASE TABLE",
    ("soc", "names"): "BASE TABLE",
    ("soc", "summary"): "VIEW",
    ("soc", "web-logs"): "BASE TABLE",
    ("cti", "indicators"): "BASE TABLE",
}
COLUMNS = {
    "events": [("host", "varchar"), ("seen", "timestamp(6) with time zone")],
    "authentication": [("time", "timestamp(6) with time zone"), ("ingested", "timestamp(6)")],
    "names": [("host", "varchar")],
    "web-logs": [("seen", "timestamp(6) with time zone")],
    "indicators": [("value", "varchar")],
}
SOC = Allow(frozenset({"soc"}), frozenset())
FROM = {"value": "2026-12-23 00:00:00.000000 UTC", "bound": "EXACTLY"}
OPEN_LOW = {"bound": "ABOVE"}
OPEN_HIGH = {"bound": "BELOW"}


def column(name, *ranges, nulls=False):
    return {
        "columnName": name,
        "type": "varchar",
        "domain": {"nullsAllowed": nulls, "ranges": [{"low": a, "high": b} for a, b in ranges]},
    }


def estimate(rows, size):
    return {
        "outputRowCount": rows,
        "outputSizeInBytes": size,
        "cpuCost": 9.1e9,
        "maxMemory": 0.0,
        "networkCost": 0.0,
    }


def scan(schema, table, *columns, rows=170998259.0, size=2.5e10, none=False, catalog=CATALOG):
    return {
        "table": {"catalog": catalog, "schemaTable": {"schema": schema, "table": table}},
        "constraint": {"none": none, "columnConstraints": list(columns)},
        "estimate": estimate(rows, size),
    }


def plan(*scans):
    """The plan's text; the top estimate is what is left after the filters."""
    return json.dumps({"inputTableColumnInfos": list(scans), "estimate": estimate(3023380.0, 4e8)})


class Refused(LakeError):
    """The engine's own error, as its client raises it: the text and the engine's name for it."""

    def __init__(self, message, error_name):
        super().__init__(message)
        self.error_name = error_name


class Engine:
    """``explain_io`` is the real client's (set below); ``execute`` receives what goes on the wire
    when there is nothing left to bind."""

    def __init__(self, *scans, fails=None, answer=None, cut=False):
        self.scans, self.fails, self.answer, self.cut = list(scans), fails, answer, cut
        self.sent: list[tuple[str, list]] = []

    def execute(self, sql, args=(), *, client_tags=(), max_rows=None, deadline=None):
        self.sent.append((sql, list(args)))
        self.deadline = deadline
        rows: list = []
        cut = False
        if "information_schema.tables" in sql:
            rows = [
                {"table_schema": s, "table_name": t, "table_type": k}
                for (s, t), k in TABLES.items()
                if s in args
            ]
        elif "information_schema.columns" in sql:
            cut = self.cut
            rows = [
                {
                    "table_schema": s,
                    "table_name": t,
                    "column_name": c,
                    "data_type": k,
                    "is_nullable": "YES",
                }
                for s, t in TABLES
                if t in args and s in args
                for c, k in COLUMNS[t]
            ]
        else:
            if sql.startswith("EXPLAIN") and args:  # the client would wrap the EXPLAIN too
                raise Refused("expected 1 but found 0", "INVALID_PARAMETER_USAGE")
            if self.fails:
                raise self.fails
            text = plan(*self.scans) if self.answer is None else self.answer
            rows = [{"Query Plan": text}]
        return SimpleNamespace(query_id="q", columns=[], rows=rows, truncated=cut)

    def reads(self):
        return [s for s, _ in self.sent if "information_schema" not in s]


def settings(**kw) -> Settings:
    v = {
        "endpoint": "https://lake-query.example.internal",
        "user": "lake-mcp",
        "catalog": CATALOG,
        "schemas": ("soc", "cti"),
        "credential_file": "/nonexistent",
        "timeout_s": 30,
        "explain_sizes": True,
    }
    v.update(kw)
    return Settings(**v)


def real_client(tmp_path, **options):
    """The server's own engine client, signed in with a made-up password."""
    cred = tmp_path / "reader-password"
    cred.write_text("pw" * 4)
    cred.chmod(0o600)
    return engine_for(settings(credential_file=str(cred)), **options)


@pytest.fixture(autouse=True)
def _explain_io_is_the_clients_own(tmp_path, monkeypatch):
    monkeypatch.setenv("HNX_SECRET_LAKE_MCP_READER_PASSWORD", "")
    monkeypatch.setattr(Engine, "explain_io", type(real_client(tmp_path)).explain_io, raising=False)


def explain(sql, *scans, params=None, allow=None, **kw):
    engine = Engine(*scans)
    return LakeReader(engine, settings(**kw)).explain(sql, params, allow), engine


def test_the_answer_is_tables_filters_and_estimates_from_an_io_explain():
    out, engine = explain(
        "SELECT * FROM soc.events WHERE host = :h",
        scan(
            "soc",
            "events",
            column("host", ({"value": "web1.test", "bound": "EXACTLY"},) * 2),
        ),
        params={"h": "web1.test"},
    )
    assert out == {
        "catalog": CATALOG,
        "tables": [
            {
                "table": "soc.events",
                "rows": 170998259,  # the scan's, never the 3023380 at the top of the plan
                "bytes": 25_000_000_000,
                "filters": [{"column": "host", "values": ["= web1.test"]}],
                "hint": HINT,
            }
        ],
    }
    assert engine.sent[1] == (
        PLAN + "EXECUTE IMMEDIATE 'SELECT * FROM soc.events WHERE host = ?' USING 'web1.test'",
        [],
    )
    assert engine.deadline == 30.0


def test_on_the_wire_the_explain_stands_outside_the_execute_immediate(tmp_path, monkeypatch):
    client, sent = real_client(tmp_path), []

    def answer(columns, *rows):
        cols = [{"name": c, "typeSignature": {"rawType": "varchar"}} for c in columns]
        return {"id": "q", "columns": cols, "data": [list(r) for r in rows]}

    def request(url, body, *, client_tags=()):
        text = body.decode()
        sent.append(text)
        if text.startswith("EXECUTE IMMEDIATE 'EXPLAIN"):
            return {"id": "q", "error": {"errorName": "INVALID_PARAMETER_USAGE"}}
        if text.startswith(PLAN):
            return answer(["Query Plan"], [plan(scan("soc", "events"))])
        if "information_schema.tables" in text:
            return answer(
                ["table_schema", "table_name", "table_type"], ["soc", "events", "BASE TABLE"]
            )
        return answer(
            ["table_schema", "table_name", "column_name", "data_type"],
            ["soc", "events", "seen", "timestamp(6) with time zone"],
        )

    monkeypatch.setattr(client, "_request", request)
    reader = LakeReader(client, settings())
    out = reader.explain("SELECT * FROM soc.events WHERE host = :h", {"h": "a'b"})
    assert out["tables"][0]["hint"] == HINT
    assert [t for t in sent if "information_schema" not in t] == [
        PLAN + "EXECUTE IMMEDIATE 'SELECT * FROM soc.events WHERE host = ?' USING 'a''b'"
    ]
    del sent[:]
    reader.explain("SELECT * FROM soc.events")
    assert sent[1] == PLAN + "SELECT * FROM soc.events"  # one line: an error's line stays the same


def test_the_columns_directly_on_the_entry_are_read_too():  # the documented example's form
    old = scan("soc", "events", column("seen", (FROM, OPEN_HIGH)))
    old["columnConstraints"] = old.pop("constraint")["columnConstraints"]
    out, _ = explain("SELECT * FROM soc.events", old)
    assert out["tables"][0]["filters"] == [{"column": "seen", "values": [f">= {FROM['value']}"]}]


@pytest.mark.parametrize(
    "sql",
    [
        "SELECT 1; SELECT 2",
        "DELETE FROM soc.events",
        "EXPLAIN SELECT 1",
        "SELECT * FROM cti.indicators",
        "SELECT * FROM soc.events e JOIN cti.indicators i ON true",
        "SELECT * FROM other.soc.events",
        "SELECT * FROM system.runtime.queries",
        "SELECT * FROM events",
    ],
)
def test_it_refuses_what_query_refuses_in_the_same_words(sql):
    engine = Engine()
    reader = LakeReader(engine, settings())
    said = []
    for call in (lambda: reader.query(sql, allow=SOC), lambda: reader.explain(sql, allow=SOC)):
        with pytest.raises(QueryRefused) as exc:
            call()
        said.append(str(exc.value))
    assert said[0] == said[1] and engine.sent == []


def test_parameters_are_checked_as_query_checks_them():
    reader = LakeReader(Engine(), settings())
    for sql, params in (
        ("SELECT * FROM soc.events WHERE host = :h", None),
        ("SELECT * FROM soc.events", {"h": 1}),
        ("SELECT * FROM soc.events WHERE host = :h", {"h": {"a": 1}}),
        ("SELECT * FROM soc.events", ["x"]),
    ):
        said = []
        for call in (
            partial(reader.query, sql, params),
            partial(reader.explain, sql, params),
        ):
            with pytest.raises(LakeError) as exc:
                call()
            said.append(str(exc.value))
        assert said[0] == said[1]


def test_a_missing_table_and_a_hidden_one_are_refused_alike_and_never_explained():
    for sql, allow in (
        ("SELECT * FROM soc.nothing", SOC),
        ("SELECT * FROM soc.nothing", None),
        ("SELECT * FROM cti.indicators", SOC),
        ("SELECT * FROM private.plans", None),  # not a schema list_tables shows
        ("SELECT * FROM information_schema.tables", None),
    ):
        engine = Engine()
        with pytest.raises(QueryRefused, match=r"^table \S+ is not one you may read$"):
            LakeReader(engine, settings()).explain(sql, None, allow)
        assert engine.reads() == [], sql


def test_a_view_is_not_sent_to_the_engine_and_nothing_behind_it_is_said():
    out, engine = explain("SELECT * FROM soc.summary, soc.events", scan("cti", "indicators"))
    assert engine.reads() == []
    assert [t["table"] for t in out["tables"]] == ["soc.events", "soc.summary"]
    assert all(t["rows"] == t["bytes"] == t["filters"] == "unknown" for t in out["tables"])
    assert "view" in out["note"] and "indicators" not in json.dumps(out)


@pytest.mark.parametrize(
    "other",
    [
        scan("cti", "indicators", column("value", (FROM, FROM)), rows=777.0),
        scan("soc", "names", rows=777.0),  # one the caller may read, but did not name
        scan("soc", "events", catalog="hidden_catalog", rows=777.0),
    ],
)
def test_a_plan_that_reads_more_than_the_statement_names_is_not_said(other):
    out, _ = explain("SELECT * FROM soc.events", scan("soc", "events"), other, allow=SOC)
    text = json.dumps(out)
    assert out["tables"] == [
        {"table": "soc.events", "rows": "unknown", "bytes": "unknown", "filters": "unknown"}
    ]
    assert not any(w in text for w in ("indicators", "777", "names", "hidden_catalog", "value"))


def test_a_filter_on_a_column_describe_table_does_not_show_is_left_out():
    out, _ = explain(
        "SELECT * FROM soc.events",
        scan("soc", "events", column("secret_mark", (FROM, FROM))),
    )
    assert out["tables"][0]["filters"] == [] and "secret_mark" not in json.dumps(out)


@pytest.mark.parametrize("missing", ["NaN", "Infinity", None, -1.0, True])
def test_no_estimate_is_unknown_never_0(missing):
    out, _ = explain("SELECT * FROM soc.events", scan("soc", "events", rows=missing, size=missing))
    assert out["tables"][0]["rows"] == out["tables"][0]["bytes"] == "unknown"
    bare = scan("soc", "events")
    del bare["estimate"], bare["constraint"]
    out, _ = explain("SELECT * FROM soc.events", bare)
    assert out["tables"] == [
        {"table": "soc.events", "rows": "unknown", "bytes": "unknown", "filters": "unknown"}
    ]


def test_an_estimate_of_0_stays_0():
    out, _ = explain("SELECT * FROM soc.events", scan("soc", "events", rows=0.0, size=0.0))
    assert out["tables"][0]["rows"] == out["tables"][0]["bytes"] == 0


def test_a_table_the_plan_leaves_out_is_unknown():
    out, _ = explain("SELECT * FROM soc.events, soc.names", scan("soc", "events"))
    assert out["tables"][1] == {
        "table": "soc.names", "rows": "unknown", "bytes": "unknown", "filters": "unknown"
    }  # fmt: skip


def one(sql, *columns, **kw):
    table = sql.split("soc.")[1].split()[0]
    sizes = {k: kw.pop(k) for k in ("rows", "none") if k in kw}
    out, _ = explain(sql, scan("soc", table, *columns, **sizes), **kw)
    return out["tables"][0]


def test_the_hint_is_for_a_large_table_with_no_limit_on_time():
    q = "SELECT * FROM soc.events"
    assert one(q)["hint"] == HINT
    assert one(q, column("host", (FROM, FROM)))["hint"] == HINT
    assert "hint" not in one(q, column("seen", (FROM, OPEN_HIGH)))  # as measured: no high value
    assert "hint" not in one(q, column("seen", (OPEN_LOW, FROM)))
    assert "hint" not in one(q, column("seen", (FROM, FROM)))
    assert one(q, column("seen", (OPEN_LOW, OPEN_HIGH)))["hint"] == HINT  # IS NOT NULL
    assert one(q, column("seen", (OPEN_LOW, FROM), (FROM, OPEN_HIGH)))["hint"] == HINT  # !=
    assert "hint" not in one(q, none=True)  # nothing can match: nothing is read
    assert "hint" not in one(q, rows=999_999.0)
    assert one(q, rows=999_999.0, large_rows=999_999)["hint"] == HINT
    assert one(q, rows="NaN")["hint"] == HINT_UNSIZED
    assert "hint" not in one("SELECT * FROM soc.names")  # no column that holds a time


def test_the_time_column_is_the_pinned_schemas_when_it_names_one():
    q = "SELECT * FROM soc.authentication"
    assert one(q, column("ingested", (FROM, OPEN_HIGH)))["hint"] == HINT
    assert "hint" not in one(q, column("time", (FROM, OPEN_HIGH)))


def test_sizes_are_off_unless_set_and_the_hint_does_not_claim_a_size():
    assert Settings.__dataclass_fields__["explain_sizes"].default is False
    got = one("SELECT * FROM soc.events", rows=3.0, explain_sizes=False)
    assert got["rows"] == got["bytes"] == "unknown" and got["hint"] == HINT_UNSIZED
    assert "whole table" not in HINT_UNSIZED


def test_a_name_that_needs_quotes_is_explained_as_query_runs_it():
    out, _ = explain('SELECT * FROM soc."web-logs"', scan("soc", "web-logs"))
    assert out["tables"][0]["table"] == "soc.web-logs" and out["tables"][0]["hint"] == HINT


def test_many_tables_cost_three_engine_reads():
    names = ("events", "authentication", "names")
    out, engine = explain(
        "SELECT * FROM " + ", ".join(f"soc.{n}" for n in names),
        *(scan("soc", n, column("secret_mark", (FROM, FROM))) for n in names),
    )
    assert len(engine.sent) == 3 and len(out["tables"]) == 3
    assert all(t["filters"] == [] for t in out["tables"])


def test_a_column_list_that_was_cut_is_an_error_not_a_guess():
    reader = LakeReader(Engine(scan("soc", "events"), cut=True), settings())
    with pytest.raises(LakeError, match="column list was cut"):
        reader.explain("SELECT * FROM soc.events")


@pytest.mark.parametrize(
    ("fails", "said"),
    [
        (QueryTimeout("x"), "explain ran out of time (the limit is 30 s)"),
        (Refused("x", "EXCEEDED_TIME_LIMIT"), "explain ran out of time (the limit is 30 s)"),
        (EngineUnreachable("cannot reach host.test"), "the query engine could not be reached"),
    ],
)
def test_a_timeout_and_an_engine_that_cannot_be_reached_are_said(fails, said):
    reader = LakeReader(Engine(fails=fails), settings())
    with pytest.raises(LakeError) as exc:
        reader.explain("SELECT * FROM soc.events")
    assert str(exc.value) == said


def test_the_engine_client_says_that_it_cannot_reach_the_engine(tmp_path):
    client = real_client(tmp_path)

    def down(req, timeout):
        raise OSError("no route")

    client._opener = SimpleNamespace(open=down)
    with pytest.raises(EngineUnreachable):
        client.explain_io("SELECT 1")


def test_many_values_are_cut():
    values = [({"value": f"h{i:02}", "bound": "EXACTLY"},) * 2 for i in range(25)]
    got = one("SELECT * FROM soc.events", column("host", *values, nulls=True))["filters"][0]
    assert len(got["values"]) == 20 and got["more_values"] == 5 and got["or_null"] is True


def test_an_engine_error_about_the_statement_is_passed_on_and_another_only_by_name():
    for kind, passed in (
        ("COLUMN_NOT_FOUND", True),
        ("SYNTAX_ERROR", True),
        ("PERMISSION_DENIED", False),
        ("VIEW_IS_STALE", False),
        ("", False),
    ):
        fails = Refused("engine: cti.indicators.value says no", kind)
        reader = LakeReader(Engine(fails=fails), settings())
        with pytest.raises(LakeError) as exc:
            reader.explain("SELECT * FROM soc.events")
        assert ("indicators" in str(exc.value)) is passed, kind
        assert kind in str(exc.value) or passed or not kind


@pytest.mark.parametrize(
    "answer", ["Fragment 0 cti.indicators", "[]", '{"inputTableColumnInfos": [{"x": 1}]}']
)
def test_an_answer_in_another_form_is_an_error_that_holds_none_of_it(answer):
    reader = LakeReader(Engine(answer=answer), settings())
    with pytest.raises(LakeError, match="not in the expected form") as exc:
        reader.explain("SELECT * FROM soc.events")
    assert "indicators" not in str(exc.value)


@pytest.mark.parametrize(
    "fails",
    [QueryTimeout("ran past its limit"), Refused("took too long", "EXCEEDED_TIME_LIMIT")],
)
def test_a_query_that_runs_out_of_time_names_explain(fails):
    reader = LakeReader(Engine(fails=fails), settings())
    with pytest.raises(LakeError, match="call explain with the same sql and params"):
        reader.query("SELECT * FROM soc.events")


def test_another_query_error_does_not():
    reader = LakeReader(Engine(fails=Refused("no", "SYNTAX_ERROR")), settings())
    with pytest.raises(Refused, match=r"^no$"):
        reader.query("SELECT * FROM soc.events")


def test_the_engine_client_raises_the_timeout_query_looks_for(tmp_path, monkeypatch):
    ticks = iter([0.0, 100.0])
    client = real_client(tmp_path, monotonic=lambda: next(ticks))
    monkeypatch.setattr(client, "_request", lambda *a, **k: {"id": "q", "nextUri": "n"})
    monkeypatch.setattr(client, "cancel", lambda uri: None)
    with pytest.raises(QueryTimeout, match="ran past its 5 s limit"):
        client.execute("SELECT 1", deadline=5)


def test_over_http_the_tool_keeps_to_the_callers_tables():
    engine = Engine(scan("soc", "events"))
    reader = LakeReader(engine, settings())

    def call(args):
        msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "explain", "arguments": args},
        }
        res = mcp_http.handle_message(reader, msg, allow=SOC)["result"]
        return res["isError"], res["content"][0]["text"]

    err, text = call({"sql": "SELECT * FROM cti.indicators"})
    assert err and text == "refused: table cti.indicators is not one you may read"
    err, text = call({"sql": "SELECT * FROM soc.events"})
    assert not err and json.loads(text)["tables"][0]["rows"] == 170998259
    assert "explain" in TOOLS and engine.reads()[0].startswith(PLAN)


def test_the_two_settings_are_checked(tmp_path: Path):
    cred = tmp_path / "pw"
    cred.write_text("x" * 8)
    cred.chmod(0o600)
    base = {
        "endpoint": "https://lake-query.example.internal",
        "user": "lake-mcp",
        "catalog": CATALOG,
        "schemas": ["soc"],
        "credential_file": str(cred),
    }
    path = tmp_path / "s.yml"
    path.write_text(json.dumps({**base, "large_rows": 5, "explain_sizes": False}))
    got = load_settings(path)
    assert got.large_rows == 5 and got.explain_sizes is False
    for bad, needle in (({"large_rows": 0}, "large_rows"), ({"explain_sizes": "no"}, "true or")):
        path.write_text(json.dumps({**base, **bad}))
        with pytest.raises(SettingsError, match=needle):
            load_settings(path)


def test_the_stdio_server_registers_it_too(monkeypatch):
    from homelabnext.mcp import server as sdk

    made = {}
    monkeypatch.setattr(sdk, "new_server", lambda *a: object())
    monkeypatch.setattr(sdk, "hints", lambda **k: None)
    monkeypatch.setattr(sdk, "register", lambda *a: lambda fn: made.setdefault(fn.__name__, fn))
    build_server(LakeReader(Engine(scan("soc", "events")), settings()))
    assert set(made) == set(TOOLS)
    assert json.loads(made["explain"]("SELECT * FROM soc.events"))["tables"][0]["hint"] == HINT


def test_the_tools_text_says_what_the_two_numbers_are():
    assert "not the rows that match" in TOOLS["explain"]
    assert "in memory, not of storage" in TOOLS["explain"]
