# SPDX-License-Identifier: Apache-2.0
"""The one journal line per tool call of ``hnx lake mcp --http``: who, which tool, how it ended
and why, and never anything the caller or the engine wrote."""

from __future__ import annotations

import io
import json
import sys
import threading
from types import SimpleNamespace

import pytest
from test_lake_mcp_http import LOOP, Engine, call, rpc, settings

from homelabnext.lake import mcp_http
from homelabnext.lake.client_errors import EngineUnreachable, QueryTimeout
from homelabnext.lake.errors import LakeError
from homelabnext.lake.mcp_tools import Allow, Caller, LakeReader, engine_for
from homelabnext.lake.readonly import QueryRefused, select_only

MARK = "zzmarker7"
KEYS = ["event", "caller", "tool", "outcome", "reason", "ms", "rows"]


class Raising(Engine):
    """Raises ``error`` for every statement of the caller's own."""

    def __init__(self, error: Exception):
        super().__init__(rows=[{"n": MARK}])
        self.error = error

    def execute(self, sql, args=(), **kw):
        if "information_schema" not in sql:
            raise self.error
        return super().execute(sql, args, **kw)

    def explain_io(self, sql, args=(), *, deadline=None):
        raise self.error


def message(name, args):
    params = {"name": name, "arguments": args}
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}


def one_call(tmp_path, capsys, engine, name, args, allow=None):
    """One tool call; the reply and the one line it wrote (the marker nowhere in stderr)."""
    s = settings(tmp_path)
    reply = mcp_http.handle_message(LakeReader(engine, s), message(name, args), allow=allow)
    err = capsys.readouterr().err
    assert MARK not in err.lower()
    assert err.endswith("\n") and err.count("\n") == 1
    line = json.loads(err)
    assert list(line) == KEYS and line["event"] == "lake_tool_call"
    assert isinstance(line["ms"], int) and line["ms"] >= 0
    return reply, line


def got(line):
    return line["tool"], line["outcome"], line["reason"], line["rows"]


SQL = f"SELECT {MARK}_col FROM soc.{MARK}_table WHERE x = :{MARK}"
ARGS = {"sql": SQL, "params": {MARK: MARK}}


class EngineError(LakeError):
    """What the engine's client raises for an error the engine names."""

    def __init__(self, message, error_name):
        super().__init__(message)
        self.error_name = error_name


def said(name):
    return EngineError(f"{name}: line 1:8: {MARK}_col {MARK}\nsecond line", name)


def real_client(tmp_path, monkeypatch, opener):
    """The client the server really uses, its network replaced by ``opener``."""
    # engine_for puts the reader's password in this process's secret variable: restore it
    monkeypatch.setenv("HNX_SECRET_LAKE_MCP_READER_PASSWORD", "x")  # records the old state
    monkeypatch.delenv("HNX_SECRET_LAKE_MCP_READER_PASSWORD")
    engine = engine_for(settings(tmp_path))
    engine._opener = opener
    return engine


def test_ok_says_the_rows_and_nothing_else(tmp_path, capsys):
    _, line = one_call(tmp_path, capsys, Engine(rows=[{"n": MARK}] * 3), "query", ARGS)
    assert got(line) == ("query", "ok", None, 3) and line["caller"] is None


@pytest.mark.parametrize("tool", ["list_tables", "describe_table"])
def test_only_query_counts_rows(tmp_path, capsys, tool):
    args = {"table": "soc.events"} if tool == "describe_table" else {}

    class Columns(Engine):
        def execute(self, sql, args=(), **kw):
            row = {"table_schema": "soc", "table_name": "events", "column_name": MARK}
            row |= {"data_type": "varchar", "is_nullable": "YES"}
            return SimpleNamespace(query_id="q", columns=[], rows=[row], truncated=False)

    _, line = one_call(tmp_path, capsys, Columns(), tool, args)
    assert got(line) == (tool, "ok", None, None)


@pytest.mark.parametrize(
    "error, outcome, reason",
    [
        (said("SYNTAX_ERROR"), "lake_error", "SYNTAX_ERROR"),
        (said("COLUMN_NOT_FOUND"), "lake_error", "COLUMN_NOT_FOUND"),
        # the engine's time limit and ours: the answer is rewritten, the reason must survive
        (said("EXCEEDED_TIME_LIMIT"), "lake_error", "EXCEEDED_TIME_LIMIT"),
        (QueryTimeout(f"ran past its limit {MARK}"), "lake_error", "timeout"),
        (EngineUnreachable(f"cannot reach {MARK}"), "lake_error", "connection"),
        (LakeError(f"engine HTTP 401: {MARK}"), "lake_error", "other"),
        (RuntimeError(f"{MARK}\n{MARK}"), "failed", "RuntimeError"),
    ],
)
def test_how_a_query_ends(tmp_path, capsys, error, outcome, reason):
    reply, line = one_call(tmp_path, capsys, Raising(error), "query", ARGS)
    assert reply["result"]["isError"] is True
    assert got(line) == ("query", outcome, reason, None)


@pytest.mark.parametrize(
    "name",
    [f"{MARK} NOT A NAME", f"{MARK.upper()}\nX", f"{MARK.upper()}_X\n", "X", "A" * 65, ""],
)
def test_an_error_name_that_is_not_one_is_not_written(tmp_path, capsys, name):
    _, line = one_call(tmp_path, capsys, Raising(said(name)), "query", ARGS)
    assert line["reason"] == "other"


@pytest.mark.parametrize(
    "error, reason",
    [
        (said("SYNTAX_ERROR"), "SYNTAX_ERROR"),
        (said("PERMISSION_DENIED"), "PERMISSION_DENIED"),  # its text is withheld from explain
        (said("EXCEEDED_TIME_LIMIT"), "EXCEEDED_TIME_LIMIT"),
        (QueryTimeout(MARK), "timeout"),
        (EngineUnreachable(MARK), "connection"),
    ],
)
def test_how_an_explain_ends(tmp_path, capsys, error, reason):
    args = {"sql": "SELECT 1"}
    _, line = one_call(tmp_path, capsys, Raising(error), "explain", args)
    assert got(line) == ("explain", "lake_error", reason, None)


ONLY_SOC = Allow(frozenset({"soc"}), frozenset())


@pytest.mark.parametrize(
    "tool, args, reason",
    [
        ("query", {"sql": f"DELETE FROM soc.{MARK}"}, "not_select"),
        ("query", {"sql": f"WITH {MARK} AS (SELECT 1) DELETE FROM soc.t"}, "write_word"),
        ("query", {"sql": f"SELECT '{MARK}'; SELECT 2"}, "multiple_statements"),
        ("query", {"sql": f"SELECT '{MARK}"}, "unterminated"),
        ("query", {"sql": f"SELECT /* {MARK}"}, "unterminated"),
        ("query", {"sql": "  "}, "empty"),
        ("query", {"sql": f"SELECT '{MARK}{'x' * 20_000}'"}, "too_long"),
        ("query", {"sql": f"SELECT '{MARK}\x00'"}, "bad_text"),
        ("query", {"sql": f"SELECT * FROM cti.{MARK}"}, "table_not_allowed"),
        ("query", {"sql": f"SELECT * FROM {MARK}.soc.t"}, "table_not_allowed"),
        ("query", {"sql": f"SELECT * FROM {MARK}"}, "unqualified_table"),
        ("query", {"sql": f"SELECT * FROM soc.{MARK}(1)"}, "unparsed"),
        ("query", {"sql": "SELECT 1", "max_rows": 99}, "limit"),
        ("query", {"sql": f"SELECT :{MARK}"}, "params"),
        ("query", {"sql": "SELECT 1", "params": {MARK: 1}}, "params"),
        ("query", {"sql": "SELECT :a", "params": {"a": {MARK: 1}}}, "params"),
        ("query", {"sql": "SELECT 1", "params": [MARK]}, "params"),
        ("list_tables", {"schema": MARK}, "table_not_allowed"),
        ("describe_table", {"table": f"cti.{MARK}"}, "table_not_allowed"),
        ("describe_table", {"table": f"soc.{MARK} x"}, "bad_table_name"),
        ("explain", {"sql": f"SELECT * FROM soc.{MARK}"}, "table_not_allowed"),
        ("query", {MARK: 1}, "arguments"),
    ],
)
def test_how_a_refusal_is_classed(tmp_path, capsys, tool, args, reason):
    reply, line = one_call(tmp_path, capsys, Engine(), tool, args, allow=ONLY_SOC)
    assert reply["result"]["isError"] is True
    assert got(line) == (tool, "refused", reason, None)


def test_an_unknown_tool_is_counted_without_its_name(tmp_path, capsys):
    reply, line = one_call(tmp_path, capsys, Engine(), MARK, {})
    assert reply["error"]["code"] == -32602
    assert got(line) == (None, "refused", "unknown_tool", None)


def test_what_is_not_a_tool_call_writes_no_line(tmp_path, capsys):
    s = settings(tmp_path)
    reader = LakeReader(Engine(), s)
    for method in ("ping", "tools/list", "initialize", "nope"):
        mcp_http.handle_message(reader, {"jsonrpc": "2.0", "id": 1, "method": method})
    note = message("query", {"sql": "SELECT 1"})
    del note["id"]
    assert mcp_http.handle_message(reader, note) is None
    assert capsys.readouterr().err == ""


def test_the_refusal_an_agent_reads_is_unchanged():
    with pytest.raises(QueryRefused) as err:
        select_only("SELECT 1; SELECT 2")
    assert str(err.value) == "more than one statement (a ';' outside a literal)"
    assert QueryRefused("x").kind == "other"


@pytest.mark.parametrize(
    "name", ["COLUMN_NOT_FOUND", "TABLE_NOT_FOUND", "SCHEMA_NOT_FOUND", "CATALOG_NOT_FOUND"]
)
def test_the_clients_error_keeps_its_name_and_the_agent_its_text(
    tmp_path, capsys, monkeypatch, name
):
    message = "line 1:8: Column 'hostnme' cannot be resolved"
    answer = {"id": "q1", "error": {"errorName": name, "message": message}}

    class Opener:
        def open(self, req, timeout=None):
            return io.BytesIO(json.dumps(answer).encode())

    engine = real_client(tmp_path, monkeypatch, Opener())
    reply, line = one_call(tmp_path, capsys, engine, "query", {"sql": "SELECT hostnme"})
    text = reply["result"]["content"][0]["text"]
    # the client raises this name as a KeyError subclass, and the text still arrives unquoted
    assert text.startswith("the lake answered: ") and text.endswith(f" {name}: {message}")
    assert got(line) == ("query", "lake_error", name, None)


@pytest.mark.parametrize("tool", ["query", "explain"])
@pytest.mark.parametrize(
    "args, reason",
    [
        ({"sql": "SELECT :a", "params": {"a": 2**70}}, "params"),
        ({"sql": "SELECT :a", "params": {"a": "\ud800"}}, "bad_text"),
        ({"sql": "SELECT '\ud800'"}, "bad_text"),
    ],
)
def test_what_cannot_be_sent_is_the_callers_mistake(
    tmp_path, capsys, monkeypatch, tool, args, reason
):
    class Never:
        def open(self, req, timeout=None):
            raise AssertionError("sent")

    engine = real_client(tmp_path, monkeypatch, Never())
    _, line = one_call(tmp_path, capsys, engine, tool, args)
    assert got(line) == (tool, "refused", reason, None)


@pytest.mark.parametrize("msg", [5, "x", None, True])
def test_a_body_that_is_no_object_is_answered_and_writes_no_line(tmp_path, capsys, msg):
    reply = mcp_http.handle_message(LakeReader(Engine(), settings(tmp_path)), msg)
    assert reply["error"]["code"] == -32600
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("name", [[MARK], {MARK: 1}])
def test_a_tool_name_that_is_no_text_is_an_unknown_tool(tmp_path, capsys, name):
    reply, line = one_call(tmp_path, capsys, Engine(), name, {})
    assert reply["error"]["code"] == -32602
    assert got(line) == (None, "refused", "unknown_tool", None)


def test_the_duration_is_from_arrival_to_answer_in_ms(tmp_path, capsys):
    reader = LakeReader(Engine(), settings(tmp_path))
    ticks = iter([10.0, 10.25])
    msg = message("query", {"sql": "SELECT n FROM soc.events"})
    mcp_http.handle_message(reader, msg, clock=ticks.__next__)
    assert json.loads(capsys.readouterr().err)["ms"] == 250


def serve(tmp_path, **kw):
    s = settings(tmp_path, **kw.pop("settings", {}))
    srv = mcp_http.make_server(s, LakeReader(Engine(), s), **kw)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://{LOOP}:{srv.server_address[1]}/mcp"


def test_two_callers_are_told_apart(tmp_path, capsys):
    uids = iter([1001, 1002])
    names = {1001: "soc-agent", 1002: "cti-agent"}
    callers = tuple(Caller(u, frozenset({"soc"})) for u in names.values())
    srv, url = serve(
        tmp_path,
        settings={"callers": callers},
        lookup=lambda peer, local: next(uids),
        user_of=names.get,
    )
    try:
        for _ in names:
            call(url, "query", {"sql": "SELECT n FROM soc.events"})
    finally:
        srv.shutdown()
        srv.server_close()
    lines = [s for s in capsys.readouterr().err.splitlines() if s.startswith("{")]
    assert [json.loads(s)["caller"] for s in lines] == ["soc-agent", "cti-agent"]


class Broken(io.StringIO):
    def write(self, text):
        raise OSError(32, "Broken pipe")


def closed():
    stream = io.StringIO()
    stream.close()
    return stream


@pytest.mark.parametrize("stream", [closed, Broken])
def test_a_log_that_cannot_be_written_does_not_fail_the_call(tmp_path, monkeypatch, stream):
    srv, url = serve(tmp_path)
    try:
        monkeypatch.setattr(sys, "stderr", stream())
        err, data = call(url, "query", {"sql": "SELECT n FROM soc.events"})
        assert not err and data["row_count"] == 4
        assert rpc(url, {"jsonrpc": "2.0", "id": 3, "method": "ping"})[0] == 200
    finally:
        monkeypatch.undo()
        srv.shutdown()
        srv.server_close()
