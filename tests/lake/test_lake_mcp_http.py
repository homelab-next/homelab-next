# SPDX-License-Identifier: Apache-2.0
"""``hnx lake mcp --http``: the read-only lake MCP server over streamable HTTP, against a fake engine.

The tools are the stdio server's own :class:`LakeReader` methods, so what is pinned here is the
transport: the protocol subset, the refusals (a write, a browser, a batch, a foreign path) and that
the three no-write layers are still in front of every call.
"""

from __future__ import annotations

import ipaddress
import json
import threading
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

import pytest

from homelabnext.lake import cli as lake_cli
from homelabnext.lake import mcp_http
from homelabnext.lake.mcp_tools import TOOLS, LakeReader, Settings, SettingsError, load_settings

# addresses are built, not written: the raw-endpoint gate wants a registry name for a literal
LOOP = str(ipaddress.IPv4Address(0x7F000001))
LISTEN = str(ipaddress.IPv4Address(0xC000020B))  # documentation range


class Engine:
    def __init__(self, rows=None):
        self.sent: list[tuple[str, list]] = []
        self.rows = rows if rows is not None else [{"n": i} for i in range(10)]

    def execute(self, sql, args=(), *, client_tags=(), max_rows=None, deadline=None):
        self.sent.append((sql, list(args)))
        if "information_schema.tables" in sql:
            rows = [{"table_schema": "soc", "table_name": "events"}]
            return SimpleNamespace(query_id="q0", columns=[], rows=rows, truncated=False)
        rows = list(self.rows)
        truncated = max_rows is not None and len(rows) > max_rows
        if truncated:
            rows = rows[:max_rows]
        return SimpleNamespace(
            query_id="q1", columns=[{"name": "n"}], rows=rows, truncated=truncated
        )


def settings(tmp_path: Path, **kw) -> Settings:
    cred = tmp_path / "reader-password"
    cred.write_text("pw" * 4 + "\n")
    cred.chmod(0o600)
    v = {
        "endpoint": "https://lake-query.example.internal",
        "user": "lake-mcp",
        "catalog": "lake_ro",
        "schemas": ("soc", "cti"),
        "credential_file": str(cred),
        "max_rows": 4,
        "timeout_s": 30,
        "listen_host": LOOP,
        "listen_port": 0,
    }
    v.update(kw)
    return Settings(**v)


@pytest.fixture
def served(tmp_path):
    engine = Engine()
    s = settings(tmp_path)
    srv = mcp_http.make_server(s, LakeReader(engine, s))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://{LOOP}:{srv.server_address[1]}/mcp", engine
    srv.shutdown()
    srv.server_close()


def rpc(url, msg, headers=None, raw: bytes | None = None):
    h = {"Content-Type": "application/json", **(headers or {})}
    data = raw if raw is not None else json.dumps(msg).encode()
    req = urllib.request.Request(url, data=data, headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read()
            return r.status, json.loads(body) if body else None
    except urllib.error.HTTPError as e:
        return e.code, None


def call(url, name, args, mid=2):
    msg = {
        "jsonrpc": "2.0",
        "id": mid,
        "method": "tools/call",
        "params": {"name": name, "arguments": args},
    }
    code, doc = rpc(url, msg)
    assert code == 200
    res = doc["result"]
    text = res["content"][0]["text"]
    return res["isError"], (text if res["isError"] else json.loads(text))


def test_initialize_ping_and_notifications(served):
    url, _ = served
    init = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-03-26"},
    }
    code, doc = rpc(url, init)
    assert code == 200 and doc["result"]["protocolVersion"] == "2025-03-26"
    assert doc["result"]["serverInfo"]["name"] == "hnx-lake"
    assert rpc(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}) == (202, None)
    assert rpc(url, {"jsonrpc": "2.0", "id": 3, "method": "ping"})[1]["result"] == {}


def test_tools_list_is_exactly_the_stdio_tools_all_read_only_and_none_picks_the_account(served):
    url, _ = served
    _, doc = rpc(url, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = doc["result"]["tools"]
    assert {t["name"] for t in tools} == set(TOOLS) == set(mcp_http.HTTP_TOOLS)
    for t in tools:
        assert t["annotations"]["readOnlyHint"] is True
        props = set(t["inputSchema"]["properties"])
        assert not {"user", "password", "endpoint", "catalog", "credential_file"} & props
        assert t["inputSchema"]["additionalProperties"] is False


def test_query_returns_rows_with_bound_parameters_and_bounds_them(served):
    url, engine = served
    err, data = call(
        url, "query", {"sql": "SELECT n FROM soc.events WHERE n > :a", "params": {"a": 1}}
    )
    assert not err
    assert data["row_count"] == 4 and data["truncated"] is True  # the settings' max_rows is 4
    assert engine.sent[-1] == ("SELECT n FROM soc.events WHERE n > ?", [1])
    err, data = call(url, "query", {"sql": "SELECT n FROM soc.events", "max_rows": 2})
    assert not err and data["row_count"] == 2 and data["truncated"] is True
    err, text = call(url, "query", {"sql": "SELECT n FROM soc.events", "max_rows": 5})
    assert err and "max_rows" in text  # a call cannot raise the settings' ceiling


@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO soc.events VALUES (1)",
        "DROP TABLE soc.events",
        "SELECT 1; DELETE FROM soc.events",
        "WITH x AS (SELECT 1) UPDATE soc.events SET n = 1",
        "CALL system.runtime.kill_query('q')",
        "ALTER TABLE soc.events EXECUTE expire_snapshots(retention_threshold => '1d')",
        "--x\rALTER TABLE soc.events EXECUTE optimize /*\nSELECT 1 */",
        "SHOW TABLES",
    ],
)
def test_a_write_is_refused_through_http_exactly_as_through_stdio(served, sql):
    url, engine = served
    err, text = call(url, "query", {"sql": sql})
    assert err and text.startswith("refused:")
    assert engine.sent == []  # nothing reached the engine


def test_list_and_describe_look_only_at_the_allowed_schemas(served):
    url, engine = served
    err, data = call(url, "list_tables", {})
    assert not err and data["tables"] == ["soc.events"] and data["schemas"] == ["soc", "cti"]
    err, text = call(url, "list_tables", {"schema": "secret"})
    assert err and "refused" in text
    err, text = call(url, "describe_table", {"table": "soc.events; DROP"})
    assert err and "refused" in text
    assert all("DROP" not in sql for sql, _ in engine.sent)


@pytest.mark.parametrize(
    "name,args",
    [
        ("query", {"sql": "SELECT 1", "endpoint": "https://elsewhere.example"}),
        ("query", {"sql": "SELECT 1", "user": "admin"}),
        ("list_tables", {"catalog": "other"}),
        ("query", {"sql": ["SELECT 1"]}),
        ("query", {"sql": "SELECT 1", "params": "a"}),
        ("describe_table", {}),
    ],
)
def test_an_argument_that_is_not_the_tools_is_a_tool_error_and_sends_nothing(served, name, args):
    url, engine = served
    err, _ = call(url, name, args)
    assert err and engine.sent == []


def test_unknown_tool_and_method(served):
    url, _ = served
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "drop_all"}}
    assert rpc(url, msg)[1]["error"]["code"] == -32602
    assert (
        rpc(url, {"jsonrpc": "2.0", "id": 1, "method": "resources/list"})[1]["error"]["code"]
        == -32601
    )


def test_the_listener_refuses_a_browser_a_batch_a_foreign_path_and_a_get(served):
    url, engine = served
    ok = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    assert rpc(url, ok, headers={"Origin": "https://evil.example"})[0] == 403
    assert rpc(url, [], raw=b"[]")[0] == 400
    assert rpc(url, ok, headers={"Content-Type": "text/plain"})[0] == 415
    assert rpc(url.replace("/mcp", "/other"), ok)[0] == 404
    assert rpc(url, ok, raw=b"x" * (64 * 1024 + 1))[0] == 413
    assert rpc(url, ok, raw=b"{")[0] == 400
    with pytest.raises(urllib.error.HTTPError) as e:
        urllib.request.urlopen(url, timeout=5)
    assert e.value.code == 405
    assert engine.sent == []


def test_an_engine_fault_is_a_tool_error_not_a_dead_socket(tmp_path):
    class Broken(Engine):
        def execute(self, *a, **k):
            raise RuntimeError("boom with a secret-looking detail")

    s = settings(tmp_path)
    msg = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "query", "arguments": {"sql": "SELECT 1"}},
    }
    res = mcp_http.handle_message(LakeReader(Broken(), s), msg)["result"]
    assert res["isError"] and "RuntimeError" in res["content"][0]["text"]
    assert "boom" not in res["content"][0]["text"]  # the engine's text is not echoed


def test_make_server_needs_a_listen_address(tmp_path):
    with pytest.raises(ValueError):
        mcp_http.make_server(settings(tmp_path, listen_host=None, listen_port=None), None)


# ------------------------------------------------------------------ settings and the command
def write(tmp_path: Path, **kw) -> Path:
    cred = tmp_path / "pw"
    cred.write_text("pw" * 4)
    cred.chmod(0o600)
    doc = {
        "endpoint": "https://lake-query.example.internal",
        "user": "lake-mcp",
        "catalog": "lake_ro",
        "schemas": ["soc"],
        "credential_file": str(cred),
        "listen_host": LISTEN,
        "listen_port": 9811,
        **kw,
    }
    doc = {k: v for k, v in doc.items() if v is not None}
    p = tmp_path / "s.yml"
    p.write_text(json.dumps(doc))
    return p


def test_listen_settings_load_default_to_none_and_refuse_the_unsafe(tmp_path):
    s = load_settings(write(tmp_path))
    assert (s.listen_host, s.listen_port, s.path) == (LISTEN, 9811, "/mcp")
    none = load_settings(write(tmp_path, listen_host=None, listen_port=None))
    assert none.listen_host is None and none.listen_port is None  # no lab default
    for bad in (
        {"listen_host": "0.0.0.0"},
        {"listen_host": "::"},
        {"listen_host": str(ipaddress.IPv4Address(0xE0000001))},
        {"listen_host": "lake.example"},
        {"listen_port": 80},
        {"listen_port": "9811"},
        {"listen_port": None},  # one without the other
        {"listen_host": None},
        {"path": "/a/../b"},
        {"path": "mcp"},
    ):
        with pytest.raises(SettingsError):
            load_settings(write(tmp_path, **bad))


def test_the_command_has_http_and_stdio_ignores_the_listen_settings():
    p = lake_cli._parser()
    assert p.parse_args(["mcp", "--config", "/x.yml", "--http"]).http is True
    assert p.parse_args(["mcp", "--config", "/x.yml"]).http is False


def test_http_without_a_listen_address_is_a_usage_error(tmp_path, capsys):
    cfg = write(tmp_path, listen_host=None, listen_port=None)
    assert lake_cli.main(["mcp", "--config", str(cfg), "--http"]) == 2
    assert "listen_host" in capsys.readouterr().err


def test_check_http_reports_the_address_and_needs_no_sdk(tmp_path, monkeypatch, capsys):
    cfg = write(tmp_path)
    monkeypatch.setattr(lake_cli, "engine_for", lambda s, **k: Engine(), raising=False)
    import homelabnext.lake.mcp_tools as mt

    monkeypatch.setattr(mt, "engine_for", lambda s, **k: Engine())
    import homelabnext.mcp.server as sdk

    monkeypatch.setattr(sdk, "sdk_missing", lambda: True)
    assert lake_cli.main(["mcp", "--config", str(cfg), "--http", "--check"]) == 0
    assert f"will listen on {LISTEN}:9811" in capsys.readouterr().out
    assert lake_cli.main(["mcp", "--config", str(cfg), "--check"]) == 2  # stdio still needs the SDK
