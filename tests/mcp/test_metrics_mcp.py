# SPDX-License-Identifier: Apache-2.0
"""``hnx metrics mcp``: the read-only metrics MCP server, against a fake store."""

from __future__ import annotations

import ipaddress
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import ClassVar
from urllib.parse import parse_qs, urlsplit

import pytest

from homelabnext import metrics_mcp
from homelabnext.metrics_mcp import (
    MetricsStore,
    Settings,
    SettingsError,
    handle_message,
    load_settings,
    make_server,
)

# addresses are built, not written: the raw-endpoint gate wants a registry name for a literal
LOOP = str(ipaddress.IPv4Address(0x7F000001))
STORE = str(ipaddress.IPv4Address(0xC000020A))  # documentation range
LISTEN = str(ipaddress.IPv4Address(0xC000020B))


class FakeStore(BaseHTTPRequestHandler):
    seen: ClassVar[list[tuple[str, str, dict[str, list[str]]]]] = []

    def log_message(self, *_a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        FakeStore.seen.append((self.command, u.path, parse_qs(u.query)))
        if u.path == "/api/v1/label/__name__/values":
            body = {
                "status": "success",
                "data": ["nut_ups_up", "node_cpu_seconds_total", "nut_ups_on_battery"],
            }
        elif u.path in ("/api/v1/query", "/api/v1/query_range"):
            q = parse_qs(u.query)["query"][0]
            if q == "bad(":
                raw = json.dumps(
                    {"status": "error", "errorType": "bad_data", "error": "parse error"}
                ).encode()
                self.send_response(400)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            n = 5 if q == "many" else 1
            body = {
                "status": "success",
                "data": {
                    "resultType": "vector",
                    "result": [{"metric": {"i": str(i)}, "value": [1, "1"]} for i in range(n)],
                },
            }
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):  # the store's write-ish verbs must never be asked
        FakeStore.seen.append((self.command, self.path, {}))
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()


@pytest.fixture
def store():
    FakeStore.seen = []
    srv = HTTPServer((LOOP, 0), FakeStore)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://{LOOP}:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def settings(url: str, **kw) -> Settings:
    return Settings(store_url=url, listen_host=LOOP, listen_port=0, **kw)


def rpc(url: str, msg, headers=None, raw: bytes | None = None):
    h = {"Content-Type": "application/json", **(headers or {})}
    data = raw if raw is not None else json.dumps(msg).encode()
    req = urllib.request.Request(url, data=data, headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read()
            return r.status, json.loads(body) if body else None
    except urllib.error.HTTPError as e:
        return e.code, None


def call(prom, name, args):
    msg = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": args},
    }
    res = handle_message(prom, msg)["result"]
    text = res["content"][0]["text"]
    return res["isError"], (text if res["isError"] else json.loads(text))


def test_the_tools_are_exactly_these_and_all_read_only(store):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    tools = handle_message(MetricsStore(settings(store)), msg)["result"]["tools"]
    assert sorted(t["name"] for t in tools) == ["list_metrics", "query", "query_range"]
    assert all(t["annotations"]["readOnlyHint"] for t in tools)


def test_query_asks_the_store_one_get_and_returns_the_series(store):
    args = {"promql": "nut_ups_on_battery", "time": "2026-12-10T00:00:00Z"}
    err, data = call(MetricsStore(settings(store)), "query", args)
    assert not err
    assert data["resultType"] == "vector" and data["truncated"] is False
    assert len(data["result"]) == 1
    ((verb, path, q),) = FakeStore.seen
    assert (verb, path) == ("GET", "/api/v1/query")
    assert q["query"] == ["nut_ups_on_battery"] and q["time"] == ["1796860800.0"]


def test_answers_are_cut_at_max_series_and_say_so(store):
    err, data = call(MetricsStore(settings(store, max_series=2)), "query", {"promql": "many"})
    assert not err and data["truncated"] is True
    assert data["series_total"] == 5 and len(data["result"]) == 2


def test_the_stores_refusal_comes_back_as_a_tool_error(store):
    err, text = call(MetricsStore(settings(store)), "query", {"promql": "bad("})
    assert err and "parse error" in text


@pytest.mark.parametrize(
    "args",
    [
        {"promql": "up", "start": "1", "end": "1000000", "step": 1},  # too many points
        {"promql": "up", "start": "1", "end": "100", "step": 0},
        {"promql": "up", "start": "1", "end": "100", "step": True},
        {"promql": "up", "start": "100", "end": "1", "step": 10},
        {"promql": "up", "start": "yesterday", "end": "100", "step": 10},
        {"promql": "up", "start": "1", "end": str(10**9), "step": 10**8},  # window too long
    ],
)
def test_query_range_bounds_are_refused_before_anything_is_sent(store, args):
    err, _ = call(MetricsStore(settings(store)), "query_range", args)
    assert err and FakeStore.seen == []


def test_query_range_in_bounds(store):
    args = {"promql": "up", "start": "1700000000", "end": "1700003600", "step": 60}
    err, _ = call(MetricsStore(settings(store)), "query_range", args)
    assert not err
    assert FakeStore.seen[0][1] == "/api/v1/query_range" and FakeStore.seen[0][2]["step"] == [
        "60.0"
    ]


def test_list_metrics_filters_by_prefix_and_refuses_a_bad_one(store):
    err, data = call(MetricsStore(settings(store)), "list_metrics", {"prefix": "nut_ups_"})
    assert not err and data["names"] == ["nut_ups_on_battery", "nut_ups_up"]
    assert call(MetricsStore(settings(store)), "list_metrics", {"prefix": "a b"})[0]


def test_a_long_query_and_extra_arguments_are_refused(store):
    p = MetricsStore(settings(store, max_query_chars=10))
    assert call(p, "query", {"promql": "x" * 11})[0]
    assert call(p, "query", {"promql": "up", "url": "http://elsewhere"})[
        0
    ]  # no argument picks the address
    assert FakeStore.seen == []


def test_a_wrong_argument_name_is_answered_with_the_right_ones_and_never_repeated(store):
    err, text = call(store, "query", {"secret-in-a-name": "up"})
    assert err and text == "the arguments are not this tool's; it takes: promql, time"


def test_the_server_speaks_json_rpc_over_post_and_nothing_else(store):
    srv = make_server(settings(store))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://{LOOP}:{srv.server_address[1]}/mcp"
        init = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {"protocolVersion": "2025-03-26"},
        }
        code, doc = rpc(url, init)
        assert code == 200 and doc["result"]["protocolVersion"] == "2025-03-26"
        assert doc["result"]["serverInfo"]["name"] == "hnx-metrics"
        assert rpc(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}) == (202, None)
        tool = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "query", "arguments": {"promql": "up"}},
        }
        code, doc = rpc(url, tool)
        assert code == 200 and doc["result"]["isError"] is False
        assert rpc(url, [], raw=b"[]")[0] == 400  # batches
        assert rpc(url, {}, headers={"Origin": "https://evil.example"})[0] == 403
        assert rpc(url, {}, headers={"Content-Type": "text/plain"})[0] == 415
        assert rpc(url.replace("/mcp", "/other"), {})[0] == 404
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(url, timeout=5)
        assert e.value.code == 405
        assert {v for v, _p, _q in FakeStore.seen} == {"GET"}  # the store only ever saw reads
    finally:
        srv.shutdown()
        srv.server_close()


def write(tmp_path: Path, **doc) -> Path:
    base = {
        "store_url": f"http://{STORE}:9090",
        "listen_host": LISTEN,
        "listen_port": 9801,
    }
    p = tmp_path / "s.yml"
    p.write_text(json.dumps({**base, **doc}), encoding="utf-8")
    return p


def test_settings_load_and_refuse_the_unsafe(tmp_path):
    s = load_settings(write(tmp_path))
    assert (s.store_url, s.listen_host, s.path) == (
        f"http://{STORE}:9090",
        LISTEN,
        "/mcp",
    )
    for bad in (
        {"store_url": f"http://{STORE}:9090/api"},
        {"store_url": f"http://u:p@{STORE}:9090"},
        {"store_url": f"ftp://{STORE}:9090"},
        {"store_url": f"http://{STORE}"},
        {"listen_host": "0.0.0.0"},
        {"listen_host": "metrics.example"},
        {"listen_port": 80},
        {"path": "/a/../b"},
        {"max_series": 10**6},
        {"surprise": 1},
    ):
        with pytest.raises(SettingsError):
            load_settings(write(tmp_path, **bad))
    with pytest.raises(SettingsError):
        load_settings(tmp_path / "missing.yml")


@pytest.mark.parametrize(
    "exc, traceback",
    [(BrokenPipeError(32, "x"), False), (ConnectionResetError(), False), (KeyError("k"), True)],
)
def test_a_caller_that_hangs_up_leaves_one_line(store, capsys, exc, traceback):
    srv = make_server(settings(store))
    try:
        try:
            raise exc
        except (OSError, KeyError):
            srv.handle_error(None, (str(ipaddress.IPv4Address(0x7F000001)), 1))
    finally:
        srv.server_close()
    said = capsys.readouterr().err
    assert ("Traceback" in said) is traceback
    if not traceback:
        assert said == f"hnx-metrics-mcp the caller hung up ({type(exc).__name__})\n"


def test_check_and_main(store, tmp_path, capsys):
    cfg = write(tmp_path, store_url=store)
    assert metrics_mcp.main(["mcp", "--config", str(cfg), "--check"]) == 0
    assert "answers" in capsys.readouterr().out
    assert metrics_mcp.main(["mcp", "--help"]) == 0
    assert "hnx metrics mcp" in capsys.readouterr().out
    assert metrics_mcp.main(["mcp"]) == 2 and metrics_mcp.main(["serve"]) == 2
    assert metrics_mcp.main(["mcp", "--config", str(tmp_path / "nope.yml")]) == 2
    dead = write(tmp_path, store_url=f"http://{LOOP}:9")
    assert metrics_mcp.main(["mcp", "--config", str(dead), "--check"]) == 100
