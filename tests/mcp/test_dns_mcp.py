# SPDX-License-Identifier: Apache-2.0
"""``hnx dns mcp``: the read-only resolver-statistics MCP server, against a fake TLS Technitium."""

from __future__ import annotations

import ipaddress
import json
import ssl
import subprocess
import threading
import urllib.request
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import ClassVar
from urllib.parse import parse_qs, urlsplit

import pytest

from homelabnext import dns_mcp
from homelabnext.dns_mcp import (
    DnsStats,
    Settings,
    SettingsError,
    handle_message,
    load_settings,
    make_server,
)

LOOP = str(ipaddress.IPv4Address(0x7F000001))
HOST = str(ipaddress.IPv4Address(0xC0000264))  # documentation range
TOK_A, TOK_B = "a" * 24, "b" * 24
NAME = "dns.example.internal"
NOW = datetime(2027, 1, 10, 12, 0, tzinfo=UTC)

STATS = {
    "totalQueries": 1000, "totalBlocked": 120, "totalNxDomain": 7, "totalCached": 640,
    "totalClients": 12, "notANumber": "x",
}  # fmt: skip
OK_DOC = {
    "status": "ok",
    "response": {
        "stats": STATS,
        "mainChartData": {
            "labels": [f"2027-01-10T{h:02d}:00:00Z" for h in range(24)],
            "datasets": [{"label": "Total", "data": list(range(24)), "fill": True}],
        },
        "topClients": [{"name": f"client-{i}.example.internal", "domain": f"c{i}.example.internal",
                        "hits": 100 - i, "rateLimited": False} for i in range(60)],
        "topDomains": [{"name": "example.org", "hits": 50}],
        "topBlockedDomains": [{"name": "ads.example.net", "hits": 9}],
    },
}  # fmt: skip


class FakeTechnitium(BaseHTTPRequestHandler):
    seen: ClassVar[list[tuple[str, str, dict]]] = []
    doc: ClassVar[dict] = OK_DOC
    status: ClassVar[int] = 200
    pad: ClassVar[int] = 0

    def log_message(self, *_a):
        pass

    def _reply(self, code, body=b""):
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        FakeTechnitium.seen.append((self.command, u.path, q))
        if FakeTechnitium.status != 200:
            return self._reply(FakeTechnitium.status)
        if u.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "https://elsewhere.example.internal/")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return None
        if u.path != "/api/dashboard/stats/get":
            return self._reply(404)
        auth = self.headers.get("Authorization", "")
        if "token" in q or auth.removeprefix("Bearer ") not in (TOK_A, TOK_B):
            return self._reply(200, json.dumps({"status": "invalid-token"}).encode())
        doc = dict(FakeTechnitium.doc)
        if FakeTechnitium.pad:
            doc["pad"] = "x" * FakeTechnitium.pad
        return self._reply(200, json.dumps(doc).encode())

    def do_POST(self):
        FakeTechnitium.seen.append((self.command, self.path, {}))
        self._reply(405)

    do_PUT = do_DELETE = do_PATCH = do_POST


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    d = tmp_path_factory.mktemp("tls")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
         "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem"), "-subj", f"/CN={NAME}",
         "-addext", f"subjectAltName=DNS:{NAME}", "-addext", "basicConstraints=CA:FALSE"],
        check=True, capture_output=True,
    )  # fmt: skip
    return d / "c.pem", d / "k.pem"


@pytest.fixture
def resolver(cert):
    FakeTechnitium.seen, FakeTechnitium.doc = [], OK_DOC
    FakeTechnitium.status, FakeTechnitium.pad = 200, 0
    srv = HTTPServer((LOOP, 0), FakeTechnitium)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert[0]), str(cert[1]))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def token_file(tmp_path, value, name):
    p = tmp_path / name
    p.write_text(value + "\n")
    p.chmod(0o600)
    return str(p)


def node(tmp_path, port, cert, name="alpha", tok=TOK_A, **kw):
    return {
        "name": name,
        "url": f"https://{LOOP}:{port}",
        "token_file": token_file(tmp_path, tok, f"{name}.token"),
        "ca_file": str(cert[0]),
        "server_name": NAME,
        **kw,
    }


def settings(tmp_path, port, cert, **kw):
    nodes = (
        dns_mcp.Node(**node(tmp_path, port, cert)),
        dns_mcp.Node(**node(tmp_path, port, cert, "beta", TOK_B)),
    )
    base = {"nodes": nodes, "listen_host": LOOP, "listen_port": 0}
    return Settings(**{**base, **kw})


def stats(tmp_path, port, cert, **kw):
    return DnsStats(settings(tmp_path, port, cert, **kw), now=lambda: NOW)


def call(dns, name, args=None):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": name, "arguments": args or {}}}  # fmt: skip
    res = handle_message(dns, msg)["result"]
    text = res["content"][0]["text"]
    return res["isError"], (text if res["isError"] else json.loads(text))


def test_schema_pins_the_tools_the_enum_and_read_only(tmp_path, cert, resolver):
    dns = stats(tmp_path, resolver, cert)
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    tools = {t["name"]: t for t in handle_message(dns, msg)["result"]["tools"]}
    assert set(tools) == {"technitium_query_stats", "list_nodes"}
    assert all(t["annotations"] == {"readOnlyHint": True} for t in tools.values())
    props = tools["technitium_query_stats"]["inputSchema"]["properties"]
    assert props["node"]["enum"] == ["alpha", "beta"]
    assert props["type"]["enum"] == list(dns_mcp.STATS_TYPES)
    assert tools["technitium_query_stats"]["inputSchema"]["required"] == ["node"]
    assert tools["technitium_query_stats"]["inputSchema"]["additionalProperties"] is False
    assert call(dns, "list_nodes") == (False, {"nodes": ["alpha", "beta"]})


def test_a_default_call_asks_lasthour_with_get_only_over_verified_tls(tmp_path, cert, resolver):
    dns = stats(tmp_path, resolver, cert)
    err, out = call(dns, "technitium_query_stats", {"node": "beta"})
    assert not err and out["node"] == "beta" and out["type"] == "LastHour"
    assert out["stats"] == {k: v for k, v in STATS.items() if k != "notANumber"}
    assert len(FakeTechnitium.seen) == 1
    method, path, q = FakeTechnitium.seen[0]
    assert (method, path) == ("GET", "/api/dashboard/stats/get")
    # the token rides in the Authorization header (the fake answers invalid-token otherwise), never the URL
    assert q == {"type": ["LastHour"]}


def test_results_are_trimmed_and_capped(tmp_path, cert, resolver):
    dns = stats(tmp_path, resolver, cert, max_list=5, max_points=10)
    out = call(dns, "technitium_query_stats", {"node": "alpha", "type": "LastDay"})[1]
    assert len(out["top_clients"]) == 5 and out["top_clients"][0]["hits"] == 100
    assert out["top_domains"] == [{"name": "example.org", "hits": 50}]
    assert out["top_blocked_domains"][0]["name"] == "ads.example.net"
    assert len(out["chart"]["labels"]) == 10 and out["chart"]["truncated"] is True
    assert out["chart"]["datasets"] == [{"label": "Total", "data": list(range(10))}]
    assert "fill" not in json.dumps(out)


def test_the_node_must_be_a_configured_name(tmp_path, cert, resolver):
    dns = stats(tmp_path, resolver, cert)
    for bad in ("gamma", "", None, 3, "https://x.example.internal"):
        err, text = call(dns, "technitium_query_stats", {"node": bad})
        assert err and "node is one of alpha, beta" in text
    assert call(dns, "technitium_query_stats", {})[0]
    assert not FakeTechnitium.seen


def test_arguments_outside_the_schema_are_refused(tmp_path, cert, resolver):
    dns = stats(tmp_path, resolver, cert)
    for args in ({"node": "alpha", "url": "https://x.example.internal"},
                 {"node": "alpha", "token": "t"}, {"node": "alpha", "type": "Everything"},
                 {"node": "alpha", "type": "LastDay", "start": "2027-01-10T00:00:00Z"}):  # fmt: skip
        assert call(dns, "technitium_query_stats", args)[0]
    assert call(dns, "list_nodes", {"node": "alpha"})[0]
    assert not FakeTechnitium.seen


def test_custom_window_is_sent_in_utc_and_bounded(tmp_path, cert, resolver):
    dns = stats(tmp_path, resolver, cert)
    ok = {"node": "alpha", "type": "Custom", "start": "2027-01-10T10:00:00Z",
          "end": "2027-01-10T11:30:00+00:00"}  # fmt: skip
    err, out = call(dns, "technitium_query_stats", ok)
    assert not err and (out["start"], out["end"]) == (
        "2027-01-10T10:00:00Z",
        "2027-01-10T11:30:00Z",
    )
    q = FakeTechnitium.seen[-1][2]
    assert q["type"] == ["Custom"] and q["utcFormat"] == ["true"]
    assert q["start"] == ["2027-01-10T10:00:00Z"] and q["end"] == ["2027-01-10T11:30:00Z"]
    FakeTechnitium.seen.clear()
    week = {"node": "alpha", "type": "Custom", "start": "2027-01-03T12:00:00Z",
            "end": "2027-01-10T12:00:00Z"}  # fmt: skip
    assert not call(dns, "technitium_query_stats", week)[0]  # exactly the 7-day cap
    over = {**week, "start": "2027-01-03T11:59:59Z"}
    err, text = call(dns, "technitium_query_stats", over)
    assert err and "168-hour maximum" in text
    bad = [
        {"start": "2027-01-10T10:00:00Z"},  # no end
        {"start": "2027-01-10T10:00:00Z", "end": "2027-01-10T10:00:00Z"},  # empty
        {"start": "2027-01-10T11:00:00Z", "end": "2027-01-10T10:00:00Z"},  # reversed
        {"start": "2027-01-10T10:00:00", "end": "2027-01-10T11:00:00"},  # no zone
        {"start": "2027-01-10T10:00:00+02:00", "end": "2027-01-10T11:00:00Z"},  # not UTC
        {"start": "yesterday", "end": "now"},
        {"start": "2027-01-10T10:00:00Z", "end": "2027-01-11T10:00:00Z"},  # the future
        {"start": 1, "end": 2},
    ]
    n = len(FakeTechnitium.seen)
    for extra in bad:
        assert call(dns, "technitium_query_stats", {"node": "alpha", "type": "Custom", **extra})[0]
    assert len(FakeTechnitium.seen) == n  # a refused window never reaches the resolver
    dns2 = stats(tmp_path, resolver, cert, max_window_hours=2)
    assert call(dns2, "technitium_query_stats", {**ok, "end": "2027-01-10T12:00:01Z"})[0]


def test_the_token_never_appears_in_results_or_errors(tmp_path, cert, resolver):
    dns = stats(tmp_path, resolver, cert)
    seen = [call(dns, "technitium_query_stats", {"node": "alpha"})[1]]
    FakeTechnitium.status = 503
    seen.append(call(dns, "technitium_query_stats", {"node": "alpha"})[1])
    FakeTechnitium.status = 200
    # a refused token comes back HTTP 200 with a status; the node's token file holds a bad one
    bad = DnsStats(
        Settings((dns_mcp.Node(**node(tmp_path, resolver, cert, "gamma", "z" * 24)),),
                 LOOP, 0), now=lambda: NOW)  # fmt: skip
    err, text = call(bad, "technitium_query_stats", {"node": "gamma"})
    assert err and "invalid-token" in text
    seen.append(text)
    # an unreachable node and an untrusted certificate
    gone = dns_mcp.Node(**node(tmp_path, 1, cert, "gone"))
    seen.append(call(DnsStats(Settings((gone,), LOOP, 0)), "technitium_query_stats",
                     {"node": "gone"})[1])  # fmt: skip
    plain = dns_mcp.Node(**node(tmp_path, resolver, cert, "plain", ca_file=None))
    err, text = call(DnsStats(Settings((plain,), LOOP, 0)), "technitium_query_stats",
                     {"node": "plain"})  # fmt: skip
    assert err and "certificate" in text
    seen.append(text)
    blob = json.dumps(seen)
    assert TOK_A not in blob and "z" * 24 not in blob and "token=" not in blob


def test_a_redirect_a_non_json_answer_and_an_oversized_answer_are_errors(tmp_path, cert, resolver):
    dns = stats(tmp_path, resolver, cert, max_bytes=2048)
    FakeTechnitium.pad = 5000
    err, text = call(dns, "technitium_query_stats", {"node": "alpha"})
    assert err and "over 2048 bytes" in text
    FakeTechnitium.pad = 0
    FakeTechnitium.doc = {"status": "ok", "response": {}}
    err, text = call(dns, "technitium_query_stats", {"node": "alpha"})
    assert err and "no stats block" in text
    FakeTechnitium.doc = {"status": "error", "errorMessage": "Access was denied."}
    err, text = call(dns, "technitium_query_stats", {"node": "alpha"})
    assert err and "status error" in text
    # no redirect is followed (the fake's /redirect answers 302 to another origin)
    node_ = dns_mcp.Node(**node(tmp_path, resolver, cert))
    req = urllib.request.Request(f"{node_.url}/redirect")
    with pytest.raises(urllib.error.HTTPError) as exc:
        dns_mcp._opener(node_).open(req, timeout=5)
    assert exc.value.code == 302


def test_a_token_file_must_be_private_and_one_token(tmp_path, cert, resolver):
    s = settings(tmp_path, resolver, cert)
    tok = tmp_path / "alpha.token"
    tok.chmod(0o640)
    with pytest.raises(SettingsError, match="0600"):
        DnsStats(s)
    tok.chmod(0o600)
    tok.write_text("two words\n")
    with pytest.raises(SettingsError, match="one token"):
        DnsStats(s)
    tok.write_text("")
    with pytest.raises(SettingsError, match="empty"):
        DnsStats(s)
    tok.unlink()
    with pytest.raises(SettingsError, match="cannot be read") as exc:
        DnsStats(s)
    assert str(tmp_path) not in str(exc.value)


# ---------------------------------------------------------------- the listener


def post(url, msg=None, headers=None, data=None):
    h = {"Content-Type": "application/json", **(headers or {})}
    body = data if data is not None else json.dumps(msg).encode()
    req = urllib.request.Request(url, data=body, headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            raw = r.read()
            return r.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        return e.code, None


def test_the_listener_refuses_a_browser_a_wrong_path_a_batch_and_a_big_body(
    tmp_path, cert, resolver
):
    srv = make_server(settings(tmp_path, resolver, cert), stats(tmp_path, resolver, cert))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://{LOOP}:{srv.server_address[1]}/mcp"
        msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
               "params": {"name": "technitium_query_stats", "arguments": {"node": "alpha"}}}  # fmt: skip
        status, body = post(url, msg)
        assert status == 200 and not body["result"]["isError"]
        n = len(FakeTechnitium.seen)
        assert post(url, msg, {"Origin": "https://evil.example.internal"})[0] == 403
        assert post(url.replace("/mcp", "/other"), msg)[0] == 404
        assert post(url, [msg])[0] == 400
        assert post(url, data=b"{" + b" " * (70 * 1024) + b"}")[0] == 413
        assert post(url, {"jsonrpc": "2.0", "method": "notifications/initialized"})[0] == 202
        assert len(FakeTechnitium.seen) == n
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(url, timeout=5)  # a GET
        assert exc.value.code == 405
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------- settings and the command


def write(tmp_path, **over):
    doc = {
        "nodes": [{"name": "alpha", "url": f"https://{HOST}:5443", "token_file": "/x/t"}],
        "listen_host": LOOP,
        "listen_port": 9192,
    }
    doc.update(over)
    p = tmp_path / "s.yml"
    p.write_text(json.dumps(doc))
    return str(p)


def test_settings_load_and_normalise(tmp_path):
    s = load_settings(write(tmp_path, path="/dns", max_list=3))
    assert s.nodes == (dns_mcp.Node("alpha", f"https://{HOST}:5443", "/x/t"),)
    assert (s.path, s.max_list, s.max_window_hours, s.timeout_s) == ("/dns", 3, 168, 20)


def _n(**kw):
    return {"name": "alpha", "url": f"https://{HOST}", "token_file": "/x/t", **kw}


@pytest.mark.parametrize(
    "over, msg",
    [
        ({"nodes": []}, "nodes is required"),
        ({"nodes": "alpha"}, "nodes is a list"),
        ({"nodes": [_n(url=f"http://{HOST}:5380")]}, "https"),
        (
            {"nodes": [_n(url=f"http://{NAME}:5380", allow_plain_http=True)]},
            "private address",
        ),
        (
            {
                "nodes": [
                    _n(url=f"http://{HOST}:5380", allow_plain_http=True, server_name="a.example")
                ]
            },
            "private address",
        ),
        ({"nodes": [_n(url=f"http://{HOST}:5380", allow_plain_http="yes")]}, "true or false"),
        ({"nodes": [_n(url=f"https://u:p@{HOST}")]}, "https"),
        ({"nodes": [_n(url=f"https://{HOST}/x")]}, "https"),
        ({"nodes": [_n(url=f"https://{HOST}:99999")]}, "bad port"),
        ({"nodes": [_n(name="Alpha")]}, "node name"),
        ({"nodes": [_n(name="a b")]}, "node name"),
        ({"nodes": [_n(name="-a")]}, "node name"),
        ({"nodes": [_n(), _n()]}, "twice"),
        ({"nodes": [{"name": "a", "url": f"https://{HOST}"}]}, "a node is"),
        ({"nodes": [_n(token="t")]}, "a node is"),
        ({"nodes": [_n(server_name="bad name!")]}, "server_name"),
        ({"listen_host": "0.0.0.0"}, "unspecified"),
        ({"listen_host": "::"}, "unspecified"),
        ({"listen_port": 80}, "listen_port"),
        ({"path": "/a/../b"}, "path"),
        ({"max_window_hours": 0}, "max_window_hours"),
        ({"max_window_hours": 745}, "max_window_hours"),
        ({"surprise": 1}, "unknown setting"),
    ],
)
def test_settings_refuse(tmp_path, over, msg):
    with pytest.raises(SettingsError, match=msg):
        load_settings(write(tmp_path, **over))


def test_help_usage_and_check_exit_codes(tmp_path, cert, resolver, capsys):
    assert dns_mcp.main(["mcp", "--help"]) == 0
    assert dns_mcp.main([]) == 2
    assert dns_mcp.main(["mcp", "--config"]) == 2
    assert dns_mcp.main(["mcp", "--config", "x", "--bogus"]) == 2
    capsys.readouterr()
    doc = {"nodes": [node(tmp_path, resolver, cert), node(tmp_path, resolver, cert, "beta", TOK_B)],
           "listen_host": LOOP, "listen_port": 9192}  # fmt: skip
    s = tmp_path / "ok.yml"
    s.write_text(json.dumps(doc))
    assert dns_mcp.main(["mcp", "--config", str(s), "--check"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert len(out) == 2 and "node alpha ok" in out[0] and "node beta ok" in out[1]
    assert {q["type"][0] for _, _, q in FakeTechnitium.seen} == {"LastHour"}
    # one node refused: the other still reports, the exit is 100
    bad = node(tmp_path, resolver, cert, "beta", "z" * 24)
    s.write_text(json.dumps({**doc, "nodes": [doc["nodes"][0], bad]}))
    assert dns_mcp.main(["mcp", "--config", str(s), "--check"]) == 100
    cap = capsys.readouterr()
    assert "node alpha ok" in cap.out and "node beta refused" in cap.err
    assert "z" * 24 not in cap.err + cap.out and TOK_A not in cap.err + cap.out
    FakeTechnitium.status = 503
    assert dns_mcp.main(["mcp", "--config", str(s), "--check"]) == 100
    # bad settings and a token file anyone may read are exit 2
    assert dns_mcp.main(["mcp", "--config", str(tmp_path / "missing.yml"), "--check"]) == 2
    (tmp_path / "alpha.token").chmod(0o644)
    assert dns_mcp.main(["mcp", "--config", str(s), "--check"]) == 2
    assert TOK_A not in capsys.readouterr().err


def test_plain_http_is_an_opt_in_for_a_private_literal_and_still_sends_the_token_in_a_header(
    tmp_path,
):
    FakeTechnitium.seen, FakeTechnitium.doc = [], OK_DOC
    FakeTechnitium.status, FakeTechnitium.pad = 200, 0
    srv = HTTPServer((LOOP, 0), FakeTechnitium)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        n = {"name": "alpha", "url": f"http://{LOOP}:{srv.server_address[1]}",
             "token_file": token_file(tmp_path, TOK_A, "p.token"), "allow_plain_http": True}  # fmt: skip
        s = load_settings(write(tmp_path, nodes=[n]))
        assert s.nodes[0].allow_plain_http and s.nodes[0].url.startswith("http://")
        err, out = call(DnsStats(s, now=lambda: NOW), "technitium_query_stats", {"node": "alpha"})
        assert not err and out["node"] == "alpha"
        assert FakeTechnitium.seen[0][2] == {"type": ["LastHour"]}
    finally:
        srv.shutdown()
        srv.server_close()
