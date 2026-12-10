# SPDX-License-Identifier: Apache-2.0
"""``hnx clients mcp``: the read-only client-table MCP server, against a fake TLS controller."""

from __future__ import annotations

import ipaddress
import json
import os
import ssl
import stat
import subprocess
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import ClassVar
from urllib.parse import parse_qs, urlsplit

import pytest

from homelabnext import clients_mcp
from homelabnext.clients_mcp import (
    ClientTable,
    Expect,
    Settings,
    SettingsError,
    check_expected,
    handle_message,
    load_settings,
    make_server,
)

LOOP = str(ipaddress.IPv4Address(0x7F000001))
HOST_A = str(ipaddress.IPv4Address(0xC0000264))  # documentation range
HOST_B = str(ipaddress.IPv4Address(0xC0000265))
KEY = "k" * 20
NAME = "controller.example.internal"
PREFIX = "/api/v1"
MAC_A, MAC_B, MAC_C = "00:00:5e:00:53:01", "00:00:5e:00:53:02", "00:00:5e:00:53:03"

ROWS = [
    {"id": "c1", "name": "hv-01", "ipAddress": HOST_A, "macAddress": MAC_A.upper(), "type": "WIRED",
     "connectedAt": "2027-01-01T00:00:00Z", "uplinkDeviceId": "sw1"},
    # a bridged host: the controller lists it with no address at all (LL-695 of the operator's register)
    {"id": "c2", "name": "hv-02", "ipAddress": None, "macAddress": MAC_B, "type": "WIRED"},
    {"id": "c3", "name": "printer", "ipAddress": HOST_B, "macAddress": MAC_C, "type": "WIRELESS"},
]  # fmt: skip


class FakeController(BaseHTTPRequestHandler):
    seen: ClassVar[list[tuple[str, str, dict, str | None]]] = []
    rows: ClassVar[list[dict]] = ROWS
    sites: ClassVar[list[dict]] = [{"id": "site-1", "name": "Default"}]
    status: ClassVar[int] = 200

    def log_message(self, *_a):
        pass

    def do_GET(self):
        u = urlsplit(self.path)
        FakeController.seen.append(
            (self.command, u.path, parse_qs(u.query), self.headers.get("X-API-KEY"))
        )
        if self.headers.get("X-API-KEY") != KEY or FakeController.status != 200:
            code = FakeController.status if FakeController.status != 200 else 401
            self.send_response(code)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if u.path == f"{PREFIX}/sites":
            body = {"data": FakeController.sites}
        elif u.path == f"{PREFIX}/sites/site-1/clients":
            q = parse_qs(u.query)
            off, lim = int(q["offset"][0]), int(q["limit"][0])
            body = {
                "data": FakeController.rows[off : off + lim],
                "totalCount": len(FakeController.rows),
                "offset": off,
                "limit": lim,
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

    def do_POST(self):
        FakeController.seen.append((self.command, self.path, {}, None))
        self.send_response(405)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_PUT = do_DELETE = do_PATCH = do_POST


@pytest.fixture(scope="module")
def cert(tmp_path_factory):
    """A self-signed leaf with no CA flag (what a controller presents), naming NAME only."""
    d = tmp_path_factory.mktemp("tls")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "30",
         "-keyout", str(d / "k.pem"), "-out", str(d / "c.pem"), "-subj", f"/CN={NAME}",
         "-addext", f"subjectAltName=DNS:{NAME}", "-addext", "basicConstraints=CA:FALSE"],
        check=True, capture_output=True,
    )  # fmt: skip
    return d / "c.pem", d / "k.pem"


@pytest.fixture
def controller(cert):
    FakeController.seen, FakeController.rows, FakeController.status = [], ROWS, 200
    FakeController.sites = [{"id": "site-1", "name": "Default"}]
    srv = HTTPServer((LOOP, 0), FakeController)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(str(cert[0]), str(cert[1]))
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def key_file(tmp_path, value=KEY, name="api-key"):
    p = tmp_path / f"{name}-{abs(hash(value))}"
    p.write_text(value + "\n")
    p.chmod(0o600)
    return str(p)


def settings(tmp_path, port, cert, **kw):
    base = {
        "controller_url": f"https://{LOOP}:{port}",
        "api_prefix": PREFIX,
        "key_file": key_file(tmp_path),
        "listen_host": LOOP,
        "listen_port": 0,
        "ca_file": str(cert[0]),
        "server_name": NAME,
    }
    return Settings(**{**base, **kw})


def call(table, name, args=None):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
           "params": {"name": name, "arguments": args or {}}}  # fmt: skip
    res = handle_message(table, msg)["result"]
    text = res["content"][0]["text"]
    return res["isError"], (text if res["isError"] else json.loads(text))


def test_the_tool_set_is_pinned_and_every_tool_is_read_only(tmp_path, cert, controller):
    table = ClientTable(settings(tmp_path, controller, cert))
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    tools = handle_message(table, msg)["result"]["tools"]
    assert sorted(t["name"] for t in tools) == ["check_expected", "list_clients"]
    assert all(t["annotations"] == {"readOnlyHint": True} for t in tools)


def test_list_clients_over_verified_tls_sends_only_gets_with_the_key(tmp_path, cert, controller):
    table = ClientTable(settings(tmp_path, controller, cert))
    err, out = call(table, "list_clients")
    assert not err
    assert [c["name"] for c in out["clients"]] == ["hv-01", "hv-02", "printer"]
    assert out["clients"][0]["mac"] == MAC_A  # lower-cased
    assert {m for m, *_ in FakeController.seen} == {"GET"}
    assert {k for *_, k in FakeController.seen} == {KEY}
    paths = [p for _, p, *_ in FakeController.seen]
    assert paths == [f"{PREFIX}/sites", f"{PREFIX}/sites/site-1/clients"]


def test_filters_match_in_memory_and_never_reach_the_url(tmp_path, cert, controller):
    table = ClientTable(settings(tmp_path, controller, cert))
    assert [c["name"] for c in call(table, "list_clients", {"ip": HOST_B})[1]["clients"]] == [
        "printer"
    ]
    assert [
        c["name"] for c in call(table, "list_clients", {"mac": MAC_B.upper()})[1]["clients"]
    ] == ["hv-02"]
    assert [c["name"] for c in call(table, "list_clients", {"name": "HV-"})[1]["clients"]] == [
        "hv-01",
        "hv-02",
    ]
    for _, _path, query, _ in FakeController.seen:
        assert set(query) <= {"limit", "offset"}


def test_the_table_is_paged_and_bounded(tmp_path, cert, controller):
    FakeController.rows = [
        {"id": f"x{i}", "name": f"h{i}", "macAddress": f"00:00:5e:00:54:{i:02x}"}
        for i in range(450)
    ]
    table = ClientTable(settings(tmp_path, controller, cert, max_rows=100))
    err, out = call(table, "list_clients")
    assert not err and len(out["clients"]) == 100 and out["truncated"] and out["total"] == 450
    capped = ClientTable(settings(tmp_path, controller, cert, max_clients=250))
    assert len(capped.rows()) == 250


def test_a_wrong_server_name_or_an_untrusted_certificate_is_refused(tmp_path, cert, controller):
    wrong = ClientTable(settings(tmp_path, controller, cert, server_name="other.example.internal"))
    err, text = call(wrong, "list_clients")
    assert err and "certificate was refused" in text
    nonroot = ClientTable(settings(tmp_path, controller, cert, ca_file=None, server_name=None))
    err, text = call(nonroot, "list_clients")
    assert err and "certificate was refused" in text
    assert FakeController.seen == []  # nothing, not even the key, left the process


def test_a_refused_key_or_a_failing_controller_is_a_tool_error_that_does_not_echo_the_key(
    tmp_path, cert, controller
):
    bad = ClientTable(
        settings(tmp_path, controller, cert, key_file=key_file(tmp_path, "wrong-key-9999"))
    )
    err, text = call(bad, "list_clients")
    assert err and "HTTP 401" in text and "wrong-key" not in text
    FakeController.status = 503
    err, text = call(ClientTable(settings(tmp_path, controller, cert)), "list_clients")
    assert err and "HTTP 503" in text


def test_the_key_file_must_be_private_and_one_token(tmp_path, cert, controller, monkeypatch):
    loose = key_file(tmp_path, name="loose")
    real = Path.stat

    def looser(self, *a, **k):  # this file reports a group-readable mode (nothing is chmod-ed)
        st = real(self, *a, **k)
        mode = st.st_mode | stat.S_IRGRP if self.name.startswith("loose") else st.st_mode
        return os.stat_result((mode, *tuple(st)[1:]))

    monkeypatch.setattr(Path, "stat", looser)
    for kw, msg in [
        ({"key_file": loose}, "0600"),
        ({"key_file": key_file(tmp_path, "two words")}, "one token"),
        ({"key_file": str(tmp_path / "absent")}, "cannot be read"),
    ]:
        err, text = call(ClientTable(settings(tmp_path, controller, cert, **kw)), "list_clients")
        assert err and msg in text and KEY not in text


def test_site_selection(tmp_path, cert, controller):
    FakeController.sites = [{"id": "site-1", "name": "Default"}, {"id": "site-2", "name": "Other"}]
    err, text = call(ClientTable(settings(tmp_path, controller, cert)), "list_clients")
    assert err and "several" in text
    err, out = call(
        ClientTable(settings(tmp_path, controller, cert, site="Default")), "list_clients"
    )
    assert not err and len(out["clients"]) == 3
    err, text = call(ClientTable(settings(tmp_path, controller, cert, site="nope")), "list_clients")
    assert err and "not one of" in text


def test_arguments_outside_the_schema_are_refused(tmp_path, cert, controller):
    table = ClientTable(settings(tmp_path, controller, cert))
    assert call(table, "list_clients", {"url": "https://elsewhere.example.internal/"})[0]
    assert call(table, "check_expected", {"ip": HOST_A})[0]
    assert FakeController.seen == []


# ---------------------------------------------------------------- the judgement


def raw(rows=ROWS):
    return list(rows)


E = Expect


def test_check_expected_matches_by_mac_first_then_address_then_name():
    expect = (
        E("hv-01", "up", HOST_A, MAC_A),
        E("hv-02", "up", None, MAC_B),  # listed with no address: the MAC finds it
        E("printer", "up", HOST_B),  # no MAC known: the address finds it
    )
    out = check_expected(expect, raw())
    assert {k: v["assessment"] for k, v in out.items()} == dict.fromkeys(
        ("hv-01", "hv-02", "printer"), "as_expected"
    )
    assert out["hv-02"]["matched_by"] == "mac" and out["printer"]["matched_by"] == "ip"
    named = check_expected(
        (E("hv-02", "up", HOST_A.replace("100", "99")),), raw()
    )  # wrong address, no MAC
    assert named["hv-02"]["matched_by"].startswith("name") and named["hv-02"]["seen"] is True


def test_absence_is_not_seen_only_when_a_mac_proves_it_was_measurable():
    out = check_expected(
        (E("hv-09", "up", HOST_A.replace("100", "77"), "00:00:5e:00:53:99"),), raw()
    )
    assert out["hv-09"]["seen"] is False and out["hv-09"]["assessment"].startswith("NOT SEEN")
    unknown = check_expected((E("hv-10", "up", HOST_A.replace("100", "78")),), raw())
    assert unknown["hv-10"]["seen"] is None and unknown["hv-10"]["assessment"].startswith(
        "NOT MEASURED"
    )


def test_offline_hosts_are_expected_absent_and_a_seen_one_means_a_stale_register():
    off = check_expected(
        (E("hv-09", "offline", HOST_A.replace("100", "77"), None, "decommissioned"),), raw()
    )
    assert (
        off["hv-09"]["assessment"] == "as_expected_offline"
        and off["hv-09"]["expected_reason"] == "decommissioned"
    )
    seen = check_expected((E("hv-01", "offline", HOST_A, MAC_A),), raw())
    assert seen["hv-01"]["assessment"].startswith("SEEN although registered offline")


def test_check_expected_over_the_wire(tmp_path, cert, controller):
    expect = (
        E("hv-01", "up", HOST_A, MAC_A),
        E("hv-02", "up", None, MAC_B),
        E("gone", "up", None, "00:00:5e:00:53:99"),
    )
    table = ClientTable(settings(tmp_path, controller, cert, expect=expect))
    err, out = call(table, "check_expected")
    assert not err and out["total_clients"] == 3
    got = {k: v["assessment"][:8] for k, v in out["hosts"].items()}
    assert got == {"hv-01": "as_expec", "hv-02": "as_expec", "gone": "NOT SEEN"}
    assert call(ClientTable(settings(tmp_path, controller, cert)), "check_expected")[
        0
    ]  # nothing expected


# ---------------------------------------------------------------- the listener


def post(url, msg, headers=None):
    h = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=json.dumps(msg).encode(), headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            body = r.read()
            return r.status, json.loads(body) if body else None
    except urllib.error.HTTPError as e:
        return e.code, None


def test_the_listener_refuses_a_browser_and_a_wrong_path_and_serves_a_call(
    tmp_path, cert, controller
):
    srv = make_server(settings(tmp_path, controller, cert))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://{LOOP}:{srv.server_address[1]}/mcp"
        msg = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "list_clients", "arguments": {}},
        }
        status, body = post(url, msg)
        assert status == 200 and not body["result"]["isError"]
        assert post(url, msg, {"Origin": "https://evil.example.internal"})[0] == 403
        assert post(url.replace("/mcp", "/other"), msg)[0] == 404
        assert post(url, {"jsonrpc": "2.0", "method": "notifications/initialized"})[0] == 202
    finally:
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------- settings and the command


def write(tmp_path, **over):
    doc = {
        "controller_url": f"https://{LOOP}:8443",
        "api_prefix": PREFIX,
        "key_file": "/nonexistent/key",
        "listen_host": LOOP,
        "listen_port": 9191,
        "expect": [{"name": "hv-01", "ip": HOST_A, "mac": MAC_A.upper()}],
    }
    doc.update(over)
    p = tmp_path / "s.yml"
    p.write_text(json.dumps(doc))
    return str(p)


def test_settings_load_and_normalise(tmp_path):
    s = load_settings(write(tmp_path))
    assert s.expect == (E("hv-01", "up", HOST_A, MAC_A),)
    assert s.controller_url == f"https://{LOOP}:8443" and s.api_prefix == PREFIX


@pytest.mark.parametrize(
    "over, msg",
    [
        ({"controller_url": f"http://{LOOP}:8443"}, "https"),
        ({"controller_url": f"https://u:p@{LOOP}"}, "https"),
        ({"controller_url": f"https://{LOOP}/x"}, "https"),
        ({"api_prefix": "api"}, "api_prefix"),
        ({"api_prefix": "/a/../b"}, "api_prefix"),
        ({"listen_host": "0.0.0.0"}, "unspecified"),
        ({"listen_port": 80}, "listen_port"),
        ({"server_name": "bad name!"}, "server_name"),
        ({"max_rows": 0}, "max_rows"),
        ({"expect": [{"name": "a"}]}, "ip or a mac"),
        ({"expect": [{"name": "a", "mac": "zz"}]}, "mac"),
        ({"expect": [{"name": "a", "ip": "x"}]}, "ip"),
        ({"expect": [{"name": "a", "ip": HOST_A, "expected": "maybe"}]}, "up or offline"),
        ({"expect": [{"name": "a", "ip": HOST_A}, {"name": "a", "ip": HOST_B}]}, "twice"),
        ({"surprise": 1}, "unknown setting"),
    ],
)
def test_settings_refuse(tmp_path, over, msg):
    with pytest.raises(SettingsError, match=msg):
        load_settings(write(tmp_path, **over))


def test_help_and_usage_and_check(tmp_path, cert, controller, capsys):
    assert clients_mcp.main(["mcp", "--help"]) == 0
    assert clients_mcp.main([]) == 2
    assert clients_mcp.main(["mcp", "--config"]) == 2
    s = tmp_path / "ok.yml"
    s.write_text(
        json.dumps(
            {
                "controller_url": f"https://{LOOP}:{controller}",
                "api_prefix": PREFIX,
                "key_file": key_file(tmp_path),
                "listen_host": LOOP,
                "listen_port": 9191,
                "ca_file": str(cert[0]),
                "server_name": NAME,
            }
        )
    )
    assert clients_mcp.main(["mcp", "--config", str(s), "--check"]) == 0
    assert "3 client row(s)" in capsys.readouterr().out
    FakeController.status = 503
    assert clients_mcp.main(["mcp", "--config", str(s), "--check"]) == 100
    assert KEY not in capsys.readouterr().err
