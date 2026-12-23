# SPDX-License-Identifier: Apache-2.0
"""PARLEY's MCP client against the real read-only servers (``cases_mcp.make_server`` over a fake
store, ``orchestration_mcp.make_server`` over a fake store) on loopback, with every request they
receive recorded: ``POST`` only, no ``Origin``, no session header (ADR-0059 decision 7)."""

from __future__ import annotations

import http.server
import json
import threading

import pytest
from parley_fakes import LOOP

from homelabnext import cases_mcp, orchestration_mcp
from homelabnext.parley.mcp_client import HttpMcpClient, McpError, McpTimeout


class FakeCases:
    def iris_list_cases(self, args):
        return {
            "cases": [{"id": 15, "name": "Case fifteen", "state": "Open"}],
            "limit": args.get("limit"),
        }

    def iris_list_case_notes(self, args):
        return {"notes": [{"id": 1, "title": "first"}]}

    def __getattr__(self, name):
        if name.startswith("iris_"):
            return lambda args: {}
        raise AttributeError(name)


class FakeOrch:
    def orch_queue_now(self, args):
        return {"now": {"queued": 3, "admitted": 0, "running": 2, "awaiting_inference": 0}}

    def orch_running(self, args):
        return {"running": [], "shown": 0, "truncated": False}

    def orch_recent_failures(self, args):
        return {"total": 0}


@pytest.fixture
def requests_seen(monkeypatch):
    """Every request line and header set any server of ``http.server`` parses, in order."""
    seen: list[tuple[str, str, dict[str, str]]] = []
    real = http.server.BaseHTTPRequestHandler.parse_request

    def spy(self):
        ok = real(self)
        if ok:
            seen.append((self.command, self.path, {k.lower(): v for k, v in self.headers.items()}))
        return ok

    monkeypatch.setattr(http.server.BaseHTTPRequestHandler, "parse_request", spy)
    return seen


def serve(server):
    t = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
    t.start()
    return server


@pytest.fixture
def cases_server():
    s = cases_mcp.Settings(url="https://cases.example.internal", token_file="unused",
                           listen_host=LOOP, listen_port=0)  # fmt: skip
    srv = serve(cases_mcp.make_server(s, FakeCases()))
    yield f"http://{LOOP}:{srv.server_address[1]}{s.path}"
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def orch_server():
    s = orchestration_mcp.Settings(listen_host=LOOP, listen_port=0, url="http://controller.example.internal",
                                   token_file="unused")  # fmt: skip
    srv = serve(orchestration_mcp.make_server(s, FakeOrch()))
    yield f"http://{LOOP}:{srv.server_address[1]}{s.path}"
    srv.shutdown()
    srv.server_close()


def test_the_client_lists_the_eight_case_tools_and_calls_two_with_post_only(
    cases_server, requests_seen
):
    c = HttpMcpClient(cases_server)
    tools = c.list_tools()
    assert len(tools) == 9 and {t.name for t in tools} == set(cases_mcp.tools_for())
    assert all(t.read_only for t in tools)
    a = c.call_tool("iris_list_cases", {"limit": 5}, 2.0)
    b = c.call_tool("iris_list_case_notes", {"case_id": 15}, 2.0)
    assert (
        json.loads(a.text)["cases"][0]["id"] == 15
        and not a.is_error
        and a.size == len(a.text.encode())
    )
    assert json.loads(b.text)["notes"][0]["title"] == "first"
    mine = [r for r in requests_seen if r[1] == "/mcp"]
    assert {m for m, _, _ in mine} == {"POST"}
    for _, _, headers in mine:
        assert "origin" not in headers
        assert not any("session" in k for k in headers)
        assert headers["content-type"] == "application/json"
        assert "authorization" not in headers  # the servers on loopback take no credential
    # initialize, the start-up notice, tools/list, then the two calls
    assert len(mine) == 5


def test_the_client_reads_the_status_server_and_its_three_tools(orch_server, requests_seen):
    c = HttpMcpClient(orch_server)
    assert {t.name for t in c.list_tools()} == {
        "orch_queue_now",
        "orch_running",
        "orch_recent_failures",
    }
    out = c.call_tool("orch_queue_now", {}, 2.0)
    assert json.loads(out.text)["now"]["queued"] == 3
    assert {m for m, _, h in requests_seen if "origin" in h} == set()
    assert {m for m, _, _ in requests_seen} == {"POST"}


def test_the_servers_refuse_a_get_and_the_client_never_sends_one(cases_server, requests_seen):
    import http.client

    conn = http.client.HTTPConnection(LOOP, int(cases_server.rsplit(":", 1)[1].split("/")[0]))
    conn.request("GET", "/mcp")
    assert conn.getresponse().status == 405
    conn.close()
    requests_seen.clear()
    c = HttpMcpClient(cases_server)
    c.list_tools()
    c.call_tool("iris_list_cases", {}, 2.0)
    assert {m for m, _, _ in requests_seen} == {"POST"}


def test_a_tool_the_server_does_not_know_or_arguments_it_refuses_are_a_short_error(cases_server):
    c = HttpMcpClient(cases_server)
    with pytest.raises(McpError, match="refused the call"):
        c.call_tool("iris_delete_case", {}, 2.0)
    out = c.call_tool("iris_list_cases", {"limit": 5, "extra": 1}, 2.0)
    assert out.is_error  # the server's own refusal of an unknown argument


def test_an_address_that_nothing_listens_on_is_a_short_error():
    import socket

    with socket.socket() as s:
        s.bind((LOOP, 0))
        port = s.getsockname()[1]
    with pytest.raises(McpError, match="could not be reached") as e:
        HttpMcpClient(f"http://{LOOP}:{port}/mcp").list_tools()
    assert not isinstance(e.value, McpTimeout)


def test_the_pipecat_client_against_the_same_servers_is_not_run_here():
    """ADR-0059 step 2 wants Pipecat's own ``MCPClient`` run against ``cases_mcp.make_server`` with
    the same recorder (no ``Origin``, no session header, ``POST`` only). The package is not
    installed in this environment and nothing is fetched, so the check above is run against the
    standard-library client behind ``McpClient``; the swap is one file."""
    pytest.importorskip("pipecat")
    pytest.fail("write this test against the installed package: see the docstring")
