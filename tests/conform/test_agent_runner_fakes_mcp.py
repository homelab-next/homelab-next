# SPDX-License-Identifier: Apache-2.0
"""The agent-runner suite's fakes speak enough of the real protocols for a provider's runtime
(ADR-0051 decision 11): the MCP servers answer a client's handshake and list their tools, record
only ``tools/call``, and the gateway names a tool as the session offered it. A body that sends
``tools/call`` alone, as the reference body does, is answered as before."""

from __future__ import annotations

import json
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from conformance.fakes import runner_mcp_reply as reply
from conformance.fakes import runner_world as world

STDIO = Path(world.__file__).with_name("runner_mcp_stdio.py")


REQUESTS = [
    {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25"},
    },
    {"jsonrpc": "2.0", "id": 2, "method": "initialize"},
    {"jsonrpc": "2.0", "method": "notifications/initialized"},
    {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
    {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "q", "arguments": {}}},
    {"jsonrpc": "2.0", "id": 5, "method": "ping"},
    {"jsonrpc": "2.0", "id": 6, "method": "server/discover"},
    {"jsonrpc": "2.0", "id": 7, "method": "resources/list"},
]


def _post(url: str, doc: dict) -> tuple[int, dict | None]:
    req = urllib.request.Request(
        url, data=json.dumps(doc).encode(), headers={"Content-Type": "application/json"}
    )
    with urllib.request.urlopen(req, timeout=10) as r:
        raw = r.read()
        return r.status, json.loads(raw) if raw else None


def test_the_reply_follows_the_protocol():
    init = reply.mcp_reply(REQUESTS[0])["result"]
    assert init["protocolVersion"] == "2025-11-25"
    assert init["capabilities"] == {"tools": {}}
    assert reply.mcp_reply(REQUESTS[1])["result"]["protocolVersion"] == reply.MCP_PROTOCOL
    assert reply.mcp_reply(REQUESTS[2]) is None
    tools = reply.mcp_reply(REQUESTS[3])["result"]["tools"]
    assert [t["name"] for t in tools] == list(reply.MCP_TOOLS)
    assert all(t["inputSchema"]["type"] == "object" for t in tools)
    assert reply.mcp_reply(REQUESTS[4])["result"]["content"] == [{"type": "text", "text": "ok"}]
    assert reply.mcp_reply(REQUESTS[5])["result"] == {}
    for unknown in REQUESTS[6:]:
        assert reply.mcp_reply(unknown)["error"]["code"] == -32601


def test_the_http_server_records_only_tool_calls_and_accepts_a_notification():
    mcp = world.FakeMCP()
    try:
        assert _post(mcp.url, REQUESTS[0])[1]["result"]["serverInfo"]["name"]
        assert _post(mcp.url, REQUESTS[2]) == (202, None)
        assert len(_post(mcp.url, REQUESTS[3])[1]["result"]["tools"]) == len(reply.MCP_TOOLS)
        assert mcp.calls == []
        call = {
            **REQUESTS[4],
            "params": {"name": "q", "arguments": {}, "_meta": {"traceparent": "t"}},
        }
        assert _post(mcp.url, call)[0] == 200
        assert mcp.calls == [{"name": "q", "arguments": {}, "_meta": {"traceparent": "t"}}]
        # the reference body's bare call, with no handshake before it, is recorded as it was
        assert _post(
            mcp.url, {"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "get"}}
        )
        assert [c["name"] for c in mcp.calls] == ["q", "get"]
        with pytest.raises(urllib.error.HTTPError) as stream:
            urllib.request.urlopen(mcp.url, timeout=10)
        assert stream.value.code == 405
    finally:
        mcp.close()


def test_the_stdio_server_answers_a_handshake_and_stays_silent_on_a_notification(tmp_path):
    mark = tmp_path / "started"
    lines = "".join(json.dumps(r) + "\n" for r in REQUESTS[:5])
    p = subprocess.run(
        [sys.executable, "-I", str(STDIO), "--mark", str(mark)],
        input=lines,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    answers = [json.loads(x) for x in p.stdout.splitlines()]
    assert [a["id"] for a in answers] == [1, 2, 3, 4]
    assert answers[2]["result"]["tools"][0]["name"] == reply.MCP_TOOLS[0]
    assert mark.exists()


@pytest.mark.parametrize(
    ("offered", "want"),
    [
        ([], "lake__q"),
        (["lake__q"], "lake__q"),
        (["mcp__lake__q", "mcp__lake__query"], "mcp__lake__q"),
        (["mcp__web__q"], "lake__q"),
        (["xlake__q"], "lake__q"),
    ],
)
def test_the_gateway_names_a_tool_as_the_session_offered_it(offered, want):
    body = json.dumps({"tools": [{"type": "function", "function": {"name": n}} for n in offered]})
    assert world.offered_name(body.encode(), "lake", "q") == want


def test_a_request_that_is_not_json_falls_back_to_the_plain_name():
    assert world.offered_name(b"not json", "lake", "q") == "lake__q"
    assert world.offered_name(b"", "lake", "q") == "lake__q"
    assert world.offered_name(b"[]", "lake", "q") == "lake__q"


def test_a_completion_has_the_standard_fields():
    gw = world.FakeGateway()
    try:
        gw.script("hnx:t", [{"tool": ["lake", "q"]}, {"content": "done"}])
        req = urllib.request.Request(
            gw.url + "/v1/chat/completions",
            data=json.dumps(
                {"model": "m", "messages": [], "tools": [{"function": {"name": "mcp__lake__q"}}]}
            ).encode(),
            headers={"Authorization": "Bearer k", "X-HNX-Tag": "hnx:t"},
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            first = json.loads(r.read())
        with urllib.request.urlopen(req, timeout=10) as r:
            second = json.loads(r.read())
    finally:
        gw.close()
    assert first["object"] == "chat.completion"
    assert first["choices"][0]["finish_reason"] == "tool_calls"
    assert first["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "mcp__lake__q"
    assert second["choices"][0]["finish_reason"] == "stop"
    assert second["choices"][0]["message"]["content"] == "done"
