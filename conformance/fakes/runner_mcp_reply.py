# SPDX-License-Identifier: Apache-2.0
"""What the agent-runner suite's fake MCP servers answer, over HTTP (``runner_world.FakeMCP``) and
over stdio (``runner_mcp_stdio.py``): a real MCP client's handshake (``initialize``, the
``notifications/*`` it sends, ``tools/list``, ``ping``) and ``tools/call``.

Standard library only and no state, and it imports nothing of the repository: the stdio server
runs as ``python3 -I`` from wherever a launcher starts it and loads this file from its own
directory.
"""

from __future__ import annotations

from typing import Any

#: the tools every fake MCP server lists (the names the suite's scripts ask for)
MCP_TOOLS = ("query", "q", "get")
MCP_PROTOCOL = "2025-06-18"


def mcp_reply(req: dict[str, Any]) -> dict[str, Any] | None:
    """The JSON-RPC answer of a fake MCP server to one request; ``None`` for a notification."""
    method, rid = req.get("method"), req.get("id")
    if rid is None:
        return None
    if method == "initialize":
        version = (req.get("params") or {}).get("protocolVersion") or MCP_PROTOCOL
        result: dict[str, Any] = {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "hnx-conformance-fake", "version": "1.0"},
        }
    elif method == "tools/list":
        result = {
            "tools": [
                {
                    "name": t,
                    "description": f"the suite's tool {t}",
                    "inputSchema": {"type": "object", "properties": {}},
                }
                for t in MCP_TOOLS
            ]
        }
    elif method == "tools/call":
        result = {"content": [{"type": "text", "text": "ok"}]}
    elif method == "ping":
        result = {}
    else:
        return {
            "jsonrpc": "2.0",
            "id": rid,
            "error": {"code": -32601, "message": "method not found"},
        }
    return {"jsonrpc": "2.0", "id": rid, "result": result}
