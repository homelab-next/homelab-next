# SPDX-License-Identifier: Apache-2.0
"""PARLEY's MCP client: the interface (:class:`McpClient`) and the standard-library implementation
(:class:`HttpMcpClient`) for the read-only servers of this package (``hnx cases mcp``,
``hnx orchestration mcp``).

The interface is what the dispatcher uses and nothing else, so swapping to another client (the
audio framework's own) is one file. The implementation speaks exactly the subset those servers
answer (ADR-0059 decision 7): ``POST`` of one JSON body to one path, ``200`` with a JSON body or
``202`` with none; it sends no ``Origin`` (the servers refuse a browser), never sends or keeps a
session id (none is issued), opens no ``GET`` stream and sends no ``DELETE``; the ``MCP-Protocol-
Version`` header follows ``initialize``. A connection is made per request, to a loopback address
only, with no redirect and no proxy; a body is read up to ``max_bytes`` and a request ends by its
deadline. Everything a server answers is untrusted text: a failure is a short :class:`McpError`
that never carries the server's own words.
"""

from __future__ import annotations

import http.client
import json
import socket
import time
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol

from homelabnext._http import is_loopback

__all__ = [
    "HttpMcpClient",
    "McpClient",
    "McpError",
    "McpTimeout",
    "RemoteTool",
    "ToolAnswer",
]

PROTOCOL_VERSION = "2025-06-18"
_CLIENT_NAME = "parley"
_MAX_TOOLS = 128
_DESCRIPTION_CAP = 400


def read_bounded(
    resp: Any,
    sock: socket.socket | None,
    limit: int,
    too_large: Exception,
    left: Callable[[], float],
) -> bytes:
    """A response body of at most `limit` bytes. `left` gives the seconds remaining (and raises when none are); the
    socket's timeout follows it after every chunk, so a body that trickles cannot outlast the caller's limit."""
    chunks: list[bytes] = []
    size = 0
    while chunk := resp.read1(min(65536, limit + 1 - size)):
        chunks.append(chunk)
        size += len(chunk)
        if size > limit:
            raise too_large
        _retime(sock, left())
    return b"".join(chunks)


def _retime(sock: socket.socket | None, left: float) -> None:
    """The time left as the socket's timeout; a socket whose body has been read to its end is closed."""
    try:
        if sock is not None:
            sock.settimeout(left)
    except OSError:
        pass


class McpError(Exception):
    """The server could not be reached, answered something unusable, or refused: a short fixed
    phrase, never the server's words."""


class McpTimeout(McpError):
    """The request ran past its deadline."""


@dataclass(frozen=True)
class RemoteTool:
    """One tool as ``tools/list`` described it (data from the server, bounded)."""

    name: str
    description: str
    schema: Mapping[str, Any]
    read_only: bool


@dataclass(frozen=True)
class ToolAnswer:
    """A tool's answer: its text parts joined, whether the server called it an error, its size."""

    text: str
    is_error: bool
    size: int


class McpClient(Protocol):
    """What PARLEY needs of an MCP server: list the tools, call one with a deadline."""

    def list_tools(self) -> list[RemoteTool]: ...

    def call_tool(
        self, name: str, arguments: Mapping[str, Any], timeout_s: float
    ) -> ToolAnswer: ...


class HttpMcpClient:
    def __init__(
        self,
        url: str,
        *,
        max_bytes: int = 262144,
        timeout_s: float = 10.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "http" or not is_loopback(parts.hostname) or not parts.port:
            raise McpError("an MCP server is at a loopback http address")
        self._host, self._port, self._path = parts.hostname or "", parts.port, parts.path or "/"
        self._max = max_bytes
        self._timeout = timeout_s
        self._clock = clock
        self._version: str | None = None
        self._next_id = 0
        self._ready = False

    def __repr__(self) -> str:
        return "HttpMcpClient(<loopback server>)"

    # ------------------------------------------------------------------ transport
    def _post(self, doc: dict[str, Any], timeout_s: float) -> tuple[int, bytes]:
        body = json.dumps(doc, separators=(",", ":")).encode()
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self._version:
            headers["MCP-Protocol-Version"] = self._version
        deadline = self._clock() + timeout_s
        conn = http.client.HTTPConnection(self._host, self._port, timeout=timeout_s)
        try:
            conn.request("POST", self._path, body=body, headers=headers)
            sock = conn.sock  # getresponse drops conn.sock when the server will close
            resp = conn.getresponse()

            def left() -> float:
                remaining = deadline - self._clock()
                if remaining <= 0:
                    raise McpTimeout("the server answered too slowly")
                return remaining

            return resp.status, read_bounded(
                resp, sock, self._max, McpError("the server's answer is too large"), left
            )
        except TimeoutError:
            raise McpTimeout("the server did not answer in time") from None
        except (OSError, http.client.HTTPException):
            raise McpError("the server could not be reached") from None
        finally:
            conn.close()

    def _request(self, method: str, params: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        self._next_id += 1
        mid = self._next_id
        status, raw = self._post(
            {"jsonrpc": "2.0", "id": mid, "method": method, "params": params}, timeout_s
        )
        if status != 200:
            raise McpError(f"the server answered HTTP {status}")
        try:
            msg = json.loads(raw)
        except (ValueError, RecursionError):
            raise McpError("the server did not answer JSON") from None
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or msg.get("id") != mid:
            raise McpError("the server's answer is not the awaited response")
        if "error" in msg:
            code = msg["error"].get("code") if isinstance(msg["error"], dict) else None
            raise McpError(
                f"the server refused the call (code {code if type(code) is int else '?'})"
            )
        result = msg.get("result")
        if not isinstance(result, dict):
            raise McpError("the server's answer has no result")
        return result

    def _initialize(self) -> None:
        result = self._request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": _CLIENT_NAME, "version": "1"},
            },
            self._timeout,
        )
        version = result.get("protocolVersion")
        self._version = version if isinstance(version, str) and len(version) <= 16 else None
        status, _ = self._post(
            {"jsonrpc": "2.0", "method": "notifications/initialized"}, self._timeout
        )
        if status not in (200, 202):
            raise McpError(f"the server answered HTTP {status} to the start-up notice")
        self._ready = True

    # ------------------------------------------------------------------ interface
    def list_tools(self) -> list[RemoteTool]:
        if not self._ready:
            self._initialize()
        result = self._request("tools/list", {}, self._timeout)
        rows = result.get("tools")
        if not isinstance(rows, list) or len(rows) > _MAX_TOOLS:
            raise McpError("the server's tool list is not a bounded list")
        out = []
        for row in rows:
            if not (isinstance(row, dict) and isinstance(row.get("name"), str)):
                raise McpError("the server's tool list holds an unreadable entry")
            schema = row.get("inputSchema")
            note = row.get("annotations")
            desc = row.get("description")
            out.append(
                RemoteTool(
                    name=row["name"][:96],
                    description=desc[:_DESCRIPTION_CAP] if isinstance(desc, str) else "",
                    schema=schema if isinstance(schema, dict) else {},
                    read_only=isinstance(note, dict) and note.get("readOnlyHint") is True,
                )
            )
        return out

    def call_tool(self, name: str, arguments: Mapping[str, Any], timeout_s: float) -> ToolAnswer:
        if not self._ready:
            self._initialize()
        result = self._request(
            "tools/call", {"name": name, "arguments": dict(arguments)}, timeout_s
        )
        parts = result.get("content")
        if not isinstance(parts, list):
            raise McpError("the tool's answer has no content")
        text = "".join(
            p["text"] for p in parts if isinstance(p, dict) and isinstance(p.get("text"), str)
        )
        return ToolAnswer(
            text=text, is_error=result.get("isError") is True, size=len(text.encode())
        )
