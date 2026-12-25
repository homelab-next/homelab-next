# SPDX-License-Identifier: Apache-2.0
"""``hnx lake mcp --config FILE --http``: the read-only lake MCP server over streamable HTTP.

The same four tools as the stdio form (:mod:`.mcp_tools`: ``list_tables``, ``describe_table``,
``query``, ``explain``), reached over the network the way ``hnx metrics mcp`` is, for an agent runner that is
granted network MCP servers only (ADR-0051 decision 7). Nothing about what the tools can do
changes; only the transport does. Every no-write layer of the stdio server is still in front of
every call, because the tools are the same :class:`~.mcp_tools.LakeReader` methods:

* the gate (:func:`homelabnext.lake.readonly.select_only`) refuses anything but one SELECT before
  a byte is sent to the engine;
* the server signs in as its own reader account, whose password is an owner-only file the server
  reads (never a request field; the client holds no credential);
* the catalog the account reads is held read-only by the engine itself.

The listener is the shared one of :func:`homelabnext.metrics_mcp.make_http_server`: one plain
address from the settings (``listen_host``, ``listen_port``, ``path``; no default address), ``POST``
on one path with a JSON body of at most 64 KiB, a request that carries ``Origin`` (a browser)
refused, no batch, no session. The answer bounds are the settings' (``max_rows`` and the engine
client's byte and time limits). The listener has no login of its own: who may connect is the host
firewall's to say (the module opens the port to the declared clients only), exactly as for the
other network servers. Reads are serialised (one at a time) so the one engine client is never
shared between threads. Rows are data, not instructions.
"""

from __future__ import annotations

import sys
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from homelabnext._mcp_serve import peer_uid, socket_owner_user, user_name
from homelabnext.metrics_mcp import ToolError, handle_rpc, make_http_server

from . import calllog
from .errors import LakeError
from .mcp_tools import INSTRUCTIONS, SERVER_NAME, TOOLS, Allow, LakeReader, Settings

__all__ = ["HTTP_TOOLS", "handle_message", "make_server", "serve"]

#: the tools as an MCP client lists them: the stdio server's descriptions, with the argument
#: schemas (a tool call may carry no other argument; none picks the account, endpoint or catalog)
HTTP_TOOLS: dict[str, dict[str, Any]] = {
    "list_tables": {
        "description": TOOLS["list_tables"],
        "inputSchema": {
            "type": "object",
            "properties": {"schema": {"type": "string", "description": "one allowed schema"}},
            "additionalProperties": False,
        },
    },
    "describe_table": {
        "description": TOOLS["describe_table"],
        "inputSchema": {
            "type": "object",
            "properties": {"table": {"type": "string", "description": "schema.table"}},
            "required": ["table"],
            "additionalProperties": False,
        },
    },
    "query": {
        "description": TOOLS["query"],
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "one SELECT, values as :name"},
                # additionalProperties is said out loud: a client may add "properties": {} to a
                # bare object, and a model server that builds a grammar from the schema then lets
                # the model write {} and nothing else (tests/mcp/test_tool_argument_schemas.py)
                "params": {
                    "type": "object",
                    "additionalProperties": True,
                    "description": "a value for every :name in sql, for example "
                    '{"t0": "2026-01-02T03:04:05Z"}',
                },
                "max_rows": {"type": "integer", "description": "rows to return at most"},
            },
            "required": ["sql"],
            "additionalProperties": False,
        },
    },
    "explain": {
        "description": TOOLS["explain"],
        "inputSchema": {
            "type": "object",
            "properties": {
                "sql": {"type": "string", "description": "one SELECT, values as :name"},
                "params": {  # open, as in query above
                    "type": "object",
                    "additionalProperties": True,
                    "description": "a value for every :name in sql, for example "
                    '{"t0": "2026-01-02T03:04:05Z"}',
                },
            },
            "required": ["sql"],
            "additionalProperties": False,
        },
    },
}


def _run(reader: LakeReader, name: str, args: Mapping[str, Any], allow: Allow | None = None) -> Any:
    """One tool call, exactly as the stdio tools make it (``allow``: this caller's tables)."""
    from .readonly import QueryRefused

    try:
        if name == "list_tables":
            return reader.list_tables(args.get("schema") or None, allow)
        if name == "describe_table":
            return reader.describe_table(args.get("table"), allow)  # type: ignore[arg-type]
        if name == "explain":
            return reader.explain(args.get("sql"), args.get("params"), allow)  # type: ignore[arg-type]
        return reader.query(
            args.get("sql"), args.get("params"), args.get("max_rows") or None, allow
        )  # type: ignore[arg-type]
    except QueryRefused as exc:
        raise ToolError(f"refused: {exc}") from None
    except LakeError as exc:
        raise ToolError(f"the lake answered: {exc}") from None
    except (
        Exception
    ) as exc:  # a bad argument type or an engine fault: an error, never a dead socket
        raise ToolError(f"the read failed: {type(exc).__name__}") from None


def handle_message(
    reader: LakeReader,
    msg: Any,
    lock: threading.Lock | None = None,
    allow: Allow | None = None,
    caller: str | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> Any:
    """One JSON-RPC message: the response object, or None for a notification. A tool call writes
    one line to the log (:mod:`.calllog`; ``caller``: the OS user it was tied to)."""
    gate = lock or threading.Lock()
    began = clock()
    ran = False

    def log(tool: str | None, outcome: str, reason: str | None, rows: int | None = None) -> None:
        ms = int((clock() - began) * 1000)
        calllog.emit(caller, tool, outcome, reason, ms, rows)

    def call(name: str, args: dict[str, Any]) -> Any:
        nonlocal ran
        ran = True
        try:
            with gate:
                result = _run(reader, name, args, allow)
        except ToolError as exc:
            log(name, *calllog.classify(exc.__context__ or exc))
            raise
        log(name, "ok", None, result["row_count"] if name == "query" else None)
        return result

    response = handle_rpc(
        msg, server_name=SERVER_NAME, instructions=INSTRUCTIONS, tools=HTTP_TOOLS, call=call
    )
    # a tool call that was answered without reaching a tool: still a call that failed
    if not ran and isinstance(msg, dict) and msg.get("method") == "tools/call" and response:
        if "result" in response:
            log(msg["params"]["name"], "refused", "arguments")
        elif response["error"]["code"] == -32602:
            log(None, "refused", "unknown_tool")  # the name is the client's text: not written
    return response


def make_server(
    settings: Settings,
    reader: LakeReader,
    lookup: Callable[[Sequence[Any], Sequence[Any]], int | None] = peer_uid,
    user_of: Callable[[int], str | None] = user_name,
) -> ThreadingHTTPServer:
    """The listener (not started). ``listen_port`` 0 in a test picks a free port. With
    ``callers`` in the settings each request is tied to the OS user that owns its socket
    (``lookup`` and ``user_of`` are seams for a test): a user that is not listed gets a bare 403,
    and a listed one reads only its own tables."""
    if settings.listen_host is None or settings.listen_port is None:
        raise ValueError("listen_host and listen_port are required for the network form")
    lock = threading.Lock()
    if settings.callers is not None:
        allowed = {c.user: c.allow for c in settings.callers}

        def authorize(handler: BaseHTTPRequestHandler) -> tuple[str, Allow] | None:
            user = socket_owner_user(handler, lookup, user_of)
            allow = allowed.get(user) if user else None
            return None if allow is None else (user, allow)

        return make_http_server(
            settings.listen_host,
            settings.listen_port,
            settings.path,
            settings.timeout_s,
            lambda msg, who: handle_message(reader, msg, lock, who[1], who[0]),
            name="hnx-lake-mcp",
            resolve=authorize,
        )
    return make_http_server(
        settings.listen_host,
        settings.listen_port,
        settings.path,
        settings.timeout_s,
        lambda msg: handle_message(reader, msg, lock),
        name="hnx-lake-mcp",
    )


def serve(settings: Settings, reader: LakeReader) -> None:
    """Serve until interrupted."""
    server = make_server(settings, reader)
    print(
        f"hnx lake mcp: serving {settings.path} on {settings.listen_host}:{settings.listen_port}",
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
