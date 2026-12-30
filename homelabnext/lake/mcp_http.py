# SPDX-License-Identifier: Apache-2.0
"""``hnx lake mcp --config FILE --http``: the read-only lake MCP server over streamable HTTP.

The same tools as the stdio form (:mod:`.mcp_tools`: ``list_tables``, ``describe_table``,
``query``, ``explain``; with the ``lookups`` setting ``list_lookups`` and ``run_lookup``), reached over the network the way ``hnx metrics mcp`` is, for an agent runner that is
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
other network servers.

Up to ``concurrent_reads`` tool calls (default 4) run at once, each on an engine client of its own
from a :class:`ReaderPool`, so a client is never shared between threads and a slow statement does
not hold up everyone else. One caller (the OS user with ``callers``, else the client's address)
runs at most one less than that, when there is more than one place. A call with no place waits.
The row, byte and time limits are each call's own, so the server as a whole may ask the engine for,
and hold in memory, that many times as much at once. Rows are data, not instructions.
"""

from __future__ import annotations

import sys
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from homelabnext._mcp_serve import peer_uid, socket_owner_user, user_name
from homelabnext.metrics_mcp import ToolError, handle_rpc, make_http_server

from . import calllog
from .errors import LakeError
from .mcp_tools import (
    INSTRUCTIONS,
    LOOKUP_TOOLS,
    SERVER_NAME,
    TOOLS,
    Allow,
    LakeReader,
    Settings,
)

__all__ = [
    "HTTP_TOOLS",
    "LOOKUP_HTTP_TOOLS",
    "ReaderPool",
    "handle_message",
    "make_server",
    "serve",
]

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


#: the two more a caller with lookups sees
LOOKUP_HTTP_TOOLS: dict[str, dict[str, Any]] = {
    "list_lookups": {
        "description": LOOKUP_TOOLS["list_lookups"],
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    "run_lookup": {
        "description": LOOKUP_TOOLS["run_lookup"],
        "inputSchema": {
            "type": "object",
            "properties": {
                "id": {"type": "string", "description": "a lookup's id, from list_lookups"},
                "value": {"type": "string", "description": "of the lookup's type; none: omit"},
                "days": {"type": "integer", "description": "the last N days; 0: its default"},
            },
            "required": ["id"],
            "additionalProperties": False,
        },
    },
}


def _run(reader: LakeReader, name: str, args: Mapping[str, Any], allow: Allow | None = None) -> Any:
    """One tool call, exactly as the stdio tools make it (``allow``: this caller's tables)."""
    from .readonly import QueryRefused

    try:
        if name == "list_lookups":
            return reader.list_lookups(allow)
        if name == "run_lookup":
            return reader.run_lookup(
                args.get("id"), args.get("value", ""), args.get("days", 0), allow
            )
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


class ReaderPool:
    """The readers that tool calls borrow, one call each: as many reads at once as readers. With
    more than one, a caller never holds them all. There is no queue order among waiting calls."""

    def __init__(self, readers: Sequence[LakeReader], clock: Callable[[], float] = time.monotonic):
        if not readers:
            raise ValueError("a reader pool needs at least one reader")
        self._free = list(readers)
        #: the lookups of the readers' settings (one server, one settings), None without
        self.lookups = self._free[0].settings.lookups
        self._per_caller = max(1, len(self._free) - 1)
        self._running: Counter[str | None] = Counter()
        self._changed = threading.Condition()
        self._clock = clock

    @contextmanager
    def borrow(self, key: str | None) -> Iterator[tuple[LakeReader, int]]:
        """A reader for one call of the caller ``key``, and the milliseconds it waited for it;
        given back however the call ends."""
        asked = self._clock()
        with self._changed:
            self._changed.wait_for(
                lambda: bool(self._free) and self._running[key] < self._per_caller
            )
            reader = self._free.pop()
            self._running[key] += 1
        try:
            yield reader, int((self._clock() - asked) * 1000)
        finally:
            with self._changed:
                self._free.append(reader)
                self._running[key] -= 1
                if not self._running[key]:
                    del self._running[key]  # callers come and go
                self._changed.notify_all()  # the first one woken may be at its own limit


def handle_message(
    readers: LakeReader | ReaderPool,
    msg: Any,
    allow: Allow | None = None,
    caller: str | None = None,
    clock: Callable[[], float] = time.monotonic,
    peer: str | None = None,
) -> Any:
    """One JSON-RPC message: the response object, or None for a notification. A tool call writes
    one line to the log (:mod:`.calllog`; ``caller``: the OS user it was tied to). Without one,
    ``peer`` (the client's address, never logged) is whose places the call counts against."""
    pool = readers if isinstance(readers, ReaderPool) else ReaderPool([readers])
    began = clock()
    ran = False
    waited = 0
    named: str | None = None  # a configured lookup's id, never another text of the client's
    tools = HTTP_TOOLS
    if pool.lookups is not None and (allow is None or allow.lookups):
        tools = {**HTTP_TOOLS, **LOOKUP_HTTP_TOOLS}

    def log(tool: str | None, outcome: str, reason: str | None, rows: int | None = None) -> None:
        ms = int((clock() - began) * 1000)
        calllog.emit(caller, tool, outcome, reason, ms, rows, waited, named)

    def call(name: str, args: dict[str, Any]) -> Any:
        nonlocal ran, waited, named
        ran = True
        if name == "run_lookup" and pool.lookups is not None:
            asked = args.get("id")
            if isinstance(asked, str) and asked in pool.lookups.items:
                named = asked
        try:
            with pool.borrow(caller if caller is not None else peer) as (reader, waited):
                result = _run(reader, name, args, allow)
        except ToolError as exc:
            log(name, *calllog.classify(exc.__context__ or exc))
            raise
        counted = name in ("query", "run_lookup")
        log(name, "ok", None, result["row_count"] if counted else None)
        return result

    response = handle_rpc(
        msg, server_name=SERVER_NAME, instructions=INSTRUCTIONS, tools=tools, call=call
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
    readers: LakeReader | Sequence[LakeReader] | ReaderPool,
    lookup: Callable[[Sequence[Any], Sequence[Any]], int | None] = peer_uid,
    user_of: Callable[[int], str | None] = user_name,
) -> ThreadingHTTPServer:
    """The listener (not started). ``readers``: one per read that may run at once, each with its
    own engine client. ``listen_port`` 0 in a test picks a free port. With
    ``callers`` in the settings each request is tied to the OS user that owns its socket
    (``lookup`` and ``user_of`` are seams for a test): a user that is not listed gets a bare 403,
    and a listed one reads only its own tables."""
    if settings.listen_host is None or settings.listen_port is None:
        raise ValueError("listen_host and listen_port are required for the network form")
    if isinstance(readers, LakeReader):
        readers = [readers]
    pool = readers if isinstance(readers, ReaderPool) else ReaderPool(readers)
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
            lambda msg, who: handle_message(pool, msg, who[1], who[0]),
            name="hnx-lake-mcp",
            resolve=authorize,
        )
    return make_http_server(
        settings.listen_host,
        settings.listen_port,
        settings.path,
        settings.timeout_s,
        lambda msg, peer: handle_message(pool, msg, peer=peer),
        name="hnx-lake-mcp",
        resolve=lambda handler: handler.client_address[0],  # refuses nobody
    )


def serve(settings: Settings, readers: Sequence[LakeReader]) -> None:
    """Serve until interrupted."""
    server = make_server(settings, readers)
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
