# SPDX-License-Identifier: Apache-2.0
"""Fakes for PARLEY's tests, all on loopback: a scriptable MCP server, a scriptable
OpenAI-compatible model server, the real read-only servers over fake stores, and the settings and
clock seams. Nothing here reaches a real host; every address is loopback or a documentation one."""

from __future__ import annotations

import ipaddress
import json
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, ClassVar

from homelabnext.parley.record import RecordWriter
from homelabnext.parley.reducers import Reducer
from homelabnext.parley.settings import Limits, Llm, ServerGrant, Settings
from homelabnext.registry import Resolver

LOOP = str(ipaddress.IPv4Address(0x7F000001))
HOST = str(ipaddress.IPv4Address(0xC0000264))  # documentation range
KEY = "sk-" + "p" * 30  # a fictional key; no test output may hold it
NOW = datetime(2027, 3, 1, 12, 0, 0, tzinfo=UTC)
SECRET_WORDS = ("injected-secret",)


def closed_schema(**props: dict[str, Any]) -> dict[str, Any]:
    return {"type": "object", "properties": props, "required": [], "additionalProperties": False}


LIMIT = {"type": "integer", "minimum": 1, "maximum": 50}
READ_TOOL = {"description": "counts", "inputSchema": closed_schema(limit=LIMIT)}


class Serving:
    """A started loopback HTTP server and its stop."""

    def __init__(self, handler: type[BaseHTTPRequestHandler]) -> None:
        self.server = ThreadingHTTPServer((LOOP, 0), handler)
        self.server.daemon_threads = True
        self.server.handle_error = lambda *_a: None  # a client that gave up is not news
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://{LOOP}:{self.port}"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


# ----------------------------------------------------------------------------- an MCP server
class FakeMcp(BaseHTTPRequestHandler):
    """Class attributes are the script; a test makes a subclass (``fake_mcp``)."""

    tools: ClassVar[dict[str, dict[str, Any]]] = {}
    answers: ClassVar[dict[str, Callable[[dict], Any]]] = {}
    seen: ClassVar[list[tuple[str, str, dict[str, str]]]] = []
    calls: ClassVar[list[tuple[str, dict]]] = []
    read_only: ClassVar[set[str]] = set()
    stall: ClassVar[threading.Event]
    mode: ClassVar[str] = ""

    def log_message(self, *_a: Any) -> None:
        pass

    def _send(self, status: int, doc: Any = None, raw: bytes | None = None) -> None:
        body = raw if raw is not None else (json.dumps(doc).encode() if doc is not None else b"")
        self.send_response(status)
        if body:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        type(self).seen.append((self.command, self.path, dict(self.headers)))
        self._send(405)

    do_PUT = do_DELETE = do_PATCH = do_GET

    def do_POST(self) -> None:
        cls = type(self)
        cls.seen.append((self.command, self.path, dict(self.headers)))
        msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if "id" not in msg:
            return self._send(202)
        mid, method, params = msg["id"], msg["method"], msg.get("params", {})

        def ok(result: Any) -> None:
            self._send(200, {"jsonrpc": "2.0", "id": mid, "result": result})

        if method == "initialize":
            return ok({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                       "serverInfo": {"name": "fake", "version": "1"}})  # fmt: skip
        if method == "tools/list":
            listed = [
                {"name": n, "annotations": {"readOnlyHint": n in cls.read_only}, **t}
                for n, t in cls.tools.items()
            ]
            return ok({"tools": listed})
        if method == "tools/call":
            name = params["name"]
            cls.calls.append((name, params.get("arguments", {})))
            if cls.mode == "slow":
                cls.stall.wait(10)
            if cls.mode == "garbage":
                return self._send(200, raw=b"<html>not json</html>")
            if cls.mode == "huge":
                return ok({"content": [{"type": "text", "text": "x" * 2_000_000}]})
            if cls.mode == "error":
                return ok({"content": [{"type": "text", "text": "boom injected-secret"}],
                           "isError": True})  # fmt: skip
            text = cls.answers[name](params.get("arguments", {}))
            return ok({"content": [{"type": "text", "text": text}]})
        self._send(200, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "no"}})


def fake_mcp(
    tools: dict[str, dict], answers: dict[str, Callable], read_only: set[str]
) -> tuple[Serving, type[FakeMcp]]:
    cls = type("ScriptedMcp", (FakeMcp,), {
        "tools": tools, "answers": answers, "seen": [], "calls": [], "read_only": read_only,
        "stall": threading.Event(), "mode": ""})  # fmt: skip
    return Serving(cls), cls


# ----------------------------------------------------------------------------- a model server
def sse(*chunks: Any) -> bytes:
    """A stream: each chunk a dict (sent as JSON) or a str (sent as given), then ``[DONE]``."""
    out = b""
    for c in chunks:
        out += b"data: " + (c if isinstance(c, str) else json.dumps(c)).encode() + b"\n\n"
    return out + b"data: [DONE]\n\n"


def delta(**d: Any) -> dict[str, Any]:
    return {"choices": [{"index": 0, "delta": d}]}


def call_delta(index: int, call_id: str | None, name: str | None, args: str | None) -> dict:
    fn = {k: v for k, v in (("name", name), ("arguments", args)) if v is not None}
    row: dict[str, Any] = {"index": index, "function": fn}
    if call_id is not None:
        row["id"] = call_id
        row["type"] = "function"
    return delta(tool_calls=[row])


def tool_round(name: str, args: dict | str, call_id: str = "call_1") -> bytes:
    text = args if isinstance(args, str) else json.dumps(args)
    half = max(1, len(text) // 2)
    return sse(delta(role="assistant", content=""), call_delta(0, call_id, name, ""),
               call_delta(0, None, None, text[:half]), call_delta(0, None, None, text[half:]),
               {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})  # fmt: skip


def text_round(text: str) -> bytes:
    mid = len(text) // 2
    return sse(delta(role="assistant", content=text[:mid]), delta(content=text[mid:]),
               {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})  # fmt: skip


class FakeModel(BaseHTTPRequestHandler):
    """Each request takes the next scripted reply: bytes (a stream), a dict (a plain JSON
    completion), an int (that HTTP status) or ``"stall"`` (no answer until the test ends)."""

    script: ClassVar[list[Any]] = []
    requests: ClassVar[list[dict[str, Any]]] = []
    headers_seen: ClassVar[list[dict[str, str]]] = []
    stall: ClassVar[threading.Event]

    def log_message(self, *_a: Any) -> None:
        pass

    def do_POST(self) -> None:
        cls = type(self)
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        cls.requests.append({"path": self.path, "body": body})
        cls.headers_seen.append(dict(self.headers))
        step = cls.script.pop(0) if cls.script else text_round("done")
        if isinstance(step, tuple):  # ("hold", bytes): headers and these bytes, then silence
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(step[1])
            self.wfile.flush()
            cls.stall.wait(10)
            return
        if step == "stall":
            cls.stall.wait(10)
            return
        if isinstance(step, int):
            raw, ctype, status = b'{"error":{"message":"sk-leak"}}', "application/json", step
        elif isinstance(step, dict):
            raw, ctype, status = json.dumps(step).encode(), "application/json", 200
        else:
            raw, ctype, status = step, "text/event-stream", 200
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


def fake_model(script: list[Any]) -> tuple[Serving, type[FakeModel]]:
    cls = type("ScriptedModel", (FakeModel,), {
        "script": list(script), "requests": [], "headers_seen": [], "stall": threading.Event()})  # fmt: skip
    return Serving(cls), cls


# ----------------------------------------------------------------------------- seams
def key_file(tmp: Path, value: str = KEY) -> str:
    p = tmp / "model.key"
    p.write_text(value + "\n")
    p.chmod(0o600)
    return str(p)


def resolver(**rows: str) -> Resolver:
    """A resolver whose registry-free rows answer through their override variables."""
    environ = {f"HNX_ENDPOINT_{k.upper().replace('-', '_')}": v for k, v in rows.items()}
    return Resolver(domain="example.internal", environ=environ)


def settings(
    tmp: Path, servers: dict[str, tuple[str, tuple[str, ...]]], *, service: str = "engine-a",
    model: str = "model-a", ceiling: str | None = "red", case_text: tuple[str, ...] = (),
    limits: Limits | None = None,
) -> Settings:  # fmt: skip
    return Settings(
        listen_host=LOOP, listen_port=0, user="operator",
        llm=Llm(service, model, key_file(tmp), ceiling),
        servers=tuple(ServerGrant(n, url, tools, n in case_text) for n, (url, tools) in servers.items()),
        limits=limits or Limits(tool_timeout_s=1.0, model_first_token_s=1.0, model_turn_s=5.0),
    )  # fmt: skip


def writer(sink: list[str]) -> RecordWriter:
    n = iter(range(1, 10**6))
    return RecordWriter(sink.append, now=lambda: NOW, token_hex=lambda k: f"{next(n):0{2 * k}x}")


def reduce_text(text: str) -> str:
    """A test reducer: passes the text on (the real reducers are a later step's)."""
    return text


def reducers_for(*names: str) -> dict[str, Reducer]:
    return dict.fromkeys(names, reduce_text)


# ----------------------------------------------------------------------------- speech and ntfy
class FakeTts:
    """A text-to-speech engine: records every sentence handed to it (the gate's only exit)."""

    def __init__(self) -> None:
        self.sentences: list[str] = []

    def speak(self, sentence: str) -> None:
        self.sentences.append(sentence)

    @property
    def heard(self) -> str:
        return " ".join(self.sentences)


class FakeBroker:
    """A broker on a Unix socket (the wire of :class:`homelabnext.broker.client.BrokerClient`: one
    JSON request per connection, one JSON line back). ``mode``: ``ok`` (executes), ``denied``,
    ``held`` (the emergency switch: a refusal), ``queued`` (an ok that only queued it), ``error``
    (a broker failure), ``garbage`` (not JSON). ``granted`` is what ``actions`` lists."""

    def __init__(self, path: str, mode: str = "ok", granted: tuple[str, ...] = ("notify.post",)):
        import socketserver

        self.mode, self.granted, self.path = mode, granted, path
        self.raw: list[bytes] = []  # every request exactly as received
        self.calls: list[dict[str, Any]] = []  # the parsed ``call`` requests
        owner = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                data = self.rfile.read()
                owner.raw.append(data)
                self.wfile.write(owner.answer(data))

        self.server = socketserver.ThreadingUnixStreamServer(path, Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )
        self.thread.start()

    def answer(self, data: bytes) -> bytes:
        try:
            body = json.loads(data.split(b"\n", 1)[0])
        except ValueError:
            return b"not json\n"
        if body.get("op") == "actions":
            rows = [{"action": a, "tier": "write"} for a in self.granted]
            return self._line({"ok": True, "result": {"caller": "profile:parley", "actions": rows}})
        self.calls.append(body)
        if self.mode == "garbage":
            return b"<html>\n"
        if self.mode in ("denied", "held"):
            reason = "emergency-switch" if self.mode == "held" else "not-granted"
            return self._line({"ok": False, "kind": "Denied", "error": reason, "message": reason})
        if self.mode == "error":
            return self._line({"ok": False, "kind": "BrokerError", "error": "handler-failed"})
        state = "pending" if self.mode == "queued" else "executed"
        return self._line({"ok": True, "result": {"result": {"state": state}}})

    @staticmethod
    def _line(doc: dict[str, Any]) -> bytes:
        return json.dumps(doc).encode() + b"\n"

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)
