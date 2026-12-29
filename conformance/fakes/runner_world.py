# SPDX-License-Identifier: Apache-2.0
"""The world an agent-runner session runs in, faked on loopback: a gateway and MCP servers.

:class:`FakeGateway` answers ``POST /v1/chat/completions`` from a per-tag script and records:
- every call: bearer, ``X-HNX-Tag``, ``traceparent`` and run token;
- the gateway's own usage records, the subset of ``orchestrator/internal/gateway`` usage records
  the launcher reads (``ts``, ``gateway_tag``, ``status``, ``error_code``, tokens, ``trace_id``).

Its refusals follow the gateway's wire format:
- ``400 upstream_rejected`` is recorded;
- a request whose ``reasoning_effort`` is not in ``accepted_efforts`` (when that is set) is a
  ``400 upstream_rejected`` whose message names the field, as the gateway's does for a model whose
  chat template takes fewer levels than the runtime's default (LL-703); every call also records the
  ``reasoning_effort`` it carried, and the text of its messages;
- ``429 concurrency_limited`` is refused before the model call, so it writes **no** record, as
  the real gateway does;
- ``403 run_budget_exhausted`` names ``budget``, ``limit`` and ``used`` (ADR-0047 decision 7) and
  is recorded.

``lag_s`` delays when a record becomes visible (a step's ``frozen_s`` and ``judged_s`` set it
while a call is held, so a check decides when a launcher's stall timer runs, not the host's speed), and ``dropped_records`` stands for the gateway's
``usage_records_dropped``, which is cumulative since the gateway started: the launcher counts only
what was dropped after a run began. The run token travels in ``RUN_TOKEN_HEADER``
(:mod:`homelabnext.orchestration.trace`), the one name ADR-0051 decision 13 fixes.

:class:`FakeMCP` is an HTTP JSON-RPC MCP server that records each ``tools/call``'s params, its
``_meta`` included. It answers a real MCP client's handshake too (``initialize``, the
``notifications/*`` it sends, ``tools/list``, ``ping``; :func:`mcp_reply`), so a provider's
runtime, which lists a server's tools before it offers them to the model, can use it; a body that
sends ``tools/call`` alone, as the reference body does, is answered as before.

A reply that asks for a tool names it as the session offered it: the gateway looks in the
request's ``tools`` for ``<server>__<name>`` or a name ending in ``__<server>__<name>`` (a runtime
prefixes the tools of its MCP servers its own way), and falls back to ``<server>__<name>`` when
the request offers none, which is the reference body's own convention.
"""

from __future__ import annotations

import datetime
import http.server
import itertools
import json
import threading
import time
import urllib.parse
from collections.abc import Callable
from typing import Any

from conformance.fakes._loopback import LOOPBACK
from conformance.fakes.runner_mcp_reply import mcp_reply
from homelabnext.orchestration.trace import RUN_TOKEN_HEADER

_IDS = itertools.count(1)
#: a record lag no launcher's gateway wait covers: its records cannot be judged
STALE_LAG_S = 300.0


def offered_name(body: bytes, server: str, name: str) -> str:
    """The name the session offered tool ``name`` of ``server`` under, else ``server__name``."""
    plain = f"{server}__{name}"
    try:
        tools = json.loads(body or b"{}").get("tools") or []
    except (ValueError, AttributeError):
        return plain
    names = [(t.get("function") or {}).get("name") or "" for t in tools if isinstance(t, dict)]
    for n in names:
        if n == plain or n.endswith("__" + plain):
            return n
    return plain


class _Server:
    def __init__(
        self,
        handle: Callable[[http.server.BaseHTTPRequestHandler], None],
        get: Callable[[http.server.BaseHTTPRequestHandler], None] | None = None,
    ) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                handle(self)

            def do_GET(self):
                if get is not None:
                    return get(self)
                # no server-to-client stream, no listing: POST only
                self.send_response(405)
                self.send_header("Allow", "POST")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_DELETE(self):  # an MCP client ends its session
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer((LOOPBACK, 0), Handler)
        self.httpd.daemon_threads = True
        self.url = f"http://{LOOPBACK}:{self.httpd.server_address[1]}"
        threading.Thread(
            target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        ).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def _messages(body: bytes) -> list[str]:
    """The text of each message a chat request carries."""
    try:
        found = json.loads(body or b"{}").get("messages")
        return [m["content"] for m in found if isinstance(m.get("content"), str)]
    except (ValueError, AttributeError, TypeError, KeyError):
        return []


def _effort(body: bytes) -> str | None:
    """The ``reasoning_effort`` a chat request carries (top level, or ``reasoning.effort``)."""
    try:
        doc = json.loads(body or b"{}")
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    effort = doc.get("reasoning_effort")
    if effort is None and isinstance(doc.get("reasoning"), dict):
        effort = doc["reasoning"].get("effort")
    return effort if isinstance(effort, str) else None


def _request(h: http.server.BaseHTTPRequestHandler) -> bytes:
    return h.rfile.read(int(h.headers.get("Content-Length") or 0))


class _Fake:
    """A loopback server whose requests go to the subclass's ``_handle``."""

    def _serve(self) -> str:
        self._server = _Server(self._handle, getattr(self, "_get", None))
        return self._server.url

    def _handle(self, h: http.server.BaseHTTPRequestHandler) -> None:
        raise NotImplementedError

    def close(self) -> None:
        self._server.close()


def _reply(h: http.server.BaseHTTPRequestHandler, status: int, doc: Any) -> None:
    raw = json.dumps(doc).encode()
    try:
        h.send_response(status)
        h.send_header("Content-Type", "application/json")
        h.send_header("Content-Length", str(len(raw)))
        h.end_headers()
        h.wfile.write(raw)
    except (BrokenPipeError, ConnectionResetError):
        pass  # the session was stopped while the reply waited


class FakeGateway(_Fake):
    """A scripted gateway: ``script(tag, [step, ...])`` answers that tag's calls in order, the
    last step repeating. A step is:
    - ``{"content": text}``, a final answer, sized unless ``"usage": False``;
    - ``{"tool": [server, name]}``, a reply asking for one tool call;
    - ``{"status": 400 | 429 | 403, ...}``, a refusal (403 takes ``budget``);
    - ``{"hang": seconds}``, which answers only after that long.

    Any step may also hold its call before answering it: ``"frozen_s"`` with the records too late
    to judge, then ``"judged_s"`` with them current. After a ``judged_s`` hold they are too late
    again until the next one, so the time the body takes between calls is not judged."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.usage: list[dict[str, Any]] = []
        self.lag_s = 0.0
        #: until this time the records are current whatever ``lag_s`` says (a ``judged_s`` hold)
        self._judged_until = 0.0
        self.dropped_records = 0
        #: the reasoning_effort levels the "model" takes, or None for any (and none)
        self.accepted_efforts: frozenset[str] | None = None
        self._scripts: dict[str, list[dict[str, Any]]] = {}
        self._lock = threading.Lock()
        self.url = self._serve()

    def script(self, tag: str, steps: list[dict[str, Any]]) -> None:
        with self._lock:
            self._scripts[tag] = list(steps)

    # -- the launcher's view (conformance.protocols.agent_runner.GatewayView) ----------------
    def records(self, tag: str) -> list[dict[str, Any]]:
        mark = self.watermark()
        with self._lock:
            return [dict(r) for r in self.usage if r["gateway_tag"] == tag and r["_t"] <= mark]

    def dropped(self) -> int:
        return self.dropped_records

    def watermark(self) -> float:
        now = time.time()
        return now if now < self._judged_until else now - self.lag_s

    # -- the same view over HTTP, for a launcher in another process: the gateway's GET /healthz
    # and GET /v1/usage, the fields runner/agent's HTTPGateway reads ---------------------------
    def _get(self, h: http.server.BaseHTTPRequestHandler) -> None:
        path, _, query = h.path.partition("?")
        if path == "/healthz":
            mark = datetime.datetime.fromtimestamp(self.watermark(), datetime.UTC)
            through = mark.isoformat().replace("+00:00", "Z")
            doc = {"usage_records_dropped": self.dropped(), "usage_written_through": through}
            return _reply(h, 200, doc)
        if path == "/v1/usage":
            tag = urllib.parse.parse_qs(query).get("tag", [""])[0]
            recs = [
                {"status": r["status"], "error_code": r["error_code"], "count": 1}
                for r in self.records(tag)
            ]
            return _reply(h, 200, {"records": recs, "truncated": False})
        return _reply(h, 404, {"error": {"code": "not_found"}})

    # -- serving ----------------------------------------------------------------------------
    def _handle(self, h: http.server.BaseHTTPRequestHandler) -> None:
        body = _request(h)
        tag = h.headers.get("X-HNX-Tag") or ""
        tp = h.headers.get("traceparent") or ""
        auth = h.headers.get("Authorization") or ""
        effort = _effort(body)
        call = {
            "tag": tag,
            "bearer": auth.removeprefix("Bearer "),
            "traceparent": tp,
            "run_token": h.headers.get(RUN_TOKEN_HEADER),
            "reasoning_effort": effort,
            "messages": _messages(body),
        }
        with self._lock:
            self.calls.append(call)
            steps = self._scripts.get(tag) or [{"content": "done"}]
            step = steps.pop(0) if len(steps) > 1 else steps[0]
        if "hang" in step:
            time.sleep(step["hang"])
            step = {"content": "late"}
        if "frozen_s" in step:
            self.lag_s = STALE_LAG_S
            time.sleep(step["frozen_s"])
        if "judged_s" in step:
            # the window closes by the clock, not by this thread waking: after a pause of the whole
            # process the launcher must not find the records still current
            self.lag_s = STALE_LAG_S
            self._judged_until = time.time() + step["judged_s"]
            time.sleep(step["judged_s"])
        trace_id = tp.split("-")[1] if tp.count("-") == 3 else None

        def record(status: int, code: str | None, tokens: tuple[int, int] | None) -> None:
            with self._lock:
                self.usage.append(
                    {
                        "_t": time.time(),
                        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "gateway_tag": tag,
                        "status": status,
                        "error_code": code,
                        "input_tokens": tokens[0] if tokens else None,
                        "output_tokens": tokens[1] if tokens else None,
                        "trace_id": trace_id,
                    }
                )

        status = step.get("status")
        if (
            self.accepted_efforts is not None
            and effort is not None
            and effort not in self.accepted_efforts
        ):
            status = "bad-effort"
        if status == "bad-effort":
            record(400, "upstream_rejected", None)
            message = (
                "upstream rejected the request (status 400, type BadRequestError, code 400, "
                "param reasoning_effort)"
            )
            return _reply(
                h,
                400,
                {
                    "error": {
                        "message": message,
                        "code": "upstream_rejected",
                        "type": "invalid_request_error",
                    }
                },
            )
        if status == 429:  # refused before the model call: no usage record
            return _reply(
                h, 429, {"error": {"code": "concurrency_limited", "type": "rate_limit_error"}}
            )
        if status == 400:
            record(400, "upstream_rejected", None)
            return _reply(
                h, 400, {"error": {"code": "upstream_rejected", "type": "invalid_request_error"}}
            )
        if status == 403:
            record(403, "run_budget_exhausted", None)
            return _reply(
                h,
                403,
                {
                    "error": {
                        "code": "run_budget_exhausted",
                        "budget": step.get("budget", "tool_calls"),
                        "limit": 1,
                        "used": 1,
                    }
                },
            )
        tokens = (100 + len(self.calls), 10)
        record(200, None, tokens)
        msg: dict[str, Any] = {"role": "assistant", "content": step.get("content")}
        finish = "stop"
        if "tool" in step:
            server, name = step["tool"]
            finish = "tool_calls"
            msg = {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": f"call-{next(_IDS)}",
                        "type": "function",
                        "function": {
                            "name": offered_name(body, server, name),
                            "arguments": "{}",
                        },
                    }
                ],
            }
        doc: dict[str, Any] = {
            "id": f"cmpl-{next(_IDS)}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": "fake",
            "choices": [{"index": 0, "message": msg, "finish_reason": finish}],
        }
        if step.get("usage", True):
            doc["usage"] = {"prompt_tokens": tokens[0], "completion_tokens": tokens[1]}
        if json.loads(body or b"{}").get(
            "stream"
        ):  # the runtime streams its model calls: answer as the gateway does, event by event
            return _stream_reply(h, doc, finish)
        _reply(h, 200, doc)


def _stream_reply(h: http.server.BaseHTTPRequestHandler, doc: dict[str, Any], finish: str) -> None:
    """The completion ``doc`` as an OpenAI chat-completions event stream: one delta chunk, one
    finish chunk, a usage chunk when the script gave usage, then ``[DONE]``."""
    msg = doc["choices"][0]["message"]
    delta: dict[str, Any] = {"role": "assistant"}
    if msg.get("content"):
        delta["content"] = msg["content"]
    if msg.get("tool_calls"):
        delta["tool_calls"] = [{"index": i, **c} for i, c in enumerate(msg["tool_calls"])]
    base = {k: doc[k] for k in ("id", "created", "model")} | {"object": "chat.completion.chunk"}
    chunks = [
        {**base, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]},
        {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": finish}]},
    ]
    if "usage" in doc:
        chunks.append({**base, "choices": [], "usage": doc["usage"]})
    raw = (
        b"".join(b"data: " + json.dumps(c).encode() + b"\n\n" for c in chunks) + b"data: [DONE]\n\n"
    )
    try:
        h.send_response(200)
        h.send_header("Content-Type", "text/event-stream")
        h.send_header("Content-Length", str(len(raw)))
        h.end_headers()
        h.wfile.write(raw)
    except (BrokenPipeError, ConnectionResetError):
        pass


class FakeMCP(_Fake):
    """An HTTP JSON-RPC MCP server answering every ``tools/call`` with ``ok``."""

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.url = self._serve() + "/mcp"

    def _handle(self, h: http.server.BaseHTTPRequestHandler) -> None:
        req = json.loads(_request(h) or b"{}")
        if req.get("method") == "tools/call":
            self.calls.append(req.get("params") or {})
        answer = mcp_reply(req)
        if answer is None:  # a notification: accepted, nothing to say
            h.send_response(202)
            h.send_header("Content-Length", "0")
            h.end_headers()
            return
        _reply(h, 200, answer)
