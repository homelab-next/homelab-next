# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: fake-openai-server
#   kind: service
#   purpose: Serve the deterministic fake OpenAI-compatible inference API.
#   owner: conformance
#   trigger: [compose:lab-in-a-box/inference, script:gateway-conformance]
#   inputs: --host, --port, --model, --allow-any-host
#   outputs: the HTTP API; nothing on disk
#   exit:
#     "0": stopped cleanly
#     "2": a host other than loopback without --allow-any-host
"""A fake OpenAI-compatible inference server (stdlib only, deterministic).

Serves ``GET /v1/models``, ``POST /v1/chat/completions`` (optionally streamed),
``/v1/completions`` and ``/v1/embeddings``, plus ``GET /health``, and ``POST /v1/messages`` (the
Anthropic Messages protocol, optionally streamed, text and tool use; errors in the Messages
envelope; the key as ``x-api-key`` or ``Authorization: Bearer``).  A chat request that carries
``tools`` is answered with one tool call to the first tool until a ``tool`` message is in the
conversation.  Replies are canned or
rule-based: the first rule whose regex matches the last user message wins, otherwise the default
reply is used.  Latency and faults are configurable and can change while the server runs, so a
test can make a backend slow, erroring, malformed or hung.

With ``api_keys`` it behaves like a small model gateway: every ``/v1`` call needs
``Authorization: Bearer <one of the keys>`` (else 401 ``auth_error``), and a key listed in
``key_limits`` is served that many calls, then answered 429 ``rate_limit_exceeded``.  A key
listed in ``key_models`` may call only those models: any other is answered 403
``key_model_access_denied`` (the scope a gateway gives each key).  A subclass may refuse a call
on its request headers (:meth:`FakeOpenAIServer.gate`, a test's model of a gateway's own
admission); the server itself admits everything.

Conformance use: this is the fake for the ``inference`` capability.  It speaks only the
protocol; nothing here is product specific.

    with FakeOpenAIServer(models=["example-4b"], rules=[label_rule("rollback", "accept", 0.97)]) as s:
        s.url  # scheme://host:port of the running server
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import re
import selectors
import socket
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

LOOPBACK = "127.0.0.1"  # no-raw-endpoint: allow fake server binds loopback only
#: the largest request body the fake reads; a longer (or malformed) Content-Length is refused
MAX_BODY_BYTES = 4 << 20


@dataclass
class Rule:
    """``pattern`` is searched in the last user message; ``reply`` is text or ``f(request)``."""

    pattern: str
    reply: str | Callable[[dict], str]
    logprob: float | None = None  # per-token logprob reported when the client asks for logprobs

    def matches(self, text: str) -> bool:
        return re.search(self.pattern, text, re.IGNORECASE) is not None


def label_rule(pattern: str, label: str, confidence: float, **extra: Any) -> Rule:
    """A rule that answers with the JSON object a classifier tier expects."""
    return Rule(pattern, json.dumps({"label": label, "confidence": confidence, **extra}))


@dataclass
class Fault:
    """Inject a failure into matching requests.

    kind: ``http_error`` (status), ``hang`` (sleep ``hang_s`` then answer), ``malformed``
    (HTTP 200 with a non-JSON body), ``bad_shape`` (valid JSON, wrong structure), ``drop``
    (close the connection).  The fault applies to the matching calls numbered
    ``after+1 .. after+count`` (``count=None`` means every call after ``after``).
    """

    kind: str
    status: int = 503
    path: str | None = None  # substring of the request path
    model: str | None = None
    after: int = 0
    count: int | None = None
    hang_s: float = 2.0
    _seen: int = field(default=0, repr=False)

    def applies(self, path: str, model: str | None) -> bool:
        if self.path is not None and self.path not in path:
            return False
        if self.model is not None and self.model != model:
            return False
        self._seen += 1
        if self._seen <= self.after:
            return False
        return self.count is None or self._seen <= self.after + self.count


def decision_noul(text: str, rules: dict[str, float]) -> float:
    """The fake decision model's probability for a question's instructions."""
    for needle, p in rules.items():
        if needle in text:
            return p
    return round(hashlib.sha256(text.encode()).digest()[0] / 255, 4)


def embed_vector(text: str, dim: int) -> list[float]:
    """Deterministic unit vector derived from the text."""
    out: list[float] = []
    block = 0
    while len(out) < dim:
        digest = hashlib.sha256(f"{block}:{text}".encode()).digest()
        out += [(b - 127.5) / 127.5 for b in digest]
        block += 1
    vec = out[:dim]
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


#: the Messages error type of an HTTP status (ADR-0058)
MESSAGES_ERROR_TYPES = {
    400: "invalid_request_error", 401: "authentication_error", 403: "permission_error",
    404: "not_found_error", 413: "request_too_large", 429: "rate_limit_error",
    503: "overloaded_error",
}  # fmt: skip
#: what the fake's single tool call carries
TOOL_ARGUMENTS = {"city": "Paris"}


#: a chat request whose last user message holds this is answered with two tool calls
#: (``TWO_TOOL_CALLS`` of conformance.protocols.inference; this file runs on its own)
TWO_TOOL_CALLS = "hnx-two-tool-calls"


def _tool_turn(req: dict) -> str | None:
    """The name of the tool a chat request makes the fake call, or None: the first tool, once, while
    the conversation holds no tool result."""
    tools = req.get("tools") or []
    if not tools or any(m.get("role") == "tool" for m in req.get("messages") or []):
        return None
    first = tools[0]
    return str((first.get("function") or first).get("name") or "tool")


#: what a test writes in a chat prompt to direct the reply: ``[fake-calls:a,b]`` answers with a
#: tool call of each name (whatever tools were offered), ``[fake-usage:in,out]`` reports those
_DIRECTION = re.compile(r"\[fake-(calls|usage):([^\[\]\s]*)\]")


def directions(req: dict) -> tuple[tuple[str, ...], tuple[int, int] | None]:
    """``(tool names, (input, output) tokens or None)`` of the last user message's directions."""
    msgs = req.get("messages") or []
    last = next((str(m.get("content", "")) for m in reversed(msgs) if m.get("role") == "user"), "")
    found = dict(_DIRECTION.findall(last))
    calls = tuple(n for n in found.get("calls", "").split(",") if n)
    used = found.get("usage", "").split(",")
    if TWO_TOOL_CALLS in last:
        calls = ("lookup", "lookup")
    ok = len(used) == 2 and all(v.isascii() and v.isdigit() and len(v) < 16 for v in used)
    return calls, (int(used[0]), int(used[1])) if ok else None


class FakeOpenAIServer:
    #: Messages-route behaviour a test subclass breaks on purpose (the conformance mutants)
    messages_stop_reason = "end_turn"
    messages_error_envelope = True
    messages_x_api_key = True

    def __init__(
        self,
        models: list[str] | None = None,
        rules: list[Rule] | None = None,
        default_reply: str = "ok",
        latency_ms: float = 0.0,
        faults: list[Fault] | None = None,
        logprob: float | None = None,
        embed_dim: int = 8,
        decision_models: list[str] | None = None,
        decision_rules: dict[str, float] | None = None,
        context_length: int | dict[str, int] | None = None,
        api_keys: list[str] | None = None,
        key_limits: dict[str, int] | None = None,
        key_models: dict[str, list[str]] | None = None,
        host: str = LOOPBACK,
        port: int = 0,
    ):
        self.models = list(models or ["example-model"])
        self.rules = list(rules or [])
        self.default_reply = default_reply
        self.latency_ms = latency_ms
        self.faults = list(faults or [])
        self.logprob = logprob
        self.embed_dim = embed_dim
        # decision models (llama.cpp's decision mode): served on POST /v1/systemone only, they
        # refuse chat, completions and embeddings with 501. Each noul question is answered with
        # the probability of the first decision_rules substring its instructions contain, else a
        # deterministic one derived from them.
        self.decision_models = set(decision_models or ())
        self.models += [m for m in sorted(self.decision_models) if m not in self.models]
        self.decision_rules = dict(decision_rules or {})
        # loaded context length reported per model in /v1/models (``max_model_len``, as vLLM
        # does); an int applies to every model, a dict per model id, None reports nothing
        self.context_length = context_length
        self.api_keys = set(api_keys or ())
        self.key_limits = dict(key_limits or {})
        self.key_models = {k: set(v) for k, v in (key_models or {}).items()}
        self._key_calls: dict[str, int] = {}
        self.requests: list[dict] = []
        self._lock = threading.Lock()
        self._httpd = ThreadingHTTPServer((host, port), self._handler())
        self._thread: threading.Thread | None = None
        self._wake: tuple[socket.socket, socket.socket] | None = None

    # -------------------------------------------------------------- lifecycle
    @property
    def address(self) -> tuple[str, int]:
        host, port = self._httpd.server_address[:2]
        return str(host), int(port)

    @property
    def url(self) -> str:
        host, port = self.address
        return f"http://{host}:{port}"

    def start(self) -> FakeOpenAIServer:
        self._wake = socket.socketpair()
        self._thread = threading.Thread(target=self._serve, args=(self._wake[0],), daemon=True)
        self._thread.start()
        return self

    def _serve(self, wake: socket.socket) -> None:
        """Accept until ``wake`` is written to.  Not ``serve_forever``, whose ``shutdown`` waits
        for the next poll: a suite that stops many fakes spends most of that time waiting."""
        self._httpd.timeout = 0  # a caller gone again before it was accepted: back to the select
        with selectors.DefaultSelector() as sel:
            sel.register(self._httpd, selectors.EVENT_READ)
            sel.register(wake, selectors.EVENT_READ)
            while all(key.fileobj is not wake for key, _ in sel.select()):
                self._httpd.handle_request()

    def stop(self) -> None:
        with self._lock:  # of two callers at once only the first stops the thread
            thread, wake, self._thread, self._wake = self._thread, self._wake, None, None
        if thread and wake:
            wake[1].send(b"x")
            thread.join(timeout=5)
            for end in wake:
                end.close()
        self._httpd.server_close()

    def __enter__(self) -> FakeOpenAIServer:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    # -------------------------------------------------------------- behaviour
    def context_of(self, model: str) -> int | None:
        cl = self.context_length
        return cl.get(model) if isinstance(cl, dict) else cl

    def reply_for(self, text: str, request: dict) -> tuple[str, float | None]:
        for rule in self.rules:
            if rule.matches(text):
                body = rule.reply(request) if callable(rule.reply) else rule.reply
                return body, rule.logprob if rule.logprob is not None else self.logprob
        return self.default_reply, self.logprob

    def admit(self, authorization: str | None, path: str = "") -> tuple[int, str] | None:
        """``None`` when the call to ``path`` may proceed, else ``(status, message)`` (gateway
        mode only).  ``path`` lets a test subclass model a gateway that guards some routes only."""
        if not self.api_keys:
            return None
        token = (authorization or "").removeprefix("Bearer ").strip()
        if token not in self.api_keys:
            return 401, "invalid or missing api key"
        with self._lock:
            n = self._key_calls[token] = self._key_calls.get(token, 0) + 1
        if token in self.key_limits and n > self.key_limits[token]:
            return 429, f"rate limit exceeded: {self.key_limits[token]} requests per window"
        return None

    def scope(self, authorization: str | None, model: Any) -> tuple[int, str] | None:
        """``None`` when the (admitted) key may call ``model``, else ``(403, message)``: a key in
        ``key_models`` is scoped to those models."""
        token = (authorization or "").removeprefix("Bearer ").strip()
        allowed = self.key_models.get(token)
        if allowed is None or model in allowed:
            return None
        return 403, f"key not allowed to access model {model!r}"

    def gate(self, headers: Any, path: str, model: Any) -> tuple[int, str] | None:
        """``None`` when the (admitted, in-scope) call to ``model`` may proceed, else ``(status,
        message)``: a hook for a subclass that models a gateway's admission of a request by its
        header fields (``headers.get_all(name)``).  The server itself admits everything."""
        return None

    def account(self, headers: Any, path: str, req: dict) -> tuple[tuple[int, dict] | None, dict]:
        """``(refusal, reply header fields)`` of an admitted chat call: a hook for a subclass that
        models a gateway's per-run budgets.  It may change ``req``, which is what the inference
        server behind the gateway would receive; a refusal is ``(status, error object)``.  The
        server itself keeps none."""
        return None, {}

    def _find_fault(self, path: str, model: str | None) -> Fault | None:
        with self._lock:
            for f in self.faults:
                if f.applies(path, model):
                    return f
        return None

    def _handler(self):
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args: Any) -> None:  # silence
                pass

            def _send(self, status: int, body: Any, raw: bytes | None = None) -> None:
                data = raw if raw is not None else json.dumps(body).encode("utf-8")
                self.send_response(status)
                self._send_extra()
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _send_extra(self) -> None:
                for name, value in self.extra.items():
                    self.send_header(name, value)

            def _on_messages(self) -> bool:
                return self.path.split("?")[0].startswith("/v1/messages")

            def _auth_value(self) -> str | None:
                """The ``Authorization`` value the call carries; on the Messages route a key in
                ``x-api-key`` is the same as a bearer one."""
                value = self.headers.get("Authorization")
                if value is None and self._on_messages() and server.messages_x_api_key:
                    key = self.headers.get("x-api-key")
                    return f"Bearer {key}" if key else None
                return value

            def _error(self, status: int, message: str, etype: str) -> None:
                if self._on_messages() and server.messages_error_envelope:
                    err = {
                        "type": MESSAGES_ERROR_TYPES.get(status, "api_error"),
                        "message": message,
                    }
                    self._send(status, {"type": "error", "error": {**err, "code": etype}})
                    return
                self._send(status, {"error": {"message": message, "type": etype}})

            def do_GET(self) -> None:
                self.extra = {}
                path = self.path.split("?")[0]
                server.requests.append({"method": "GET", "path": path})
                if server.latency_ms:
                    time.sleep(server.latency_ms / 1000)
                fault = server._find_fault(path, None)
                if fault and self._apply_fault(fault):
                    return
                if path.startswith("/v1/") and self._refused():
                    return
                if path == "/v1/models":
                    data = []
                    for m in server.models:
                        entry: dict[str, Any] = {
                            "id": m,
                            "object": "model",
                            "created": 0,
                            "owned_by": "fake",
                        }
                        if server.context_of(m) is not None:
                            entry["max_model_len"] = server.context_of(m)
                        data.append(entry)
                    self._send(200, {"object": "list", "data": data})
                elif path in ("/_fake/traceparents", "/_fake/requests"):
                    # what each POST whose body holds ``marker`` carried (its traceparent, or the
                    # body itself): for a check of a gateway in front of this server (ADR-0047)
                    marker = self.path.partition("?marker=")[2]
                    seen = [
                        r.get("traceparent", []) if path == "/_fake/traceparents" else r["body"]
                        for r in list(server.requests)
                        if marker and r["method"] == "POST" and marker in json.dumps(r["body"])
                    ]
                    self._send(200, {"requests": seen})
                elif path == "/health":
                    self._send(200, {"status": "ok"})
                else:
                    self._error(404, f"no route {path}", "not_found")

            def _refused(self) -> bool:
                verdict = server.admit(self._auth_value(), self.path.split("?")[0])
                if verdict is None:
                    return False
                status, message = verdict
                etype = {401: "auth_error", 429: "rate_limit_exceeded"}.get(status, "gateway_error")
                self._error(status, message, etype)
                return True

            def _out_of_scope(self, model: Any) -> bool:
                verdict = server.scope(self._auth_value(), model)
                if verdict is None:
                    return False
                self._error(*verdict, "key_model_access_denied")
                return True

            def _gated(self, path: str, model: Any) -> bool:
                verdict = server.gate(self.headers, path, model)
                if verdict is None:
                    return False
                if isinstance(verdict[1], dict):  # an error object, sent as it is
                    self._send(verdict[0], {"error": verdict[1]})
                    return True
                self._error(*verdict, "gateway_admission")
                return True

            def _apply_fault(self, fault: Fault) -> bool:
                if fault.kind == "http_error":
                    self._error(fault.status, "injected fault", "fault")
                    return True
                if fault.kind == "malformed":
                    self._send(200, None, raw=b"<<not json>>")
                    return True
                if fault.kind == "bad_shape":
                    self._send(200, {"unexpected": True})
                    return True
                if fault.kind == "drop":
                    self.close_connection = True
                    self.wfile.flush()
                    self.connection.close()
                    return True
                if fault.kind == "hang":
                    time.sleep(fault.hang_s)
                return False

            def do_POST(self) -> None:
                self.extra = {}
                path = self.path.split("?")[0]
                raw = (self.headers.get("Content-Length") or "0").strip()
                # str.isdigit() alone accepts "²", which int() refuses
                if not (raw.isascii() and raw.isdigit()):
                    self.close_connection = True
                    self._error(400, "invalid Content-Length", "invalid_request_error")
                    return
                n = int(raw)
                if n > MAX_BODY_BYTES:  # never read it: the connection is closed after the answer
                    self.close_connection = True
                    self._error(413, f"request body over {MAX_BODY_BYTES} bytes", "too_large")
                    return
                try:
                    req = json.loads(self.rfile.read(n) or b"{}")
                except ValueError:
                    self._error(400, "invalid JSON", "invalid_request_error")
                    return
                model = req.get("model") if isinstance(req, dict) else None
                entry = {"method": "POST", "path": path, "body": req}
                if traced := self.headers.get_all("traceparent"):
                    entry["traceparent"] = traced
                server.requests.append(entry)
                if server.latency_ms:
                    time.sleep(server.latency_ms / 1000)
                fault = server._find_fault(path, model)
                if fault and self._apply_fault(fault):
                    return
                if self._refused() or self._out_of_scope(model) or self._gated(path, model):
                    return
                if path not in (
                    "/v1/messages",
                    "/v1/chat/completions",
                    "/v1/completions",
                    "/v1/embeddings",
                    "/v1/systemone",
                ):
                    self._error(404, f"no route {path}", "not_found")
                    return
                if model not in server.models:
                    self._error(404, f"model {model!r} not served", "model_not_found")
                    return
                if path == "/v1/messages":
                    self._messages(req, model)
                    return
                if (path == "/v1/systemone") != (model in server.decision_models):
                    # a decision model answers /v1/systemone only; a chat model has no such route
                    self._error(
                        501 if model in server.decision_models else 404,
                        f"{path} is not served by model {model!r}",
                        "not_implemented" if model in server.decision_models else "not_found",
                    )
                    return
                if path == "/v1/systemone":
                    questions = req.get("questions")
                    if not isinstance(questions, dict):
                        self._error(400, "questions must be an object", "invalid_request_error")
                        return
                    answers = {
                        qid: {
                            "type": "noul",
                            "noul": decision_noul(
                                str((q or {}).get("instructions", "")), server.decision_rules
                            ),
                        }
                        for qid, q in questions.items()
                    }
                    n = sum(
                        len(str((q or {}).get("instructions", "")).split())
                        for q in questions.values()
                    )
                    self._send(
                        200,
                        {
                            "answers": answers,
                            "usage": {"input_tokens": n, "output_tokens": len(answers)},
                        },
                    )
                    return
                if path == "/v1/embeddings":
                    inp = req.get("input", [])
                    inputs = [inp] if isinstance(inp, str) else list(inp)
                    data = [
                        {
                            "object": "embedding",
                            "index": i,
                            "embedding": embed_vector(str(t), server.embed_dim),
                        }
                        for i, t in enumerate(inputs)
                    ]
                    self._send(200, {"object": "list", "data": data, "model": model})
                    return
                if path == "/v1/completions":
                    text, _ = server.reply_for(str(req.get("prompt", "")), req)
                    self._send(
                        200,
                        {
                            "id": "cmpl-fake",
                            "object": "text_completion",
                            "model": model,
                            "choices": [{"index": 0, "text": text, "finish_reason": "stop"}],
                            "usage": _usage(str(req.get("prompt", "")), text),
                        },
                    )
                    return
                refusal, self.extra = server.account(self.headers, path, req)
                if refusal:
                    self._send(refusal[0], {"error": refusal[1]})
                    return
                msgs = req.get("messages") or []
                last_user = next(
                    (str(m.get("content", "")) for m in reversed(msgs) if m.get("role") == "user"),
                    "",
                )
                text, lp = server.reply_for(last_user, req)
                calls, used = directions(req)
                if not calls and (first := _tool_turn(req)):
                    calls = (first,)
                if req.get("stream"):
                    self._stream(model, text, calls)
                    return
                choice: dict[str, Any] = {
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop",
                }
                if calls:
                    made = [
                        {
                            "id": f"call_fake_{i}",
                            "type": "function",
                            "function": {"name": n, "arguments": json.dumps(TOOL_ARGUMENTS)},
                        }
                        for i, n in enumerate(calls, 1)
                    ]
                    choice["message"] = {"role": "assistant", "content": None, "tool_calls": made}
                    choice["finish_reason"] = "tool_calls"
                if req.get("logprobs") and lp is not None:
                    toks = text.split() or [text]
                    choice["logprobs"] = {
                        "content": [{"token": t, "logprob": lp, "top_logprobs": []} for t in toks]
                    }
                self._send(
                    200,
                    {
                        "id": "chatcmpl-fake",
                        "object": "chat.completion",
                        "model": model,
                        "choices": [choice],
                        "usage": _usage(last_user, text)
                        if used is None
                        else {
                            "prompt_tokens": used[0],
                            "completion_tokens": used[1],
                            "total_tokens": sum(used),
                        },
                    },
                )

            def _messages(self, req: dict, model: str) -> None:
                """``POST /v1/messages``: the Messages protocol over the same canned replies."""
                msgs = req.get("messages")
                if not isinstance(req.get("max_tokens"), int) or isinstance(
                    req.get("max_tokens"), bool
                ):
                    self._error(400, "max_tokens is required", "invalid_request")
                    return
                if not isinstance(msgs, list) or not msgs:
                    self._error(400, "messages must be a non-empty list", "invalid_request")
                    return

                def text_of(content: Any) -> str:
                    if isinstance(content, str):
                        return content
                    return " ".join(
                        str(b.get("text", "")) for b in content or [] if b.get("type") == "text"
                    )

                last_user = next(
                    (text_of(m.get("content")) for m in reversed(msgs) if m.get("role") == "user"),
                    "",
                )
                has_result = any(
                    isinstance(m.get("content"), list)
                    and any(b.get("type") == "tool_result" for b in m["content"])
                    for m in msgs
                )
                tools = req.get("tools") or []
                tool = None if has_result or not tools else str(tools[0].get("name") or "tool")
                text, _ = server.reply_for(last_user, req)
                usage = {"input_tokens": len(last_user.split()), "output_tokens": len(text.split())}
                stop = "tool_use" if tool else server.messages_stop_reason
                blocks: list[dict[str, Any]] = [{"type": "text", "text": text}]
                if tool:
                    blocks = [{"type": "tool_use", "id": "toolu_fake_1", "name": tool,
                               "input": TOOL_ARGUMENTS}]  # fmt: skip
                head = {"id": "msg_fake", "type": "message", "role": "assistant", "model": model}
                if not req.get("stream"):
                    self._send(200, {**head, "content": blocks, "stop_reason": stop,
                                     "stop_sequence": None, "usage": usage})  # fmt: skip
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()

                def emit(doc: dict[str, Any]) -> None:
                    self.wfile.write(f"event: {doc['type']}\ndata: {json.dumps(doc)}\n\n".encode())

                emit({"type": "message_start", "message": {**head, "content": [], "stop_reason": None,
                                                          "stop_sequence": None,
                                                          "usage": {"input_tokens": usage["input_tokens"],
                                                                    "output_tokens": 1}}})  # fmt: skip
                if tool:
                    start = {"type": "tool_use", "id": "toolu_fake_1", "name": tool, "input": {}}
                    emit({"type": "content_block_start", "index": 0, "content_block": start})
                    args = json.dumps(TOOL_ARGUMENTS)
                    for part in (args[:6], args[6:]):
                        emit({"type": "content_block_delta", "index": 0,
                              "delta": {"type": "input_json_delta", "partial_json": part}})  # fmt: skip
                else:
                    emit({"type": "content_block_start", "index": 0,
                          "content_block": {"type": "text", "text": ""}})  # fmt: skip
                    for piece in text.split(" ") or [text]:
                        emit({"type": "content_block_delta", "index": 0,
                              "delta": {"type": "text_delta", "text": piece + " "}})  # fmt: skip
                emit({"type": "content_block_stop", "index": 0})
                emit({"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None},
                      "usage": {"output_tokens": usage["output_tokens"]}})  # fmt: skip
                emit({"type": "message_stop"})
                self.close_connection = True

            def _stream(self, model: str, text: str, calls: tuple[str, ...] = ()) -> None:
                self.send_response(200)
                self._send_extra()
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                args = json.dumps(TOOL_ARGUMENTS)
                for i, name in enumerate(calls):
                    first = {"index": i, "id": f"call_fake_{i + 1}", "type": "function",
                             "function": {"name": name, "arguments": ""}}  # fmt: skip
                    for part in (
                        first,
                        *({"index": i, "function": {"arguments": a}} for a in (args[:6], args[6:])),
                    ):
                        ch = {"choices": [{"index": 0, "delta": {"tool_calls": [part]}}]}
                        self.wfile.write(f"data: {json.dumps(ch)}\n\n".encode())
                for piece in [] if calls else text.split(" ") or [text]:
                    ch = {"choices": [{"index": 0, "delta": {"content": piece + " "}}]}
                    self.wfile.write(f"data: {json.dumps(ch)}\n\n".encode())
                stop = "tool_calls" if calls else "stop"
                done = {"choices": [{"index": 0, "delta": {}, "finish_reason": stop}]}
                self.wfile.write(f"data: {json.dumps(done)}\n\ndata: [DONE]\n\n".encode())
                self.close_connection = True

        return Handler


def _usage(prompt: str, completion: str) -> dict[str, int]:
    p, c = len(prompt.split()), len(completion.split())
    return {"prompt_tokens": p, "completion_tokens": c, "total_tokens": p + c}


def _loopback(host: str) -> bool:
    import ipaddress

    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the fake OpenAI-compatible server.")
    ap.add_argument("--host", default=LOOPBACK)
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--model", action="append", default=[])
    ap.add_argument("--latency-ms", type=float, default=0.0)
    ap.add_argument(
        "--allow-any-host",
        action="store_true",
        help="allow a --host other than loopback (the API has no authentication: a container only)",
    )
    args = ap.parse_args(argv)
    if not _loopback(args.host) and not args.allow_any_host:
        print(
            f"fake openai server: refusing to listen on {args.host!r}, which is not loopback: the "
            "fake has no authentication; pass --allow-any-host inside a container only",
            file=sys.stderr,
        )
        return 2
    srv = FakeOpenAIServer(
        models=args.model or None, latency_ms=args.latency_ms, host=args.host, port=args.port
    )
    print(f"fake openai server listening on {srv.url}", flush=True)
    with contextlib.suppress(KeyboardInterrupt):
        srv._httpd.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
