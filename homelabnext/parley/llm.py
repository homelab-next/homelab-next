# SPDX-License-Identifier: Apache-2.0
"""The model client: the common subset of the OpenAI-compatible chat API (ADR-0059 decision 5).

One request shape for every engine: ``POST /v1/chat/completions`` with ``model``, ``messages``,
``tools`` and ``stream``; no grammar, response format, parallel-call switch or engine-specific
field. A streamed answer (``text/event-stream``) and a plain JSON answer are both read. The engine
is two settings (``llm.service`` resolved through the registry, ``llm.model``); there is no engine
code here.

Everything the model server sends is untrusted: the reply is read up to ``max_bytes``, text is
capped, at most :data:`MAX_CALLS` tool calls are kept, and a tool-call delta that is not the
documented shape is a :class:`ModelError` (a short fixed phrase, never the server's words). The
first token has its own deadline, the whole answer another; the key goes in one ``Authorization``
header and is never in an error, a repr or a log line. A key is sent only over loopback ``http``
or ``https`` (``check_plaintext``); there is no redirect and no proxy (``http.client`` follows
none and reads no environment).
"""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from homelabnext._http import check_plaintext
from homelabnext.parley.cancel import Cancel
from homelabnext.parley.mcp_client import _retime, read_bounded
from homelabnext.registry import ResolutionError, Resolver

__all__ = [
    "ModelClient",
    "ModelError",
    "ModelReply",
    "ModelTool",
    "ModelUnavailable",
    "RawToolCall",
    "resolve_model_url",
]

MAX_CALLS = 8
CONTENT_CAP = 8192
NAME_CAP = 96
ARGS_CAP = 4096
_DONE = object()


class ModelError(Exception):
    """The model server answered something that is not an OpenAI-shaped reply."""


class ModelUnavailable(ModelError):
    """The model server is down, refused, or ran past its deadline."""


@dataclass(frozen=True)
class RawToolCall:
    """A tool call as the model wrote it: untrusted text, to be checked by ``dispatch``."""

    call_id: str
    name: str
    arguments: str  # JSON text as assembled from the deltas; ``None`` marked by ``oversize``
    oversize: bool = False


@dataclass(frozen=True)
class ModelReply:
    content: str
    tool_calls: tuple[RawToolCall, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class ModelTool:
    name: str
    description: str
    parameters: Mapping[str, Any]

    def as_request(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": dict(self.parameters),
            },
        }


def _abort(conn: http.client.HTTPConnection) -> None:
    """Barge-in: no new connection, and the open one shut down so a blocked read ends."""
    conn.auto_open = 0
    sock = conn.sock
    if sock is not None:
        sock.shutdown(socket.SHUT_RDWR)


def resolve_model_url(service: str, resolver: Resolver) -> str:
    """The base URL of the registry row ``service`` (a row of the inference capability): the
    address comes from the registry or its override variable, never from PARLEY's settings.

    A primary row answers by its capability, not by its row name (ADR-0039 decision 2), so a
    primary is resolved by :meth:`Resolver.resolve` of its capability; an ``eval`` or
    ``retiring`` row (PARLEY's own voice, for one) by its name."""
    try:
        registry = resolver.registry
        primary = registry.row(service, "primary") if registry is not None else None
        if primary is not None:
            endpoint = resolver.resolve(primary.capability)
        elif registry is not None:
            endpoint = resolver.resolve_row(service)
        else:
            endpoint = resolver.resolve(service)
    except ResolutionError:
        raise ModelUnavailable("the model service does not resolve") from None
    return endpoint.url


def _str(value: Any, cap: int) -> str:
    if not isinstance(value, str):
        raise ModelError("the model's answer is not the expected shape")
    return value[:cap]


class _Assembly:
    """The text and tool calls of one answer, assembled from deltas (or one whole message)."""

    def __init__(self) -> None:
        self.content: list[str] = []
        self.size = 0
        self.calls: dict[int, dict[str, Any]] = {}

    def text(self, value: Any) -> None:
        if value is None:
            return
        piece = _str(value, CONTENT_CAP)
        room = CONTENT_CAP - self.size
        if room > 0:
            self.content.append(piece[:room])
            self.size += min(len(piece), room)

    def call(self, row: Any) -> None:
        if not isinstance(row, dict):
            raise ModelError("the model's answer is not the expected shape")
        index = row.get("index", len(self.calls))
        if type(index) is not int or not 0 <= index < MAX_CALLS:
            raise ModelError("the model's answer is not the expected shape")
        slot = self.calls.setdefault(
            index, {"id": "", "name": "", "args": [], "size": 0, "over": False}
        )
        if row.get("id") is not None:
            slot["id"] = _str(row["id"], 64)
        fn = row.get("function")
        if fn is None:
            return
        if not isinstance(fn, dict):
            raise ModelError("the model's answer is not the expected shape")
        if fn.get("name") is not None:
            slot["name"] = (slot["name"] + _str(fn["name"], NAME_CAP))[:NAME_CAP]
        if fn.get("arguments") is not None:
            piece = _str(fn["arguments"], ARGS_CAP + 1)
            slot["size"] += len(piece)
            if slot["size"] > ARGS_CAP:
                slot["over"] = True
            elif not slot["over"]:
                slot["args"].append(piece)

    def delta(self, d: Any) -> bool:
        """Add one ``delta`` or ``message`` object; True when it carried anything."""
        if not isinstance(d, dict):
            raise ModelError("the model's answer is not the expected shape")
        calls = d.get("tool_calls")
        if calls is not None and not isinstance(calls, list):
            raise ModelError("the model's answer is not the expected shape")
        self.text(d.get("content"))
        for row in calls or ():
            self.call(row)
        return bool(d.get("content")) or bool(calls)

    def reply(self) -> ModelReply:
        calls = tuple(
            RawToolCall(s["id"], s["name"], "" if s["over"] else "".join(s["args"]), s["over"])
            for _, s in sorted(self.calls.items())
        )
        return ModelReply("".join(self.content), calls)


class ModelClient:
    def __init__(
        self,
        base_url: str,
        model: str,
        api_key: str,
        *,
        ca_file: str | None = None,
        max_bytes: int = 262144,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        parts = urllib.parse.urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname or parts.username:
            raise ModelUnavailable("the model endpoint is not an http(s) address")
        try:
            check_plaintext(base_url, credentials=True, allow_plaintext=False)
        except ValueError:
            raise ModelUnavailable("the key is not sent over plain http beyond loopback") from None
        self._parts = parts
        self._base = parts.path.rstrip("/")
        self._model = model
        self._key = api_key
        self._ca = ca_file
        self._max = max_bytes
        self._clock = clock

    def __repr__(self) -> str:
        return "ModelClient(<endpoint>)"

    def _connect(self, timeout_s: float) -> http.client.HTTPConnection:
        host, port = self._parts.hostname or "", self._parts.port
        if self._parts.scheme == "https":
            ctx = ssl.create_default_context(cafile=self._ca)
            return http.client.HTTPSConnection(host, port, timeout=timeout_s, context=ctx)
        return http.client.HTTPConnection(host, port, timeout=timeout_s)

    def chat(
        self,
        messages: Sequence[Mapping[str, Any]],
        tools: Sequence[ModelTool],
        *,
        first_token_s: float,
        turn_s: float,
        cancel: Cancel | None = None,
    ) -> ModelReply:
        """One model round. ``first_token_s`` bounds the wait for the first token (or the whole
        answer when it is not streamed), ``turn_s`` the whole round. When ``cancel`` is set the
        open request is shut down and the round ends as :class:`ModelUnavailable`."""
        body = {"model": self._model, "messages": list(messages), "stream": True}
        if tools:
            body["tools"] = [t.as_request() for t in tools]
        started = self._clock()
        conn = self._connect(min(first_token_s, turn_s))
        unwatch = cancel.watch(lambda: _abort(conn)) if cancel is not None else None
        try:
            return self._round(conn, body, started, first_token_s, turn_s)
        except TimeoutError:
            raise ModelUnavailable("the model did not answer in time") from None
        except ssl.SSLError:
            raise ModelUnavailable("the model's certificate was refused") from None
        except (OSError, http.client.HTTPException):
            raise ModelUnavailable("the model could not be reached") from None
        finally:
            if unwatch is not None:
                unwatch()
            conn.close()

    def _round(
        self,
        conn: http.client.HTTPConnection,
        body: dict[str, Any],
        started: float,
        first_token_s: float,
        turn_s: float,
    ) -> ModelReply:
        headers = {
            "Content-Type": "application/json",
            "Accept": "text/event-stream, application/json",
            "Authorization": f"Bearer {self._key}",
        }
        conn.request("POST", f"{self._base}/v1/chat/completions", json.dumps(body), headers)
        sock = conn.sock  # getresponse drops conn.sock when the server will close
        resp = conn.getresponse()
        if resp.status != 200:
            raise ModelUnavailable(f"the model server answered HTTP {resp.status}")
        ctype = (resp.getheader("Content-Type") or "").split(";")[0].strip().lower()
        asm = _Assembly()
        if ctype == "text/event-stream":
            self._stream(sock, resp, asm, started, first_token_s, turn_s)
        else:
            raw = self._read_all(sock, resp, started, turn_s)
            self._whole(asm, raw)
        return asm.reply()

    def _left(self, started: float, limit_s: float) -> float:
        left = started + limit_s - self._clock()
        if left <= 0:
            raise ModelUnavailable("the model did not answer in time")
        return left

    def _read_all(self, sock: Any, resp: Any, started: float, turn_s: float) -> bytes:
        return read_bounded(
            resp,
            sock,
            self._max,
            ModelError("the model's answer is too large"),
            lambda: self._left(started, turn_s),
        )

    def _whole(self, asm: _Assembly, raw: bytes) -> None:
        try:
            doc = json.loads(raw)
            msg = doc["choices"][0]["message"]
        except (ValueError, RecursionError, KeyError, IndexError, TypeError):
            raise ModelError("the model's answer is not the expected shape") from None
        asm.delta(msg)

    def _stream(
        self,
        sock: Any,
        resp: Any,
        asm: _Assembly,
        started: float,
        first_token_s: float,
        turn_s: float,
    ) -> None:
        total = 0
        seen_token = False
        while True:
            limit = turn_s if seen_token else min(first_token_s, turn_s)
            _retime(sock, self._left(started, limit))
            line = resp.readline(65537)
            if not line:
                return  # the server closed the stream
            total += len(line)
            if len(line) > 65536 or total > self._max:
                raise ModelError("the model's answer is too large")
            if turn_s < self._clock() - started:
                raise ModelUnavailable("the model did not answer in time")
            text = line.decode("utf-8", "replace").strip()
            if not text.startswith("data:"):
                continue  # blank separators, comments, other SSE fields
            data = text[5:].strip()
            if data == "[DONE]":
                return
            try:
                doc = json.loads(data)
                choices = doc["choices"]
            except (ValueError, RecursionError, KeyError, TypeError):
                raise ModelError("the model's answer is not the expected shape") from None
            if not isinstance(choices, list):
                raise ModelError("the model's answer is not the expected shape")
            if choices and asm.delta(
                choices[0].get("delta") if isinstance(choices[0], dict) else None
            ):
                seen_token = True
