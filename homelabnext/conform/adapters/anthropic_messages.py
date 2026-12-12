# SPDX-License-Identifier: Apache-2.0
"""A small stdlib client for the Anthropic Messages caller route of an LLM gateway (ADR-0058).

``MessagesClient(base_url, key=...)`` posts one ``/v1/messages`` request and returns the raw
answer (:class:`MessagesReply`: status, headers, body) without judging it, so a conformance check
can look at the status and the error envelope of a refusal as closely as at a success.  The key
is read at request time from ``key`` (a callable), never held; ``auth`` says how it is sent:

* ``key``: the ``x-api-key`` header (what an Anthropic SDK sends),
* ``bearer``: ``Authorization: Bearer`` (what Claude Code sends with ``ANTHROPIC_AUTH_TOKEN``),
* ``bad``: ``x-api-key`` with a value that is no key,
* ``none``: no key at all.

Plain ``http`` to a host that is not loopback is refused unless ``allow_plaintext=True`` (the
lab's gateway speaks http on its own segment); a request goes over :mod:`http.client` straight to
the endpoint, follows no redirect and reads no proxy from the environment; the answer is read up
to ``max_bytes``.
"""

from __future__ import annotations

import http.client
import json
import ssl
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from homelabnext._http import DEFAULT_MAX_BYTES, ResponseTooLarge, check_plaintext, read_bounded

__all__ = ["BAD_KEY", "MessagesClient", "MessagesError", "MessagesReply"]

#: a value that is no gateway key (a gateway that wants a prefix still parses it)
BAD_KEY = "sk-bf-fake-not-a-key-0000"
AUTH_STYLES = ("key", "bearer", "bad", "none")


class MessagesError(Exception):
    """The request could not be made or its answer not read (transport, size), never a refusal:
    a refusal is a :class:`MessagesReply` with an error status."""


@dataclass(frozen=True)
class MessagesReply:
    status: int
    headers: Mapping[str, str]
    body: bytes

    def json(self) -> dict[str, Any]:
        """The body as the JSON object it must be."""
        try:
            doc = json.loads(self.body)
        except ValueError as exc:
            raise AssertionError(
                f"HTTP {self.status}: the body is not JSON: {self.body[:160]!r}"
            ) from exc
        if not isinstance(doc, dict):
            raise AssertionError(f"HTTP {self.status}: the body is not an object")
        return doc

    def events(self) -> list[tuple[str, dict[str, Any]]]:
        """The body as server-sent events: ``(event name, data object)`` pairs in order.  The
        name must equal the data's ``type`` (the Messages stream's own rule)."""
        out: list[tuple[str, dict[str, Any]]] = []
        for block in self.body.decode("utf-8", "replace").strip().split("\n\n"):
            name = data = ""
            for line in block.split("\n"):
                if line.startswith("event:"):
                    name = line[6:].strip()
                elif line.startswith("data:"):
                    data = line[5:].strip()
            try:
                doc = json.loads(data)
            except ValueError as exc:
                raise AssertionError(f"event {name!r}: data is not JSON: {data[:120]!r}") from exc
            if not isinstance(doc, dict) or doc.get("type") != name:
                raise AssertionError(
                    f"event {name!r}: data type is {doc.get('type') if isinstance(doc, dict) else doc!r}"
                )
            out.append((name, doc))
        return out


class MessagesClient:
    def __init__(
        self,
        base_url: str,
        *,
        key: Callable[[], str | None] | None = None,
        timeout: float = 30.0,
        allow_plaintext: bool = False,
        max_bytes: int = 16 * DEFAULT_MAX_BYTES,
    ):
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must be an http(s) URL supplied by the caller")
        check_plaintext(base_url, credentials=key is not None, allow_plaintext=allow_plaintext)
        self._base = base_url.rstrip("/")
        self._key = key
        self._timeout = timeout
        self._max = max_bytes

    def __repr__(self) -> str:
        return "MessagesClient(<endpoint>)"

    def post(
        self,
        body: Mapping[str, Any] | bytes,
        *,
        auth: str = "key",
        fields: Sequence[tuple[str, str]] = (),
        path: str = "/v1/messages",
    ) -> MessagesReply:
        """POST ``body`` (a JSON object, or raw bytes) to ``path`` with the key sent as ``auth``
        says and ``fields`` as extra header fields (each its own field)."""
        if auth not in AUTH_STYLES:
            raise ValueError(f"auth is one of {AUTH_STYLES}")
        for name, value in fields:
            if not (name.isascii() and name.replace("-", "").isalnum()):
                raise ValueError(f"header field name {name!r} is not a token")
            if any(c in value for c in "\r\n\0"):
                raise ValueError(f"header field {name} carries a line break")
        head = [("Content-Type", "application/json"), ("anthropic-version", "2023-06-01")]
        token = self._key() if self._key is not None else None
        if auth == "key" and token:
            head.append(("x-api-key", token))
        elif auth == "bearer" and token:
            head.append(("Authorization", f"Bearer {token}"))
        elif auth == "bad":
            head.append(("x-api-key", BAD_KEY))
        data = body if isinstance(body, bytes) else json.dumps(body).encode("utf-8")
        parts = urllib.parse.urlsplit(self._base + path)
        conn: http.client.HTTPConnection
        if parts.scheme == "https":
            conn = http.client.HTTPSConnection(
                parts.hostname or "", parts.port, timeout=self._timeout,
                context=ssl.create_default_context(),
            )  # fmt: skip
        else:
            conn = http.client.HTTPConnection(
                parts.hostname or "", parts.port, timeout=self._timeout
            )
        try:
            conn.putrequest("POST", parts.path, skip_accept_encoding=True)
            for name, value in [*head, ("Content-Length", str(len(data))), *fields]:
                conn.putheader(name, value if value.isascii() else value.encode("utf-8"))
            conn.endheaders(data)
            resp = conn.getresponse()
            try:
                raw = read_bounded(resp, self._max)
            except ResponseTooLarge as exc:
                raise MessagesError(f"{path}: {exc}") from None
            return MessagesReply(resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw)
        except (http.client.HTTPException, OSError) as exc:
            raise MessagesError(f"transport error: {type(exc).__name__}") from exc
        finally:
            conn.close()
