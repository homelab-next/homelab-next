# SPDX-License-Identifier: Apache-2.0
"""The few calls ``hnx exercise run`` makes to the emulation server (Caldera, ``/api/v2``).

The transport is injected: ``(method, path, body) -> (status, parsed JSON or None)``.  The API key
lives only inside :func:`http_transport`; no error raised here carries a request, a header or a
server's answer, only the method, the path and the status or the exception's type.
"""

from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from typing import Any

__all__ = [
    "KEY_ENV",
    "Caldera",
    "ServerError",
    "Transport",
    "check_key",
    "http_transport",
    "unencrypted",
]

#: the environment variable the key is read from when no key file is given
KEY_ENV = "HNX_CALDERA_KEY"
#: the stock atomic planner: one ability at a time per agent, in the adversary's order
ATOMIC_PLANNER = "aaa7c857-37a0-4c4a-85f7-4e9f7f30e31a"
#: the longest one call may take, and the largest answer read
CALL_LIMIT = 30.0
MAX_ANSWER = 8 * 1024 * 1024
_URL = re.compile(r"https?://(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(:\d{1,5})?/?\Z")

Transport = Callable[[str, str, "Mapping[str, Any] | None"], "tuple[int, Any]"]


class ServerError(Exception):
    """A call to the server failed or answered something unexpected."""


def check_key(text: str) -> str:
    """The key without surrounding blanks; refused (without showing it) when it cannot be one."""
    key = text.strip()
    if not key or not all("!" <= c <= "~" for c in key):
        raise ServerError("the API key is empty or holds a character a header cannot carry")
    return key


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # the key never follows a redirect to another host


def unencrypted(server: str) -> bool:
    """Plain http to another machine: the key crosses the network readable."""
    url = urllib.parse.urlsplit(server)
    host = url.hostname or ""
    if url.scheme != "http" or host == "localhost":
        return False
    try:
        return not ipaddress.ip_address(host).is_loopback
    except ValueError:
        return True


def _read(resp: Any, deadline: float, clock: Callable[[], float]) -> bytes:
    chunks, size = [], 0
    while chunk := resp.read1(65536):
        size += len(chunk)
        if size > MAX_ANSWER:
            raise ValueError("answer too large")
        if clock() > deadline:
            raise TimeoutError
        chunks.append(chunk)
    return b"".join(chunks)


def http_transport(server: str, key: str, clock: Callable[[], float] = time.monotonic) -> Transport:
    if not _URL.match(server):
        raise ServerError("--server is http(s)://host[:port], with no path and no login")
    base = server.rstrip("/")
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))

    def exchange(method: str, path: str, body: Mapping[str, Any] | None) -> tuple[int, Any]:
        deadline = clock() + CALL_LIMIT
        data = None if body is None else json.dumps(body).encode()
        headers = {"KEY": key, "Content-Type": "application/json"}
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with opener.open(req, timeout=CALL_LIMIT) as resp:
                raw = _read(resp, deadline, clock)
                return resp.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as exc:
            return exc.code, None

    def send(method: str, path: str, body: Mapping[str, Any] | None) -> tuple[int, Any]:
        # a socket timeout is per read: only waiting beside the call bounds the whole of it
        out: list[tuple[bool, Any]] = []

        def work() -> None:
            try:
                out.append((True, exchange(method, path, body)))
            except BaseException as exc:
                out.append((False, exc))

        worker = threading.Thread(target=work, daemon=True)
        worker.start()
        worker.join(CALL_LIMIT)
        if not out:
            raise TimeoutError
        done, value = out[0]
        if not done:
            raise value
        return value

    return send


class Caldera:
    def __init__(self, transport: Transport):
        self._send = transport

    def _call(self, method: str, path: str, body: Mapping[str, Any] | None = None) -> Any:
        try:
            status, doc = self._send(method, path, body)
        except Exception as exc:  # the text of a transport's error is never repeated
            raise ServerError(f"{method} {path}: {type(exc).__name__}") from None
        if not 200 <= status < 300:
            raise ServerError(f"{method} {path}: HTTP {status}")
        return doc

    def _get(self, path: str, kind: type) -> Any:
        doc = self._call("GET", path)
        if not isinstance(doc, kind):
            raise ServerError(f"GET {path}: not a JSON {kind.__name__}")
        return doc

    def version(self) -> str:
        return str(self._get("/api/v2/health", dict).get("version", ""))

    def agents(self) -> list[dict[str, Any]]:
        return self._get("/api/v2/agents", list)

    def ability(self, ability_id: str) -> dict[str, Any]:
        return self._get(f"/api/v2/abilities/{urllib.parse.quote(ability_id)}", dict)

    def create_ability(self, doc: Mapping[str, Any]) -> None:
        self._call("POST", "/api/v2/abilities", doc)

    def delete_ability(self, ability_id: str) -> None:
        self._call("DELETE", f"/api/v2/abilities/{ability_id}")

    def create_adversary(self, doc: Mapping[str, Any]) -> None:
        self._call("POST", "/api/v2/adversaries", doc)

    def delete_adversary(self, adversary_id: str) -> None:
        self._call("DELETE", f"/api/v2/adversaries/{adversary_id}")

    def create_operation(self, name: str, group: str, adversary_id: str) -> str:
        """A PAUSED operation; its id."""
        doc = self._call(
            "POST",
            "/api/v2/operations",
            {
                "name": name,
                "group": group,
                "adversary": {"adversary_id": adversary_id},
                "planner": {"id": ATOMIC_PLANNER},
                "state": "paused",
                "autonomous": 1,
                "auto_close": True,
                "obfuscator": "plain-text",
                "use_learning_parsers": False,
            },
        )
        if not isinstance(doc, dict) or not doc.get("id"):
            raise ServerError("POST /api/v2/operations: no operation id")
        return str(doc["id"])

    def operation(self, op_id: str) -> dict[str, Any]:
        return self._get(f"/api/v2/operations/{op_id}", dict)

    def links(self, op_id: str) -> list[dict[str, Any]]:
        return self._get(f"/api/v2/operations/{op_id}/links", list)

    def set_state(self, op_id: str, state: str) -> None:
        self._call("PATCH", f"/api/v2/operations/{op_id}", {"state": state})

    def discard_link(self, op_id: str, link_id: str) -> None:
        self._call("PATCH", f"/api/v2/operations/{op_id}/links/{link_id}", {"status": -2})

    def delete_operation(self, op_id: str) -> None:
        self._call("DELETE", f"/api/v2/operations/{op_id}")
