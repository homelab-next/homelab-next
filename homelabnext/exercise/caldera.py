# SPDX-License-Identifier: Apache-2.0
"""A small client for the adversary-emulation server's REST API (v2).

Only what the runner needs: health, the agent list and an agent's group, abilities, adversaries
and operations (create, read, change state, delete), and an operation's links.  Nothing here
decides what may be attacked; that is :mod:`homelabnext.exercise.guard`.

The client holds one credential, the API key, read from a file that only its owner may read (a
file readable by group or others is refused).  The key goes in the ``KEY`` header and nowhere
else: it is never put in a URL, an error message or a log line.  The URL is checked once, when
the client is made: plain ``http`` is accepted for a loopback host only (the same rule as the
other credentialed clients, :func:`homelabnext._http.check_plaintext`); any other host needs
``https``, verified against the system roots or a given CA file.  Redirects are not followed and
no proxy from the environment is used.  A 4xx or 5xx is an error and is not retried.
"""

from __future__ import annotations

import json
import re
import stat
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from homelabnext._http import ResponseTooLarge, check_plaintext, credential_opener, read_bounded

__all__ = ["CalderaClient", "CalderaError"]

_MAX_REPLY = 4 << 20
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,127}\Z")


class CalderaError(Exception):
    """The server refused, did not answer, or answered something unusable; or the client was
    configured unsafely.  The message never holds the API key.  ``status`` is the HTTP status
    when the server answered one."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


def _read_key(path: str | Path) -> str:
    p = Path(path)
    try:
        st = p.stat()
        if not stat.S_ISREG(st.st_mode):
            raise CalderaError(f"the key file {p} is not a regular file")
        if st.st_mode & 0o077:
            raise CalderaError(f"the key file {p} is readable by group or others; make it 0600")
        text = p.read_text(encoding="utf-8").strip()
    except OSError as exc:
        raise CalderaError(f"cannot read the key file {p}: {exc.strerror or exc}") from None
    except UnicodeDecodeError:
        raise CalderaError(f"the key file {p} is not text") from None
    if not text or any(c.isspace() for c in text):
        raise CalderaError(f"the key file {p} does not hold one key")
    return text


def _check_url(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise CalderaError("the server URL is http(s)://host[:port]")
    if parts.username or parts.password or parts.query or parts.fragment:
        raise CalderaError("the server URL holds no credential, query or fragment")
    if parts.path not in ("", "/"):
        raise CalderaError("the server URL has no path")
    try:
        check_plaintext(url, credentials=True, allow_plaintext=False)
    except ValueError:
        raise CalderaError(
            "plain http is accepted for a loopback host only; use https for any other"
        ) from None
    return f"{parts.scheme}://{parts.netloc}"


def _seg(value: str, what: str) -> str:
    if not isinstance(value, str) or not _ID.match(value):
        raise CalderaError(f"not a usable {what}: {value!r}")
    return value


class CalderaClient:
    """The calls the runner makes.  ``opener`` exists for tests (an object with ``open``)."""

    def __init__(
        self,
        base_url: str,
        key_file: str | Path,
        *,
        ca_file: str | Path | None = None,
        timeout: float = 15.0,
        opener: Any = None,
    ) -> None:
        self._base = _check_url(base_url)
        self._key = _read_key(key_file)
        self._timeout = timeout
        self._opener = opener or credential_opener(str(ca_file) if ca_file else None)

    def __repr__(self) -> str:  # never show the key
        return f"CalderaClient({self._base!r})"

    # -- transport ---------------------------------------------------------------------------

    def _call(self, method: str, path: str, body: Mapping[str, Any] | None = None) -> Any:
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(
            f"{self._base}/api/v2{path}",
            data=data,
            method=method,
            headers={
                "KEY": self._key,
                "Content-Type": "application/json",
                "Accept": "application/json",
            },
        )
        try:
            with self._opener.open(req, timeout=self._timeout) as resp:
                raw = read_bounded(resp, _MAX_REPLY)
        except urllib.error.HTTPError as exc:
            raise CalderaError(
                f"{method} {path}: the server answered {exc.code}", status=exc.code
            ) from None
        except (urllib.error.URLError, OSError, ResponseTooLarge) as exc:
            reason = getattr(exc, "reason", exc)
            raise CalderaError(
                f"{method} {path}: no usable answer ({type(reason).__name__})"
            ) from None
        if not raw.strip():
            return None
        try:
            return json.loads(raw)
        except ValueError:
            raise CalderaError(f"{method} {path}: the answer is not JSON") from None

    # -- calls -------------------------------------------------------------------------------

    def health(self) -> dict[str, Any]:
        doc = self._call("GET", "/health")
        if not isinstance(doc, dict):
            raise CalderaError("GET /health: unexpected answer")
        return doc

    def agents(self) -> list[dict[str, Any]]:
        doc = self._call("GET", "/agents")
        if not isinstance(doc, list) or not all(isinstance(a, dict) for a in doc):
            raise CalderaError("GET /agents: unexpected answer")
        return doc

    def set_agent_group(self, paw: str, group: str) -> None:
        self._call("PATCH", f"/agents/{_seg(paw, 'agent id')}", {"group": group})

    def put_ability(self, ability: Mapping[str, Any]) -> None:
        """Create or replace one ability by its id (so a leftover of a failed run is replaced)."""
        self._call("PUT", f"/abilities/{_seg(str(ability['ability_id']), 'ability id')}", ability)

    def delete_ability(self, ability_id: str) -> None:
        self._call("DELETE", f"/abilities/{_seg(ability_id, 'ability id')}")

    def create_adversary(self, adversary: Mapping[str, Any]) -> None:
        self._call("POST", "/adversaries", adversary)

    def delete_adversary(self, adversary_id: str) -> None:
        self._call("DELETE", f"/adversaries/{_seg(adversary_id, 'adversary id')}")

    def create_operation(self, operation: Mapping[str, Any]) -> dict[str, Any]:
        doc = self._call("POST", "/operations", operation)
        if not isinstance(doc, dict) or not isinstance(doc.get("id"), str):
            raise CalderaError("POST /operations: the answer has no operation id")
        return doc

    def operation(self, operation_id: str) -> dict[str, Any]:
        doc = self._call("GET", f"/operations/{_seg(operation_id, 'operation id')}")
        if not isinstance(doc, dict):
            raise CalderaError("GET /operations/<id>: unexpected answer")
        return doc

    def set_operation_state(self, operation_id: str, state: str) -> None:
        self._call("PATCH", f"/operations/{_seg(operation_id, 'operation id')}", {"state": state})

    def operation_links(self, operation_id: str) -> list[dict[str, Any]]:
        doc = self._call("GET", f"/operations/{_seg(operation_id, 'operation id')}/links")
        if not isinstance(doc, list) or not all(isinstance(x, dict) for x in doc):
            raise CalderaError("GET /operations/<id>/links: unexpected answer")
        return doc

    def delete_operation(self, operation_id: str) -> None:
        self._call("DELETE", f"/operations/{_seg(operation_id, 'operation id')}")
