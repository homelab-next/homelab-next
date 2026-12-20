# SPDX-License-Identifier: Apache-2.0
"""The private tier's door: who may see agent details, and the log of everyone who did.

``hnx status serve`` has no login of its own.  The private tier is served **only** when the hub is
configured with a trusted front door (``agents.yml`` ``private:`` naming a registry service whose
``front_door`` the edge adds), and then only to a request that passes every check, in order:

1. it arrives **from a trusted proxy address** (the edge's registry host; a local process talking
   to the loopback listener is not one);
2. it carries the front door's **shared-secret header** with the right value (constant-time
   compare; the edge adds it with ``header_up`` from the secret store, so a process that can reach
   the listener cannot forge the identity header below without also holding the secret);
3. it carries the **identity header** the forward-auth proxy sets: the person's username, the
   IdP's ``preferred_username`` claim as the auth proxy copies it (the platform's set,
   :data:`homelabnext.edge_identity.IDENTITY_HEADERS`: ``X-Auth-Request-Preferred-Username``;
   never ``X-Auth-Request-User``, the proxy's user-id claim, an email or ``sub`` by default);
4. that identity is in a **viewer group** (``X-Auth-Request-Groups``, ``,``-separated: the
   registry row's ``roles.viewer``, ADR-0034), or in one of the groups the caller names (the
   Approvals page's approver groups, :mod:`homelabnext.status.approvals`).

Anything missing, repeated or malformed is ``403`` -- fail closed -- and the reason is never
"open".  Every private view that is served is appended to the access log
(:class:`AccessLog`): who, which session or event, when.
"""

from __future__ import annotations

import hmac
import ipaddress
import json
import os
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from homelabnext.edge_identity import IDENTITY_HEADERS

from ..model import iso
from .config import FrontDoor

_IDENTITY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,127}$")
#: the separator of the groups header: the auth proxy sends one value per group and the edge's
#: copy joins them with ``,`` (group names never hold one: the registry's pattern refuses it)
GROUPS_SEPARATOR = IDENTITY_HEADERS.groups_separator


class _Headers(Protocol):
    def get_all(self, name: str, failobj: Any = None) -> list[str] | None: ...


@dataclass(frozen=True)
class Decision:
    allowed: bool
    user: str | None = None
    reason: str = ""


def _one(headers: _Headers, name: str) -> str | None:
    """The single value of a header; None when absent or sent more than once."""
    vals = headers.get_all(name) or []
    return vals[0].strip() if len(vals) == 1 else None


def _addr(text: str | None) -> str | None:
    try:
        return str(ipaddress.ip_address((text or "").strip("[]")))
    except ValueError:
        return None


def authorize(
    front_door: FrontDoor | None,
    client: str | None,
    headers: _Headers,
    *,
    groups: frozenset[str] | None = None,
) -> Decision:
    """The front-door decision for one request (see the module docstring).  ``groups``: the
    identity must be in one of them (default: the front door's viewer groups)."""
    if front_door is None or not front_door.secret:
        return Decision(False, reason="no trusted front door is configured")
    if _addr(client) not in front_door.trusted:
        return Decision(False, reason="not from a trusted proxy")
    sent = _one(headers, front_door.header)
    if sent is None or not hmac.compare_digest(sent.encode(), front_door.secret.encode()):
        return Decision(False, reason="front-door secret header missing or wrong")
    user = _one(headers, front_door.identity_header)
    if not user or not _IDENTITY_RE.match(user):
        return Decision(False, reason="no identity from the forward-auth proxy")
    sent_groups = _one(headers, front_door.groups_header) or ""
    need = front_door.viewer_groups if groups is None else groups
    # split on the separator only, exactly: a group is held only when one member equals it
    held = {g.strip() for g in sent_groups.split(GROUPS_SEPARATOR)}
    if not need or not (held & set(need)):
        which = "viewer" if groups is None else "required"
        return Decision(False, user=user, reason=f"identity is not in the {which} group")
    return Decision(True, user=user)


READ_CHUNK_BYTES = 64 * 1024
MAX_READ_BYTES = 16 * 1024 * 1024  # a view never reads more than this from the end of the log


class AccessLog:
    """Append-only JSONL of private-tier views: ``{"at", "user", "view", "session", "event"}``,
    plus, for the Approvals page's decisions, ``request``, ``decision``, ``outcome`` and
    ``reason``.

    One ``write`` per line on an ``O_APPEND`` descriptor (atomic for a line this size), fsynced,
    mode 0600.  Nothing here rewrites or truncates the file."""

    def __init__(self, path: str | Path, *, clock: Callable[[], float] = time.time):
        self.path = Path(path)
        self.clock = clock
        self._last: dict[tuple[str, str], float] = {}
        self._last_lock = threading.Lock()

    def append(
        self,
        user: str,
        view: str,
        *,
        session: str | None = None,
        event: str | None = None,
        **fields: str | None,
    ) -> dict[str, Any]:
        entry = {"at": iso(self.clock()), "user": user, "view": view}
        if session:
            entry["session"] = session
        if event:
            entry["event"] = event
        entry.update({k: v for k, v in fields.items() if v})
        line = (json.dumps(entry, sort_keys=True) + "\n").encode("utf-8")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        return entry

    def append_throttled(
        self, user: str, view: str, *, window_s: float = 3600.0
    ) -> dict[str, Any] | None:
        """:meth:`append` for a view that reloads itself (the HUD's home page, every 60 s): at
        most one line per ``(user, view)`` within ``window_s`` seconds of the last line this
        process wrote for that pair (None when the line is skipped).  The key is the person the
        front door named and a fixed view name, never anything the client chooses.  The memory is
        per process: a restart may log one extra line.  Refusals and decisions are never
        throttled; they call :meth:`append`."""
        key, now = (user, view), self.clock()
        with self._last_lock:
            last = self._last.get(key)
            if last is not None and 0 <= now - last < window_s:
                return None
            self._last[key] = now
        return self.append(user, view)

    def entries(self, limit: int = 500) -> list[Mapping[str, Any]]:
        """The newest ``limit`` entries, newest first (a corrupt line is skipped, not fatal).  The
        file is read from its end in bounded chunks, so a log grown by refused requests is never
        loaded whole."""
        out: list[Mapping[str, Any]] = []
        try:
            fh = self.path.open("rb")
        except FileNotFoundError:
            return out
        with fh:
            pos = fh.seek(0, os.SEEK_END)
            tail = b""
            read = 0
            while pos > 0 and len(out) < limit and read < MAX_READ_BYTES:
                step = min(READ_CHUNK_BYTES, pos)
                pos -= step
                fh.seek(pos)
                tail = fh.read(step) + tail
                read += step
                lines = tail.split(b"\n")
                tail = lines[0] if pos > 0 else b""  # the first piece may be cut: keep it for later
                complete = lines[1:] if pos > 0 else lines
                for raw in reversed(complete):
                    try:
                        out.append(json.loads(raw.decode("utf-8")))
                    except ValueError:
                        continue
                    if len(out) >= limit:
                        break
        return out[:limit]
