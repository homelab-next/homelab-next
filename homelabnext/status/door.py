# SPDX-License-Identifier: Apache-2.0
"""The one door of the hub's writes (ADR-0065 decision 2), and the closed list of them.

``POST /approvals/decide`` and every write beside it pass the checks here, in this order, the first
failure answering: the server's host guard; the front door and an approver group (``403``); a
username that is a canonical approver subject, never folded (``403``); a same-origin request
(:func:`same_origin`, ``403``); ``application/x-www-form-urlencoded`` (``415``) with a
``Content-Length`` (``411``) of at most the route's limit (``413``), holding only the route's
fields, each once (``400``), and all the ones it needs (``400``).  What is left is the route's own:
the values, its form token (``403``) and whether what the person saw still holds (``409``).

Every attempt is one line in the hub's access log, the route writing the accepted ones; a caller
who is not let in cannot make one fsynced line per request (:class:`~.serve.RefusalLimiter`).

:data:`WRITES` is the closed list: ``hnx status serve`` answers ``POST`` on a route of it that a
page site serves, and ``405`` to every other ``POST``.  Adding a route here needs an ADR of its own.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import urllib.parse
from collections.abc import Callable
from typing import Any

from homelabnext._http import content_length

from .agents.auth import AccessLog, Decision, authorize
from .agents.config import FrontDoor
from .serve import RefusalLimiter, host_header_name

Response = tuple[int, str, bytes, dict[str, str]]

DECIDE = "/approvals/decide"
DISPATCH = "/item/dispatch"
NOTIFY = "/settings/notify"
#: one proposal for the entries ticked on the memory page (ADR-0070 decision 14)
PICK = "/memory/pick"
#: a person's answer to a written question (ADR-0072 part 1)
ANSWER = "/question/answer"
CLOSE = "/alert/close"  # close one security alert with a reason (ADR-0072 part 2)
#: every ``POST`` the hub may ever answer (ADR-0065 decision 1).  A route on it that no page site
#: serves answers ``405`` like any other
WRITES = (DECIDE, "/item/dismiss", "/item/undo", DISPATCH, NOTIFY, PICK, ANSWER, CLOSE)

FORM_TYPE = "application/x-www-form-urlencoded"
TOKEN_TTL_S = 1800
TOKEN_RE = re.compile(r"^[0-9]{1,12}\.[0-9a-f]{64}$")
#: an approver subject as ``schemas/broker/approval`` takes it, and as the allowlist names it
SUBJECT_RE = re.compile(r"[a-z][a-z0-9._-]{0,63}")  # fullmatch: "$" would take a "\n"

_DEFAULT_PORTS = {"http": 80, "https": 443}


def text_response(code: int, message: str) -> Response:
    return code, "text/plain; charset=utf-8", (message + "\n").encode("utf-8"), {}


# ---------------------------------------------------------------- same origin
def origin_tuple(value: str | None) -> tuple[str, str, int] | None:
    """(scheme, host, port) of an http(s) origin or URL, the port made explicit; None for
    ``null``, other schemes and garbage."""
    try:
        parts = urllib.parse.urlsplit((value or "").strip())
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname:
        return None
    return scheme, parts.hostname.rstrip(".").lower(), port or _DEFAULT_PORTS[scheme]


def _host_port(value: str | None) -> tuple[str, int | None] | None:
    name = host_header_name(value)
    if name is None:
        return None
    try:
        return name.lower(), urllib.parse.urlsplit(f"//{value.strip()}").port  # type: ignore[union-attr]
    except ValueError:
        return None


def same_origin(headers: Any, public_origin: str | None = None) -> tuple[bool, str]:
    """True when a state-changing request comes from a page of this hub: its ``Origin`` (or,
    when absent, its ``Referer``) is ``public_origin`` -- scheme, host and port, compared
    exactly -- or, when no public origin is configured, names the ``Host`` it was sent to, host
    and port (a ``Host`` without a port matches the origin scheme's default port; the scheme
    itself cannot be checked behind a TLS-terminating proxy, which is why ``public_origin`` is
    the better setting).  ``Sec-Fetch-Site``, when sent, must be ``same-origin``.  No header at
    all is refused (fail closed); so is another port or scheme on the same hostname, which is
    another origin."""
    site = headers.get("Sec-Fetch-Site")
    if site is not None and site.strip().lower() != "same-origin":
        return False, "cross-site request"
    origin = headers.get("Origin")
    if origin is None:
        origin = headers.get("Referer")
        if origin is None:
            return False, "no Origin or Referer"
    got = origin_tuple(origin)
    if got is None:
        return False, "foreign Origin"
    if public_origin is not None:
        return (True, "") if got == origin_tuple(public_origin) else (False, "foreign Origin")
    host = _host_port(headers.get("Host"))
    if host is None or host[0] != got[1] or (host[1] or _DEFAULT_PORTS[got[0]]) != got[2]:
        return False, "foreign Origin"
    return True, ""


# ---------------------------------------------------------------- form tokens
def mac(key: bytes, issued: int, *bound: str) -> str:
    msg = "\n".join((str(issued), *bound))
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()


def mint(key: bytes, issued: int, *bound: str) -> str:
    """A form token: the issue time and an HMAC over it and ``bound``."""
    return f"{issued}.{mac(key, issued, *bound)}"


def verify(key: bytes, token: str, now: float, *bound: str) -> bool:
    """Whether ``token`` is :func:`mint`'s for ``bound`` and at most :data:`TOKEN_TTL_S` old."""
    if not TOKEN_RE.match(token):
        return False
    issued_s, got = token.split(".")
    issued = int(issued_s)
    if issued > now + 60 or now - issued > TOKEN_TTL_S:
        return False
    return hmac.compare_digest(got, mac(key, issued, *bound))


#: what a person is told when a write's form is not the one this hub process drew: the item key
#: is new at each start, and a form also ages out
STALE_FORM = "this page is out of date (the hub may have restarted): reload the page and try again"


# ---------------------------------------------------------------- the door
class Door:
    """The checks of a write for one hub: who is let in, from where, with what form."""

    def __init__(
        self,
        front_door: FrontDoor,
        approver_groups: Any,
        public_origin: str | None,
        issuer: str,
        *,
        access_log: AccessLog,
        refusals: RefusalLimiter,
        item_key: bytes,
        clock: Callable[[], float],
    ) -> None:
        """``item_key``: the key of the tokens of every write but a decision; never the key of
        the Approvals page's tokens."""
        self.front_door = front_door
        self.approver_groups = approver_groups
        self.public_origin = public_origin
        self.issuer = issuer
        self.access_log = access_log
        self.refusals = refusals
        self.clock = clock
        self._item_key = item_key

    def approver(self, client: str | None, headers: Any) -> Decision:
        return authorize(self.front_door, client, headers, groups=self.approver_groups)

    @staticmethod
    def subject(user: str) -> str | None:
        """The approver subject for the front door's ``user``: the username unchanged when it is
        canonical, else None (never folded: two spellings may be two accounts)."""
        return user if SUBJECT_RE.fullmatch(user) else None

    def attempt(self, client: str | None, headers: Any, **log: str | None) -> Attempt:
        """One ``POST``.  ``log``: the route's own fields of its access-log line, filled in as
        they become known."""
        return Attempt(self, client, headers, log)

    def refuse_host(
        self, client: str | None, headers: Any, view: str, code: int, reason: str
    ) -> Response:
        """A write refused before the form is read (the server's host guard), logged."""
        user = self.approver(client, headers).user or ""
        log_it, dropped = self.refusals.take(client or "-")
        if log_it:
            self.access_log.append(
                user, view, outcome="refused", reason=reason, suppressed=str(dropped or "")
            )
        return text_response(code, f"forbidden: {reason}")

    def item_token(
        self, route: str, item: str, occurrence: str, user: str, after: str = "", *more: str
    ) -> str:
        """The form token of a write on ``item``: bound to the route, the item, the occurrence
        the person saw, the person and, where the form names them, what follows."""
        bound = self._item_bound(route, item, occurrence, user, after, *more)
        return mint(self._item_key, int(self.clock()), bound)

    def item_token_ok(
        self,
        token: str,
        route: str,
        item: str,
        occurrence: str,
        user: str,
        after: str = "",
        *more: str,
    ) -> bool:
        bound = self._item_bound(route, item, occurrence, user, after, *more)
        return verify(self._item_key, token, self.clock(), bound)

    def _item_bound(
        self, route: str, item: str, occurrence: str, user: str, after: str = "", *more: str
    ) -> str:
        """The values of an item token as one string no other values give: an item's name may
        hold the line break that :func:`mac` puts between values.  A decision's token keeps the
        bytes it always had."""
        tail = [after, *more] if more else ([after] if after else [])
        return json.dumps([route, item, occurrence, self.issuer, user, *tail])


class Attempt:
    def __init__(
        self, door: Door, client: str | None, headers: Any, log: dict[str, str | None]
    ) -> None:
        self.door = door
        self.client = client
        self.headers = headers
        self.log = log
        self.decision = door.approver(client, headers)
        self.user = self.decision.user or ""

    def refuse(self, code: int, view: str, reason: str) -> Response:
        log_it, dropped = (
            (True, 0) if self.decision.allowed else self.door.refusals.take(self.client or "-")
        )
        if log_it:
            self.door.access_log.append(
                self.user,
                view,
                outcome="refused",
                reason=reason,
                suppressed=str(dropped or ""),
                **self.log,
            )
        return text_response(code, f"refused: {reason}")

    def form(
        self,
        view: str,
        read_body: Callable[[int], bytes],
        *,
        max_bytes: int,
        fields: frozenset[str],
        required: frozenset[str],
    ) -> Response | dict[str, str]:
        """The form's fields once every check of the door has passed, else the refusal."""
        if not self.decision.allowed:
            return self.refuse(403, view, "not an approver through the front door")
        if self.door.subject(self.user) is None:
            return self.refuse(403, view, "username is not a canonical approver subject")
        ok, why = same_origin(self.headers, self.door.public_origin)
        if not ok:
            return self.refuse(403, view, why)
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != FORM_TYPE:
            return self.refuse(415, view, "not a form")
        length = content_length(self.headers.get("Content-Length"))
        if length is None:  # absent, or not ASCII digits: refused (and logged), never parsed
            return self.refuse(411, view, "no Content-Length")
        if length > max_bytes:
            return self.refuse(413, view, "form too large")
        body = read_body(length)
        if len(body) < length:
            return self.refuse(400, view, "the form did not arrive whole")
        try:
            raw = body.decode("utf-8")
            form = urllib.parse.parse_qs(raw, keep_blank_values=True, strict_parsing=bool(raw))
        except (UnicodeDecodeError, ValueError):
            return self.refuse(400, view, "malformed form")
        if any(len(v) != 1 for v in form.values()) or not set(form) <= fields:
            return self.refuse(400, view, "unexpected or repeated form fields")
        out = {k: v[0] for k, v in form.items()}
        if not set(out) >= required:
            return self.refuse(400, view, "missing form fields")
        return out
