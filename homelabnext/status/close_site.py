# SPDX-License-Identifier: Apache-2.0
"""The hub's page side of "Close one alert" (ADR-0072 decision 9): the confirm page
``GET /hud/alert?item=KEY`` and ``POST /alert/close``.

The hub keeps nothing of its own: what can be closed is in its state file (the ``case-alerts``
source), what was closed is the ledger of the closer service (:mod:`.closer`).  The typed note
goes to the closer and is kept and shown nowhere here.  A ``GET`` never acts."""

from __future__ import annotations

import json
import os
import sys
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from homelabnext.case_alerts import NOTE_MAX, REASONS, note_of
from homelabnext.state import StateStore

from . import dispatch, door
from .closer import DIGEST, SAID, alert_of
from .hub import PREFIX
from .hud_words import esc
from .model import SourceSpec
from .render import shell_html, style_hash

__all__ = ["PAGE", "CloseSite"]

#: the confirm page; below ``/hud``, so judged like every withheld page
PAGE = "/hud/alert"
VIEW = "alert-close"
MAX_FORM_BYTES = 16384
FIELDS = frozenset({"token", "item", "occurrence", "reason", "note"})
REQUIRED = frozenset({"token", "item", "occurrence", "reason"})
_LIMITS: dict[str, Any] = {"max_bytes": MAX_FORM_BYTES, "fields": FIELDS, "required": REQUIRED}
BUTTON = "Close this alert"
#: under the listener's deadline for one connection, over the closer's for the broker
SEND_TIMEOUT_S = 50.0
_UNSENT = "broker-down"
_HEADERS = {
    "Content-Security-Policy": (
        f"default-src 'none'; style-src {style_hash()}; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "Referrer-Policy": "same-origin",
}
_WHAT = (
    "This closes this one alert in the case manager, with your name in its note. Nothing is "
    "deleted and nothing later is silenced. It can be opened again in the case manager."
)


class CloseSite:
    """``socket``: the closer's; ``state``: the hub's state file, read only."""

    def __init__(
        self,
        approvals: Any,
        specs: Sequence[SourceSpec],
        *,
        socket: str | os.PathLike[str],
        state: str | os.PathLike[str],
    ) -> None:
        self.approvals = approvals
        self.specs = {s.id: s for s in specs}
        self.socket = Path(socket)
        self.state = Path(state)
        self._read: tuple[tuple[int, int, int], Mapping[str, Any]] | None = None

    def _data(self) -> Mapping[str, Any]:
        """The hub's state, read anew only when the file changed: a list asks once per row."""
        found = self.state.stat()
        mark = (found.st_ino, found.st_mtime_ns, found.st_size)
        if self._read is None or self._read[0] != mark:
            self._read = (mark, StateStore(self.state, read_only=True).items())
        return self._read[1]

    def ready(self) -> bool:
        """Whether the closer's socket is there."""
        return dispatch.listening(self.socket)

    @staticmethod
    def away() -> tuple[str, bytes]:
        """The body of the ``405`` while the socket is missing."""
        return "text/plain; charset=utf-8", f"{SAID[_UNSENT]}\n".encode()

    def _of(self, key: str) -> tuple[str, Mapping[str, Any] | None]:
        try:
            return alert_of(self.specs, self._data(), key, self.approvals.clock())
        except Exception as exc:
            print(
                f"hnx status serve: close an alert: the hub's state cannot be read "
                f"({type(exc).__name__})",
                file=sys.stderr,
            )
            return "state-unreadable", None

    def closable(self, key: str) -> Mapping[str, Any] | None:
        """The alert's details where the reading ``key`` can be closed now, else None."""
        spec = self.specs.get(key.partition("/")[0])
        if spec is None or spec.mapping.get("builtin") != "case-alerts" or not self.ready():
            return None
        why, details = self._of(key)
        return None if why else details

    def closable_readings(self) -> set[tuple[str, str]]:
        """``(source, item)`` of every alert that can be closed now: what a list marks, with one
        read of the hub's state."""
        if not self.ready():
            return set()
        try:
            data = self._data()
        except Exception:
            return set()  # a list without the button; the alert's own page says why
        now, out = self.approvals.clock(), set()
        for name in data:
            if name.startswith(f"{PREFIX}/obs/"):
                source, _module, item = name.removeprefix(f"{PREFIX}/obs/").split("/", 2)
                key = name.removeprefix(f"{PREFIX}/obs/")
                if source in self.specs and not alert_of(self.specs, data, key, now)[0]:
                    out.add((source, item))
        return out

    def link(self, key: str) -> str:
        """The button of a page or a list: a link to the confirm page, empty where there is
        nothing to close.  It acts on nothing."""
        if self.closable(key) is None:
            return ""
        href = f"{PAGE}?" + urllib.parse.urlencode({"item": key})
        return f'<a class="btn" href="{esc(href)}">{BUTTON}</a>'

    def token(self, key: str, occurrence: str, user: str) -> str:
        return self.approvals.door().item_token(door.CLOSE, key, occurrence, user)

    def offer(self, key: str, user: str) -> dict[str, Any] | None:
        """What the app draws its form from; None where nothing can be closed.  ``user``: empty
        for a person who may not."""
        details = self.closable(key)
        if details is None or not user:
            return None
        return {
            "item": key,
            "occurrence": details["digest"],
            "token": self.token(key, details["digest"], user),
            "reasons": [{"value": v, "said": said} for v, (said, _) in REASONS.items()],
            "note_max": NOTE_MAX,
            "what": _WHAT,
        }

    # ---------------------------------------------------------------- GET /hud/alert
    def handle(
        self, route: str, query: str, doc: Mapping[str, Any], *, user: str, may: bool
    ) -> door.Response | None:
        if route != PAGE:
            return None
        q = {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}
        key = q.get("item", "")[:512]
        said = SAID.get(q.get("said", ""), "")
        source, _, rest = key.partition("/")
        out = ['<div class="hlist"><h2>', BUTTON, "</h2>"]
        if said:
            out.append(f'<p role="status"><b>{esc(said)}</b></p>')
        why, details = self._of(key) if source in self.specs else ("unknown-item", None)
        if details is not None:
            facts = (
                ("Alert", f"{details['id']}: {details.get('title', '')}"),
                ("Severity", details.get("severity", "")),
                ("Status", details.get("status", "")),
                ("When", details.get("first", "")),
            )
            rows = "".join(f"<dt>{w}</dt><dd>{esc(str(v))}</dd>" for w, v in facts if v)
            out.append(f'<dl class="facts">{rows}</dl>')
        if q.get("said") == "closed":
            pass  # the list is read again soon; no second press is offered here
        elif why:
            if not said:
                out.append(f'<p class="calm">{esc(SAID[why])}</p>')
        elif not may:
            out.append('<p class="calm">Only an approver can close an alert.</p>')
        elif not self.ready():
            out.append(f'<p class="calm">{esc(SAID[_UNSENT])}</p>')
        else:
            assert details is not None
            out.append(self._form(key, details["digest"], user))
        here = urllib.parse.urlencode({"source": source, "item": rest.partition("/")[2]})
        out.append(f'<p><a href="/hud/list?{esc(here)}">back to the reading</a></p></div>')
        html = shell_html(
            doc,
            BUTTON,
            "".join(out),
            nav="<nav><h1>Status</h1></nav>",
            body_class="hudp",
        )
        return 200, "text/html; charset=utf-8", html.encode("utf-8", "backslashreplace"), _HEADERS

    def _form(self, key: str, occurrence: str, user: str) -> str:
        hidden = "".join(
            f'<input type="hidden" name="{n}" value="{esc(v)}">'
            for n, v in (
                ("token", self.token(key, occurrence, user)),
                ("item", key),
                ("occurrence", occurrence),
            )
        )
        reasons = "".join(
            f'<p><label><input type="radio" name="reason" value="{v}" required> {esc(said)}'
            "</label></p>"
            for v, (said, _) in REASONS.items()
        )
        return (
            f'<form method="post" action="{door.CLOSE}">{hidden}<p>{esc(_WHAT)}</p>{reasons}'
            f'<p><label>Note, if you want one<br><textarea name="note" maxlength="{NOTE_MAX}" '
            f'rows="3"></textarea></label></p><button type="submit">{BUTTON}</button></form>'
        )

    # ---------------------------------------------------------------- POST /alert/close
    def write(
        self, client: str | None, headers: Any, read_body: Callable[[int], bytes]
    ) -> door.Response:
        attempt = self.approvals.door().attempt(client, headers)
        f = attempt.form(VIEW, read_body, **_LIMITS)
        if not isinstance(f, dict):
            return f
        key, occurrence, reason = f["item"], f["occurrence"], f["reason"]
        note = note_of(f.get("note", ""))
        if reason not in REASONS or note is None:
            return attempt.refuse(
                400, VIEW, f"a reason from the list, and a note of at most {NOTE_MAX} characters"
            )
        if not DIGEST.fullmatch(occurrence):
            return attempt.refuse(400, VIEW, "malformed form")
        if not attempt.door.item_token_ok(f["token"], door.CLOSE, key, occurrence, attempt.user):
            return attempt.refuse(403, VIEW, door.STALE_FORM)
        body = {
            "item": key,
            "occurrence": occurrence,
            "person": attempt.user,
            "reason": reason,
            "note": note,
        }
        said = dispatch._ask(self.socket, body, SEND_TIMEOUT_S)
        code = str(said.get("code"))
        if code == dispatch.UNSENT["code"]:
            code = _UNSENT
        elif code not in SAID:
            code = "unconfirmed"  # no answer, or one that says nothing: it may have been closed
        self.approvals.access_log.append(attempt.user, VIEW, outcome=code, item=key[:512])
        if "application/json" in (headers.get("Accept") or ""):
            doc = {"ok": code == "closed", "code": code, "said": SAID[code]}
            return 200, "application/json", json.dumps(doc).encode("utf-8"), {}
        where = f"{PAGE}?" + urllib.parse.urlencode({"item": key, "said": code})
        return 303, "text/plain; charset=utf-8", b"see the alert\n", {"Location": where}
