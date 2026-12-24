# SPDX-License-Identifier: Apache-2.0
"""``/settings``: which kinds of message ring, per person, and ``POST /settings/notify``.

The page is private: the front door, then a viewer or approver group.  Only an approver gets the
form.  The write passes the hub's one door (:mod:`.door`); its token is bound to the route, the
person and the revision of the settings shown.  The page has no script: a save answers ``303``
back to it.
"""

from __future__ import annotations

import re
import sys
import urllib.parse
from collections.abc import Callable, Mapping
from typing import Any

from . import door, messages
from .approvals import ApprovalsSite
from .person_store import Changed, PersonStore, Settings, StoreError
from .render import _e, nav_html, shell_html, style_hash

PAGE = "/settings"
VIEW = "settings-notify"
#: the item and, with the revision, the occurrence a settings form's token names
ITEM = "notify"
MAX_FORM_BYTES = 4096
HTML = "text/html; charset=utf-8"
_TIME_RE = re.compile(r"(?:(?:[01][0-9]|2[0-3]):[0-5][0-9])?")  # fullmatch
_REVISION_RE = re.compile(r"[0-9]{1,12}")  # fullmatch
_PAGE_HEADERS = {
    "Content-Security-Policy": (
        f"default-src 'none'; style-src {style_hash()}; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    # as the Approvals page: under ``no-referrer`` a browser posts ``Origin: null``
    "Referrer-Policy": "same-origin",
}
_WORDS = {"off": "Off", "quiet": "Quiet", "loud": "Loud"}
_MODE = {
    "off": "The hub sends no messages by category yet. What you save here is kept.",
    "shadow": "The hub does not send these yet: it only writes down what it would send. "
    "What rings today is unchanged.",
    "on": "",
}
_FLASH = {"saved": "Saved.", "unchanged": "Nothing was changed: these are the saved settings."}
NO_STORE = "The saved settings cannot be read, so nothing can be changed."


class SettingsSite:
    def __init__(
        self,
        approvals: ApprovalsSite,
        store: PersonStore,
        views: Mapping[str, Any],
        *,
        mode: str = "off",
    ) -> None:
        """``approvals``: its front door, approver group, access log and refusal limit are this
        page's too.  ``mode``: what the collector does with the messages (:data:`.messages.MODES`)."""
        self.approvals = approvals
        self.store = store
        self.views = views
        self.mode = mode

    # ---------------------------------------------------------------- what is off
    def off(self) -> set[str]:
        """The categories no message goes out for, whatever the hour."""
        try:
            people = self.store.people()
        except StoreError as exc:  # unreadable: the sender uses the defaults, so say those
            print(f"hnx status serve: message settings: {exc}", file=sys.stderr)
            people = []
        day = [Settings(p.revision, p.levels) for p in people]
        now = self.approvals.clock()
        return {
            c for c, level in messages.effective(self.views, day, now).items() if level == "off"
        }

    # ---------------------------------------------------------------- GET
    def handle(
        self, route: str, query: str, doc: Mapping[str, Any], client: str | None, headers: Any
    ) -> door.Response | None:
        if route == door.NOTIFY:
            return 405, "text/plain; charset=utf-8", b"POST only\n", {"Allow": "POST"}
        if route != PAGE:
            return None
        d = self.approvals._viewer(client, headers)
        if not d.allowed:
            return door.text_response(403, "forbidden: settings")
        user = d.user or ""
        self.approvals.access_log.append(user, "settings")
        can = self.approvals.may_decide(client, headers, user)
        flash = _FLASH.get((urllib.parse.parse_qs(query).get("flash") or [""])[0], "")
        html = shell_html(
            doc,
            "Message settings",
            self._main(user, can, flash),
            nav=nav_html(doc, live=True, private=True),
        )
        return 200, HTML, html.encode("utf-8", "backslashreplace"), dict(_PAGE_HEADERS)

    def _main(self, user: str, can: bool, flash: str) -> str:
        out = ["<h2>Message settings</h2>"]
        if flash:
            out.append(f'<p class="calm">{_e(flash)}</p>')
        try:
            mine = self.store.get(user)
        except StoreError as exc:
            print(f"hnx status serve: message settings: {exc}", file=sys.stderr)
            return "".join([*out, f'<p class="calm">{_e(NO_STORE)}</p>', self._fixed()])
        if _MODE[self.mode]:
            out.append(f'<p class="calm">{_e(_MODE[self.mode])}</p>')
        categories = (self.views.get("messages") or {}).get("categories") or {}
        ours = messages.switchable(self.views)
        off = self.off()
        rows = []
        for cid, c in categories.items():
            level = mine.levels.get(cid, c["level"])
            if not c.get("hub_sends", True):
                cell = '<span class="muted">Sent without the hub: no switch here.</span>'
            elif cid not in ours:
                cell = '<span class="muted">The hub sends nothing of this kind yet.</span>'
            elif not can:
                cell = _e(_WORDS[level])
            else:
                cell = " ".join(
                    f'<label><input type="radio" name="level.{_e(cid)}" value="{v}"'
                    f"{' checked' if v == level else ''}> {_WORDS[v]}</label>"
                    for v in messages.LEVELS
                )
                if level == "off" and cid not in off:
                    cell += (
                        ' <span class="muted">Still sent: someone else has it switched on.</span>'
                    )
            rows.append(f"<tr><th>{_e(c['title'])}</th><td>{cell}</td></tr>")
        table = f'<div class="tblwrap"><table><tbody>{"".join(rows)}</tbody></table></div>'
        night = f"{mine.night_start} to {mine.night_end} UTC" if mine.night_start else "none"
        if can:
            hidden = (
                f'<input type="hidden" name="token" value="{_e(self._token(user, mine.revision))}">'
                f'<input type="hidden" name="revision" value="{mine.revision}">'
            )
            times = "".join(
                f'<label>{label} <input type="time" name="{name}" value="{_e(value)}"></label> '
                for name, label, value in (
                    ("night_start", "Night from", mine.night_start),
                    ("night_end", "until", mine.night_end),
                )
            )
            out.append(
                f'<form method="post" action="{door.NOTIFY}">{hidden}{table}'
                f"<p>{times}(UTC; loud is quiet in these hours; leave both empty for none)</p>"
                '<p><button type="submit" class="btn">Save</button></p></form>'
            )
        else:
            out.append(table + f"<p>Night hours: {_e(night)}</p>")
            out.append('<p class="muted">Only an approver can change these.</p>')
        out.append(
            '<p class="muted">A kind of message has one topic for everyone who follows it, so it '
            "rings as long as anyone who saved settings wants it.</p>"
        )
        return "".join([*out, self._fixed()])

    @staticmethod
    def _fixed() -> str:
        names = list(messages.NO_SWITCH.values())
        said = f"{', '.join(names[:-1])}, and {names[-1]}"
        return (
            f"<p><strong>Three alarms have no switch here:</strong> {_e(said)}. "
            "They ring without the hub.</p>"
        )

    def _token(self, user: str, revision: int) -> str:
        return self.approvals.door().item_token(door.NOTIFY, ITEM, str(revision), user)

    # ---------------------------------------------------------------- POST
    def refuse(self, client: str | None, headers: Any, code: int, reason: str) -> door.Response:
        return self.approvals.door().refuse_host(client, headers, VIEW, code, reason)

    def write(
        self,
        document: Callable[[], Mapping[str, Any]],
        client: str | None,
        headers: Any,
        read_body: Callable[[int], bytes],
    ) -> door.Response:
        """``POST /settings/notify``."""
        gate = self.approvals.door()
        attempt = gate.attempt(client, headers)
        ours = messages.switchable(self.views)
        fields = frozenset(
            {"token", "revision", "night_start", "night_end", *(f"level.{c}" for c in ours)}
        )
        f = attempt.form(VIEW, read_body, max_bytes=MAX_FORM_BYTES, fields=fields, required=fields)
        if not isinstance(f, dict):
            return f
        user = attempt.user
        start, end = f["night_start"], f["night_end"]
        if not _REVISION_RE.fullmatch(f["revision"]):
            return attempt.refuse(400, VIEW, "malformed revision")
        if any(f[f"level.{c}"] not in messages.LEVELS for c in ours):
            return attempt.refuse(400, VIEW, "a level is off, quiet or loud")
        if not (_TIME_RE.fullmatch(start) and _TIME_RE.fullmatch(end)):
            return attempt.refuse(400, VIEW, "a night hour is HH:MM")
        if bool(start) != bool(end) or (start and start == end):
            return attempt.refuse(400, VIEW, "night hours need a start and a different end")
        revision = int(f["revision"])
        if not gate.item_token_ok(f["token"], door.NOTIFY, ITEM, f["revision"], user):
            return attempt.refuse(403, VIEW, "bad or expired form token")
        levels = {c: f[f"level.{c}"] for c in ours}
        try:
            old = self.store.get(user)
            text = self._said(user, old, levels, start, end)
            if not text:
                self.approvals.access_log.append(user, VIEW, outcome="unchanged")
                return self._back("unchanged")
            if old.revision != revision:
                return attempt.refuse(409, VIEW, "this changed, reload")
            # a category that has no switch now keeps what was saved for it
            new = Settings(revision, {**old.levels, **levels}, start, end)
            self.store.save(user, new, text)
        except Changed:
            return attempt.refuse(409, VIEW, "this changed, reload")
        except StoreError as exc:
            print(f"hnx status serve: message settings: {exc}", file=sys.stderr)
            return attempt.refuse(503, VIEW, "the settings could not be saved")
        self.approvals.access_log.append(user, VIEW, outcome="ok")
        return self._back("saved")

    def _said(
        self, user: str, old: Settings, levels: Mapping[str, str], start: str, end: str
    ) -> str:
        """The sentence that names a change, or "" when there is none."""
        categories = self.views["messages"]["categories"]
        parts = [
            f"{categories[c]['title']} {was} to {level}"
            for c, level in levels.items()
            if (was := old.levels.get(c, categories[c]["level"])) != level
        ]
        if (start, end) != (old.night_start, old.night_end):
            now = f"{start} to {end} UTC" if start else "none"
            parts.append(f"night hours now {now}")
        return f"{user} changed the message settings: {'; '.join(parts)}." if parts else ""

    @staticmethod
    def _back(flash: str) -> door.Response:
        return (
            303,
            "text/plain; charset=utf-8",
            f"see {PAGE}\n".encode(),
            {"Location": f"{PAGE}?flash={flash}", **_PAGE_HEADERS},
        )
