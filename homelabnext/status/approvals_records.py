# SPDX-License-Identifier: Apache-2.0
"""The records on the Approvals page (ADR-0044 decisions 5 to 8): the notes waiting for a
decision, what is on hold, and calling the agents in.

A part of :class:`~homelabnext.status.approvals.ApprovalsSite`, and nothing without a broker that
keeps records: the page then has not one byte more.  The reads are the relay's ``records-pending``
and ``records-open``.  Every write goes through the same ``POST`` as a request's decision, past
the same door, with a form token bound to the name, what was shown and the approver; the broker
judges it again.

Title, reason and text are what an agent wrote: they are drawn escaped, with unseen characters
marked (:mod:`.mdsafe`), and never stand in for the line that says what a button does."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
import urllib.parse
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple

from homelabnext.broker.client import RECORDS_HTTP

from . import mdsafe
from .agents.auth import authorize
from .door import DECIDE
from .mdsafe import marked, one_line
from .render import _e

__all__ = ["CSS", "FIELDS", "JS", "MAX_ROLES", "Read", "Said"]

#: the most roles one call's form names
MAX_ROLES = 64
#: the fields of the records' forms, beside a decision's
FIELDS = frozenset(
    {"target", "reason", "until", "until_at", "title", "drill", "sure"}
    | {f"{kind}_{i}" for kind in ("role", "part") for i in range(MAX_ROLES)}
)
#: the decisions of a record's form, and what the broker is asked
_NOTE_OPS = ("approve", "deny", "complete")
_OPS = (*_NOTE_OPS, "release", "end", "hold", "call")
#: the name a new hold's and a new call's form carry
_NEW = {"hold": "hold", "call": "call"}
_NAME = re.compile(r"(?!\.)[^/\x00]{1,252}\.md")
_FLASHED = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}\.md")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_ROLE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_DONE = {
    "approve": ("approved", "Approved", "It is on record as approved."),
    "deny": ("denied", "Denied", "It will not be carried out."),
    "complete": ("completed", "Completed", "The items it names are closed."),
    "release": ("released", "Released", "It holds nothing any more."),
    "end": ("ended", "Call ended", "Nobody has to answer it any more."),
    "hold": ("held", "On hold", "It counts from the next attempt on."),
    "call": ("called", "Called in", "Each agent is told on its next call."),
}
#: ``?flash=<word>.<name>`` after a form posted without the script
_FLASH = {
    "approved": "The note is approved.",
    "denied": "The note is denied.",
    "completed": "The items are closed.",
    "released": "The hold is released.",
    "ended": "The call is ended.",
    "held": "The hold is placed.",
    "called": "The call is out.",
}
#: a broker failure after which the write may or may not stand
_UNSURE = frozenset({"records-write-failed", "transport-error", "internal-error", "broker-error"})
_ALREADY_OPS = {
    "approve": "records-decide",
    "deny": "records-decide",
    "complete": "records-decide",
    "release": "hold-release",
    "end": "recall-resolve",
}
#: how many sent forms for a new hold or call are remembered
_SENT_KEPT = 512
#: the characters of a note's text on its card; a longer one is cut and says so beside its buttons
BODY_SHOWN = 20_000
#: the characters of note text one page carries; the cards after them are cut shorter
BODY_BUDGET = 400_000
BODY_SHORT = 2000
#: the ready choices of how long a new hold lasts, in hours
_LASTS = {"2h": 2, "8h": 8, "24h": 24}
CANNOT_HOLD = (
    "It counts from the next attempt on, also for what you approved before. The emergency stop, "
    "calling everyone in, and removing a harmful file or program from a machine cannot be held."
)
CALL_WORDS = (
    "Until an agent has answered the call it cannot file other findings. The call stays open until "
    "you end it here."
)
HIDDEN_NOTE = "You can neither read nor decide it with this account."
NOT_FOR_YOU = "The holds and calls are for approvers on the broker's list."


#: added to the page's stylesheet when there are records: the fields the request cards lack
CSS = """
.rec .act select,.rec .act input[type=datetime-local]{background:var(--bg);color:var(--ink);
border:1px solid var(--line);border-radius:.3rem;font:inherit;min-height:2.4rem;padding:.25rem .4rem;
flex:1 1 12rem;min-width:0;max-width:100%}
.rec .drill{display:inline-flex;align-items:center;gap:.5rem;min-height:2.75rem;color:var(--mute)}
.rec .drill input{width:1.25rem;height:1.25rem}
.rec .parts{flex:1 0 100%;min-width:0}.rec .act .parts input[type=text]{width:100%;box-sizing:border-box}
.rec .parts td:first-child{width:12rem;overflow-wrap:anywhere}
.rec summary{min-height:2.75rem}
.rec a[data-all]{display:inline-flex;align-items:center;min-height:2.75rem}
.rec .btn:disabled{opacity:.45;cursor:default}
@media (max-width:40rem){.rec .act select,.rec .act input[type=datetime-local]{flex:none;width:100%;
box-sizing:border-box;min-height:3rem;font-size:1rem}
.rec .parts td:first-child{width:auto}.rec .parts thead{display:none}
.rec .parts tr,.rec .parts td{display:block}}
"""

#: what the page's script gets when there are records, by the place in it
JS = {
    "__REC_CONFIRM__": r"""      if (ours && ours.ok === false && ours.outcome === "confirm") {
        undo();
        confirmFirst(card, ours);
        return;
      }
""",
    "__REC_DONE__": "        recordDone(card, ours);\n",
    "__REC_HAVE__": ", headers: keptHeaders()",
    "__REC_BTNS__": ":not([data-cut])",
    "__REC_UNDO__": 'qa("button:not([data-cut])", card)',
    "__REC_MERGE__": "    mergeRecords(nd);\n",
    "__REC_FUNCS__": r"""  var CHANGED = "This note changed while this page was open. Nothing was sent. What you typed is kept here; reload the page to read it as it is now.";
  var GONE = "This is no longer waiting (decided or ended elsewhere). What you typed is kept here; nothing was sent.";
  function recordDone(card, j) {
    if (!card.closest("#records")) { return; }
    if (j.request_id === "hold" || j.request_id === "call") { reloadRecords(card, j.message); return; }
    qa("#records .aps[data-count]").forEach(function (a) {
      var c = q(".cnt", a);
      var open = qa(".pane[data-waits]", a).filter(function (p) { return !q(".state", p); });
      if (c) { c.textContent = String(open.length); }
    });
  }
  // a real call asks once more: the second button stands below the message and is dead for a moment
  function confirmFirst(card, j) {
    var f = q("form.act", card);
    qa("button[value=call]", card).forEach(function (b) { (b.closest(".btns") || b).remove(); });
    var s = q("input[name=sure]", card) || doc.createElement("input");
    s.type = "hidden";
    s.name = "sure";
    s.value = String(j.sure);
    f.appendChild(s);
    say(card, j.message, true);
    var row = doc.createElement("div"), b = doc.createElement("button");
    row.className = "btns";
    b.type = "submit";
    b.className = "btn deny";
    b.name = "decision";
    b.value = "call";
    b.textContent = j.button;
    b.disabled = true;
    row.appendChild(b);
    f.appendChild(q(".fb", card));
    f.appendChild(row);
    setTimeout(function () { b.disabled = false; }, 1000);
  }
  // the texts this page has already: the hub does not send them again
  function keptHeaders() {
    var have = qa("#records .body[data-sha]").map(function (b) { return b.getAttribute("data-sha"); });
    var h = {"Accept": "text/html"};
    if (have.length) { h["X-Have-Notes"] = have.join(","); }
    return h;
  }
  // the rest of a cut text, loaded into its card: only then can it be approved
  function showAll(a) {
    var id = a.closest(".pane").id;
    if (a.hasAttribute("data-busy")) { return; }
    a.setAttribute("data-busy", "1");
    fetch(a.getAttribute("href"), {credentials: "same-origin", headers: {"Accept": "text/html"}}).then(function (r) {
      if (!r.ok) { throw new Error("status"); }
      return r.text();
    }).then(function (t) {
      a.removeAttribute("data-busy");
      var nd = new DOMParser().parseFromString(t, "text/html");
      var card = byId(qa("#records .pane"), id), nc = byId(qa("#records .pane", nd), id);
      if (!card || card.hasAttribute("data-changed")) { return; }
      if (!nc || !q(".body", nc)) {
        say(card, "This note could not be read, or no longer waits. Nothing changed; reload the page.", true);
        return;
      }
      if (nc.getAttribute("data-sha") !== card.getAttribute("data-sha")) {
        card.setAttribute("data-changed", "1");
        gone(card, CHANGED);
        return;
      }
      q(".body", card).replaceWith(doc.importNode(q(".body", nc), true));
      qa(".cut", card).forEach(function (n) { n.remove(); });
      card.setAttribute("data-all", "1");
      qa("button[data-cut]", card).forEach(function (b) {
        b.removeAttribute("data-cut");
        if (!card.hasAttribute("data-gone") && !card.hasAttribute("data-sending")) { b.disabled = false; }
      });
      q("details", card).open = true;
    }).catch(function (e) {
      console.error(e);
      a.removeAttribute("data-busy");
      say(a.closest(".pane") || q("#records .pane"), "The rest could not be read. Nothing changed.", true);
    });
  }
  doc.addEventListener("click", function (ev) {
    var a = ev.target && ev.target.closest ? ev.target.closest("#records a[data-all]") : null;
    if (!a || ev.defaultPrevented || ev.button || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) { return; }
    ev.preventDefault();
    showAll(a);
  });
  function byId(list, id) {
    return list.filter(function (c) { return c.id === id; })[0] || null;
  }
  // a new hold's or call's form that the person has started to fill in
  function started(card) {
    return engaged(card) || qa("select", card).some(function (s) { return s.value !== ""; }) ||
      qa("input[name=drill]", card).some(function (n) { return n.checked !== n.defaultChecked; });
  }
  function swapCard(oc, nc) {
    var put = doc.importNode(nc, true), od = q("details", oc), pd = q("details", put);
    if (od && pd) { pd.open = od.open; }
    oc.replaceWith(put);
    return put;
  }
  function mergeCard(oc, nc) {
    if (oc.hasAttribute("data-sending") || oc.hasAttribute("data-changed")) { return; }
    var form = oc.hasAttribute("data-form");
    if ((oc.getAttribute("data-sha") || "") !== (nc.getAttribute("data-sha") || "")) {
      // the press was meant for the old text: it keeps its place and takes no decision
      oc.setAttribute("data-changed", "1");
      gone(oc, CHANGED);
      return;
    }
    if (form ? started(oc) : oc.hasAttribute("data-all") || engaged(oc) || reading(oc)) {
      var om = q(".meta", oc), nm = q(".meta", nc), ox = q(".xp", oc), nx = q(".xp", nc), t = q("input[name=token]", nc);
      if (om && nm) { om.replaceWith(doc.importNode(nm, true)); }
      if (ox && nx) { ox.replaceWith(doc.importNode(nx, true)); }
      if (t && !form) { qa("input[name=token]", oc).forEach(function (i) { i.value = t.value; }); }
      return;
    }
    swapCard(oc, nc);
  }
  function mergePanel(op, np) {
    var head = q(".aps-h", op), newer = q(".aps-h", np);
    if (head && newer) { head.replaceWith(doc.importNode(newer, true)); }
    var olds = qa(".pane", op), news = qa(".pane", np);
    olds.forEach(function (oc) {
      var nc = byId(news, oc.id);
      if (nc) { mergeCard(oc, nc); return; }
      if (engaged(oc)) { if (!oc.hasAttribute("data-gone")) { gone(oc, GONE); } } else { oc.remove(); }
    });
    // what is new goes to the end of its block, never between two cards
    var form = q(".pane[data-form]", op);
    news.forEach(function (nc) {
      if (!byId(olds, nc.id)) { op.insertBefore(doc.importNode(nc, true), form); }
    });
    qa("p", op).forEach(function (p) { if (p.parentNode === op) { p.remove(); } });
    qa("p", np).forEach(function (p) { if (p.parentNode === np) { op.appendChild(doc.importNode(p, true)); } });
  }
  function mergeRecords(nd) {
    var o = q("#records"), n = nd.querySelector("#records");
    if (!o || !n) { return; }
    // a text left out by the hub is the one this page has
    qa(".body[data-kept]", n).forEach(function (kept) {
      var have = q('#records .body[data-sha="' + kept.getAttribute("data-sha") + '"]');
      if (have) { kept.replaceWith(nd.importNode(have, true)); }
    });
    var a = doc.activeElement;
    var held = a && a !== doc.body && o.contains(a) ? a : null;
    var card = held ? held.closest(".pane") : qa(".pane", o).filter(function (c) {
      var r = c.getBoundingClientRect();
      return r.bottom > 0 && r.top < window.innerHeight;
    })[0];
    var id = card ? card.id : "", mark = held || card;
    var top0 = mark ? mark.getBoundingClientRect().top : 0;
    qa("p", o).forEach(function (p) { if (p.parentNode === o) { p.remove(); } });
    qa("p", n).forEach(function (p) { if (p.parentNode === n) { o.insertBefore(doc.importNode(p, true), o.firstChild); } });
    qa(".aps[data-panel]", n).forEach(function (np) {
      var op = q('.aps[data-panel="' + np.getAttribute("data-panel") + '"]', o);
      if (op) { mergePanel(op, np); } else { o.appendChild(doc.importNode(np, true)); }
    });
    if (mark && !doc.contains(mark)) { mark = byId(qa(".pane", o), id); }
    if (mark && window.scrollBy) {
      var dy = mark.getBoundingClientRect().top - top0;
      if (dy) { window.scrollBy(0, dy); }
    }
  }
  // after a new hold or call: its form is new again, what is typed elsewhere stays
  function reloadRecords(card, message) {
    var id = card.id;
    fetch(location.pathname + location.search, {credentials: "same-origin", headers: keptHeaders()}).then(function (r) {
      if (!r.ok) { throw new Error("status"); }
      return r.text();
    }).then(function (t) {
      var nd = new DOMParser().parseFromString(t, "text/html");
      var oc = byId(qa("#records .pane"), id), nc = byId(qa("#records .pane", nd), id);
      if (!oc || !nc) { return; }
      var a = doc.activeElement, mine = !a || a === doc.body || oc.contains(a);
      var top0 = oc.getBoundingClientRect().top;
      swapCard(oc, nc);
      mergeRecords(nd);
      var put = byId(qa("#records .pane"), id);
      say(put, message, false);
      if (mine) { q("summary", put).focus({preventScroll: true}); }
      var dy = put.getBoundingClientRect().top - top0;
      if (dy && window.scrollBy) { window.scrollBy(0, dy); }
    }).catch(function (e) { console.error(e); say(card, message, false); });
  }
""",
}


class Read(NamedTuple):
    """What the broker said of its records; ``failed``: why a part could not be read."""

    notes: list[Mapping[str, Any]] | None
    held: Mapping[str, Any] | None
    failed: str = ""


class Said(NamedTuple):
    """What a form posted without the script is told on the page it gets back."""

    form: str  # "hold" or "call"
    words: str
    values: Mapping[str, str]


def _digest(*parts: str) -> str:
    return "sha256:" + hashlib.sha256("\0".join(parts).encode("utf-8", "replace")).hexdigest()


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def _profile(who: str) -> str:
    return who.removeprefix("profile:")


class _RecordsPages:
    """The records parts of the Approvals page."""

    def _init_records(self) -> None:
        self._sent: dict[str, str] = {}  # the token of a new hold or call -> the note it made
        self._sent_lock = threading.Lock()
        # (name, digest) -> (front matter, the start of the text, its length): a note's text is
        # asked for once, not at every poll
        self._texts: dict[tuple[str, str], tuple[Mapping[str, Any], str, int]] = {}

    # ---------------------------------------------------------------- reading
    def records_read(
        self, subject: str | None, can_decide: bool, name: str | None = None
    ) -> Read | None:
        """The notes, and for an approver the holds and calls; None without a canonical user.
        ``name``: that one note, and nothing else."""
        if subject is None:
            return None
        issuer, notes, held, failed = self.settings.issuer, None, None, ""
        try:
            if name is None:
                notes = self._listed(subject)
            else:
                notes = self.client.records_pending(
                    issuer, subject, ceiling=self.ceiling, name=name
                )
        except Exception as exc:
            failed = (
                "That note does not wait for a decision."
                if _name(exc) == "record-not-found"
                else f"The notes could not be read ({_name(exc)})."
            )
        if can_decide and name is None:
            try:
                held = self.client.records_open(issuer, subject, ceiling=self.ceiling)
            except Exception as exc:
                if _name(exc).startswith("approval-"):
                    failed = failed or NOT_FOR_YOU
                else:
                    failed = failed or f"The holds and calls could not be read ({_name(exc)})."
        return Read(notes, held, failed)

    def _listed(self, subject: str) -> list[Mapping[str, Any]]:
        """The waiting notes: the list first, and the text only of a note that is drawn and whose
        digest is not the one of the text held."""
        issuer, out, kept = self.settings.issuer, [], {}
        for note in self.client.records_pending(issuer, subject, ceiling=self.ceiling):
            if note.get("hidden") or "problem" in note:
                out.append(note)
                continue
            key = (str(note.get("name", "")), str(note.get("sha256", "")))
            held = self._texts.get(key)
            if held is None:
                try:
                    (full,) = self.client.records_pending(
                        issuer, subject, ceiling=self.ceiling, name=key[0]
                    )
                except Exception as exc:
                    if _name(exc) == "record-not-found":  # decided since the list
                        continue
                    raise
                if full.get("hidden") or "problem" in full:
                    out.append(full)
                    continue
                note = full
                key = (key[0], str(full.get("sha256", "")))
                body = str(full.get("body") or "")
                held = (full.get("frontmatter") or {}, body[:BODY_SHOWN], len(body))
            kept[key] = held
            out.append({**note, "frontmatter": held[0], "body": held[1], "length": held[2]})
        self._texts = kept
        return out

    # ---------------------------------------------------------------- drawing
    def records_html(
        self,
        read: Read,
        rows,
        user: str,
        now: float,
        can_decide: bool,
        expand: bool = False,
        said: Said | None = None,
        have: frozenset[str] = frozenset(),
        full: bool = False,
    ) -> str:
        """``have``: the texts the asking page holds already (:meth:`_body`); ``full``: the text
        uncut."""
        out = ['<div id="records" class="rec">']
        if read.failed:
            out.append(f'<p class="muted">{_e(read.failed)}</p>')
        if read.notes is not None:
            drawn = (have, full)
            out.append(self._notes_panel(read.notes, user, now, can_decide, expand, drawn))
        if read.held is not None:
            out.append(self._holds_panel(read.held, rows, user, now, said))
            out.append(self._calls_panel(read.held, user, now, said))
        out.append("</div>")
        return "".join(out)

    def _when(self, at: str, now: float) -> str:
        """``at`` in UTC, as short as today allows."""
        try:
            then = datetime.fromisoformat(str(at).replace("Z", "+00:00")).astimezone(UTC)
        except ValueError:
            return str(at)
        today = datetime.fromtimestamp(now, UTC).date()
        day = {today: "today", today - timedelta(1): "yesterday"}.get(then.date())
        if then.date() == today + timedelta(1):
            day = "tomorrow"
        return f"{day or then.date().isoformat()} {then:%H:%M} UTC"

    @staticmethod
    def _head(panel: str, title: str, n: int, aside: str, *, counted: bool = False) -> str:
        more = " data-count" if counted else ""
        return (
            f'<div class="aps" data-panel="{panel}"{more}><div class="aps-h"><b>{_e(title)}</b>'
            f'<span class="cnt">{n}</span><span class="sp"></span>'
            f'<span class="muted">{_e(aside)}</span></div>'
        )

    @staticmethod
    def _card_of(
        key: str,
        title: str,
        meta: list[str],
        rest: str,
        *,
        opened: bool = False,
        sub: str = "",
        waits: bool = False,
        marks: str = "",
    ) -> str:
        """A card: ``title`` and ``sub`` are already drawn, ``meta`` are whole spans, ``marks``
        attributes for the page's script.  A card with no ``key`` gets one from what it shows."""
        sub = f'<div class="sm">{sub}</div>' if sub else ""
        if not key:
            key = "card-" + _digest(title, *meta)[7:23]
        ident = f' id="{_e(key)}"'
        more = (' data-waits="1"' if waits else "") + marks
        shown = f'<div class="meta">{"".join(meta)}</div>' if meta else ""
        return (
            f'<div class="pane"{ident}{more}><div class="ap r-none">'
            f'<details{" open" if opened else ""}><summary><span class="t">{title}</span>{sub}'
            f"{shown}</summary></details>{rest}</div></div>"
        )

    def _form(self, name: str, digest: str, user: str, inner: str) -> str:
        hidden = "".join(
            f'<input type="hidden" name="{k}" value="{_e(v)}">'
            for k, v in (
                ("request_id", name),
                ("digest", digest),
                ("token", self.token(name, digest, user)),
            )
        )
        return f'<form class="act" method="post" action="{DECIDE}">{hidden}{inner}</form>'

    @staticmethod
    def _button(value: str, label: str, tone: str, cut: bool = False) -> str:
        """``cut``: dead until all of the text is on the page."""
        dead = " disabled data-cut" if cut else ""
        return (
            f'<button type="submit" class="btn {tone}" name="decision" value="{value}"{dead}>'
            f"{_e(label)}</button>"
        )

    @staticmethod
    def _input(name: str, words: str, *, most: int, value: str = "", label: str = "") -> str:
        return (
            f'<input type="text" name="{name}" maxlength="{most}" value="{_e(value)}" '
            f'placeholder="{_e(words)}" aria-label="{_e(label or words)}">'
        )

    # -- notes
    def _notes_panel(self, notes, user, now, can_decide, expand, drawn) -> str:
        ages = [a for n in notes if (a := self._note_age(n, now))]
        oldest = max(ages, default=None)
        aside = f"oldest waiting: {oldest[1]}" if oldest else ""
        have, full = drawn
        left, drawn_cards = BODY_BUDGET, []
        for n in notes:
            length = int(n.get("length", len(str(n.get("body") or ""))))
            shown = length if full else min(length, BODY_SHOWN if left > 0 else BODY_SHORT)
            left -= shown
            drawn_cards.append(
                self._note_card(n, user, now, can_decide, expand, (have, shown, length))
            )
        cards = "".join(drawn_cards)
        empty = '<p class="muted">no note waits for a decision</p>'
        return (
            self._head("notes", "Notes waiting for your decision", len(notes), aside, counted=True)
            + (cards or empty)
            + "</div>"
        )

    def _note_age(self, note: Mapping[str, Any], now: float) -> tuple[float, str] | None:
        created = str((note.get("frontmatter") or {}).get("created") or "")
        try:
            then = datetime.fromisoformat(created.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return None
        return now - then, self._age_of(created, now)

    def _note_card(self, note, user, now, can_decide, expand, drawn) -> str:
        front = note.get("frontmatter") or {}
        kind, name = str(note.get("type", "")), str(note.get("name", ""))
        words = "finished work" if kind == "completion-request" else kind
        meta = []
        if who := str(note.get("requester", "")):
            meta.append(f'<span class="bd agent">{one_line(_profile(who))}</span>')
        if words:
            tone = "" if kind == "completion-request" else "kind-act"
            meta.append(f'<span class="bd {tone}">{one_line(words)}</span>')
        if note.get("hidden"):
            label = marked(str(note.get("tlp", "red")).upper())
            meta.append(f"<span>{marked(str(note.get('date', '')))}</span>")
            what = "Text hidden: " + (
                "it cannot be read"
                if "problem" in note
                else f"marked {label}, above what your account may see"
            )
            return self._card_of("", what, meta, f'<p class="xmiss">{HIDDEN_NOTE}</p>')
        if "problem" in note:
            return self._card_of(
                name,
                one_line(name),
                meta,
                '<p class="xmiss">This note cannot be read, so it cannot be decided here.</p>',
                waits=True,
            )
        if risk := str(front.get("risk") or ""):
            meta.append(
                f'<span class="bd sev-none" title="rated by whoever filed it">'
                f"{one_line(risk[:40])}, the filer's own word</span>"
            )
        if age := self._note_age(note, now):
            meta.append(f'<span title="{_e(front.get("created"))}">{_e(age[1])} old</span>')
        items = note.get("related") or []
        rest, inside = "", []
        completing = kind == "completion-request"
        above = completing and any(i.get("hidden") for i in items)
        if completing:
            rest += (
                f'<p class="bclaim">Complete closes '
                f"{_count(len(items), 'approved item', 'approved items')}.</p>"
            )
            listed = "".join(self._item_line(i, now) for i in items)
            inside.append(
                '<p class="muted">Pressing Complete closes these approved items:</p>'
                f"<ul>{listed}</ul>"
            )
        elif kind in ("register-transition", "strategy-transition", "strategy-rfi"):
            rest += '<p class="bclaim">Another tool approves this kind; here you can deny it.</p>'
        if above:
            rest += (
                '<p class="xmiss">It lists an item above what your account may see, so it cannot '
                "be completed with this account.</p>"
            )
        shown, length = drawn[1], drawn[2]
        cut = shown < length
        if cut:
            where = f"/approvals?note={urllib.parse.quote(name)}"
            rest += (
                f'<p class="xmiss cut">Only the first {shown:,} of {length:,} characters are here. '
                f'<a class="btn" data-all="1" href="{_e(where)}" target="_blank" rel="noopener">'
                "Show all of it</a></p>"
            )
        if can_decide:
            why = "reason / note (optional)" if completing else "reason if you deny (optional)"
            buttons = self._button("deny", "Deny", "deny")
            if completing:
                buttons += "" if above else self._button("complete", "Complete", "approve", cut)
            elif kind not in ("register-transition", "strategy-transition", "strategy-rfi"):
                buttons += self._button("approve", "Approve", "approve", cut)
            rest += self._form(
                name,
                str(note.get("sha256", "")),
                user,
                self._input("note", why, most=500, label="reason or note")
                + f'<div class="btns">{buttons}</div>',
            )
        else:
            rest += '<div class="state st-readonly" role="status">Waiting for an approver.</div>'
        if body := str(note.get("body") or ""):
            inside.append(self._body(str(note.get("sha256", "")), body, drawn[0], shown))
        facts = [("file", f"<code>{one_line(name)}</code>")]
        facts += [
            (one_line(str(k)), one_line(v if isinstance(v, str) else json.dumps(v, default=str)))
            for k, v in front.items()
            if k not in ("type", "related")
        ]
        facts.append(("digest", f"<code>{_e(note.get('sha256', ''))}</code>"))
        inside.append("<dl>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in facts) + "</dl>")
        rest += f'<div class="aptext">{"".join(inside)}</div>'
        title = one_line(str(note.get("title") or "") or name)
        sha = f' data-sha="{_e(note.get("sha256", ""))}"'
        return self._card_of(name, title, meta, rest, opened=expand, waits=True, marks=sha)

    @staticmethod
    def _body(sha: str, body: str, have: frozenset[str], shown: int) -> str:
        """The first ``shown`` characters of a note's text, left out where the asking page has
        them."""
        key = f"{sha.removeprefix('sha256:')[:16]}-{shown}"
        if key in have:
            return f'<div class="body" data-sha="{_e(key)}" data-kept></div>'
        return (
            f'<div class="body" data-sha="{_e(key)}">{mdsafe.literal_with_raw(body[:shown])}</div>'
        )

    def _item_line(self, item: Mapping[str, Any], now: float) -> str:
        if item.get("hidden"):
            return "<li>an item above what your account may see</li>"
        if "problem" in item:
            return f"<li>{one_line(str(item.get('name', '')))}: it is not there to close</li>"
        title = one_line(str(item.get("title") or item.get("name", "")))
        at = str(item.get("approved_at") or "")
        said = f"approved {self._age_of(at, now)} ago" if at else "already closed"
        return f'<li><b>{title}</b> <span class="muted">{_e(said)}</span></li>'

    # -- holds
    def _who(self, who: str, user: str) -> str:
        return "you" if who == f"{self.settings.issuer}:{user}" else _profile(who)

    def _holds_panel(self, held, rows, user, now, said) -> str:
        holds = held.get("holds") or []
        cards = "".join(self._hold_card(h, user, now) for h in holds)
        return (
            self._head("holds", "On hold", len(holds), "" if holds else "nothing is on hold")
            + cards
            + self._new_hold(held.get("holdable") or {}, rows, user, said)
            + "</div>"
        )

    def _hold_card(self, hold, user, now) -> str:
        meta = []
        who = f"by {self._who(str(hold.get('who', '')), user)}"
        if since := str(hold.get("since") or ""):
            who += f", {self._when(since, now)}"
        until = str(hold.get("until") or "")
        ends = f"until {self._when(until, now)}" if until else "until released"
        meta_end = [f"<span>{one_line(who)}</span>", f"<span>{_e(ends)}</span>"]
        if hold.get("problem"):
            return self._card_of(
                "",
                "A file that cannot be read",
                [],
                f'<p class="xmiss">{one_line(str(hold["problem"]))}.'
                + (f" {one_line(str(hold['path']))}" if hold.get("path") else "")
                + "</p>",
            )
        everything = (
            '<p class="xmiss">It names nothing the broker knows, so it holds everything.</p>'
            if hold.get("everything")
            else ""
        )
        if hold.get("hidden"):
            return self._card_of(
                "",
                f"Text hidden: marked {marked(str(hold.get('tlp', 'red')).upper())}, above what "
                "your account may see",
                meta_end,
                everything
                + '<p class="xmiss">You can neither read nor release it with this account.</p>',
            )
        name, target = str(hold.get("name", "")), hold.get("target") or {}
        kind, value = str(target.get("kind", "")), str(target.get("value", ""))
        what, badge = value, "every use of this action"
        if kind == "request":
            what = f"{target.get('action', '')} {target.get('on', '')}".strip()
            badge = "one waiting request"
        elif kind == "record":
            what = str(target.get("title") or value)
            badge = "one approved item" if target.get("state") == "approved" else "one note"
        meta = [f'<span class="bd">{_e(badge)}</span>', *meta_end]
        release = self._form(
            name,
            _digest("release", name),
            user,
            self._input("note", "note (optional)", most=500, label="note on releasing")
            + f'<div class="btns">{self._button("release", "Release", "approve")}</div>',
        )
        facts = "".join(
            f"<dt>{k}</dt><dd><code>{one_line(v)}</code></dd>"
            for k, v in (("what", value), ("title", str(hold.get("title", ""))), ("file", name))
        )
        return self._card_of(
            name,
            one_line(what),
            meta,
            f'{everything}{release}<div class="aptext"><dl>{facts}</dl></div>',
            sub=marked(str(hold.get("reason", ""))),
        )

    @staticmethod
    def _options(label: str, pairs, chosen: str) -> str:
        if not pairs:
            return ""
        options = "".join(
            f'<option value="{_e(v)}"{" selected" if v == chosen else ""}>{one_line(t)}</option>'
            for v, t in pairs
        )
        return f'<optgroup label="{_e(label)}">{options}</optgroup>'

    def _new_hold(self, holdable, rows, user, said) -> str:
        mine = said if said is not None and said.form == "hold" else None
        was = mine.values if mine else {}
        chosen = was.get("target", "")
        requests = [
            (
                str(r.get("request_id", "")),
                f"{r.get('action', '')} {r.get('target') or ''}".strip()
                + f", asked by {_profile(str(r.get('actor', '')))}",
            )
            for r in rows
            if r.get("request_id")
        ]
        targets = (
            self._options(
                "Every use of an action",
                [(str(a), str(a)) for a in holdable.get("actions") or []],
                chosen,
            )
            + self._options("A waiting request", requests, chosen)
            + self._options(
                "An approved item",
                [(str(i["name"]), str(i.get("title") or i["name"])) for i in
                 holdable.get("approved") or []],
                chosen,
            )
        )  # fmt: skip
        untils = "".join(
            f'<option value="{v}"{" selected" if v == was.get("until", "") else ""}>{t}</option>'
            for v, t in (
                ("", "until released"),
                ("2h", "for 2 hours"),
                ("8h", "for 8 hours"),
                ("24h", "for 24 hours"),
                ("at", "until the time below (UTC)"),
            )
        )
        nonce = _digest("new-hold", secrets.token_hex(16))
        inner = (
            '<select name="target" required aria-label="what to hold">'
            f'<option value="">what: action, request or item</option>{targets}</select>'
            + self._input("reason", "why", most=500, value=was.get("reason", ""))
            + f'<select name="until" aria-label="until when">{untils}</select>'
            '<input type="datetime-local" name="until_at" aria-label="until this time, UTC" '
            f'value="{_e(was.get("until_at", ""))}">'
            f'<div class="btns">{self._button("hold", "Put on hold", "deny")}</div>'
        )
        error = f'<p class="fb bad" role="status">{marked(mine.words)}</p>' if mine else ""
        if n := int(holdable.get("hidden") or 0):
            more = "1 more is" if n == 1 else f"{n} more are"
            error += f'<p class="muted">{more} above what your account may see.</p>'
        return self._card_of(
            "new-hold",
            "Put something on hold",
            [],
            self._form("hold", nonce, user, inner)
            + error
            + f'<div class="aptext"><p class="muted">{CANNOT_HOLD}</p></div>',
            opened=True,
            marks=' data-form="1"',
        )

    # -- calls
    def _calls_panel(self, held, user, now, said) -> str:
        recalls = held.get("recalls") or []
        cards = "".join(self._call_card(r, user, now) for r in recalls)
        aside = "" if recalls else "no call is open"
        return (
            self._head("calls", "Call everyone in", len(recalls), aside)
            + cards
            + self._new_call(held.get("addressed") or [], user, said)
            + "</div>"
        )

    def _call_card(self, call, user, now) -> str:
        if call.get("problem"):
            return self._card_of(
                "",
                "A file that cannot be read",
                [],
                f'<p class="xmiss">{one_line(str(call["problem"]))}.'
                + (f" {one_line(str(call['path']))}" if call.get("path") else "")
                + "</p>",
            )
        drill = bool(call.get("drill"))
        who = f"by {self._who(str(call.get('who', '')), user)}"
        if since := str(call.get("since") or ""):
            who += f", {self._when(since, now)}"
        meta = [
            f'<span class="bd">{"drill" if drill else "real call"}</span>',
            f"<span>{one_line(who)}</span>",
        ]
        answered = [_profile(str(p)) for p in call.get("acked") or []]
        waiting = [_profile(str(p)) for p in call.get("waiting") or []]
        answers = (
            f'<p class="xp">Answered: {one_line(", ".join(answered) or "nobody yet")}.'
            + (f" Not yet: {one_line(', '.join(waiting))}." if waiting else "")
            + "</p>"
        )
        if call.get("hidden"):
            return self._card_of(
                "",
                f"Text hidden: marked {marked(str(call.get('tlp', 'red')).upper())}, above what "
                "your account may see",
                meta,
                answers + '<p class="xmiss">You can neither read nor end it with this account.</p>',
            )
        name = str(call.get("name", ""))
        end = self._form(
            name,
            _digest("end", name),
            user,
            self._input("note", "note (optional)", most=500, label="note on ending the call")
            + f'<div class="btns">{self._button("end", "End the call", "approve")}</div>',
        )
        parts = "".join(
            f"<tr><td><code>{one_line(str(p.get('role', '')))}</code></td>"
            f"<td>{marked(str(p.get('part', '')))}</td></tr>"
            for p in call.get("parts") or []
        )
        table = (
            '<div class="tblwrap"><table><thead><tr><th>Who</th><th>What this one does</th></tr>'
            f"</thead><tbody>{parts}</tbody></table></div>"
        )
        return self._card_of(
            name,
            one_line(str(call.get("title", ""))),
            meta,
            f'{answers}{end}<div class="aptext">{table}</div>',
        )

    def _new_call(self, addressed, user, said) -> str:
        mine = said if said is not None and said.form == "call" else None
        was = mine.values if mine else {}
        roles = [*[_profile(str(p)) for p in addressed][: MAX_ROLES - 1], "all"]
        rows = []
        for i, role in enumerate(roles):
            default = "Report what you know about it" if role == "all" else ""
            value = was.get(f"part_{i}", default) if mine else default
            shown = "everyone else" if role == "all" else role
            rows.append(
                f"<tr><td><code>{one_line(shown)}</code>"
                f'<input type="hidden" name="role_{i}" value="{_e(role)}"></td><td>'
                + self._input(
                    f"part_{i}",
                    "what this one does",
                    most=2000,
                    value=value,
                    label=f"what {shown} does",
                )
                + "</td></tr>"
            )
        drill = "" if mine and "drill" not in was else " checked"
        inner = (
            self._input("title", "what happened, in one line", most=200, value=was.get("title", ""))
            + f'<label class="drill"><input type="checkbox" name="drill" value="on"{drill}> '
            "this is a drill</label>"
            + f'<div class="btns">{self._button("call", "Call them in", "deny")}</div>'
            '<div class="tblwrap parts"><table><thead><tr><th>Who</th><th>What this one does</th>'
            f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
        )
        error = f'<p class="fb bad" role="status">{marked(mine.words)}</p>' if mine else ""
        nonce = _digest("new-call", secrets.token_hex(16))
        return self._card_of(
            "new-call",
            "Call the agents in for an incident or a drill",
            [],
            self._form("call", nonce, user, inner)
            + error
            + f'<div class="aptext"><p class="muted">{CALL_WORDS}</p></div>',
            opened=True,
            marks=' data-form="1"',
        )

    def _confirm_call(
        self, doc, client, headers, f: Mapping[str, str], parts: Mapping[str, str], n: int
    ) -> tuple[int, str, bytes, dict[str, str]]:
        """A real call sent without the script: a second page asks, and its button sends it."""
        kept = {k: v for k, v in f.items() if k not in ("sure", "decision")} | {"sure": str(n)}
        hidden = "".join(
            f'<input type="hidden" name="{_e(k)}" value="{_e(v)}">' for k, v in kept.items()
        )
        rows = "".join(
            f"<tr><td><code>{one_line(role)}</code></td><td>{marked(part)}</td></tr>"
            for role, part in parts.items()
        )
        words = f"Yes, call {_count(n, 'agent', 'agents')} in"
        main = (
            "<h2>This is a real call</h2>"
            f"<p>It reaches {_count(n, 'agent', 'agents')}. Nothing is sent yet.</p>"
            f"<p><b>{marked(f.get('title', ''))}</b></p>"
            f'<div class="tblwrap"><table><tbody>{rows}</tbody></table></div>'
            f'<div class="rec"><form class="sure" method="post" action="{DECIDE}">{hidden}'
            f"<p>{self._button('call', words, 'deny')}</p></form>"
            '<p><a href="/approvals">Cancel</a></p></div>'
        )
        private = authorize(self.front_door, client, headers).allowed
        return self._shell(doc, private, main, code=409, with_records=True)

    def records_note_page(
        self, doc, d, private: bool, can_decide: bool, name: str
    ) -> tuple[int, str, bytes, dict[str, str]]:
        """``?note=``: one note with its whole text and its buttons."""
        user = d.user or ""
        read = self.records_read(self.subject(user), can_decide, name)
        if read is None:
            return self._shell(doc, private, "<h2>Approvals</h2>", with_records=True)
        body = self.records_html(read, [], user, self.clock(), can_decide, True, full=True)
        main = f'<h2>Approvals</h2><p><a href="/approvals">All that waits</a></p>{body}'
        return self._shell(doc, private, main, with_records=True)

    def records_flash(self, word: str, name: str) -> str:
        return _FLASH.get(word, "") if _FLASHED.fullmatch(name) else ""

    # ---------------------------------------------------------------- the writes
    def records_write(
        self, doc, attempt, client, headers: Any, f: Mapping[str, str]
    ) -> tuple[int, str, bytes, dict[str, str]]:
        """A record's form, past the door: the token, then the broker."""
        user, log, refuse = attempt.user, attempt.log, attempt.refuse
        name, digest, op = f["request_id"], f["digest"], f["decision"]
        if not (_NAME.fullmatch(name) or name in _NEW):
            return refuse(400, "decide", "malformed request_id")
        log["request"] = name
        if op not in _OPS or (name in _NEW) != (op in _NEW) or (op in _NEW and name != op):
            return refuse(400, "decide", "decision is approve, deny or modify")
        log["decision"] = op
        if not _DIGEST.fullmatch(digest):
            return refuse(400, op, "malformed digest")
        note = f.get("note") or None
        if note is not None and len(note) > 500:
            return refuse(400, op, "note too long")
        if not self.token_ok(f["token"], name, digest, user):
            return refuse(403, op, "bad or expired form token")
        if op in ("release", "end") and digest != _digest(op, name):
            return refuse(403, op, "bad or expired form token")
        if op == "approve" and note:
            return refuse(
                400, op, "a note is kept with Deny only: clear it to approve; nothing was sent"
            )
        if op in _NEW:
            return self._records_new(doc, attempt, client, headers, f)
        issuer, call = self.settings.issuer, self.client
        try:
            if op in _NOTE_OPS:
                call.records_decide(
                    issuer,
                    user,
                    name=name,
                    decision=op,
                    sha256=digest,
                    ceiling=self.ceiling,
                    note=note,
                )
            elif op == "release":
                call.hold_release(issuer, user, name=name, note=note)
            else:
                call.recall_resolve(issuer, user, name=name, note=note)
        except Exception as exc:
            if getattr(exc, "reason", "") == "records-state-conflict" and self._did(
                _ALREADY_OPS[op], user, name, op if op in _NOTE_OPS else None
            ):
                self.access_log.append(user, op, outcome="unchanged", reason="already", **log)
                _, said, after = _DONE[op]
                return self._records_answer(headers, name, op, f"{said} already. {after}")
            return self._records_refused(attempt, headers, op, name, exc)
        self.access_log.append(user, op, outcome="ok", **log)
        _, said, after = _DONE[op]
        return self._records_answer(headers, name, op, f"{said}. {after}")

    def _records_answer(self, headers, key: str, op: str, words: str, name: str = ""):
        cls = "denied" if op == "deny" else "approved"
        state = f'<div class="state st-{cls}" role="status">{_e(words)}</div>'
        return self._answer(headers, name or key, _DONE[op][0], words, state, asked=key)

    def _records_refused(self, attempt, headers, op: str, name: str, exc: Exception):
        """A write the broker did not take, or may have taken."""
        user, log = attempt.user, attempt.log
        reason = str(getattr(exc, "reason", "") or type(exc).__name__)
        if reason in _UNSURE or not hasattr(exc, "reason"):
            self.access_log.append(user, op, outcome="unknown", reason=f"broker: {reason}", **log)
            return self._failed(headers, name, 502, "unknown", self.unknown_words)
        self.access_log.append(user, op, outcome="refused", reason=f"broker: {reason}", **log)
        words = " ".join(mdsafe.as_words(str(exc)).split())[:400]
        code = RECORDS_HTTP.get(reason, 403)
        return self._failed(headers, name, code, "refused", f"refused: {words}")

    def _did(self, operation: str, user: str, name: str, decision: str | None) -> bool:
        """Whether this person's write of ``name`` is on the broker's audit trail."""
        who = f"{self.settings.issuer}:{user}"
        try:
            rows = self.client.audit(operation=operation, outcome="ok", tail=50)
        except Exception:
            return False
        return any(
            r.get("caller") == who
            and (r.get("args") or {}).get("name") == name
            and (decision is None or (r.get("args") or {}).get("decision") == decision)
            for r in rows
        )

    # -- a new hold or call
    def _records_new(self, doc, attempt, client, headers, f: Mapping[str, str]):
        user, log = attempt.user, attempt.log
        op, token = f["decision"], f["token"]
        json_wanted = "application/json" in (headers.get("Accept") or "")

        def again(code: int, words: str, *, sure: int | None = None):
            """Said beside the form: nothing was sent."""
            if sure is None:
                self.access_log.append(user, op, outcome="refused", reason="form", **log)
            if json_wanted:
                more = {"ok": False, "request_id": op, "message": words,
                        "outcome": "refused" if sure is None else "confirm"}  # fmt: skip
                if sure is not None:
                    more |= {
                        "sure": sure,
                        "button": f"Yes, call {_count(sure, 'agent', 'agents')} in",
                    }
                return code, "application/json", json.dumps(more).encode("utf-8"), {}
            return self.records_page(doc, attempt, client, headers, Said(op, words, f), code)

        try:
            if op == "hold":
                target, reason = f.get("target", ""), f.get("reason", "").strip()
                if not target:
                    return again(400, "Choose what to hold; nothing was sent.")
                if not reason:
                    return again(400, "Say why; nothing was sent.")
                if f.get("until_at") and f.get("until") != "at":
                    return again(
                        400,
                        'To use the time, choose "until the time below", or clear the time; '
                        "nothing was sent.",
                    )
                until = self._until(f)
                if until is None:
                    return again(400, "Say a time after now, in UTC; nothing was sent.")
                asked = {
                    "target": target,
                    "title": f"Hold on {target}"[:120],
                    "reason": reason,
                    "until": until or None,
                }
            else:
                title = f.get("title", "").strip()
                parts = {}
                for i in range(MAX_ROLES):
                    role, part = f.get(f"role_{i}", ""), f.get(f"part_{i}", "").strip()
                    if part and _ROLE.fullmatch(role):
                        parts[role] = part
                drill = "drill" in f
                if not title:
                    return again(400, "Say what happened; nothing was sent.")
                if not parts:
                    return again(400, "Say what at least one of them does; nothing was sent.")
                if not drill:
                    read = self.client.records_open(
                        self.settings.issuer, user, ceiling=self.ceiling
                    )
                    n = len(read.get("addressed") or [])
                    if f.get("sure") != str(n):
                        if not json_wanted:
                            return self._confirm_call(doc, client, headers, f, parts, n)
                        return again(
                            409,
                            f"This is a real call: it reaches {_count(n, 'agent', 'agents')}. "
                            "Press again to send it.",
                            sure=n,
                        )
                asked = {"title": title, "parts": parts, "drill": drill}
        except Exception as exc:  # a read: nothing was sent
            self.access_log.append(
                user, op, outcome="refused", reason=f"broker: {_name(exc)}", **log
            )
            words = f"refused, nothing was sent: broker: {_name(exc)}"
            return self._failed(headers, op, 502, "refused", words)
        with self._sent_lock:
            if (made := self._sent.get(token)) is not None:
                if not made:
                    return self._failed(headers, op, 502, "unknown", self.unknown_words)
                return self._records_answer(headers, op, op, f"{_DONE[op][1]} already.", name=made)
            while len(self._sent) >= _SENT_KEPT:
                del self._sent[next(iter(self._sent))]
            self._sent[token] = ""  # under way, or its outcome is not known
        try:
            write = self.client.hold_place if op == "hold" else self.client.recall_raise
            made = str(write(self.settings.issuer, user, **asked)["name"])
        except Exception as exc:
            if getattr(exc, "reason", "") not in _UNSURE and hasattr(exc, "reason"):
                with self._sent_lock:
                    self._sent.pop(token, None)  # refused: it may be sent again
                if not json_wanted:
                    said = " ".join(mdsafe.as_words(str(exc)).split())[:400]
                    self.access_log.append(
                        user, op, outcome="refused", reason=f"broker: {_name(exc)}", **log
                    )
                    code = RECORDS_HTTP.get(exc.reason, 403)
                    page = Said(op, f"refused: {said}", f)
                    return self.records_page(doc, attempt, client, headers, page, code)
            return self._records_refused(attempt, headers, op, op, exc)
        with self._sent_lock:
            self._sent[token] = made
        self.access_log.append(user, op, outcome="ok", **log)
        _, said, after = _DONE[op]
        if op == "hold":
            end = asked["until"]
            said = f"{said} {f'until {self._when(end, self.clock())}' if end else 'until released'}"
        return self._records_answer(headers, op, op, f"{said}. {after}", name=made)

    def _until(self, f: Mapping[str, str]) -> str | None:
        """The end a new hold's form asks for: "" until released, None when it is none."""
        choice = f.get("until", "")
        now = datetime.fromtimestamp(self.clock(), UTC)
        if hours := _LASTS.get(choice):
            end = now + timedelta(hours=hours)
        elif choice == "at":
            try:
                end = datetime.fromisoformat(f.get("until_at", "")).replace(tzinfo=UTC)
            except ValueError:
                return None
        else:
            return "" if choice == "" else None
        return end.strftime("%Y-%m-%dT%H:%M:%SZ") if end > now else None


def is_note_name(name: str) -> bool:
    return bool(_NAME.fullmatch(name))


def _name(exc: Exception) -> str:
    return str(getattr(exc, "reason", "") or type(exc).__name__)
