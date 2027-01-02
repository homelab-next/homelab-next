# SPDX-License-Identifier: Apache-2.0
"""Dismiss and Undo (ADR-0065 decisions 3 and 4): ``POST /item/dismiss`` and ``POST /item/undo``.

A dismissal is a view setting of one person with an end, never a state.  It takes a card off that
person's lists and stops its messages; the item keeps its state and colour everywhere else.  A card
is hidden while **every item it stands for** has a dismissal of the person's that has not ended
(:func:`.hud_store.ended`), so a folded card comes back when a new one joins it.  An item whose agent
needs the person comes back by itself (:func:`turned`), without the rest of its card.

A page works the ends out as it is drawn and writes nothing.  The collector (:func:`sweep`) records
each item's episodes and writes each return once.  When the store cannot be read, every item is on
the list and the page says so.

**No Dismiss** for a security alert, for a request that waits for a decision, or for a card about a
source that was never connected (:meth:`Facts.dismissable`).
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from . import door, messages
from . import hud as H
from . import hud_words as W
from .approvals import ApprovalsSite
from .hud_store import (
    KEEP_RETURNED_DAYS,
    Dismissal,
    HudStore,
    Thing,
    ended,
    episode,
    hands_over,
    item_id,
    stamp,
)
from .person_store import StoreError
from .render import _e, style_hash

DISMISS = "/item/dismiss"
UNDO = "/item/undo"
VIEW_DISMISS = "item-dismiss"
VIEW_UNDO = "item-undo"
MAX_FORM_BYTES = 2048
#: the most other cards one Dismiss names beside its own (the start page's folded card), and the
#: fields that name them: ``<occurrence>|<seen>|<token>``, each as a Dismiss of that card alone
MAX_ALSO = 12
ALSO = tuple(f"also{n}" for n in range(1, MAX_ALSO + 1))
MAX_DISMISS_BYTES = MAX_FORM_BYTES + MAX_ALSO * 256  # a field of these is under 200 bytes
#: the start page asks why: its word (which goes to the access log) to (the label, the choice)
REASONS: dict[str, tuple[str, str]] = {
    "known": ("Known, leave it", "worse"),
    "fixed": ("Fixed", "1d"),
    "not-a-problem": ("Not a problem", "worse"),
}
#: no dismissal is for good (ADR-0065: it ends by itself after seven days at most)
LONGEST_S = 7 * 86400
#: choice to how long it lasts at most, in seconds, and its words
CHOICES: dict[str, tuple[int, str]] = {
    "worse": (LONGEST_S, "Until it gets worse or comes back, 7 days at most"),
    "1d": (86400, "For one day"),
}
#: mappers whose reading counts what waits for somebody's decision
REQUEST_BUILTINS = frozenset({"broker-pending", "records-lanes"})
_WAITS = "/waits"  # the part of a failed check that waits for the person, a card of its own
_ID_RE = re.compile(r"[0-9a-f]{16}")  # fullmatch
_OCCURRENCE_RE = re.compile(r"[0-9a-f]{16}\.[0-9]{1,12}")  # fullmatch
_SILENT = ("stale", "fail", "unknown")
#: a page that holds these forms: under ``no-referrer`` a browser posts ``Origin: null``
PAGE_HEADERS = {
    "Content-Security-Policy": (
        f"default-src 'none'; style-src {style_hash()}; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "Referrer-Policy": "same-origin",
}
UNREADABLE = "The list of dismissed items cannot be read, so every item is shown."
_COLOURS = {"fail": "red", "stale": "red", "warn": "yellow", "unknown": "grey", "ok": "green"}


def colour(state: str) -> str:
    return _COLOURS.get(state, "grey")


def security(views: Mapping[str, Any], sid: str, spec: Any, item: str = "") -> bool:
    """Whether ``item`` of a source is a security alert: the views' word (true, false, or the names
    of the alerts that are), and without one, yes for a source of alerts.  A name stands for the
    alert on every machine: ``name``, ``name:label``, and ``name@digest`` when two series share
    it."""
    said = messages.entry_of(views.get("sources") or {}, sid, spec) or {}
    word = said.get("security")
    if word is None:
        return str(spec.mapping.get("builtin") or "").endswith("-alerts")
    if isinstance(word, list):
        return any(W.names(w, item) for w in word)
    return bool(word)


def members(card: H.Item) -> tuple[str, ...]:
    """What a card stands for, as the store names it."""
    if card.kind == "source":
        return tuple(f"{sid}/_source" for sid in card.of)
    if card.kind == "status" and card.id == H.item_id("status", card.key + _WAITS):
        return (card.key + _WAITS,)
    return card.of


class Facts:
    """One reading of the hub for the dismissals: its cards and what each member reads now.
    ``sent``: what became of the agents, for the collector, whose cards know of no send."""

    def __init__(
        self, views: Mapping[str, Any], ctx: H.Ctx, sent: Callable[[str], Any] | None = None
    ) -> None:
        self.views, self.ctx = views, ctx
        self.sent = sent or ctx.sent
        self.cards = H.items(ctx)
        self.sources = {str(s["id"]): s for s in ctx.sources}
        rows = {f"{o.get('source')}/{o.get('module')}/{o.get('item')}": o for o in ctx.obs}
        self.values = {key: o.get("value") for key, o in rows.items()}
        self.summaries = {key: str(o.get("summary") or "") for key, o in rows.items()}

    def base(self, member: str) -> str:
        """The reading key or source of a member."""
        if member not in self.ctx.readings and member.endswith(_WAITS):
            return member.removesuffix(_WAITS)
        return member

    def thing(self, member: str) -> Thing | None:
        """What ``member`` reads now; None when the hub no longer lists it."""
        sid, rest = member.split("/", 1)
        src = self.sources.get(sid)
        if src is None:
            return None
        silent = src["state"] if src["state"] in _SILENT else ""
        if rest == "_source":
            state = silent or "ok"
            return Thing(member, state, self.ctx.source_title(sid), lane=H.LANE.get(state, ""))
        key = self.base(member)
        r = self.ctx.readings.get(key)
        if r is None:
            return None
        # a source nobody can read says nothing of its readings (a failing probe wrote them itself)
        state = silent if silent in ("stale", "unknown") else r.state
        raw = self.values.get(key)
        value = float(raw) if isinstance(raw, int | float) and not isinstance(raw, bool) else None
        limit = self.ctx.limits.get(sid) or W.Limit(None)
        step = None
        if value is None and (found := W.found_wrong(self.summaries.get(key, ""))) is not None:
            # a check that counts what is wrong: one more of it is worse
            return Thing(member, state, r.name, found, 1.0, False, H.LANE.get(state, ""))
        if limit.unit == "seconds":
            pass  # an age grows while nothing new happens: no value ends the dismissal
        elif limit.warn is not None and limit.fail is not None and limit.warn != limit.fail:
            step = abs(limit.fail - limit.warn) / 4
        elif (only := limit.fail if limit.fail is not None else limit.warn) is not None:
            step = abs(only) / 10 or None
        return Thing(member, state, r.name, value, step, limit.below, H.LANE.get(state, ""))

    def turn(self, member: str) -> str:
        """What the agent sent to ``member`` wants of the person now
        (:attr:`.send_site.Sent.turn`); empty when nothing, or when it cannot be read."""
        if self.sent is None:
            return ""
        send = self.sent(self.base(member))
        return send.turn if send is not None else ""

    def dismissable(self, of: Sequence[str]) -> bool:
        decisions = ((self.views.get("hud") or {}).get("sections") or {}).get("decisions") or {}
        select = decisions.get("select") or {}
        for member in of:
            sid, rest = member.split("/", 1)
            item = "" if rest == "_source" else self.base(member).split("/", 2)[-1]
            spec = self.ctx.specs.get(sid)
            src = self.sources.get(sid)
            if spec is None or src is None or security(self.views, sid, spec, item):
                return False
            if spec.mapping.get("builtin") in REQUEST_BUILTINS:
                return False
            if sid in select.get("sources", ()) or spec.module in select.get("modules", ()):
                return False
            if member.endswith("/_source") and H.never_read(src):
                return False
        return bool(of)

    def beside(self, of: Sequence[str]) -> list[Thing]:
        """What a folded card of ``of`` would also hold had no agent been sent to it: the
        collector's cards, which know of no send, fold those in."""
        if len(of) < 2 or self.ctx.sent is None:
            return []
        out: set[str] = set()
        for card in H.items(replace(self.ctx, sent=None)):
            if set(of).intersection(members(card)):
                out.update(members(card))
        return [t for m in sorted(out - set(of)) if (t := self.thing(m)) is not None]

    def reading_card(self, key: str) -> tuple[str, tuple[str, ...]] | None:
        """``(card id, members)`` of the Dismiss on the page of one reading; None when the reading
        is not on anybody's list, or only as one of many on a folded card (that card is what gets
        dismissed)."""
        r = self.ctx.readings.get(key)
        if r is None or r.state == "ok":
            return None
        src = self.sources.get(r.source)
        if src is None or src["state"] in _SILENT:  # the source's card stands for it
            return None
        if any(key in members(c) and len(members(c)) > 1 for c in self.cards):
            return None
        waits = key + _WAITS
        split = any(waits in members(c) for c in self.cards)
        return H.item_id("status", key), (key, waits) if split else (key,)


@dataclass(frozen=True)
class Handle:
    """What a form names: the card, its occurrence and the states the person saw."""

    card: str
    occurrence: str
    seen: str


@dataclass(frozen=True)
class Mark:
    """A card, or the one item of a reading's page, that is off this person's lists."""

    handle: Handle
    state: str
    actor: str
    at: str
    until: str
    how: str
    card: H.Item | None = None  # None: asked for on the page of one reading

    @property
    def said(self) -> str:
        day = f"{self.until[:10]} {self.until[11:16]}Z"
        end = (
            f"until it gets worse or comes back, {day} at the latest"
            if self.how == "worse"
            else f"until {day}, or until it gets worse"
        )
        return f"Dismissed by {self.actor} at {self.at[:10]} {self.at[11:16]}Z, {end}."

    @property
    def colour(self) -> str:
        return colour(self.state)


@dataclass(frozen=True)
class Shown:
    """The dismissals as one person's page reads them."""

    hidden: Mapping[str, Mark] = field(default_factory=dict)  # by card id
    #: reading key to ``(handle, mark)`` for a Dismiss on the reading's own page
    episodes: Mapping[str, tuple[str, int]] = field(default_factory=dict)
    covered: Mapping[str, Dismissal] = field(default_factory=dict)  # by member
    #: the members that are back because their agent needed this person
    back: frozenset[str] = frozenset()
    error: bool = False  # the store cannot be read: nothing is hidden, nothing can be dismissed

    def handle(self, facts: Facts, card: str, of: Sequence[str]) -> Handle:
        eps = [(m, episode(self.episodes.get(item_id(m)))) for m in of]
        # with the turn: who pressed before the agent asked has not seen that it asks
        states = [(m, t.state if (t := facts.thing(m)) else "", facts.turn(m)) for m in of]
        number = eps[0][1] if len(eps) == 1 else int(_digest(eps)[:8], 16)
        return Handle(card, f"{card}.{number}", _digest(states))

    def mark(
        self, facts: Facts, card_id: str, of: Sequence[str], state: str, card: H.Item | None = None
    ) -> Mark | None:
        """The mark of a card, when every member of it is dismissed."""
        if not of or not all(m in self.covered for m in of) or not facts.dismissable(of):
            return None
        d = max((self.covered[m] for m in of), key=lambda d: d.at)
        handle = self.handle(facts, card_id, of)
        return Mark(handle, state, d.actor, d.at, d.until, d.how, card)

    def sends(self, sent: Callable[[str], Any]) -> Callable[[str], Any]:
        """``sent`` as this person's page says it: of an item that is :attr:`back`, that it is."""

        def of(key: str, *more: Any, **kw: Any) -> Any:
            send = sent(key, *more, **kw)
            if send is None or not send.back or key not in self.back:
                return send
            return replace(send, said=send.back)

        return of


def _digest(pairs: Sequence[tuple[Any, ...]]) -> str:
    return hashlib.sha256(json.dumps(sorted(pairs)).encode("ascii")).hexdigest()[:16]


def turned(facts: Facts, rows: Sequence[Dismissal]) -> dict[tuple[str, str], str]:
    """``(tap, member)`` to the agent's turn, for each row whose item's agent needs the person now
    in a way they had not seen when they dismissed it.  An item that reads OK ends nothing."""
    out = {}
    for d in rows:
        t = None if d.beside else facts.thing(d.member)
        if t is not None and t.state != "ok" and hands_over(turn := facts.turn(d.member), d.turn):
            out[d.tap, d.member] = turn
    return out


def _live(
    facts: Facts, items: Mapping[str, tuple[str, int]], rows: Sequence[Dismissal], now: str
) -> tuple[list[Dismissal], set[str]]:
    """The dismissals of ``rows`` that have not ended, and the members that are back because of
    their agent."""
    over = {
        d.tap
        for d in rows
        if not d.beside
        and ended(d, facts.thing(d.member), episode(items.get(item_id(d.member))), now)
    }
    left = [d for d in rows if d.tap not in over]
    turns = turned(facts, left)
    late = {d.tap for d in left if d.until and now >= d.until}
    back = {
        d.member
        for d in left
        if (d.tap, d.member) in turns or (d.beside and d.turn and d.tap not in late)
    }
    return [d for d in left if not d.beside and (d.tap, d.member) not in turns], back


def _shown(store: HudStore, facts: Facts, actor: str) -> Shown:
    """What ``actor`` dismissed, before any card is marked; raises :class:`StoreError`."""
    items, rows = store.read()
    mine = [d for d in rows if d.actor == actor]
    live, back = _live(facts, items, mine, stamp(store.clock()))
    return Shown(episodes=items, covered={d.member: d for d in live}, back=frozenset(back))


def view(store: HudStore, facts: Facts, actor: str) -> Shown:
    try:
        shown = _shown(store, facts, actor)
    except StoreError as exc:
        print(f"hnx status: dismissals: {exc}", file=sys.stderr)
        return Shown(error=True)
    hidden = {
        c.id: m for c in facts.cards if (m := shown.mark(facts, c.id, members(c), c.state, c))
    }
    return replace(shown, hidden=hidden)


# ---------------------------------------------------------------- the collector's part
def _judge(facts: Facts, now: str) -> Callable[..., dict[str, str]]:
    def judge(items: Mapping[str, tuple[str, int]], rows: list[Dismissal]) -> dict[str, str]:
        over: dict[str, str] = {}
        taps: dict[str, list[Dismissal]] = {}
        for d in rows:
            if d.beside:
                continue
            taps.setdefault(d.tap, []).append(d)
            number = episode(items.get(item_id(d.member)))
            if why := ended(d, facts.thing(d.member), number, now):
                over.setdefault(d.tap, why)
            elif not facts.dismissable((d.member,)):  # the site marked its source security since
                over.setdefault(d.tap, "it has no Dismiss now")
        for tap, mine in taps.items():
            if all((items.get(item_id(d.member)) or ("", 0))[0] == "closed" for d in mine):
                over.setdefault(tap, "it was over")
        folded = {mine[0].actor for mine in taps.values() if mine[0].folded}
        for d in rows:  # the item of a dismissal its agent ended: only a folded card still needs it
            closed = (items.get(item_id(d.member)) or ("", 0))[0] == "closed"
            late = bool(d.until) and now >= d.until and d.actor not in folded
            if d.tap not in taps and (closed or late):
                over.setdefault(d.tap, "it was over")
        covered: dict[str, set[str]] = {}
        for d in rows:
            if d.tap not in over:
                covered.setdefault(d.actor, set()).add(d.member)
        for tap, mine in taps.items():
            if tap in over or not mine[0].folded:
                continue
            of = {d.member for d in mine}
            for card in facts.cards:
                now_of = members(card)
                if of.intersection(now_of) and not covered[mine[0].actor].issuperset(now_of):
                    over[tap] = "a new one joined the card"
        return over

    return judge


def sweep(store: HudStore, facts: Facts, *, keep_days: int = KEEP_RETURNED_DAYS) -> int:
    """One pass of the collector: the items' episodes, the dismissals that ended (how many) and the
    removal of those that returned more than ``keep_days`` ago."""
    ctx = facts.ctx
    # before the store is locked: the broker may take seconds to say what waits
    turns = turned(facts, store.read()[1])
    silent = {sid for sid, s in facts.sources.items() if s["state"] in _SILENT}
    names = [k for k, r in ctx.readings.items() if r.state != "ok" and r.source not in silent]
    names += [f"{sid}/_source" for sid in sorted(silent)]
    names += [m for c in facts.cards for m in members(c) if m not in names and m != facts.base(m)]
    bad = [t for m in names if (t := facts.thing(m)) is not None and t.state != "ok"]
    reads = {
        sid: str(s.get("last_ok") or "") for sid, s in facts.sources.items() if sid not in silent
    }
    judge = _judge(facts, stamp(store.clock()))
    return store.sweep(bad, reads, silent, judge, turns, keep_days=keep_days)


def muted(store: HudStore, facts: Facts) -> set[str]:
    """The reading keys and ``source/_source`` whose messages are off because of dismissals.  A
    topic is shared by everyone who follows it, so an item is quiet only when **everyone the hub
    knows of** has dismissed it: whoever saved message settings, and whoever has a dismissal."""
    items, rows = store.read()
    live, _back = _live(facts, items, rows, stamp(store.clock()))
    by: dict[str, set[str]] = {}
    for d in live:
        by.setdefault(d.actor, set()).add(d.member)
    known = store.followers() | set(by)
    if not by:
        return set()
    quiet = set.intersection(*(by.get(a, set()) for a in known))
    parts: dict[str, set[str]] = {}
    for c in facts.cards:
        for m in members(c):
            parts.setdefault(facts.base(m), set()).add(m)
    out = {facts.base(m) for m in quiet}
    return {b for b in out if parts.get(b, set()) <= quiet}


# ---------------------------------------------------------------- the pages and the writes
class DismissSite:
    def __init__(
        self,
        approvals: ApprovalsSite,
        store: HudStore,
        hud: H.HudSite,
        views: Mapping[str, Any],
    ) -> None:
        """``approvals``: its front door, approver group, access log and refusal limit are these
        writes' too."""
        self.approvals, self.store, self.hud, self.views = approvals, store, hud, views

    def may(self, client: str | None, headers: Any, user: str) -> bool:
        return self.approvals.may_decide(client, headers, user)

    def facts(self, ctx: H.Ctx) -> Facts:
        return Facts(self.views, ctx)

    def view(self, facts: Facts, actor: str) -> Shown:
        return view(self.store, facts, actor)

    def token(self, route: str, handle: Handle, user: str) -> str:
        seen = f"{handle.card}/{handle.seen}" if route == DISMISS else handle.card
        return self.approvals.door().item_token(route, seen, handle.occurrence, user)

    def fields(self, route: str, handle: Handle, user: str) -> dict[str, str]:
        """The hidden fields of a form of ``route``."""
        out = {
            "token": self.token(route, handle, user),
            "item": handle.card,
            "occurrence": handle.occurrence,
        }
        if route == DISMISS:
            out["seen"] = handle.seen
        return out

    def also_value(self, handle: Handle, user: str) -> str:
        """What a field of :data:`ALSO` holds for one more card: all that a Dismiss of that card
        alone would name it by."""
        return f"{handle.occurrence}|{handle.seen}|{self.token(DISMISS, handle, user)}"

    def _hidden(self, route: str, handle: Handle, user: str, back: str) -> str:
        fields = {**self.fields(route, handle, user), "back": back}
        return "".join(
            f'<input type="hidden" name="{k}" value="{_e(v)}">' for k, v in fields.items()
        )

    def dismiss_form(self, handle: Handle, user: str) -> str:
        """The one-tap Dismiss of a card."""
        return (
            f'<form method="post" action="{DISMISS}">{self._hidden(DISMISS, handle, user, "home")}'
            '<input type="hidden" name="how" value="worse">'
            '<p><button type="submit" class="btn">Dismiss</button></p></form>'
        )

    def choices_form(self, handle: Handle, user: str, colour: str) -> str:
        """Dismiss on the page of one reading, with the three choices."""
        radios = "".join(
            f'<p><label><input type="radio" name="how" value="{how}"'
            f"{' checked' if how == 'worse' else ''}> {_e(words)}</label></p>"
            for how, (_, words) in CHOICES.items()
        )
        return (
            f'<form method="post" action="{DISMISS}">'
            f"{self._hidden(DISMISS, handle, user, 'reading')}<h3>Dismiss</h3>"
            f'<p class="muted">It stays {colour} everywhere else. This takes it off your list and, '
            f"unless somebody else still wants them, stops its messages.</p>{radios}"
            '<p><button type="submit" class="btn">Dismiss</button></p></form>'
        )

    def undo_form(self, handle: Handle, user: str, back: str = "home") -> str:
        return (
            f'<form method="post" action="{UNDO}">{self._hidden(UNDO, handle, user, back)}'
            '<p><button type="submit" class="btn">Undo</button></p></form>'
        )

    # ---------------------------------------------------------------- POST
    def refuse(self, view_name: str, client: str | None, headers: Any, code: int, reason: str):
        return self.approvals.door().refuse_host(client, headers, view_name, code, reason)

    def write(
        self,
        route: str,
        document: Callable[[], Mapping[str, Any]],
        client: str | None,
        headers: Any,
        read_body: Callable[[int], bytes],
    ) -> door.Response:
        """``POST /item/dismiss`` and ``POST /item/undo``."""
        name = VIEW_DISMISS if route == DISMISS else VIEW_UNDO
        gate = self.approvals.door()
        attempt = gate.attempt(client, headers, item=None)
        fields = {"token", "item", "occurrence", "back"}
        choice: set[str] = set()
        extra: set[str] = set()
        if route == DISMISS:
            fields.add("seen")
            choice = {"how", "why"}  # one of the two
            extra = set(ALSO)
        f = attempt.form(
            name,
            read_body,
            max_bytes=MAX_DISMISS_BYTES if route == DISMISS else MAX_FORM_BYTES,
            fields=frozenset(fields | choice | extra),
            required=frozenset(fields),
        )
        if not isinstance(f, dict):
            return f
        if choice and len(choice & f.keys()) != 1:
            return attempt.refuse(400, name, "missing form fields")
        why = f.get("why", "")
        if "why" in f:
            if why not in REASONS:
                return attempt.refuse(400, name, "not one of the choices")
            f["how"] = REASONS[why][1]
        user, card = attempt.user, f["item"]
        if not (_ID_RE.fullmatch(card) and _OCCURRENCE_RE.fullmatch(f["occurrence"])):
            return attempt.refuse(400, name, "malformed item")
        if f["back"] not in ("home", "reading"):
            return attempt.refuse(400, name, "malformed form")
        attempt.log["item"] = card
        if route == DISMISS and (f["how"] not in CHOICES or not _ID_RE.fullmatch(f["seen"])):
            return attempt.refuse(400, name, "not one of the choices")
        handle = Handle(card, f["occurrence"], f.get("seen", ""))
        seen = f"{card}/{handle.seen}" if route == DISMISS else card
        if not gate.item_token_ok(f["token"], route, seen, handle.occurrence, user):
            return attempt.refuse(403, name, door.STALE_FORM)
        also: dict[str, Handle] = {}  # by card: every one is checked before anything is written
        for field_ in (x for x in ALSO if x in f):
            parts = f[field_].split("|")
            if not (
                f["back"] == "home"
                and len(parts) == 3
                and _OCCURRENCE_RE.fullmatch(parts[0])
                and _ID_RE.fullmatch(parts[1])
            ):
                return attempt.refuse(400, name, "malformed item")
            other = Handle(parts[0].partition(".")[0], parts[0], parts[1])
            if not gate.item_token_ok(
                parts[2], route, f"{other.card}/{other.seen}", other.occurrence, user
            ):
                return attempt.refuse(403, name, door.STALE_FORM)
            if other.card != card:
                also[other.card] = other
        try:
            facts = self.facts(self.hud.context(document()))
            if route == DISMISS:
                return self._dismiss(
                    attempt, facts, handle, f["how"], f["back"], headers, why, list(also.values())
                )
            return self._undo(attempt, facts, handle, f["back"], headers)
        except StoreError as exc:
            print(f"hnx status serve: dismissals: {exc}", file=sys.stderr)
            return attempt.refuse(503, name, "that could not be saved, nothing changed")

    def _find(self, facts: Facts, card: str, back: str) -> tuple[tuple[str, ...], str] | None:
        """``(members, reading key or "")`` of the card a form names."""
        if back == "reading":
            for key in facts.ctx.readings:
                if H.item_id("status", key) == card and (hit := facts.reading_card(key)):
                    return hit[1], key
            return None
        hit = next((c for c in facts.cards if c.id == card), None)
        return None if hit is None else (members(hit), "")

    def _dismiss(
        self,
        attempt: door.Attempt,
        facts: Facts,
        handle: Handle,
        how: str,
        back: str,
        headers: Any,
        why: str = "",
        also: Sequence[Handle] = (),
    ) -> door.Response:
        shown = _shown(self.store, facts, attempt.user)
        done = self._one(attempt, facts, shown, handle, how, back, why)
        if isinstance(done[0], int):
            return attempt.refuse(done[0], VIEW_DISMISS, done[1])
        outcome, key = done
        for other in also:  # each under the same rules; one that is refused stays
            attempt.log["item"] = other.card
            try:
                got = self._one(attempt, facts, shown, other, how, back, why)
            except StoreError as exc:  # the first is saved: say what was not
                print(f"hnx status serve: dismissals: {exc}", file=sys.stderr)
                got = (503, "that could not be saved")
            if isinstance(got[0], int):
                attempt.refuse(got[0], VIEW_DISMISS, got[1])
        return self._back(headers, outcome, handle.card, key)

    def _one(
        self,
        attempt: door.Attempt,
        facts: Facts,
        shown: Shown,
        handle: Handle,
        how: str,
        back: str,
        why: str,
    ) -> tuple[Any, str]:
        """One card dismissed: ``(outcome, reading key or "")``, else ``(code, why not)`` with
        nothing written."""
        user = attempt.user
        found = self._find(facts, handle.card, back)
        if found is None:
            return 404, "this is not on the list any more, reload"
        of, key = found
        covered = shown.covered
        if not facts.dismissable(of):
            return 403, "this one has no Dismiss"
        current = shown.handle(facts, handle.card, of)
        if (current.occurrence, current.seen) != (handle.occurrence, handle.seen):
            return 409, "this changed, reload"
        if all(m in covered and covered[m].how == how for m in of):
            self.approvals.access_log.append(
                user, VIEW_DISMISS, outcome="already", item=handle.card
            )
            return "already", key
        things = [t for m in of if (t := facts.thing(m)) is not None]
        marks = {sid: str(s.get("last_ok") or "") for sid, s in facts.sources.items()}
        self.store.dismiss(
            user,
            handle.card,
            things,
            marks,
            how=how,
            until=stamp(self.store.clock() + CHOICES[how][0]),
            tap=secrets.token_hex(8),
            beside=facts.beside(of),
            turns={m: facts.turn(m) for m in of},
        )
        self.approvals.access_log.append(
            user, VIEW_DISMISS, outcome="ok", item=handle.card, reason=why
        )
        return "dismissed", key

    def _undo(
        self, attempt: door.Attempt, facts: Facts, handle: Handle, back: str, headers: Any
    ) -> door.Response:
        user = attempt.user
        of, key = self._find(facts, handle.card, back) or ((), "")
        count = self.store.undo(user, of, handle.card)
        outcome = "ok" if count else "already"
        self.approvals.access_log.append(user, VIEW_UNDO, outcome=outcome, item=handle.card)
        return self._back(headers, "undone" if count else "already", handle.card, key)

    @staticmethod
    def _back(headers: Any, outcome: str, card: str, key: str) -> door.Response:
        """Back to where the form stood; a caller that asks for JSON (the app) gets the word."""
        if "application/json" in (headers.get("Accept") or ""):
            body = json.dumps({"ok": True, "outcome": outcome}).encode("ascii")
            return 200, "application/json", body, {}
        if key:
            sid, _, rest = key.partition("/")
            item = rest.rpartition("/")[2]
            there = f"{H.LIST}?source={H._q(sid)}&item={H._q(item)}"
        else:
            there = f"/?dismissed={card}" if outcome == "dismissed" else "/"
        return (
            303,
            "text/plain; charset=utf-8",
            f"see {there}\n".encode(),
            {"Location": there, **PAGE_HEADERS},
        )
