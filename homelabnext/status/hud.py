# SPDX-License-Identifier: Apache-2.0
"""The HUD: the signed-in home page of the status hub (``GET /``) and its worded lists (``/hud``).

**The tier rule.**  ``GET /`` answers by the viewer's grant (ADR-0013 decision 1, ADR-0033
decision 6).  A request that passes the trusted front door and holds a viewer group is granted
``red`` and receives this page; every other request receives the public page, byte for byte as
before, not refused and not redirected.  ``/index.html`` answers by the same grant: the named view
(:mod:`homelabnext.status.hud_panels`), or the public page.  ``/status.json`` stays the public view
for every viewer.  The tier is decided in :mod:`homelabnext.status.serve`, with the front-door
call that already ran on that line; this module only draws.  Its own lists live under ``/hud``, a
withheld route (``red``, front door required, access-logged).

**What it reads.**  The built status document only (the hub's state file, through the same
memoised build every page uses), the plain names of :mod:`homelabnext.status.names`, and the lab's
optional ``words:`` and ``hud:`` blocks of ``views.yml``: what each part is called and does, which
sources feed which of the eight top sections, which menu views become Control plane cards, which
stations make up the lines of "What is running now", and the unit of any value the hub cannot know.
Those blocks (``hud:`` and ``words:``) never go into the status document, so the public release cannot be touched by it.
A request never calls a source.

**How it writes.**  Every figure goes through :mod:`homelabnext.status.hud_words`: a name, the value
with its unit, a state word with a shape, and what the value means against its limit.  A thing no
source feeds says ``not connected yet`` and what is missing, never a number and never OK.  Every link
goes to a page that exists (a hub page, a menu view's worded list, or the list filtered to the
station's own sources); a class name never comes from data.

**What it leaves out (this release).**  Personal pins and a pin button, the log,
every button, form and script (the page is read-only; its reload is a meta refresh), proposal cards,
the trains of running jobs (running work is a text list), and "why it matters" lines.
"""

from __future__ import annotations

import contextlib
import hashlib
import re
import sys
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, NamedTuple

from . import dispatch, door
from . import hud_words as W
from . import messages as msg
from .dispatch import MAX_NOTE
from .found import Found
from .hud_history import HudHistory
from .hud_words import (
    Limit,
    Reading,
    esc,
    state_html,
)
from .model import SEVERITY, SourceSpec, parse_iso
from .names import Names
from .render import menu_list_html, nav_html, render_html, shell_html, style_hash
from .send_site import BACK_WITH_YOU, UNREADABLE, Sent, confirm_words, said_of
from .views import HUD_SECTIONS, PAGE_PANELS, _selected

HOME = "/"
LIST = "/hud/list"
#: with a start page (:mod:`.start_page`): the home page it replaced at ``/``, and every page
CLASSIC = "/hud/home"
ALL_PAGES = "/hud/pages"
#: the named view: the module panels from the full (unreleased) document, for a signed-in viewer
PANELS = "/hud/panels"
ROUTES = (LIST,)
NOW_CAP = 30
INCOMING_CAP = 30
GROUP_AT = 5
REFRESH_S = 60
MAX_LINES = 8
MAX_STATIONS = 10
MAX_PINS = 12
#: the most reading rows one list page draws (the rest are counted, never silently dropped)
LIST_CAP = 300
#: the most running jobs the home page lists
RUNNING_CAP = 20
HTML = "text/html; charset=utf-8"
DAY_S = 86400

#: the eight sections: title and the fixed "Watches:" words (no product names)
SECTION_WORDS: dict[str, tuple[str, str]] = {
    "alarms": ("Alarms", "alerts firing in monitoring"),
    "decisions": ("Decisions waiting", "proposals that need your approval"),
    "cases": ("Cases", "alerts and cases in the case manager"),
    "findings": ("Findings", "results of scans and audits"),
    "agents": ("Agents and LLM", "AI agents and the model gateway"),
    "data": ("Data flowing", "how fresh the security and lake data are"),
    "hardware": ("Hardware", "heat, power, disks and guests"),
    "safety": ("Safety net", "backups, restore tests and lab checks"),
}
#: what would feed a section no source feeds (shown on its list page)
FEED_WORDS = {
    "alarms": "a registered source that reads the monitoring system's firing alerts",
    "decisions": "a registered source that counts the proposals waiting for a decision",
    "cases": "a registered source that reads the open cases of the case manager",
    "findings": "a registered source that records what scans and audits found, not only that they ran",
    "agents": "registered sources that read the agent queue and the model gateway",
    "data": "registered sources that read how fresh the security and lake data are",
    "hardware": "registered sources that read heat, power, disks and guests",
    "safety": "registered sources that read backups, restore drills and the lab's own checks",
}
_NOUN = "readings"
_ID = re.compile(r"[a-z][a-z0-9-]{0,40}")
_STATION = re.compile(r"[0-9]")
#: lane of each non-ok state: what failed or went blind needs the person now; the rest is incoming
LANE = {"fail": "now", "stale": "now", "warn": "incoming", "unknown": "incoming"}
#: what a lane is called; what failed or went blind and is taken by a seat of the lab has its own
LANES = {"now": "Needs you now", "lab": "The lab is on it", "incoming": "Incoming"}
_KIND_WORD = {"status": "Reading", "source": "Source", "group": "Readings"}
#: why a card or a reading has no "Send an agent", said to a person who may send
NO_AGENT = "No agent is named for this source."
NO_AGENTS = "No agent is named for these sources."
MIXED = "No one agent is named for all of these: send one from a reading's own page."
EACH_OWN = "Each source here has its own button, on the page of this card."
TOO_MANY = "Too many readings for one job: send one from a reading's own page."
GONE_CARD = "This card is not on the list any more."

Response = tuple[int, str, bytes, dict[str, str]]
#: of the one page of this module that holds a form; as the settings page, a browser posts
#: ``Origin: null`` under ``no-referrer``
_FORM_HEADERS = {
    "Content-Security-Policy": (
        f"default-src 'none'; style-src {style_hash()}; img-src 'self' data:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "Referrer-Policy": "same-origin",
}


# ---------------------------------------------------------------- data
@dataclass(frozen=True)
class Group:
    """A section, a card or a station."""

    id: str
    title: str
    mapped: bool  # False: "not connected yet"
    state: str  # "unknown" when not mapped
    sentence: str  # W6
    short: str  # W9
    href: str  # never empty
    readings: tuple[Reading, ...] = ()
    feed: str = ""  # what would feed it, said on its list page when it is not mapped
    #: (source id, last read) of each unreadable source; "" and None as in W.silence_words
    silent: tuple[tuple[str, str | None], ...] = ()
    connected: bool = False  # a selected source was tried and is not :func:`never_read`
    partly: bool = False  # the views file declares a part of it that nothing reads yet
    requests: bool = False  # it repeats the count of the Approvals page: no reading is behind it

    @property
    def tagged(self) -> tuple[str, str]:
        """``(class, words)``: the state word with its shape, or NOT CONNECTED; PARTLY CONNECTED
        instead of an OK that would speak for a part nothing reads."""
        if not self.connected:
            return "unknown", W.NOT_CONNECTED_TAG
        if self.partly and self.state == "ok":
            return "unknown", W.PARTLY_TAG
        return W.clean_state(self.state), W.state_tag(self.state)

    @property
    def tag(self) -> str:
        return W.tag_html(*self.tagged)

    @property
    def few_words(self) -> str:
        """Its few words where there is no room for the tag: they say a missing part themselves."""
        partly = self.partly and self.state == "ok"
        return f"{self.short}, partly connected" if partly else self.short

    @property
    def colour(self) -> str:
        """The class of its card: the state's, grey where an OK would say too much."""
        return "unknown" if self.partly and self.state == "ok" else W.clean_state(self.state)


@dataclass(frozen=True)
class Item:
    """One thing in a lane."""

    id: str  # 16 hex: sha256(f"{kind}\n{key}")[:16]
    kind: str  # "status" | "source" | "group"
    key: str
    state: str
    lane: str  # "now" | "incoming"
    title: str
    sentence: str
    since: str
    observed_at: str  # a silent source: its last try, and ``since`` is its last read
    what: str
    folded: int = 0  # a silent source stands for this many readings
    href: str = ""  # where a folded card points (the sources list, its readings), else none
    who: str = ""  # who of the lab takes it, in the lab's words; empty: the person
    do: str = ""  # what the person does about it, in the lab's words
    of: tuple[str, ...] = ()  # the keys of the readings, or the ids of the sources, it stands for
    send: Any = None  # a :class:`.send_site.Sent`: what is said of sending an agent to it


@dataclass(frozen=True)
class Trend:
    """A trend line: its words, and the samples and the bound its picture draws."""

    words: str
    points: tuple[tuple[int, float], ...] = ()
    bound: float | None = None


@dataclass(frozen=True)
class CardWords:
    """What the card of an item says beside its title and its sentence, as plain text."""

    when: str
    who: str  # who of the lab has it; empty when nobody does
    do: str  # what the person does about it; empty on a card that is not the person's
    links: tuple[tuple[str, str], ...]  # (words, address)
    trend: Trend | None


@dataclass(frozen=True)
class Pin:
    """A pinned reading.  ``reading`` is None when the hub cannot read it now; ``said`` is then
    since when."""

    source: str
    item: str
    name: str
    said: str
    last_read: str  # empty: never
    reading: Reading | None = None
    normal: str = ""
    trend: Trend | None = None


class Fact(NamedTuple):
    """One line of the facts of a reading; with ``href``, the text is a link."""

    id: str
    word: str
    text: str
    href: str = ""


@dataclass(frozen=True)
class Told:
    """One reading told in full: what its own page says."""

    reading: Reading
    lead: str  # its sentence; empty when the name and the state have said it
    facts: tuple[Fact, ...]
    trend: Trend | None
    technical: str  # the raw text of the source


@dataclass(frozen=True)
class Home:
    """What the home page says, before anything is drawn."""

    ctx: Ctx
    sections: list[Group]
    lanes: dict[str, list[Item]]  # by the ids of LANES
    calm: dict[str, str]  # what an empty lane says
    lines: list[tuple[str, str, list[Group]]]
    pins: list[Pin]
    #: the viewer's dismissals (:mod:`.dismiss`): what is read of them (None: this viewer has
    #: none) and the reading of the hub they were judged against
    shown: Any = None
    facts: Any = None


def unbuilt(exc: Exception) -> str:
    """What a page says that could not be built."""
    return f"This page could not be built ({type(exc).__name__})."


def item_id(kind: str, key: str) -> str:
    return hashlib.sha256(f"{kind}\n{key}".encode()).hexdigest()[:16]


def never_read(s: Mapping[str, Any]) -> bool:
    """Whether a source is not connected: no try ever succeeded.  A liveness probe (``on_error:
    fail``) whose tries fail IS connected: that it cannot be reached is its reading."""
    return not s.get("last_ok") and not (s.get("on_error") == "fail" and s.get("error"))


def last_read(s: Mapping[str, Any]) -> str | None:
    """When a source was last read, ``""`` when never, None for a probe that never answered."""
    return str(s.get("last_ok") or "") or ("" if never_read(s) else None)


@dataclass
class Ctx:
    """Everything a build reads, made once per request."""

    obs: list[dict[str, Any]]
    sources: list[dict[str, Any]]
    specs: Mapping[str, SourceSpec]
    units: Mapping[str, str]
    now: float
    readings: dict[str, Reading] = field(default_factory=dict)
    sources_href: str = ""  # the menu's sources list, where a folded source card points
    history: HudHistory | None = None  # the value history, when the lab keeps one
    words: Mapping[str, Any] = field(default_factory=dict)  # views.yml ``words:``
    names: Names = field(default_factory=Names)
    #: ``source/module/item`` to when, where and how often (:meth:`.hub.StatusHub.details`)
    details: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    criteria: Mapping[str, str] = field(default_factory=dict)  # criterion id to its title
    #: :func:`.hud_words.waiting_words` of the Approvals page; None when this hub serves none
    waiting: tuple[str, str, str] | None = None
    waiting_count: int | None = None  # the count itself; None when it could not be taken
    notes_count: int = 0  # of that count, the notes
    limits: dict[str, Limit] = field(default_factory=dict)
    seats: Mapping[str, str] = field(default_factory=dict)  # criterion id to its seat
    #: an item's key to :class:`.send_site.Sent`; None when this hub sends no agent
    sent: Callable[[str], Any] | None = None
    can_send: bool = False  # the sender is there
    _series: dict[str, list[tuple[int, float]]] = field(default_factory=dict)
    _normals: dict[str, tuple[float, float]] = field(default_factory=dict)
    _shared_items: set[tuple[str, str]] = field(default_factory=set)

    def __post_init__(self) -> None:
        # the hub calls a source without one good read "unknown"; a probe that only ever failed is
        # a failure, not a thing to connect
        self.sources = [
            s if s.get("last_ok") or never_read(s) else {**s, "state": "fail"} for s in self.sources
        ]
        by_src = {s["id"]: s for s in self.sources}
        limits = self.limits
        self.criteria = self.names.criteria()
        broken = self.names.broken()
        self.seats = self.names.seats()
        counts: dict[tuple[str, str], int] = {}
        for row in self.obs:
            sid = row.get("source", "")
            if sid not in limits:
                limits[sid] = W.limit_of(self.specs.get(sid), self.units)
            r = W.reading(
                row,
                self.specs.get(sid),
                limits[sid],
                by_src.get(sid),
                now=self.now,
                label=self.item_title(sid, str(row.get("item", ""))),
                means=str(self.source_words(sid).get("means") or ""),
                title=str(self.source_words(sid).get("title") or ""),
                place=str(self.source_words(sid).get("place") or ""),
                broken=broken.get(str(row.get("item", "")), ""),
                text=self.names.text,
            )
            if title := (self.details.get(r.key) or {}).get("title"):
                r = replace(r, name=W.heading(self.names.text(str(title))))  # the item is an id
            self.readings[r.key] = r
            pair = (r.source, r.item)
            counts[pair] = counts.get(pair, 0) + 1
        self._shared_items = {pair for pair, n in counts.items() if n > 1}

    def reading_href(self, r: Reading) -> str:
        if (r.source, r.item) in self._shared_items:
            mod = _module_of(r)
            return f"{LIST}?source={_q(r.source)}&module={_q(mod)}&item={_q(r.item)}"
        return reading_href(r)

    def with_sends(self, rows: Sequence[Item]) -> list[Item]:
        """The cards with what :attr:`sent` says of their agents now."""
        out = []
        for i in rows:
            key = i.of[0] if i.kind == "group" else i.key  # a group's own key is no reading
            out.append(replace(i, send=self.sent(key)) if i.send and self.sent else i)
        return out

    def agent_of(self, key: str) -> str:
        """The agent named for the source of ``key`` (a reading's key, or a source's id)."""
        raw = self.source_words(key.split("/", 1)[0]).get("agent")
        return raw if isinstance(raw, str) else ""

    def source_words(self, sid: str) -> Mapping[str, Any]:
        sources = self.words.get("sources") if isinstance(self.words, Mapping) else None
        entry = sources.get(sid) if isinstance(sources, Mapping) else None
        return entry if isinstance(entry, Mapping) else {}

    def who(self, sid: str, item: str = "") -> str:
        """Who of the lab takes a reading that is not OK: the seat of the check, else of its
        source, in the lab's words.  Empty when nobody is named, or a name has no words: such a
        reading stays with the person, so that a forgotten entry hides nothing."""
        seat = self.seats.get(item) or self.source_words(sid).get("seat")
        return str((self.words.get("seats") or {}).get(seat) or "")

    def waiting_for_person(self, row: Mapping[str, Any]) -> tuple[list[Mapping[str, Any]], str]:
        """``(entries, others)``: the entries of the source's ``waits`` list this reading is about,
        whoever takes the source otherwise.  An entry names the reading itself (an alert, whatever
        it fires on), or one of the parts a failed check lists after its verdict; ``others`` is
        then what is left of that list, which is not the person's.  A part the list had no room
        for ("and 3 more") counts as one of the others."""
        waits = self.source_words(str(row.get("source", ""))).get("waits") or []
        item, said = str(row.get("item", "")), str(row.get("summary", ""))
        if own := [w for w in waits if W.names(w["name"], item)]:
            return own, ""
        listed = said.rpartition(": ")[2]
        more = re.search(r" and ([0-9]+ more)$", listed)
        parts = (listed[: more.start()] if more else listed).split(", ")
        named = [w for w in waits if w["name"] in parts]
        theirs = {w["name"] for w in named}
        others = [p for p in parts if p not in theirs] + ([more[1]] if more else [])
        return named, ", ".join(others) if named else ""

    def item_title(self, sid: str, item: str) -> str | None:
        """An item's plain name: the lab's words for it, else what the hub's files know it as."""
        said = (self.source_words(sid).get("items") or {}).get(item)
        return str(said) if said else self.names.label(item, self.criteria)

    def source_title(self, sid: str) -> str:
        """The source's title in the lab's words, else its id."""
        return str(self.source_words(sid).get("title") or sid)

    def of(self, row: Mapping[str, Any]) -> Reading:
        return self.readings[f"{row.get('source')}/{row.get('module')}/{row.get('item')}"]

    def happened(self, r: Reading) -> str:
        """The time of the reading's latest event; without one, since when it is in its state."""
        d = self.details.get(r.key) or {}
        return str(d.get("last") or d.get("first") or r.since)

    def newest_first(self, rows: Sequence[Reading]) -> list[Reading]:
        """Worst state first, and in one state the newest event first."""
        out = sorted(rows, key=lambda r: r.name)
        out.sort(key=self.happened, reverse=True)  # RFC 3339 in UTC sorts as text
        out.sort(key=lambda r: -SEVERITY[r.state])
        return out

    def when(self, r: Reading) -> str:
        """``last 14:02Z (3h ago), first 2026-01-01 02:03Z (4d ago), 13 times``: the event's own
        times.  ``since ...`` for a reading that has only a state."""
        d = self.details.get(r.key) or {}
        last, first = str(d.get("last") or ""), str(d.get("first") or "")
        count = int(d.get("count") or 1)
        if not (last or first):
            said = f"since {W.stamp_text(self.now, r.since)}" if r.since else ""
        elif last and first and last != first:
            said = f"last {W.stamp_text(self.now, last)}, first {W.stamp_text(self.now, first)}"
        else:
            said = W.stamp_text(self.now, last or first)
        return ", ".join(x for x in (said, f"{count} times" if count > 1 else "") if x)

    def expects_details(self, r: Reading) -> bool:
        spec = self.specs.get(r.source)
        return bool(
            spec is not None and spec.mapping.get("details") and not spec.mapping.get("builtin")
        )

    def facts(self, r: Reading) -> list[tuple[str, str]]:
        """``(word, value)`` of every fact the event brought with it, in reading order."""
        d = self.details.get(r.key) or {}
        return [(w, self.names.text(str(d[k]))) for k, w in FACT_WORDS.items() if d.get(k)]

    def where(self, r: Reading, *, source: bool = True) -> str:
        """The machine and account the event names, and (``source``) the source that reports it.
        Not where the sentence is what every reading of the source ``means``: it has said it."""
        d = self.details.get(r.key) or {}
        parts = [self.names.text(str(d[k])) for k in ("host", "address") if d.get(k)][:1]
        parts += [f"account {d['account']}"] if d.get("account") else []
        if self.expects_details(r) and not self.facts(r):
            parts.append("no details delivered")
        means = str(self.source_words(r.source).get("means") or "")
        if source and not (means and means.casefold() in r.sentence.casefold()):
            parts.append(self.source_title(r.source))
        return " \u00b7 ".join(parts)

    def load_history(self, keys: Sequence[str]) -> None:
        """Read the series and normal ranges of ``keys`` (once per page, one open of the file)."""
        if self.history is None:
            return
        want = [k for k in set(keys) if k not in self._series]
        self._series.update({k: [] for k in want})
        self._series.update(self.history.series_many(want))
        self._normals.update(self.history.normals(want))

    def trend_of(self, r: Reading, *, always: bool = False) -> Trend | None:
        """The trend of a readable reading.  None for a silent reading, one with no known unit, or
        fewer than two samples; with ``always``, the last says ``no history yet`` instead."""
        if r.state in ("stale", "unknown"):
            return None
        limit = self.limits.get(r.source, Limit(None))
        pts = self._series.get(r.key) or []
        if words := W.trend_text(pts, limit):
            return Trend(words, tuple(pts), W.bound_of(limit))
        return Trend(W.NO_HISTORY) if always and limit.unit is not None else None

    def trend(self, r: Reading, *, always: bool = False) -> str:
        """The trend line of :meth:`trend_of` with its words; empty for none."""
        return self.trend_html(r, self.trend_of(r, always=always))

    @staticmethod
    def trend_html(r: Reading, t: Trend | None) -> str:
        if t is None:
            return ""
        pic = W.spark(t.points, t.bound, r.state, f"{r.name}: {t.words}") if t.points else ""
        return f'<div class="trend">{pic}<span>Trend: {esc(t.words)}.</span></div>'

    def normal(self, r: Reading) -> str:
        """``Normal: usually ...``, or the words for no history; empty when no unit is known."""
        if r.state in ("stale", "unknown"):
            return ""
        unit = self.limits.get(r.source, Limit(None)).unit
        if self.history is None:
            return f"Normal: {W.NO_HISTORY}" if unit else ""
        words = W.normal_text(self._normals.get(r.key), unit)
        return f"Normal: {words}" if words else ""


#: the facts of ``mapping.details`` a reader sees, with their words, in reading order
FACT_WORDS = {
    "host": "Machine",
    "address": "Address",
    "account": "Account",
    "process": "Program",
    "domain": "Domain",
    "rule": "Rule",
    "level": "Level",
    "ref": "Reference",
}
_FACT_ID = {word: key for key, word in FACT_WORDS.items()}
#: what the page of a reading says when no source reports it any more
NOT_REPORTED = "This is no longer reported: it was dealt with, or it has another name now."


def _module_of(r: Reading) -> str:
    return r.key[len(r.source) + 1 : len(r.key) - len(r.item) - 1]


def reading_href(r: Reading) -> str:
    """The page of one reading: what, when, where, what to do."""
    return f"{LIST}?source={_q(r.source)}&item={_q(r.item)}"


def _found_html(found: Found | None, now: float) -> str:
    """What the sent agent found: its summary first, the rest to unfold.  An agent's words are
    escaped and no link is made of them."""
    if found is None:
        return ""
    if not found.title:
        return f'<p class="calm"><b>What it found</b><br>{esc(found.said)}</p>'
    text = f'<pre class="md lit">{esc(found.text)}</pre>' if found.text else ""
    return (
        f'<div class="hcard found"><b>What it found</b><p class="t">{esc(found.title)}</p>'
        f'<p class="meta">Written {esc(W.stamp_text(now, found.written_at))}. {esc(found.said)}</p>'
        f"<details><summary>The whole answer</summary>{text}"
        f'<p class="meta">From the run that this send started: <code>{esc(found.run_id)}</code></p></details></div>'
    )


def _send_words(sent: Any) -> str:
    """What the button to the confirm step says."""
    return "Send an agent again" if sent.after else "Send an agent"


def _step_link(r: Reading, sent: Any, href: str = "") -> str:
    """The way to the confirm step of "Send an agent": opening it sends nothing."""
    target = href or reading_href(r)
    return f'<a class="btn" href="{esc(target)}&amp;send=1">{_send_words(sent)}</a>'


def step_link(i: Item, ctx: Ctx, sent: Any) -> str:
    """:func:`_step_link` for a card of any kind."""
    if i.kind == "status":
        r = ctx.readings[i.key]
        return _step_link(r, sent, ctx.reading_href(r))
    opens = i.of[0] if i.kind == "source" else "1"
    href = f"{LIST}?card={i.id}&send={_q(opens)}"
    return f'<a class="btn" href="{esc(href)}">{_send_words(sent)}</a>'


def pick(
    select: Mapping[str, Any],
    observations: Sequence[Mapping[str, Any]],
    sources: Sequence[Mapping[str, Any]],
) -> tuple[list[Mapping[str, Any]], list[Mapping[str, Any]], list[Mapping[str, Any]]]:
    """``(readings, silent sources, selected sources)`` for a select: the menu's own rule
    (:func:`homelabnext.status.views._selected`) plus ``item_prefix`` (``str.startswith`` on the
    item).  A silent source is a selected one the hub cannot read (stale, failing or never read);
    the readings of a silent source are left out, since the source stands for them."""
    view = {"select": {k: v for k, v in select.items() if k in ("sources", "modules")}}
    prefixes = tuple(select.get("item_prefix") or ())
    srcs = [s for s in sources if _selected(view, s, source_key="id")]
    silent = [s for s in srcs if s["state"] in ("stale", "fail", "unknown")]
    dead = {s["id"] for s in silent}
    rows = [
        r
        for r in observations
        if _selected(view, r, source_key="source")
        and r.get("source") not in dead
        and (not prefixes or str(r.get("item", "")).startswith(prefixes))
    ]
    return rows, silent, srcs


def by_design(ctx: Ctx, source: str, state: str) -> bool:
    """Whether a reading is an alert that fires while all is well (severity ``none``: the one that
    shows that the alert rules are evaluated).  It is listed, and it is not counted."""
    spec = ctx.specs.get(source)
    builtin = str(spec.mapping.get("builtin") or "") if spec is not None else ""
    return builtin.endswith("-alerts") and state == "ok"


def make_group(
    ctx: Ctx,
    gid: str,
    title: str,
    select: Mapping[str, Any] | None,
    href: str,
    *,
    noun: str = _NOUN,
    missing: Sequence[str] = (),
    feed: str = "",
    needs: str = "",
    waiting: tuple[str, str, str] | None = None,
) -> Group:
    """W6: one sentence for a section, a card or a station.  ``waiting``: the count behind the
    Approvals page, for one that opens it and selects no source."""
    if select is None and waiting is not None:
        state, sentence, short = waiting
        sentence = sentence.rstrip(".") + W.missing_tail(missing) + "."
        return Group(
            gid,
            title,
            True,
            state,
            sentence,
            short,
            href,
            connected=True,
            partly=bool(missing),
            requests=True,
        )
    if select is None:
        sentence, short = W.unmapped_words(needs)
        return Group(gid, title, False, "unknown", sentence, short, href, feed=needs or feed)
    rows, silent, srcs = pick(select, ctx.obs, ctx.sources)
    readings = tuple(ctx.of(r) for r in rows)
    quiet = tuple((s["id"], last_read(s)) for s in silent)
    # an answer with nothing in it is good news only where the lab's words say what it means, and
    # only when the answer itself is empty: a filter that matches none of its readings says nothing
    empties = [str(ctx.source_words(s["id"]).get("empty") or "") for s in srcs]
    ids = {s["id"] for s in srcs}
    mine = [r for r in ctx.obs if r.get("source") in ids]
    listed = any(not by_design(ctx, str(r["source"]), str(r.get("state"))) for r in mine)
    empty = " ".join(dict.fromkeys(empties)) if all(empties) and srcs and not listed else ""
    # told only when nothing else can be: the one alert that always fires is no "1 of 2"
    news = tuple(r for r in readings if not by_design(ctx, r.source, r.state))
    sentence, short = W.group_words(
        news if news or empty else readings,
        [(ctx.source_title(sid), last) for sid, last in quiet],
        n_sources=len(srcs),
        noun=noun,
        missing=missing,
        now=ctx.now,
        empty=empty,
    )
    state = W.worst_state([r.state for r in readings] + [s["state"] for s in silent])
    if empty and not rows and not silent and all(s["state"] == "ok" for s in srcs):
        state = "ok"
    connected = bool(readings) or any(not never_read(s) for s in srcs)
    return Group(
        gid,
        title,
        True,
        state,
        sentence,
        short,
        href,
        readings,
        feed,
        quiet,
        connected,
        bool(missing),
    )


def module_words(ctx: Ctx, module: str) -> tuple[str, str]:
    """``(title, what it does)`` of a module: the lab's words, else its id made readable and what
    its one source says it reports."""
    words = (ctx.words.get("modules") or {}).get(module) or {}
    title = str(words.get("title") or W.humanize(module))
    what = str(words.get("what") or "")
    if not what:
        mine = [s for s in ctx.specs.values() if s.module == module]
        if len(mine) == 1:
            what = mine[0].what
        elif mine:
            what = "What the hub reads here: " + W.names_text(
                [ctx.source_title(s.id) for s in mine]
            )
    return title, what


def _names(ids: Sequence[str]) -> str:
    shown = ", ".join(ids[:GROUP_AT])
    return shown + (f" and {len(ids) - GROUP_AT} more" if len(ids) > GROUP_AT else "")


def _one_source(ctx: Ctx, sid: str, s: Mapping[str, Any], n: int) -> Item:
    state = W.clean_state(s["state"])
    last = str(s.get("last_ok") or "")
    why = str(s.get("error") or "").strip()
    name = ctx.source_title(sid)
    if last:
        head = f"No fresh data from {name} since {W.stamp_text(ctx.now, last)}"
    elif not never_read(s):
        head = f"No answer yet from {name}, every try has failed"
    else:
        head = f"{name} is not connected yet"
        why = str(ctx.source_words(sid).get("needs") or why).rstrip(".")
    tail = (
        f" {n} reading{'' if n == 1 else 's'} from it {'is' if n == 1 else 'are'} folded into this card."
        if n
        else ""
    )
    return Item(
        id=item_id("source", f"{sid}/_source"),
        kind="source",
        key=f"{sid}/_source",
        state=state,
        lane=LANE.get(state, "incoming"),
        title=name if name != sid else f"Source {sid}",
        sentence=head + (f": {why}." if why else ".") + tail,
        since=last,
        observed_at=str(s.get("last_attempt") or ""),
        what=str(s.get("what") or ""),
        folded=n,
        of=(sid,),
    )


def _folded_sources(
    ctx: Ctx, kind: str, pool: Mapping[str, Mapping[str, Any]], readings: Mapping[str, int]
) -> Item:
    """Every never-read source, or every source that cannot be read now, as ONE card (more than one
    of either would flood a lane): the first :data:`GROUP_AT` named, then "and N more"."""
    ids = sorted(pool)
    n = len(ids)
    state = W.worst_state([pool[i]["state"] for i in ids])
    if kind == "never":
        title, state = f"{n} sources are not connected yet", "unknown"
    else:
        title = f"{n} sources cannot be read now"
    folded = sum(readings[i] for i in ids)
    tail = (
        f" {folded} reading{'' if folded == 1 else 's'} from them folded into this card."
        if folded
        else ""
    )
    return Item(
        id=item_id("source", f"{kind}/{','.join(ids)}"),
        kind="source",
        key=f"_sources/{kind}",
        state=state,
        lane=LANE.get(state, "incoming"),
        title=title,
        sentence=f"{_names([ctx.source_title(i) for i in ids])}.{tail}",
        since=min(str(pool[i].get("last_ok") or "") for i in ids),
        observed_at=min(str(pool[i].get("last_attempt") or "") for i in ids),
        what="",
        folded=folded,
        href=ctx.sources_href,
        of=tuple(ids),
    )


def items(ctx: Ctx) -> list[Item]:
    """The things that need a person's eye: a source the hub cannot read is ONE item and stands
    for its readings (the hub's no-flood rule); every other reading that is not ok is an item.
    Failing and blind go to ``now``, warnings and never-read to ``incoming``.  Worst first, then the
    oldest, then by key; more than :data:`GROUP_AT` of one source and state in a lane become one
    card, and so do readings that say one and the same thing of several things."""
    out: list[Item] = []
    apart: list[Item] = []
    silent = {s["id"]: s for s in ctx.sources if s["state"] in ("stale", "fail", "unknown")}
    folded = dict.fromkeys(silent, 0)
    sends: dict[str, Any] = {}
    for row in ctx.obs:
        r = ctx.of(row)
        if ctx.sent and r.state != "ok":
            sends[r.key] = ctx.sent(r.key)
        send = sends.get(r.key)
        if send is not None and send.state not in ("offer", "unreadable"):
            continue  # its own card below, never folded away
        if row.get("source") in silent:
            folded[row["source"]] += 1
    on_source = {sid: ctx.sent(f"{sid}/_source") for sid in silent} if ctx.sent else {}
    for sid, send in on_source.items():
        if send is not None and send.state not in ("offer", "unreadable"):
            apart.append(_source_sent(ctx, sid, silent[sid], folded[sid], send))
    taken = {i.of[0] for i in apart}
    never = {sid: s for sid, s in silent.items() if never_read(s) and sid not in taken}
    went = {sid: s for sid, s in silent.items() if not never_read(s) and sid not in taken}
    pools = [("never", "", never)]
    for who in sorted({ctx.who(sid) for sid in went}):
        pools.append(("went", who, {sid: s for sid, s in went.items() if ctx.who(sid) == who}))
    for kind, who, pool in pools:
        if len(pool) > 1:
            out.append(replace(_folded_sources(ctx, kind, pool, folded), who=who))
        else:
            out.extend(
                replace(_one_source(ctx, sid, s, folded[sid]), who=who, send=on_source.get(sid))
                for sid, s in pool.items()
            )
    for row in ctx.obs:
        r = ctx.of(row)
        send = sends.get(r.key)
        sent_to = send is not None and send.state not in ("offer", "unreadable")
        if r.state == "ok" or (r.source in silent and not sent_to):
            continue
        lane = LANE.get(r.state, "incoming")
        item = Item(
            id=item_id("status", r.key),
            kind="status",
            key=r.key,
            state=r.state,
            lane=lane,
            title=r.name,
            sentence=r.sentence,
            since=r.since,
            observed_at=r.observed_at,
            what=r.what,
            of=(r.key,),
        )
        if sent_to:
            apart.extend(_with_send(ctx, row, item, send))
            continue
        item = replace(item, send=send)
        out.extend(_taken(ctx, row, item) if lane == "now" else [item])
    return _sorted(_grouped(ctx, _said_once(ctx, out)) + _sent_together(ctx, apart))


def _source_sent(ctx: Ctx, sid: str, s: Mapping[str, Any], n: int, send: Any) -> Item:
    """A source an agent was sent to: its own card, in the lane a reading's would be in."""
    card = replace(_one_source(ctx, sid, s, n), who=ctx.who(sid), send=send)
    if send.state == "working":
        return replace(card, lane="now", who=send.agent)
    if send.state in BACK_WITH_YOU:
        said = str(ctx.source_words(sid).get("do") or "")
        return replace(card, lane="now", who="", do=said)
    return card


def _sent_together(ctx: Ctx, rows: list[Item]) -> list[Item]:
    """The readings that one job was sent to stay one card while they share a fate."""
    out: list[Item] = []
    jobs: dict[tuple[str, str, str], list[Item]] = {}
    for i in rows:
        if i.kind == "status" and i.send.job:
            jobs.setdefault((i.send.job, i.send.state, i.who), []).append(i)
        else:
            out.append(i)
    carded: set[str] = set()
    for (job, state_of_send, who), group in sorted(jobs.items(), key=lambda j: -len(j[1])):
        group = _sorted(group)
        keys = tuple(dict.fromkeys(k for i in group for k in i.of))
        if len(keys) < 2:
            out.extend(group)
            continue
        first = group[0]
        sources = list(dict.fromkeys(k.split("/", 1)[0] for k in keys))
        state = W.worst_state([i.state for i in group])
        shared = _SHARED[W.clean_state(state)]
        head = ctx.source_title(sources[0]) if len(sources) == 1 else ""
        names = list(dict.fromkeys(i.title for i in group))
        more = f"; and {len(names) - GROUP_AT} more" if len(names) > GROUP_AT else ""
        # the job's one card keeps its address from "is on it" to its end: a person waits on it
        ident = item_id("group", f"{job}/{state_of_send}/{who}" if job in carded else job)
        carded.add(job)
        out.append(
            Item(
                id=ident,
                kind="group",
                key=f"{first.key}/_sent",
                state=state,
                lane="now" if any(i.lane == "now" for i in group) else "incoming",
                title=f"{head}: {len(keys)} {shared}" if head else f"{len(keys)} readings {shared}",
                sentence="; ".join(names[:GROUP_AT]) + more + ".",
                since=min(i.since for i in group),
                observed_at=min(i.observed_at for i in group),
                what=first.what if len({i.what for i in group}) == 1 else "",
                folded=len(keys),
                href=f"{LIST}?card={ident}",
                who=who,
                do=first.do if len({i.do for i in group}) == 1 else "",
                of=keys,
                send=first.send,
            )
        )
    return out


def group_pairs(ctx: Ctx, card: Item) -> tuple[list[tuple[str, str]], str]:
    """``(reading key, occurrence)`` of what one press on a card of several readings sends to, in
    the card's order, empty when one agent cannot be sent to it; and the run that a second send
    follows, which is one for all of them."""
    agents = {ctx.agent_of(k) for k in card.of}
    if card.kind != "group" or not ctx.sent or len(agents) != 1 or agents == {""}:
        return [], ""
    sents = [(k, ctx.sent(k)) for k in dict.fromkeys(card.of)]
    if any(s is not None and s.state == "unreadable" for _, s in sents):
        return [], ""
    offered = [(k, s) for k, s in sents if s is not None and s.offer]
    afters = {s.after for _, s in offered}
    if len(afters) != 1 or len(offered) > dispatch.MAX_ITEMS:
        return [], ""
    return [(k, s.occurrence) for k, s in offered], afters.pop()


def card_send(ctx: Ctx, i: Item) -> tuple[Any, str]:
    """``(sent, why)``: what a card says of sending an agent (a :class:`.send_site.Sent` or None),
    and why it has no button, for a person who may send; empty where nothing is to be said."""
    if ctx.sent is None:
        return None, ""
    if i.kind == "source" and len(i.of) > 1:
        named = any(ctx.agent_of(sid) for sid in i.of)
        return None, (EACH_OWN if named else NO_AGENTS) if ctx.can_send else ""
    agents = {ctx.agent_of(k) for k in i.of}
    why = ""
    if agents == {""}:
        why = NO_AGENT if len({k.split("/", 1)[0] for k in i.of}) == 1 else NO_AGENTS
    elif len(agents) > 1:
        why = MIXED
    why = why if ctx.can_send else ""
    if i.kind != "group":
        return i.send, why if i.send is None else ""
    # the first reading's offer is not the card's: the card has one only for what all can share
    held = replace(i.send, offer=False) if i.send is not None else None
    if why:
        return held, why
    pairs, after = group_pairs(ctx, i)
    if pairs:
        digest = dispatch.group_occurrence(pairs)
        if i.send is not None:  # an unsure send of them all, or a second one after its end
            to = agents.pop() if after else ""
            return replace(i.send, occurrence=digest, offer=True, after=after, to=to), ""
        return Sent("offer", agents.pop(), occurrence=digest, offer=True), ""
    sents = [s for s in map(ctx.sent, i.of) if s is not None]
    if unread := next((s for s in sents if s.state == "unreadable"), None):
        return Sent("unreadable", unread.agent, UNREADABLE), ""
    if held is None and sents and all(s.state == "offer" and s.said and not s.offer for s in sents):
        return sents[0], ""
    too_many = sum(s.offer for s in sents) > dispatch.MAX_ITEMS
    return held, TOO_MANY if too_many and ctx.can_send else ""


class SendCards:
    """The cards as ``POST /item/dispatch`` asks for them (:class:`.send_site.Cards`): worked out
    from the hub's own state at the time of the press."""

    def __init__(self, site: HudSite, document: Callable[[], Mapping[str, Any]]) -> None:
        self.site, self.document = site, document

    def _cards(self) -> tuple[Ctx, list[Item]]:
        ctx = self.site.context(self.document())
        return ctx, items(ctx)

    def pairs(self, card: str) -> tuple[list[tuple[str, str]], str]:
        ctx, cards = self._cards()
        hit = next((c for c in cards if c.id == card), None)
        return ([], "") if hit is None else group_pairs(ctx, hit)

    def holding(self, key: str) -> str:
        return next((c.id for c in self._cards()[1] if key in c.of), "")


def _with_send(ctx: Ctx, row: Mapping[str, Any], item: Item, send: Any) -> list[Item]:
    """An item an agent was sent to: with the lab while the agent is on it, back with the person
    when it asks, needs hands or gave up, or when that cannot be read."""
    if send.state == "working":
        return [replace(item, lane="now", who=send.agent, send=send)]
    if send.state in BACK_WITH_YOU:
        waits = ctx.waiting_for_person(row)[0]
        said = str(ctx.source_words(str(row.get("source", ""))).get("do") or "")
        return [replace(item, lane="now", do=_steps(waits) or said, send=send)]
    cards = _taken(ctx, row, item) if item.lane == "now" else [item]  # not known: where it was
    return [replace(c, send=send) for c in cards]


def _request_link(send: Any) -> str:
    asks = send.state == "asks-approval"
    return ' <a href="/approvals">Read its request</a>' if asks else ""


def _steps(waits: Sequence[Mapping[str, Any]]) -> str:
    """What the person has to do for entries of a ``waits`` list; an entry without it is named."""
    if not any(w.get("step") for w in waits):
        return ""
    return " ".join(str(w.get("step") or f"{w['name']}: not written down yet.") for w in waits)


def _noted(w: Mapping[str, Any]) -> str:
    return f"{w['name']} (written down {w['written']})"


def _taken(ctx: Ctx, row: Mapping[str, Any], item: Item) -> list[Item]:
    """A failed reading with who takes it: one card, or two for a check that lists several parts
    of which only some wait for the person."""
    waits, others = ctx.waiting_for_person(row)
    who = ctx.who(str(row.get("source", "")), str(row.get("item", "")))
    do = str(ctx.source_words(str(row.get("source", ""))).get("do") or "")
    if not waits:
        return [replace(item, who=who, do=do)]
    mine = replace(item, do=_steps(waits))
    if not others:
        return [mine]
    if not who:  # nobody of the lab takes the rest: one card, and a word for the rest too
        said = mine.do or ", ".join(str(w["name"]) for w in waits) + ": not written down yet."
        return [replace(item, do=f"{said} {others}: {do or 'not written down yet.'}")]
    names = W.names_text([str(w["name"]) for w in waits])
    return [
        replace(
            mine,
            id=item_id("status", f"{item.key}/waits"),
            sentence=f"This card is about: {names}. {item.sentence}",
        ),
        replace(item, who=who, sentence=f"This card is about: {others}. {item.sentence}"),
    ]


def _order(i: Item) -> tuple[Any, ...]:
    return (-SEVERITY[i.state], i.since, i.key)


def _lane_of(rows: Sequence[Item], lane: str) -> list[Item]:
    """The items of one of :data:`LANES`."""
    if lane == "incoming":
        return [i for i in rows if i.lane == lane]
    return [i for i in rows if i.lane == "now" and bool(i.who) == (lane == "lab")]


def _sorted(rows: list[Item]) -> list[Item]:
    return sorted(rows, key=_order)


#: how a folded card says the state its readings share
_SHARED = {
    "fail": "need attention",
    "warn": "to watch",
    "unknown": "could not be measured",
    "stale": "not readable",
}


#: the kinds of reading (by mapper) that are about one of many like things, and their word
_THINGS = {"backup-snapshot-age": "machines"}


def _said_once(ctx: Ctx, rows: list[Item]) -> list[Item]:
    """Readings of one kind that say the same sentence of two or more things, from any number of
    sources of one module, and leave the same to do: one card that says it once and names the
    things."""
    buckets: dict[tuple[str, ...], list[Item]] = {}
    out = []
    for i in rows:
        spec = ctx.specs.get(i.key.split("/", 1)[0])
        kind = str(spec.mapping.get("builtin") or "") if spec is not None else ""
        if i.kind == "status" and kind in _THINGS and i.key in ctx.readings:
            module = _module_of(ctx.readings[i.key])
            key = (_THINGS[kind], module, i.lane, i.who, i.state, i.sentence, "" if i.who else i.do)
            buckets.setdefault(key, []).append(i)
        else:
            out.append(i)
    for (things, module, lane, who, state, sentence, do), group in sorted(buckets.items()):
        group = _sorted(group)
        named = [(ctx.readings[i.key].source, ctx.readings[i.key].item) for i in group]
        names = list(dict.fromkeys(ctx.item_title(*n) or n[1] for n in named))
        if len(names) < 2:  # one thing, said by two sources, is still two readings
            out.extend(group)
            continue
        ident = item_id("group", f"{module}/{state}/{lane}/{who}/{sentence}/{do}")
        out.append(
            Item(
                id=ident,
                kind="group",
                key=f"{group[0].key}/_same",
                state=state,
                lane=lane,
                title=f"{len(names)} {things}: {sentence.rstrip('.')}",
                sentence=W.names_text(names, 10) + ".",
                since=min(i.since for i in group),
                observed_at=min(i.observed_at for i in group),
                what=group[0].what if len({i.what for i in group}) == 1 else "",
                folded=len(group),
                href=f"{LIST}?card={ident}",
                who=who,
                do=do,
                of=tuple(k for i in group for k in i.of),
            )
        )
    return out


def _grouped(ctx: Ctx, rows: list[Item]) -> list[Item]:
    """More than :data:`GROUP_AT` reading items of one source and state in one lane (and with one
    and the same person or seat, and one thing to do): one card."""
    buckets: dict[tuple[str, ...], list[Item]] = {}
    for i in rows:
        if i.kind == "status":
            key = (i.lane, i.key.split("/", 1)[0], i.state, i.who, "" if i.who else i.do)
            buckets.setdefault(key, []).append(i)
    out = [i for i in rows if i.kind != "status"]
    for (lane, source, state, who, do), group in sorted(buckets.items()):
        group = _sorted(group)
        if len(group) <= GROUP_AT:
            out.extend(group)
            continue
        names = "; ".join(i.title for i in group[:GROUP_AT])
        ident = item_id("group", "/".join(x for x in (source, state, lane, who, do) if x))
        out.append(
            Item(
                id=ident,
                kind="group",
                key=f"{source}/_group/{state}",
                state=state,
                lane=lane,
                title=f"{ctx.source_title(source)}: {len(group)} {_SHARED[W.clean_state(state)]}",
                sentence=f"The first {GROUP_AT}: {names}; and {len(group) - GROUP_AT} more.",
                since=min(i.since for i in group),
                observed_at=min(i.observed_at for i in group),
                what=group[0].what,
                folded=len(group),
                href=f"{LIST}?card={ident}",
                who=who,
                do=do,
                of=tuple(k for i in group for k in i.of),
            )
        )
    return out


def running(obs: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """Live work: readings that carry ``work`` and a non-zero value, as the Overview lists them.
    A blind reading is left out: its last claim is not news."""
    live = [r for r in obs if r.get("work") and r.get("value") and r.get("state") not in ("stale",)]
    return sorted(live, key=lambda r: (str(r.get("module")), str(r.get("item"))))


def changed(
    obs: Sequence[Mapping[str, Any]], now: float, since_s: float = DAY_S
) -> list[Mapping[str, Any]]:
    """Readings whose history shows a change of state in the last ``since_s`` seconds (the first
    entry is the reading's first sight, not a change)."""
    out = []
    for r in obs:
        for entry in (r.get("history") or [])[1:]:
            try:
                if now - parse_iso(entry[0]) <= since_s:
                    out.append(r)
                    break
            except (ValueError, IndexError, TypeError):
                continue
    return out


# ---------------------------------------------------------------- the site
def _q(value: str) -> str:
    return urllib.parse.quote(value, safe="")


def _params(query: str) -> dict[str, str]:
    try:
        raw = urllib.parse.parse_qs(query, max_num_fields=20, keep_blank_values=False)
    except ValueError:
        return {}
    return {k: v[0] for k, v in raw.items() if len(v) == 1}


class HudSite:
    """The HUD home page and its lists, drawn from the built status document."""

    def __init__(
        self,
        views: Mapping[str, Any],
        specs: Sequence[SourceSpec],
        *,
        clock: Any,
        history: HudHistory | None = None,
        names: Names | None = None,
        details: Callable[[], Mapping[str, Mapping[str, Any]]] | None = None,
        opens: Mapping[str, tuple[str, str]] | None = None,
        waiting: Callable[[], int | None] | None = None,
        apart: Callable[[], tuple[int | None, int]] | None = None,
    ):
        """``details``: when, where and how often per reading, asked for on every page;
        ``opens``: source id to the address (``{id}``: the event's own id) and the words of the
        link to the product that holds the event; ``waiting``: how many requests wait on the
        Approvals page, None when it could not be counted
        (:meth:`.approvals.ApprovalsSite.waiting`); ``apart``: that count and how many of it are
        notes, of one answer (:meth:`.approvals.ApprovalsSite.waiting_apart`)."""
        self.waiting = waiting
        self.apart = apart
        self.details = details
        self.opens = opens or {}
        self.history = history
        self.names = names or Names()
        self.views = views
        self.cfg: Mapping[str, Any] = views.get("hud") or {}
        self.specs = {s.id: s for s in specs}
        self.clock = clock
        self.docs_base = "docs"  # set by make_server to its own docs_base
        #: the message settings page (:class:`.settings_page.SettingsSite`), None without it
        self.messages: Any = None
        #: "Send an agent" (:class:`.send_site.SendSite`), None without the sender service
        self.sender: Any = None
        #: "Close this alert" (:mod:`.close_site`), set where the server has one
        self.closer: Any = None
        #: Dismiss and Undo (:class:`.dismiss.DismissSite`), None without the item store
        self.dismissals: Any = None
        #: what ``/`` shows instead (:class:`.start_page.StartPage`), None: the home page
        self.start: Any = None

    def context(self, doc: Mapping[str, Any], user: str = "") -> Ctx:
        """The reading of the hub a page or a write is made from."""
        return self._context(doc, user)

    def actor(self, client: str | None, headers: Any, user: str) -> str | None:
        """``user`` when this request may dismiss, else None."""
        if self.dismissals is None or not self.dismissals.may(client, headers, user):
            return None
        return user

    def _dismissals(self, ctx: Ctx, actor: str | None) -> tuple[Any, Any]:
        """``(facts, shown)`` for ``actor``; two Nones for a viewer who cannot dismiss."""
        if actor is None or self.dismissals is None:
            return None, None
        facts = self.dismissals.facts(ctx)
        shown = self.dismissals.view(facts, actor)
        if shown.back:  # from here on this page speaks to the person whose items they are
            ctx.sent = shown.sends(ctx.sent)
        return facts, shown

    def _page_headers(self, actor: str | None) -> dict[str, str]:
        """A page with a form has to allow it; every other page keeps the hub's own headers."""
        if actor is None or self.dismissals is None:
            return {}
        from .dismiss import PAGE_HEADERS

        return dict(PAGE_HEADERS)

    def _dismiss_form(self, i: Item, facts: Any, shown: Any, actor: str | None) -> str:
        from .dismiss import members

        if shown is None or shown.error or not facts.dismissable(members(i)):
            return ""
        return self.dismissals.dismiss_form(shown.handle(facts, i.id, members(i)), actor)

    # -- links ------------------------------------------------------------
    def _menu(self, doc: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
        return {m["id"]: m for m in doc["menu"]}

    def _page_href(self, menu: Mapping[str, Mapping[str, Any]], mid: str | None) -> str | None:
        m = menu.get(mid or "")
        if m and m.get("kind") == "page" and m.get("available") and m.get("panel") in PAGE_PANELS:
            return PAGE_PANELS[m["panel"]]
        return None

    def _view_href(self, menu: Mapping[str, Mapping[str, Any]], mid: str | None) -> str | None:
        m = menu.get(mid or "")
        if m and m.get("kind") == "panel":
            return f"{LIST}?view={_q(m['id'])}"
        return None

    def _href(self, menu, cfg: Mapping[str, Any], default: str) -> str:
        """The link rule: a named page, else a named view's list, else the default list."""
        return (
            self._page_href(menu, cfg.get("page"))
            or self._view_href(menu, cfg.get("opens"))
            or default
        )

    @staticmethod
    def _waiting(ctx: Ctx, menu, mid: str | None) -> tuple[str, str, str] | None:
        """The count of the Approvals page for a card that opens it, else None."""
        m = menu.get(mid or "") or {}
        return ctx.waiting if m.get("panel") == "approvals" and m.get("available") else None

    # -- the groups -------------------------------------------------------
    def sections(self, ctx: Ctx, menu) -> list[Group]:
        """Always eight, in display order; one nobody feeds is ``not connected yet``."""
        out = []
        confs = self.cfg.get("sections") or {}
        for sid in HUD_SECTIONS:
            title, _ = SECTION_WORDS[sid]
            cfg = confs.get(sid) or {}
            href = self._href(menu, cfg, f"{LIST}?section={sid}")
            out.append(
                make_group(
                    ctx,
                    sid,
                    title,
                    cfg.get("select"),
                    href,
                    noun=cfg.get("noun") or _NOUN,
                    missing=cfg.get("missing") or (),
                    feed=FEED_WORDS[sid],
                    needs=cfg.get("needs") or "",
                    waiting=self._waiting(ctx, menu, cfg.get("page")),
                )
            )
        return out

    def cards(self, ctx: Ctx, doc: Mapping[str, Any], menu) -> list[Group]:
        """Every menu grid view with a ``select``, and every page named in ``hud.cards`` that is
        served, in menu order."""
        named = self.cfg.get("cards") or {}
        out = []
        for m in doc["menu"]:
            if m.get("kind") == "panel" and m.get("panel") == "grid":
                sel = self._view_select(m["id"])
                if sel:
                    href = self._view_href(menu, m["id"]) or HOME
                    out.append(make_group(ctx, m["id"], m["title"], sel, href, feed=""))
            elif m["id"] in named and (href := self._page_href(menu, m["id"])):
                out.append(
                    make_group(
                        ctx,
                        m["id"],
                        m["title"],
                        (named[m["id"]] or {}).get("select"),
                        href,
                        feed="a registered source this page's card would read",
                        waiting=self._waiting(ctx, menu, m["id"]),
                    )
                )
        return out

    def _view_select(self, view_id: str) -> Mapping[str, Any] | None:
        for v in self.views["menu"]:
            if v["id"] == view_id:
                return v.get("select")
        return None

    def lines(self, ctx: Ctx, menu) -> list[tuple[str, str, list[Group]]]:
        out = []
        for line in (self.cfg.get("lines") or [])[:MAX_LINES]:
            stations = []
            for n, st in enumerate(line["stations"][:MAX_STATIONS]):
                default = f"{LIST}?line={_q(line['id'])}&station={n}"
                stations.append(
                    make_group(
                        ctx,
                        f"{line['id']}.{n}",
                        st["title"],
                        st.get("select"),
                        self._href(menu, st, default),
                        noun=st.get("noun") or _NOUN,
                        missing=st.get("missing") or (),
                        feed="a registered source this station would read",
                        needs=st.get("needs") or "",
                        waiting=self._waiting(ctx, menu, st.get("page")),
                    )
                )
            out.append((line["title"], line.get("note") or "", stations))
        return out

    def _context(self, doc: Mapping[str, Any], user: str = "") -> Ctx:
        listing = next(
            (
                f"{PANELS}#view-{m['id']}"
                for m in doc["menu"]
                if m.get("kind") == "panel" and m.get("panel") == "sources"
            ),
            "",
        )
        count, notes = None, 0
        if self.waiting is not None:
            count, notes = self.apart() if self.apart is not None else (self.waiting(), 0)
        now = self.clock()
        words = self.views.get("words") or {}
        if self.sender is not None and getattr(self.sender, "_views", None) is not None:
            with contextlib.suppress(Exception):
                words = {**words, "sources": self.sender.source_words()}
        return Ctx(
            [dict(o) for o in doc.get("observations", [])],
            [dict(s) for s in doc.get("sources", [])],
            self.specs,
            self.cfg.get("units") or {},
            now,
            sources_href=listing,
            history=self.history,
            words=words,
            names=self.names,
            details=self.details() if self.details is not None else {},
            waiting=W.waiting_words(count, notes) if self.waiting is not None else None,
            waiting_count=count,
            notes_count=notes,
            sent=self.sender.look(now, user) if self.sender is not None else None,
            can_send=self.sender is not None and self.sender.ready(),
        )

    # -- the home page ----------------------------------------------------
    def root(
        self,
        query: str,
        doc: Mapping[str, Any],
        user: str,
        *,
        actor: str | None = None,
        may_send: bool = False,
    ) -> Response:
        """``GET /`` for a signed-in viewer (the tier is decided by the caller).  ``actor``: the
        viewer when they may dismiss (:meth:`actor`); ``may_send``: they may send an agent."""
        note = ""
        if self.start is not None:
            try:
                return self.start.page(query, doc, user, actor=actor, may_send=may_send)
            except Exception as exc:  # the page it replaced still works
                print(f"hnx status serve: start page: {type(exc).__name__}: {exc}", file=sys.stderr)
                note = (
                    f'<p class="calm">The start page could not be built ({type(exc).__name__}).</p>'
                )
        return self.classic(query, doc, user, actor=actor, may_send=may_send, note=note)

    def classic(
        self,
        query: str,
        doc: Mapping[str, Any],
        user: str,
        *,
        actor: str | None = None,
        may_send: bool = False,
        note: str = "",
    ) -> Response:
        """The home page of :meth:`root` where there is no start page."""
        try:
            main, nav = self._home(doc, actor, _params(query).get("dismissed", ""), may_send, user)
        except Exception as exc:  # the home page must never become a 500
            return self._banner(doc, exc)
        html = shell_html(
            doc,
            str(doc.get("title", "Status")),
            note + main,
            nav=nav,
            refresh_s=REFRESH_S,
            body_class="hudp",
        )
        return 200, HTML, html.encode("utf-8"), self._page_headers(actor)

    def _banner(self, doc: Mapping[str, Any], exc: Exception) -> Response:
        main = (
            f'<p class="calm">{state_html("fail")} {esc(unbuilt(exc))} The home page is at '
            '<a href="/">/</a>, the raw status at <a href="/status.json">/status.json</a>.</p>'
        )
        html = shell_html({}, "Status", main, nav="<nav><h1>Status</h1></nav>", body_class="hudp")
        return 200, HTML, html.encode("utf-8"), {}

    @staticmethod
    def _nav(doc: Mapping[str, Any], note: str) -> str:
        return nav_html(doc, live=True, private=True, panels=PANELS, note=f", {note}")

    def homepage(self, doc: Mapping[str, Any], actor: str | None = None, user: str = "") -> Home:
        """What the home page says, for the page and for the phone app
        (:mod:`homelabnext.status.app`).  ``actor``: whose dismissed cards leave the lanes.
        ``user``: who looks."""
        ctx = self._context(doc, user)
        menu = self._menu(doc)
        facts, shown = self._dismissals(ctx, actor)
        its = items(ctx) if facts is None else facts.cards
        if shown is not None:
            its = ctx.with_sends([i for i in its if i.id not in shown.hidden])
        pins = self._pins(ctx)
        ctx.load_history(
            [p[0] for p in pins if p[0]]
            + [i.key for i in its if i.kind == "status"][: 2 * NOW_CAP + INCOMING_CAP]
        )
        calm = "Nothing needs you right now."
        if ctx.waiting is not None and ctx.waiting[0] != "ok":  # said above: no "nothing" beside it
            calm = f"No reading needs you right now. Decisions: {ctx.waiting[1]}"
        hidden = shown.hidden.values() if shown else ()
        dismissed = sum(m.card.lane == "now" and not m.card.who for m in hidden)
        if dismissed and not _lane_of(its, "now"):
            if ctx.waiting is not None and ctx.waiting[0] != "ok":
                calm = f"{calm} {dismissed} dismissed."
            else:
                calm = f"Nothing else needs you right now: {dismissed} dismissed."
        return Home(
            ctx,
            self.sections(ctx, menu),
            {lane: _lane_of(its, lane) for lane in LANES},
            {"now": calm, "lab": "", "incoming": "Nothing new."},
            self.lines(ctx, menu),
            [self.pin(ctx, *p) for p in pins],
            shown,
            facts,
        )

    def _home(
        self,
        doc: Mapping[str, Any],
        actor: str | None = None,
        just: str = "",
        may_send: bool = False,
        user: str = "",
    ) -> tuple[str, str]:
        home = self.homepage(doc, actor, user)
        ctx = home.ctx
        cards = self.cards(ctx, doc, self._menu(doc))
        now_items, lab_items, inc_items = (home.lanes[x] for x in LANES)
        off = self._messages_off()
        facts, shown = home.facts, home.shown
        hidden = list(shown.hidden.values()) if shown is not None else []

        def forms(i: Item) -> str:
            step = self._card_step(i, ctx) if may_send else ""
            return step + self._dismiss_form(i, facts, shown, actor)

        rail = "".join(
            self._chip(g, now_items, lab_items, off.get(g.id, ()), hidden) for g in home.sections
        )
        link = (
            '<p class="muted"><a href="/settings">Message settings</a></p>'
            if self.messages is not None
            else ""
        )
        control = "".join(self._cpc(g) for g in cards) or (
            '<p class="calm">No page of this hub is a card yet.</p>'
        )
        top = ""
        if shown is not None and shown.error:
            from .dismiss import UNREADABLE

            top = f'<p class="calm">{esc(UNREADABLE)}</p>'
        elif shown is not None and (mark := shown.hidden.get(just)):
            top = (
                f'<div class="calm">{esc(mark.card.title)}: {esc(mark.said)}'
                f"{self.dismissals.undo_form(mark.handle, actor)}</div>"
            )
        centre = (
            top
            + f"<h3>{LANES['now']} ({len(now_items)})</h3>"
            + self._lane(ctx, now_items, NOW_CAP, "now", home.calm["now"], forms)
            + (
                f"<h3>{LANES['lab']} ({len(lab_items)})</h3>"
                + self._lane(ctx, lab_items, NOW_CAP, "lab", home.calm["lab"], forms)
                if lab_items
                else ""
            )
            + (self._dismissed(hidden, actor) if hidden else "")
            + "<h3>What is running now</h3>"
            + self._running(ctx, home.lines)
        )
        right = f"<h3>{LANES['incoming']} ({len(inc_items)})</h3>" + self._lane(
            ctx, inc_items, INCOMING_CAP, "incoming", home.calm["incoming"], forms
        )
        left = f"<h3>Control plane</h3>{control}<h3>Pinned</h3>{self._pinned(home.pins)}"
        main = (
            f'<div class="hrail">{rail}</div>{link}'
            f'<div class="hcols"><div>{left}</div><div>{centre}</div><div>{right}</div></div>'
        )
        return main, self._nav(doc, f"reloads every {REFRESH_S} s")

    def _pins(self, ctx: Ctx) -> list[tuple[str, str, str]]:
        """``(reading key, source, item)`` of each pin of the lab's default set, in its order; the
        key is empty when the hub has no readable reading of it."""
        silent = {s["id"] for s in ctx.sources if s["state"] in ("stale", "fail", "unknown")}
        out = []
        for pin in (self.cfg.get("pins") or [])[:MAX_PINS]:
            sid, item = str(pin["source"]), str(pin["item"])
            key = ""
            if sid not in silent:
                for row in ctx.obs:
                    if row.get("source") == sid and row.get("item") == item:
                        key = f"{sid}/{row.get('module')}/{item}"
                        break
            out.append((key, sid, item))
        return out

    def _pinned(self, pins: Sequence[Pin]) -> str:
        if not pins:
            return '<p class="calm">Nothing is pinned yet.</p>'
        return "".join(self._pin(p) for p in pins)

    def pin(self, ctx: Ctx, key: str, sid: str, item: str) -> Pin:
        r = ctx.readings.get(key) if key else None
        if r is None or r.state in ("stale", "unknown"):
            spec = ctx.specs.get(sid)
            name = (
                W.name_of(
                    {"module": spec.module, "item": item},
                    spec,
                    ctx.item_title(sid, item),
                    str(ctx.source_words(sid).get("title") or ""),
                )
                if spec is not None
                else f"{sid} / {item}"
            )
            src = next((s for s in ctx.sources if s["id"] == sid), {})
            last = str(src.get("last_ok") or (r.since if r is not None else ""))
            if last and W.clock_text(last) != "an unknown time":
                words = f"No reading {W.since_text(ctx.now, last)}."
            else:
                words, last = "Never read.", ""
            return Pin(sid, item, name, words, last)
        return Pin(
            sid,
            item,
            r.name,
            r.meaning if r.value_text else r.sentence,
            r.observed_at,
            r,
            ctx.normal(r),
            ctx.trend_of(r, always=True),
        )

    def _pin(self, p: Pin) -> str:
        r = p.reading
        if r is None:
            return (
                f'<div class="hpin unknown"><div class="k">{state_html("unknown")}</div>'
                f'<b class="t">{esc(p.name)}</b><p>{esc(p.said)}</p></div>'
            )
        limit = f"<div>Limit: {esc(r.limit_text)}</div>" if r.limit_text else ""
        normal = f"<div>{esc(p.normal)}</div>" if p.normal else ""
        value = f'<div class="pv">{esc(r.value_text)}</div>' if r.value_text else ""
        words = f"<p>{esc(p.said)}</p>" if p.said else ""
        return (
            f'<div class="hpin {W.clean_state(r.state)}"><div class="k">{state_html(r.state)}</div>'
            f'<b class="t">{esc(p.name)}</b>{value}{words}'
            f'{Ctx.trend_html(r, p.trend)}<div class="meta">{limit}{normal}</div></div>'
        )

    @staticmethod
    def with_whom(g: Group, mine: Sequence[Item], labs: Sequence[Item]) -> tuple[int, int]:
        """How many of the red cards are about a section: the person's, and the lab's."""
        behind = {r.key for r in g.readings} | {sid for sid, _last in g.silent}
        with_you, with_lab = (
            sum(1 for i in rows if behind.intersection(i.of)) for rows in (mine, labs)
        )
        return with_you, with_lab

    @staticmethod
    def dismissed_words(g: Group, red_shown: int, hidden: Sequence[Any]) -> str:
        """``2 red, 1 dismissed`` for a section with a dismissed card, else empty.  ``hidden``:
        the person's marks."""
        behind = {r.key for r in g.readings} | {sid for sid, _last in g.silent}
        gone = [m.card for m in hidden if behind.intersection(m.card.of)]
        if not gone:
            return ""
        red = sum(i.lane == "now" for i in gone) + red_shown
        return f"{red} red, {len(gone)} dismissed" if red else f"{len(gone)} dismissed"

    def _messages_off(self) -> dict[str, list[str]]:
        """Section id to the titles of the message categories that are off among its sources."""
        if self.messages is None:
            return {}
        off = self.messages.off()
        categories = (self.views.get("messages") or {}).get("categories") or {}
        entries = self.views.get("sources") or {}
        out: dict[str, list[str]] = {}
        for section, cfg in (self.cfg.get("sections") or {}).items():
            select = (cfg or {}).get("select") or {}
            named = set(select.get("sources", ()))
            modules = set(select.get("modules", ()))
            used = {
                (msg.entry_of(entries, sid, spec) or {}).get("category")
                for sid, spec in self.specs.items()
                if sid in named or spec.module in modules
            }
            if titles := [c["title"] for cid, c in categories.items() if cid in used & off]:
                out[section] = titles
        return out

    def _chip(
        self,
        g: Group,
        mine: Sequence[Item],
        labs: Sequence[Item],
        off: Sequence[str] = (),
        hidden: Sequence[Any] = (),
    ) -> str:
        watches = SECTION_WORDS[g.id][1]
        with_you, with_lab = self.with_whom(g, mine, labs)
        having = [
            f"{word}: {n}" for word, n in (("with you", with_you), ("with the lab", with_lab)) if n
        ]
        taken = ", ".join(having)
        has = f'<div class="l">{taken[:1].upper()}{taken[1:]}.</div>' if having else ""
        if gone := self.dismissed_words(g, with_you + with_lab, hidden):
            has += f'<div class="l">{gone}.</div>'
        if off:
            has += f'<div class="l">Messages off: {esc(", ".join(off))}.</div>'
        return (
            f'<a class="hchip {g.colour}" href="{esc(g.href)}" '
            f'title="Open the list behind this reading"><h4><span>{esc(g.title)}</span>'
            f'{g.tag}</h4><div class="v">{esc(g.sentence)}</div>{has}'
            f'<div class="l">Watches: {esc(watches)}.</div></a>'
        )

    def _cpc(self, g: Group) -> str:
        return (
            f'<a class="cpc {g.colour}" href="{esc(g.href)}" title="{esc(g.sentence)}">'
            f'<div class="h"><i>{esc(g.title)}</i>{g.tag}</div><p>{esc(g.sentence)}</p></a>'
        )

    def _dismissed(self, hidden: Sequence[Any], actor: str) -> str:
        """The person's dismissed cards: what it is, its colour still, who, when, until, Undo."""
        cards = "".join(
            f'<div class="hcard {W.clean_state(m.state)}"><div class="k">Dismissed '
            f'{state_html(m.state)}</div><b class="t">{esc(m.card.title)}</b>'
            f"<p>Still {m.colour}. {esc(m.said)}</p>"
            f"{self.dismissals.undo_form(m.handle, actor)}</div>"
            for m in sorted(hidden, key=lambda m: _order(m.card))
        )
        return f'<h3>Dismissed ({len(hidden)})</h3><div class="hlane">{cards}</div>'

    def _lane(
        self,
        ctx: Ctx,
        rows: Sequence[Item],
        cap: int,
        lane: str,
        calm: str,
        forms: Callable[[Item], str],
    ) -> str:
        if not rows:
            return f'<p class="calm">{esc(calm)}</p>'
        cards = "".join(self._card(i, ctx.now, ctx, forms(i)) for i in rows[:cap])
        out = f'<div class="hlane">{cards}</div>'
        if len(rows) > cap:
            out += f'<p class="hmore"><a href="{LIST}?lane={lane}">+{len(rows) - cap} more</a></p>'
        return out

    @staticmethod
    def card_words(i: Item, ctx: Ctx) -> CardWords:
        when = W.since_text(ctx.now, i.since) if i.since else "never read"
        links = []
        if i.href:
            said = f"see all {i.folded}" if i.kind == "group" else "see the sources list"
            links.append((said, i.href))
        if i.kind == "source":
            links.append(("details", f"{LIST}?card={i.id}"))
        r = ctx.readings.get(i.key) if i.kind == "status" else None
        if r is not None:
            when = " \u00b7 ".join(x for x in (ctx.when(r), ctx.where(r)) if x)
            links.append(("details", ctx.reading_href(r)))
        red = i.lane == "now"
        return CardWords(
            when,
            i.who if red else "",
            (i.do or "not written down yet") if red and not i.who else "",
            tuple(links),
            ctx.trend_of(r) if r is not None else None,
        )

    def _card(self, i: Item, now: float, ctx: Ctx, form: str = "") -> str:
        w = self.card_words(i, ctx)
        seen = "last tried" if i.kind == "source" else "last read"
        read = f" &middot; {seen} {esc(W.ago(now, i.observed_at))} ago" if i.observed_at else ""
        about = f"{esc(i.what)} &middot; " if i.what else ""
        who = f'<div class="meta">Who: {esc(w.who)}</div>' if w.who else ""
        if i.send is not None and i.send.said:
            who += f"<p><b>{esc(i.send.said)}</b>{_request_link(i.send)}</p>"
        do = f"<p><b>What to do:</b> {esc(w.do)}</p>" if w.do else ""
        more = "".join(f'<p><a href="{esc(href)}">{esc(said)}</a></p>' for said, href in w.links)
        trend = ctx.trend_html(ctx.readings[i.key], w.trend) if w.trend is not None else ""
        return (
            f'<div class="hcard {W.clean_state(i.state)}"><div class="k">{_KIND_WORD.get(i.kind, "Reading")} '
            f'{state_html(i.state)}</div><b class="t">{esc(i.title)}</b><p>{esc(i.sentence)}</p>{do}'
            f'{who}<div class="meta">{esc(w.when)}{read}</div>{trend}{more}'
            f"<details><summary>about this reading</summary>{about}id <code>{esc(i.id)}</code></details>{form}</div>"
        )

    @staticmethod
    def _card_step(i: Item, ctx: Ctx) -> str:
        """On a card, for a person who may send: the way to the confirm step, or why there is
        none."""
        sent, why = card_send(ctx, i)
        said = ""
        if sent is not None and sent.said and i.send is None:
            said = f"<p><b>{esc(sent.said)}</b></p>"
        if sent is None or not sent.offer:
            return said + (f'<p class="muted">{esc(why)}</p>' if why else "")
        return f"{said}<p>{step_link(i, ctx, sent)}</p>"

    def _running(self, ctx: Ctx, lines: Sequence[tuple[str, str, list[Group]]]) -> str:
        rows = running(ctx.obs)
        if not lines and not rows:
            return '<p class="calm">Nothing is running right now.</p>'
        body = "".join(
            f'<div class="lrow"><div class="lname">{esc(title)}<small>{esc(note)}</small></div>'
            f'<div class="track">{"".join(self._station(g) for g in stations)}</div></div>'
            for title, note, stations in lines
        )
        if rows:
            lis = "".join(
                f"<li>{esc(r['module'])} / {esc(r['item'])}: {esc(r['summary'])}</li>"
                for r in rows[:RUNNING_CAP]
            )
            body += f'<h4 class="rj">Running jobs</h4><ul class="live">{lis}</ul>'
        return f'<div class="hcard">{body}</div>'

    def _station(self, g: Group) -> str:
        s = g.colour
        mark = "!" if s == "fail" else ("?" if s in ("unknown", "stale") else "")
        if g.partly and g.state == "ok":
            mark = ""
        return (
            f'<a class="stn" href="{esc(g.href)}" title="{esc(g.sentence)}">'
            f'<span class="dot {s}">{mark}</span><b>{esc(g.title)}</b>'
            f"<span>{esc(g.few_words)}</span></a>"
        )

    # -- the named view ---------------------------------------------------
    def panels(self, doc: Mapping[str, Any], *, at: str = PANELS) -> Response:
        """The named view (LL-633): Overview, the module cards and the sources from the full
        document, for a viewer the front door admitted.  ``at``: the address it is served at (its
        menu links stay on it)."""
        from .hud_panels import drawers

        try:
            ctx = self._context(doc)
            html = render_html(
                doc, live=True, private=True, panels=at, draw=drawers(self, ctx, doc)
            )
        except Exception as exc:
            return self._banner(doc, exc)
        return 200, HTML, html.encode("utf-8"), {}

    # -- the lists --------------------------------------------------------
    def handle(
        self,
        route: str,
        query: str,
        doc: Mapping[str, Any],
        *,
        user: str = "",
        may_send: bool = False,
        actor: str | None = None,
    ) -> Response | None:
        """``may_send``: ``user`` may send an agent (an approver): the page of a reading then
        gets the button."""
        if route == PANELS:
            return self.panels(doc)
        if route == CLASSIC and self.start is not None:
            return self.classic("", doc, user, actor=actor, may_send=may_send)
        if route == ALL_PAGES and self.start is not None:
            return self._all_pages(doc)
        if route != LIST:
            return None
        try:
            main = self._list(query, doc, actor, user, may_send)
            nav = self._nav(doc, "a worded list")
        except Exception as exc:
            return self._banner(doc, exc)
        html = shell_html(doc, "Status list", main, nav=nav, body_class="hudp")
        headers = self._page_headers(actor)
        if not headers and f'action="{door.DISPATCH}"' in main:
            headers = dict(_FORM_HEADERS)
        return 200, HTML, html.encode("utf-8", "backslashreplace"), headers

    def _all_pages(self, doc: Mapping[str, Any]) -> Response:
        """The menu, which names every page, and the home page the start page replaced."""
        main = (
            '<div class="hlist"><h2>All pages</h2><p><a href="/">The start page</a></p>'
            f'<p><a href="{CLASSIC}">The old start page</a></p>'
            f"{menu_list_html(doc, live=True, private=True, panels=PANELS)}</div>"
        )
        nav = self._nav(doc, "every page")
        html = shell_html(doc, "All pages", main, nav=nav, body_class="hudp")
        return 200, HTML, html.encode("utf-8"), {}

    def _resolve(
        self, q: Mapping[str, str], ctx: Ctx, doc: Mapping[str, Any], menu
    ) -> tuple[str, Group | None, list[Item] | None, str]:
        """``(title, group, items, tile-view link)`` for the query; anything unknown falls back to
        everything not ok."""
        view = q.get("view", "")
        if _ID.fullmatch(view) and view in menu and menu[view].get("kind") == "panel":
            g = make_group(
                ctx,
                view,
                menu[view]["title"],
                self._view_select(view) or {},
                f"{LIST}?view={_q(view)}",
            )
            return menu[view]["title"], g, None, f"{PANELS}#view-{view}"
        section = q.get("section", "")
        if section in HUD_SECTIONS:
            g = self.sections(ctx, menu)[HUD_SECTIONS.index(section)]
            return SECTION_WORDS[section][0], g, None, ""
        line, station = q.get("line", ""), q.get("station", "")
        if _ID.fullmatch(line) and _STATION.fullmatch(station):
            for ln in self.cfg.get("lines") or []:
                if ln["id"] == line and int(station) < min(len(ln["stations"]), MAX_STATIONS):
                    st = ln["stations"][int(station)]
                    g = make_group(
                        ctx,
                        f"{line}.{station}",
                        st["title"],
                        st.get("select"),
                        LIST,
                        noun=st.get("noun") or _NOUN,
                        missing=st.get("missing") or (),
                        feed="a registered source this station would read",
                        needs=st.get("needs") or "",
                        waiting=self._waiting(ctx, menu, st.get("page")),
                    )
                    return f"{ln['title']}: {st['title']}", g, None, ""
        source = q.get("source", "")
        if source in self.specs:
            title = ctx.source_title(source)
            return (
                title if title != source else f"Source {source}",
                make_group(ctx, source, title, {"sources": [source]}, LIST),
                None,
                "",
            )
        module = q.get("module", "")
        if _ID.fullmatch(module) and any(s.module == module for s in self.specs.values()):
            title = module_words(ctx, module)[0]
            return title, make_group(ctx, module, title, {"modules": [module]}, LIST), None, ""
        lane = q.get("lane", "")
        if lane in LANES:
            return LANES[lane], None, _lane_of(items(ctx), lane), ""
        return "Everything not OK", make_group(ctx, "all", "Everything", {}, LIST), None, ""

    def _list(
        self,
        query: str,
        doc: Mapping[str, Any],
        actor: str | None = None,
        user: str = "",
        may_send: bool = False,
    ) -> str:
        ctx = self._context(doc, user)
        menu = self._menu(doc)
        q = _params(query)
        sender_of = user if may_send else ""
        if q.get("item") and q.get("source") in self.specs:
            return self._one(ctx, menu, q["source"], q["item"], q, sender_of, actor)
        if "card" in q:
            return self._card_page(ctx, q, sender_of, actor)
        title, g, its, tile = self._resolve(q, ctx, doc, menu)
        head = f'<div class="hlist"><h2>{esc(title)}</h2>{self._flash(ctx, q)}'
        facts, shown = self._dismissals(ctx, actor)
        hidden = shown.hidden if shown is not None else {}
        if shown is not None and shown.error:
            from .dismiss import UNREADABLE

            head += f'<p class="calm">{esc(UNREADABLE)}</p>'
        if its is not None:
            if gone := sum(i.id in hidden for i in its):
                head += f'<p class="muted">{gone} dismissed: see <a href="/">the home page</a>.</p>'
                its = [i for i in its if i.id not in hidden]
            its = ctx.with_sends(its)
            body = (
                "".join(
                    self._card(
                        i,
                        ctx.now,
                        ctx,
                        (self._card_step(i, ctx) if sender_of else "")
                        + self._dismiss_form(i, facts, shown, actor),
                    )
                    for i in its[:LIST_CAP]
                )
                or '<p class="calm">Nothing here.</p>'
            )
            more = (
                f'<p class="muted">{len(its) - LIST_CAP} more are not drawn.</p>'
                if len(its) > LIST_CAP
                else ""
            )
            return f"{head}{body}{more}</div>"
        assert g is not None
        out = [head, f'<p class="lead">{g.tag} {esc(g.sentence)}</p>']
        behind = {r.key for r in g.readings} | {sid for sid, _last in g.silent}
        if gone := sum(bool(behind.intersection(m.card.of)) for m in hidden.values()):
            out.append(f'<p class="muted">{gone} dismissed by you.</p>')
        if tile:
            out.append(f'<p><a href="{esc(tile)}">tile view</a></p>')
        if not g.mapped:
            out.append(
                "<p>Nothing in this lab's views file feeds it yet"
                + (f". What is missing: {esc(g.feed.rstrip('.'))}" if g.feed else "")
                + ".</p></div>"
            )
            return "".join(out)
        moved = [ctx.of(r) for r in changed(ctx.obs, ctx.now) if ctx.of(r) in g.readings]
        if moved:
            told = list(dict.fromkeys(r.name for r in moved))  # two series of one address: once
            names = "; ".join(esc(n) for n in told[:10]) + (
                f"; and {len(told) - 10} more" if len(told) > 10 else ""
            )
            out.append(
                f"<p>Changed in the last 24 h: {len(moved)} reading{'' if len(moved) == 1 else 's'}: {names}.</p>"
            )
        else:
            out.append("<p>Nothing changed state in the last 24 h.</p>")
        bad = ctx.newest_first([r for r in g.readings if r.state != "ok"])
        good = sorted((r for r in g.readings if r.state == "ok"), key=lambda r: r.name)
        ctx.load_history([r.key for r in (bad + good)[:LIST_CAP]])
        shown = 0
        mixed = (
            len({r.source for r in g.readings}) > 1
        )  # else the page's own title names the source
        for r in bad[:LIST_CAP]:
            out.append(self._row(r, ctx, mixed))
            shown += 1
        if good:
            rows = "".join(self._row(r, ctx, mixed) for r in good[: max(0, LIST_CAP - shown)])
            out.append(
                f"<details><summary>{len(good)} reading{'' if len(good) == 1 else 's'} OK</summary>{rows}</details>"
            )
        if len(bad) + len(good) > LIST_CAP:
            out.append(
                f'<p class="muted">{len(bad) + len(good) - LIST_CAP} more are not drawn.</p>'
            )
        for sid, last in g.silent:
            needs = str(ctx.source_words(sid).get("needs") or "").rstrip(".")
            said = (
                f"no fresh data since {W.stamp_text(ctx.now, last)}"
                if last
                else "no answer yet, every try has failed"
                if last is None
                else "not connected yet" + (f": {needs}" if needs else "")
            )
            out.append(
                f'<p class="calm">{esc(ctx.source_title(sid))} (source <code>{esc(sid)}</code>): '
                f"{esc(said)}.</p>"
            )
            if sender_of:
                here = f"{LIST}?source={_q(sid)}"
                out.append(self._source_send(ctx, sid, q, sender_of, here))
        out.append("</div>")
        return "".join(out)

    def told(
        self,
        doc: Mapping[str, Any],
        sid: str,
        item: str,
        user: str = "",
        module: str | None = None,
    ) -> tuple[Ctx, list[Told]]:
        """What the page of one reading says, for the phone app
        (:mod:`homelabnext.status.app`).  ``user``: who looks."""
        ctx = self._context(doc, user)
        return ctx, self._told(ctx, self._menu(doc), sid, item, module)

    def _told(self, ctx: Ctx, menu, sid: str, item: str, module: str | None = None) -> list[Told]:
        rows = [
            o
            for o in ctx.obs
            if o.get("source") == sid
            and o.get("item") == item
            and (module is None or str(o.get("module")) == module)
        ]
        said = ctx.source_words(sid)
        out = []
        ctx.load_history([ctx.of(o).key for o in rows])
        for o in rows:
            r = ctx.of(o)
            facts = [Fact("when", "When", ctx.when(r))]
            facts += [Fact(_FACT_ID[w], w, v) for w, v in ctx.facts(r)]
            if ctx.expects_details(r) and not ctx.facts(r):
                none = "No details delivered: the sender gave only a title."
                facts.append(Fact("where", "Where", none))
            facts.append(Fact("reported-by", "Reported by", ctx.source_title(sid)))
            facts.append(Fact("last-read", "Last read", f"{W.ago(ctx.now, r.observed_at)} ago"))
            facts.append(Fact("limit", "Limit", r.limit_text))
            waits = ctx.waiting_for_person(o)[0] if r.state != "ok" else []
            facts.append(Fact("waits", "Waits for you", ", ".join(_noted(w) for w in waits)))
            do = _steps(waits) if waits else str(said.get("do") or "")
            facts.append(Fact("do", "What to do", do))
            facts += self._ways_on(ctx, menu, r, said)
            out.append(
                Told(
                    r,
                    r.sentence if W.adds(r) else "",
                    tuple(f for f in facts if f.text or f.href),
                    ctx.trend_of(r),
                    str(o.get("summary") or ""),
                )
            )
        return out

    def _send_html(self, ctx: Ctx, r: Reading, q: Mapping[str, str], sender_of: str) -> str:
        """What the page of a reading says of sending an agent, and for an approver the way to do
        it: a link that opens the step, then a form that does it.  No script."""
        sent = ctx.sent(r.key) if ctx.sent else None
        if sent is None:
            named = ctx.agent_of(r.key)
            if sender_of and ctx.can_send and not named and r.state != "ok":
                return f'<p class="muted">{esc(NO_AGENT)}</p>'
            return ""
        out = self._sent_html(ctx, sent)
        if sent.offer and sender_of:
            here = ctx.reading_href(r)
            opened = q.get("send") == "1"
            out += self._send_box(sent, r.key, sender_of, opened, here, f"{here}&send=1")
        return out

    def _sent_html(self, ctx: Ctx, sent: Any) -> str:
        """The sentence of a send and what the agent found."""
        if not sent.said:
            return ""
        said = f'<p role="status"><b>{esc(sent.said)}</b>{_request_link(sent)}</p>'
        return said + _found_html(self.sender.found(sent, ctx.now), ctx.now)

    def _send_box(
        self, sent: Any, item: str, sender_of: str, opened: bool, here: str, opens: str
    ) -> str:
        """The link to the confirm step at ``opens``, or (``opened``) its form.  ``item``: what
        the form names, a reading, a source that cannot be read, or a card of several."""
        if not opened:
            return f'<p><a class="btn" href="{esc(opens)}">{_send_words(sent)}</a></p>'
        token = self.sender.token(item, sent.occurrence, sender_of, sent.after, sent.goes)
        carried = [
            ("token", token),
            ("item", item),
            ("occurrence", sent.occurrence),
            ("agent", sent.goes),
        ]
        carried += [("after", sent.after)] if sent.after else []
        hidden = "".join(f'<input type="hidden" name="{n}" value="{esc(v)}">' for n, v in carried)
        before = f"<p>{esc(sent.said)}</p>" if sent.after else ""
        return (
            f'<form method="post" action="{door.DISPATCH}" class="hcard">{hidden}'
            f"<b>{_send_words(sent)}</b>{before}"
            f"<p>{esc(confirm_words(sent.goes, self.sender.max_per_hour))}</p>"
            "<p><label>Anything it should know? You can leave it empty.<br>"
            f'<input type="text" name="note" maxlength="{MAX_NOTE}"></label></p>'
            f'<p><button type="submit" class="btn">Send {esc(sent.goes)}</button> '
            f'<a href="{esc(here)}">Cancel</a></p></form>'
        )

    def _source_send(
        self, ctx: Ctx, sid: str, q: Mapping[str, str], sender_of: str, here: str
    ) -> str:
        """The send box of a source that cannot be read, on a page a person who may send looks
        at."""
        key = f"{sid}/_source"
        sent = ctx.sent(key) if ctx.sent else None
        if sent is None:
            if ctx.can_send and not ctx.agent_of(sid):
                return f'<p class="muted">{esc(NO_AGENT)}</p>'
            return ""
        out = self._sent_html(ctx, sent)
        if sent.offer:
            opens = f"{here}&send={_q(sid)}"
            out += self._send_box(sent, key, sender_of, q.get("send") == sid, here, opens)
        return out

    @staticmethod
    def _flash(ctx: Ctx, q: Mapping[str, str]) -> str:
        """A sender's code from the address: one of its own sentences, or nothing."""
        said = said_of(q.get("said", "")) if ctx.sent else ""
        return f'<p class="calm" role="status">{esc(said)}</p>' if said else ""

    def _card_page(self, ctx: Ctx, q: Mapping[str, str], sender_of: str, actor: str | None) -> str:
        """The page of one card: what it stands for, one line each, and the way to send."""
        flash = self._flash(ctx, q)
        card = next((i for i in items(ctx) if i.id == q["card"]), None)
        if card is None:
            return (
                f'<div class="hlist"><h2>Card</h2>{flash}<p class="calm">{esc(GONE_CARD)}</p>'
                '<p><a href="/">The home page</a></p></div>'
            )
        facts, shown = self._dismissals(ctx, actor)
        if shown is not None:
            (card,) = ctx.with_sends([card])
        form = self._dismiss_form(card, facts, shown, actor)
        out = [f'<div class="hlist"><h2>{esc(card.title)}</h2>{flash}']
        out.append(self._card(card, ctx.now, ctx, form))
        here = f"{LIST}?card={card.id}"
        if card.kind == "source":
            for sid in card.of:
                s = next(x for x in ctx.sources if x["id"] == sid)
                if len(card.of) > 1:
                    one = _one_source(ctx, sid, s, 0)
                    out.append(
                        f'<h3><a href="{LIST}?source={_q(sid)}">{esc(one.title)}</a></h3>'
                        f"<p>{state_html(one.state)} {esc(one.sentence)}</p>"
                    )
                if sender_of:
                    out.append(self._source_send(ctx, sid, q, sender_of, here))
        else:
            sent, why = card_send(ctx, card)
            if sent is not None and sent.said and card.send is None:
                out.append(f'<p role="status"><b>{esc(sent.said)}</b></p>')
            if sent is not None and card.kind == "group":
                out.append(_found_html(self.sender.found(sent, ctx.now), ctx.now))
            if sender_of and sent is not None and sent.offer:
                item = card.id if card.kind == "group" else card.key
                opened = q.get("send") == "1"
                out.append(self._send_box(sent, item, sender_of, opened, here, f"{here}&send=1"))
            elif sender_of and why:
                out.append(f'<p class="muted">{esc(why)}</p>')
            readings = [ctx.readings[k] for k in dict.fromkeys(card.of) if k in ctx.readings]
            ctx.load_history([r.key for r in readings[:LIST_CAP]])
            mixed = len({r.source for r in readings}) > 1
            out.extend(self._row(r, ctx, mixed) for r in readings[:LIST_CAP])
            if len(readings) > LIST_CAP:
                out.append(f'<p class="muted">{len(readings) - LIST_CAP} more are not drawn.</p>')
        out.append("</div>")
        return "".join(out)

    def _on_reading(self, facts: Any, shown: Any, actor: str | None, r: Reading) -> str:
        """Dismiss or Undo on the page of one reading."""
        if shown is None or shown.error or (card := facts.reading_card(r.key)) is None:
            return ""
        ident, of = card
        if mark := shown.mark(facts, ident, of, r.state):
            return (
                f'<div class="calm">{esc(mark.said)}'
                f"{self.dismissals.undo_form(mark.handle, actor, 'reading')}</div>"
            )
        if not facts.dismissable(of):
            return ""
        from .dismiss import colour

        handle = shown.handle(facts, ident, of)
        return self.dismissals.choices_form(handle, actor, colour(r.state))

    def _one(
        self,
        ctx: Ctx,
        menu,
        sid: str,
        item: str,
        q: Mapping[str, str] | None = None,
        sender_of: str = "",
        actor: str | None = None,
    ) -> str:
        """The page of one reading: what it is, when, where, what to do, and the raw text last."""
        q = q or {}
        flash = self._flash(ctx, q)
        title = ctx.source_title(sid)
        back = f'<p><a href="{LIST}?source={_q(sid)}">everything from {esc(title)}</a></p>'
        told = self._told(ctx, menu, sid, item, q.get("module"))
        if not told:
            if ctx.sent:
                gone = (
                    ctx.sent(f"{sid}/{q['module']}/{item}")
                    if "module" in q
                    else ctx.sent(f"{sid}/{item}", gone=True)
                )
            else:
                gone = None
            if gone is not None and gone.said:
                flash += f'<p role="status"><b>{esc(gone.said)}</b></p>'
            return (
                f'<div class="hlist"><h2>{esc(title)}</h2>{flash}'
                f'<p class="calm">{esc(NOT_REPORTED)}</p>{back}</div>'
            )
        out = []
        facts, shown = self._dismissals(ctx, actor)
        if shown is not None and shown.error:
            from .dismiss import UNREADABLE

            out.append(f'<p class="calm">{esc(UNREADABLE)}</p>')
        for t in told:
            r = t.reading
            table = "".join(
                f"<dt>{esc(f.word)}</dt><dd>"
                + (f'<a href="{esc(f.href)}">{esc(f.text)}</a>' if f.href else esc(f.text))
                + "</dd>"
                for f in t.facts
            )
            lead = f'<p class="lead">{esc(t.lead)}</p>' if t.lead else ""
            what = f'<p class="what">{esc(r.what)}</p>' if r.what else ""
            out.append(
                f"<h2>{state_html(r.state)} {esc(r.name)}</h2>{flash}{lead}"
                f"{self._send_html(ctx, r, q, sender_of)}{self.closer.link(r.key) if self.closer else ''}"
                f'<dl class="facts">{table}</dl>'
                f"{ctx.trend_html(r, t.trend)}{what}{self._on_reading(facts, shown, actor, r)}"
                "<details><summary>Technical text</summary>"
                f"<p><code>{esc(t.technical)}</code></p>"
                f"<p>id <code>{esc(r.key)}</code></p></details>"
            )
        return f'<div class="hlist">{"".join(out)}{back}</div>'

    def _ways_on(self, ctx: Ctx, menu, r: Reading, said: Mapping[str, Any]) -> list[Fact]:
        """The links that lead on from one reading; each only when its target exists."""

        def entry(id_: str, word: str, page: str, ident: str) -> Fact:
            return Fact(id_, word, ident, f"{page}?id={_q(ident)}#{_q(ident)}")

        out = []
        by_panel = {m.get("panel"): mid for mid, m in menu.items() if m.get("kind") == "page"}
        checks = self._page_href(menu, by_panel.get("invariants"))
        books = self._page_href(menu, by_panel.get("runbooks"))
        if checks and r.item in ctx.criteria:
            out.append(entry("check", "The check", checks, r.item))
        if books and said.get("runbook"):
            out.append(entry("runbook", "Runbook", books, str(said["runbook"])))
        if there := self.open_there(ctx, r):
            out.append(Fact("open", "Open it there", there[1], there[0]))
        return out

    def open_there(self, ctx: Ctx, r: Reading) -> tuple[str, str] | None:
        """``(address, words)`` of the event of one reading in the product that holds it."""
        there = self.opens.get(r.source)
        ident = str((ctx.details.get(r.key) or {}).get("id") or "")
        if not there or (not ident and "{id}" in there[0]):
            return None
        return there[0].replace("{id}", _q(ident)), there[1]

    def _row(self, r: Reading, ctx: Ctx, mixed: bool) -> str:
        now = ctx.now
        trend = ctx.trend(r, always=True)
        normal = ctx.normal(r)
        normal = f"<div>{esc(normal)}</div>" if normal else ""
        limit = f"<div>Limit: {esc(r.limit_text)}</div>" if r.limit_text else ""
        about = f"<div>About this reading: {esc(r.what)}</div>" if r.what else ""
        where = ctx.where(r, source=mixed)
        times = " \u00b7 ".join(x for x in (ctx.when(r), where) if x)
        # what needs an eye says when and where before anyone opens the row
        head = f'<span class="rw">{esc(times)}</span>' if r.state != "ok" else ""
        body = "" if head else f"<div>{esc(times)}</div>"
        return (
            f'<details class="row"><summary><span class="rt">{esc(r.name)}</span> '
            f'{state_html(r.state)} <span class="rs">{esc(r.sentence)}</span>{head}</summary>'
            f'<div class="body">{limit}{normal}{trend}{body}'
            f'<div><a href="{esc(ctx.reading_href(r))}">details</a></div>'
            f"{self.closer.link(r.key) if self.closer else ''}"
            f"<div>Last read {esc(W.ago(now, r.observed_at))} ago</div>{about}"
            f"<div>Source <code>{esc(r.source)}</code></div></div></details>"
        )
