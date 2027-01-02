# SPDX-License-Identifier: Apache-2.0
"""The hub's start page (docs/status.md, "Start page"): what is wrong as cards, the agents that
are working, and the lab map.  ``hnx status serve --lab-map FILE --lab-map-start``.

It adds no write and no right.  The cards are the home page's own (:func:`.hud.items`), so
"Dismiss", "Undo" and "Send an agent" are the ones that page has: the same door, the same checks
and the same settings, and without a setting its button is not there.

No script.  What a person has opened is in the address (``why``: the card that asks why, ``open``:
what is unfolded), so the page that reloads itself shows it again.
"""

from __future__ import annotations

import base64
import hashlib
import re
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import replace
from typing import Any

from . import card_words as C
from . import dismiss, messages, products, webapp
from . import hud as H
from . import hud_words as W
from . import lab_map as L
from . import lab_map_agents as AG
from .agent_runs import KINDS, RUN_ROUTE, _name, _problem_word, _took
from .clocktime import LocalClock
from .hud_words import esc
from .model import parse_iso
from .render import MenuEntry, menu_groups, menu_list_html

__all__ = ["CSP", "PAGES", "ROWS", "StartPage", "steps_of"]

#: the newest steps a working agent's card shows before it is opened
ROWS = 4
#: the choice of ``open`` that lists what the person dismissed
DISMISSED = "dismissed"
#: the choice of ``open`` that unfolds the menu of all pages
PAGES = "pages"
_RANK = {"alert": 0, "warning": 1}
#: what is said of a card that was sent to and offers no send now
_SENT = frozenset(
    {"working", "asks-approval", "needs-hands", "failed", "unsure", "report-unreadable"}
)
#: the broker's tools that ask for an action; its others look something up
_REQUESTS = frozenset({"broker_call", "broker_run", "broker_submit"})
NO_AGENT_ON = "No agent on it"
#: how a check that says nothing of what is wrong is named (:func:`.hud_words.wrong_first`)
FAILED = "Check failed: "
#: a step of the model, in this page's words
THINKING = "Thinking"
#: the category of the views whose sources are alarms (:func:`_unreadable`)
ALARMS = "alarms"
_SERIES = re.compile(r"@[0-9a-f]{8}$")  # what sets two series of one name apart
_HOST_PORT = re.compile(r"(\[[0-9a-fA-F:]+\]|[^/:\s\[\]]+):([0-9]{1,5})")


class _Address:
    """What the page was asked for with, and the addresses that change one thing of it."""

    def __init__(self, query: str) -> None:
        try:
            asked = urllib.parse.parse_qs(query, max_num_fields=40)
        except ValueError:
            asked = {}
        self.why = asked.get("why", [""])[0][:64]
        self.opened = tuple(dict.fromkeys(x[:128] for x in asked.get("open", ())[:20]))
        self.dismissed = asked.get("dismissed", [""])[0][:64]

    def to(self, *, why: str | None = None, open_: str = "", close: str = "") -> str:
        opened = [x for x in self.opened if x != close]
        if open_ and open_ not in opened:
            opened.append(open_)
        pairs = [("open", x) for x in opened]
        keep = self.why if why is None else why
        pairs += [("why", keep)] if keep else []
        return "/?" + urllib.parse.urlencode(pairs) if pairs else "/"

    @property
    def now(self) -> str:
        """The page as it is, for its reload: with the Undo of the last dismissal still there."""
        if not self.dismissed:
            return self.to()
        said = urllib.parse.urlencode({"dismissed": self.dismissed})
        return self.to() + ("&" if "?" in self.to() else "?") + said


# ---------------------------------------------------------------- the cards of what is wrong
def _level(i: H.Item) -> str:
    return L._LEVEL.get(i.state, "silent")


def _keys(rows: Sequence[H.Item]) -> set[tuple[str, str]]:
    """``(source, item)`` of every reading the cards stand for."""
    out = set()
    for i in rows:
        if i.kind != "source":
            for key in i.of:
                sid, _module, item = key.split("/", 2)
                out.add((sid, item))
    return out


def _plain(i: H.Item, ctx: H.Ctx, on: Sequence[str] = ()) -> str:
    """:func:`_short` as a sentence: two lines at most, with its period."""
    return C.fit(C.ended(_short(i, ctx, on)))


def _short(i: H.Item, ctx: H.Ctx, on: Sequence[str]) -> str:
    """What a card says: the site's sentence for a check that does not hold, an alarm or a
    number over its line (:mod:`.card_words`), else :func:`_full`.  ``on``: the machines the card
    is headed with."""
    full = _full(i, ctx)
    if i.kind != "status":
        return full
    r = ctx.readings[i.key]
    spec = ctx.specs.get(r.source)
    builtin = str(spec.mapping.get("builtin") or "") if spec is not None else ""
    red = ctx.source_words(r.source).get("red") or {}
    evidence = str(_row_of(i, ctx).get("summary") or "")
    forms = C.said_of(red.get(r.item) or red.get("*"), evidence)
    wrong = r.state in ("fail", "warn")
    if builtin == products.ALERTS_BUILTIN:
        rule = r.item.partition(":")[0].partition("@")[0]
        host = str((ctx.details.get(r.key) or {}).get("host") or ", ".join(on))
        every = red.get(rule) or red.get(r.item) or red.get("*")
        if said := C.alarm_words(every, r.sentence, host):
            return said
        return C.without_machines(full.partition(";")[0], on)
    if builtin == products.AUTOMATION_SHADOW and (said := C.trial_words(full)):
        return said
    values = {"machines": ", ".join(on)}
    if builtin == "invariants-results" and wrong:
        title = ctx.item_title(r.source, r.item) or r.item
        line = C.failed_line(evidence)
        # how old a run or a reading is can be the check's own subject: the site says so with a
        # form for just that finding
        bound = [f for f in forms if not isinstance(f, str)]
        if line == "measuring" and (said := C.fill(bound, values)):
            return said
        if line in ("measuring", "unmeasured"):
            return C.unmeasured_words(title)
        if line == "unknown":
            return C.NOT_SO + title
        summary = evidence
        n = C.found_count(summary)
        values["one"] = "One" if n == 1 else ""
        values["count"] = str(n) if n is not None and n != 1 else ""
        values["what"] = C.listed(summary, set(ctx.names.hosts.values()))
        if said := C.fill(forms, values):
            return said
        # the register's own words for a broken check, where the reading leads with them
        if r.sentence.startswith(W.CHECK) and not r.name.startswith(FAILED):
            return r.name
        return C.NOT_SO + title
    if wrong and builtin != products.AUTOMATION_SHADOW:
        limit = ctx.limits.get(r.source, W.Limit(None))
        value = _row_of(i, ctx).get("value")
        if said := C.number_words(value, limit, r.state, builtin, r.name, forms):
            return said
        if said := C.fill(forms, values):
            return said
    return full


def _row_of(i: H.Item, ctx: H.Ctx) -> Mapping[str, Any]:
    """The observation a card of one reading is of."""
    rows = (o for o in ctx.obs if f"{o.get('source')}/{o.get('module')}/{o.get('item')}" == i.key)
    return next(rows, {})


def _whole_words(i: H.Item, ctx: H.Ctx) -> str:
    """The card's title: the full text, and for a check its evidence and id."""
    said = _full(i, ctx)
    if i.kind != "status":
        return said
    r = ctx.readings[i.key]
    spec = ctx.specs.get(r.source)
    if spec is None or spec.mapping.get("builtin") != "invariants-results":
        return said
    evidence = ctx.names.text(str(_row_of(i, ctx).get("summary") or ""))
    return " \u00b7 ".join(x for x in (said, evidence, f"id {r.item}") if x)


def _full(i: H.Item, ctx: H.Ctx) -> str:
    """The whole text of a card: the plain sentence alone, since the machine is its heading.  The item's
    name instead where it has no sentence of its own, and before it where the sentence is only a
    figure or the reason of a failed check.  A check that does not hold is named by what is wrong
    (:func:`.hud_words.wrong_first`), so its name is the sentence."""
    name, sentence = i.title, ctx.names.text(i.sentence).strip()
    if i.kind == "group":
        return name
    if i.kind == "status":
        r = ctx.readings[i.key]
        spec = ctx.specs.get(r.source)
        trial = spec is not None and spec.mapping.get("builtin") == products.AUTOMATION_SHADOW
        if trial and (failed := products.shadow_failures(sentence)):
            rule, colon, item = name.partition(": ")
            return f'{rule} "{item}": {failed}' if colon else f"{name}: {failed}"
    about, check, _checked = sentence.partition(W.CHECK)
    if check:
        return f"{name}. {about.strip()}" if about.strip() else name
    said = sentence.rstrip(".").casefold()
    empty = {"", "firing", name.casefold(), *(w.casefold() for w in W.WORD.values())}
    if said in empty:
        return name
    r = ctx.readings.get(i.key) if i.kind == "status" else None
    figure = r is not None and r.value_text and sentence.startswith(r.value_text)
    if figure or (sentence[0].isdigit() and " found, " in sentence) or name.startswith(FAILED):
        if name.startswith(FAILED):  # the check's id stays with the whole name
            name = name.removesuffix(f" ({i.key.rpartition('/')[2]})")
        return L._words(name, sentence)
    return sentence


def _counted_once(cards: list[H.Item], counting: Sequence[tuple[str, str]]) -> list[H.Item]:
    """Without the cards of checks that only count what already has a card: one as bad as theirs,
    or any card where the check counts one item (one alarm rule) and nothing else."""
    counted: dict[tuple[str, ...], int] = {}  # a check: the rank of the worst card it counts
    for check, counts in counting:
        source, _, name = counts.partition("/")  # a name: that item and its series only
        ranks = [
            _RANK[_level(i)]
            for i in cards
            if any(sid == source and (not name or W.names(name, item)) for sid, item in _keys([i]))
        ]
        if ranks:
            counted[tuple(check.split("/", 1))] = 0 if name else min(ranks)
    return [
        i
        for i in cards
        if not (mine := _keys([i]))
        or not all(k in counted and _RANK[_level(i)] >= counted[k] for k in mine)
    ]


# ---------------------------------------------------------------- alarms that cannot be read
def _unreadable(i: H.Item, ctx: H.Ctx, views: Mapping[str, Any]) -> H.Item:
    """The card of a source of alarms that cannot be read, or never was, says so and shows:
    without its alarms' cards nothing else on the page would.  A red card stays red."""
    if i.kind != "source":
        return i
    lost, never = [], []
    for source in ctx.sources:
        sid = source["id"]
        if sid not in i.of:
            continue
        said = messages.entry_of(views.get("sources") or {}, sid, ctx.specs.get(sid)) or {}
        if said.get("category") == ALARMS:
            (lost if source.get("last_ok") else never).append(source)
    if not lost and not never:
        return i
    last = min((str(s["last_ok"]) for s in lost), default="")
    parts = []
    for rows, words in (
        (lost, f"cannot be read since {W.stamp_text(ctx.now, last)}" if last else ""),
        (never, "have never been read"),
    ):
        if rows:
            names = ", ".join(ctx.source_title(s["id"]) for s in rows)
            parts.append(f"The alarms {words} ({names}).")
    if len(lost) + len(never) < len(i.of):  # other sources too: what the card says of them stays
        parts.append(i.sentence)  # after: the card cuts its third line, and this must be seen
    state = i.state if _level(i) in _RANK else "warn"
    return replace(i, state=state, sentence=" ".join(parts), since=last or i.since)


def _names_all(i: H.Item, ctx: H.Ctx) -> bool:
    """Whether a card of several sources names each: its Dismiss hides no other."""
    if i.kind != "source" or len(i.of) == 1:
        return True
    return all(ctx.source_title(sid) in i.sentence for sid in i.of)


def _held(i: H.Item, ctx: H.Ctx, rows: Mapping[str, Mapping[str, Any]]) -> bool:
    """Whether a card must be shown whatever else counts it: an agent was sent to it, or it
    waits for a person."""
    for key in i.of if i.kind != "source" else ():
        sent = ctx.sent(key) if ctx.sent else None
        if sent is not None and sent.state not in ("offer", "unreadable"):
            return True
        if key in rows and ctx.waiting_for_person(rows[key])[0]:
            return True
    return False


# ---------------------------------------------------------------- one endpoint, one card
def _endpoint(item: str, alarm: bool) -> tuple[str, str | None] | None:
    """``(host:port, path of the URL or None)`` of a down target, a probed URL, or what an alarm's
    ``<rule>:`` names; else None."""
    text = _SERIES.sub("", item)
    if alarm:
        text = text.partition(":")[2]
    if text.startswith(("http://", "https://")):
        try:
            url = urllib.parse.urlsplit(text)
            port = url.port or (443 if url.scheme == "https" else 80)
        except ValueError:
            return None
        if not url.hostname:
            return None
        path = (url.path or "/") + (f"?{url.query}" if url.query else "")
        return f"{url.hostname}:{port}", path  # the host without its brackets
    m = _HOST_PORT.fullmatch(text)
    return (f"{m[1].strip('[]').lower()}:{int(m[2])}", None) if m else None


def _folded(
    cards: Sequence[H.Item],
    endpoints: tuple[Sequence[str], Sequence[str]],
    board: L.Board,
) -> list[tuple[H.Item, list[H.Item]]]:
    """``(the card that leads, the other signs of the same)`` for each card to show.  Cards of
    one service are one while a down target or probe is among them: a URL's path is a service of
    its own, and a bare ``host:port`` joins the worst of them.  The worst leads, then an alarm
    before a target, then the oldest.  An alarm that the map puts on another machine than the
    target (its ``host`` label) stays its own card."""
    alarms, targets = endpoints
    on = {r.key: set(r.machines) for r in board.rows}

    def order(i: H.Item) -> tuple[int, bool, str, str]:
        return _RANK[_level(i)], i.key.split("/", 1)[0] not in alarms, i.since, i.key

    hosts: dict[str, dict[str | None, list[H.Item]]] = {}
    for i in cards:
        if i.kind != "status":
            continue
        sid, _module, item = i.key.split("/", 2)
        if sid in (*alarms, *targets) and (where := _endpoint(item, sid in alarms)):
            hosts.setdefault(where[0], {}).setdefault(where[1], []).append(i)
    folds: dict[str, list[H.Item]] = {}  # the id of the one that leads to the rest
    under: set[str] = set()
    for paths in hosts.values():
        bare = paths.pop(None, [])
        services = list(paths.values())
        if services:
            min(services, key=lambda g: min(map(order, g))).extend(bare)
        else:
            services = [bare]
        for group in services:
            down = [i for i in group if i.key.split("/", 1)[0] in targets]
            if not down:
                continue
            theirs = set().union(*(on.get(i.key, set()) for i in down))
            group = [
                i
                for i in group
                if i in down or not theirs or not on.get(i.key) or on[i.key] & theirs
            ]
            group.sort(key=order)
            folds[group[0].id] = group[1:]
            under.update(i.id for i in group[1:])
    return [(i, folds.get(i.id, [])) for i in cards if i.id not in under]


def _worst(fold: tuple[H.Item, list[H.Item]]) -> str:
    return min((_level(i) for i in (fold[0], *fold[1])), key=_RANK.__getitem__)


def _machines(i: H.Item, board: L.Board) -> tuple[list[L.Row], str]:
    """``(rows, where)`` of a card: its readings on the map, the worst first, and the words for
    where they stand."""
    if i.kind == "source":
        rows = [r for r in board.rows if r.source in i.of]
    else:
        rows = [r for r in board.rows if r.key in i.of]
    rows = L._worst_first([r for r in rows if r.level != "fine"])
    names = list(dict.fromkeys(n for r in rows for n in r.machines))
    if not names:
        where = L.WHOLE
    elif len(names) <= 3:
        where = ", ".join(names)
    else:
        where = f"{len(names)} machines"
    return rows, where


class StartPage:
    """``site``: the lab map, whose layout, reading of the hub and drawing this page uses."""

    def __init__(self, site: L.LabMapSite) -> None:
        self.site = site
        self.hud = site.hud

    def page(
        self,
        query: str,
        doc: Mapping[str, Any],
        user: str,
        *,
        actor: str | None = None,
        may_send: bool = False,
    ) -> H.Response:
        """``GET /`` for a signed-in viewer; ``actor`` and ``may_send`` as
        :meth:`.hud.HudSite.root`."""
        layout = self.site.layout
        if layout is None:
            raise L.LayoutError(self.site.error)
        address = _Address(query)
        ctx = self.hud.context(doc, user)
        facts, shown = self.hud._dismissals(ctx, actor)
        cards = H.items(ctx) if facts is None else facts.cards
        cards = [_unreadable(i, ctx, self.hud.views) for i in cards]
        by_id = {i.id: i for i in cards}
        wrong = [i for i in cards if _level(i) in _RANK]
        rows = {f"{o.get('source')}/{o.get('module')}/{o.get('item')}": o for o in ctx.obs}
        alone = {i.id for i in _counted_once(wrong, layout.counting)}
        wrong = [i for i in wrong if i.id in alone or _held(i, ctx, rows)]
        hidden = shown.hidden if shown is not None else {}
        visible = ctx.with_sends([i for i in wrong if i.id not in hidden])
        visible.sort(key=lambda i: i.since, reverse=True)
        visible.sort(key=lambda i: _RANK[_level(i)])
        ids = {i.id for i in wrong}
        marks = sorted(
            (m for card, m in hidden.items() if card in ids),
            key=lambda m: H._order(by_id[m.card.id]),
        )
        board = self.site.board(doc, ctx)
        folds = _folded(visible, layout.endpoints, board)
        folds.sort(key=lambda f: _RANK[_worst(f)])
        items = "".join(
            self._item(fold, ctx, board, facts, shown, actor, may_send, address) for fold in folds
        )
        listed = (
            f'<ul id="items" aria-label="What is wrong, the worst first">{items}</ul>'
            if items
            else '<p id="items" class="none">Nothing is wrong right now.</p>'
        )
        body = (
            self._header(doc, ctx, board, [_worst(f) for f in folds], len(marks), address)
            + f"<main>{self._said(ctx, shown, actor, address)}{listed}"
            + (self._dismissed(marks, actor, address) if actor else "")
            + f'<div class="start">{self._working(board, address)}'
            f'<section class="stage" aria-label="Map of the lab">'
            f"{L._svg(layout, board, self._middle(board, folds))}</section>"
            f"{AG.cards_html(board.roster) if board.roster is not None else ''}</div></main>"
        )
        reload = f"{L.REFRESH_S};url={address.now}"
        page = (
            '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta http-equiv="refresh" content="{esc(reload)}">'
            f"<title>{esc(layout.title)}</title>{webapp.HEAD}<style>{_CSS}</style>"
            f"</head><body>{body}</body></html>\n"
        )
        headers = {"Content-Security-Policy": CSP, "Referrer-Policy": "same-origin"}
        page = board.clock.said(page, board.now)
        return 200, H.HTML, page.encode("utf-8", "backslashreplace"), headers

    # ------------------------------------------------------------ the top line
    @staticmethod
    def _middle(board: L.Board, folds: Sequence[tuple[H.Item, list[H.Item]]]) -> L.Middle:
        """What the middle of the map says here: the top line's own counts."""
        levels = [_worst(f) for f in folds]
        machines, whole = L.unread(board)
        counts = (
            (levels.count("alert"), "alert", "alerts"),
            (levels.count("warning"), "warning", "warnings"),
            (len(machines) + len(whole), "without a reading", "without a reading"),
        )
        said = tuple(f"{n} {one if n == 1 else more}" for n, one, more in counts if n)
        # what the whole lab lacks a reading of is never shown as well, here as on the Lab map page
        level = next(
            (x for x in ("alert", "warning") if x in levels), "silent" if whole else "fine"
        )
        newest = max((f[0].since for f in folds if _worst(f) == "alert"), default="")
        return L.Middle(level, said, newest)

    def _view_select(self, view_id: str) -> Mapping[str, Any] | None:
        for view in self.hud.views.get("menu") or ():
            if view.get("id") == view_id:
                return view.get("select")
        return None

    def _alerts_source(self, ctx: H.Ctx) -> str:
        """The source of open security alerts, or empty when this site has none."""
        views = self.hud.views
        sec = [sid for sid, spec in ctx.specs.items() if dismiss.security(views, sid, spec)]
        if not sec:
            return ""
        closer_specs = self.hud.closer.specs if self.hud.closer is not None else {}
        for sid in sec:
            spec = closer_specs.get(sid) or ctx.specs[sid]
            if spec.mapping.get("builtin") == "case-alerts":
                return sid
        sources = views.get("sources") or {}
        for sid in sec:
            said = messages.entry_of(sources, sid, ctx.specs[sid]) or {}
            if said.get("security") is True:
                return sid
        return sec[0]

    def _top_links(
        self,
        doc: Mapping[str, Any],
        ctx: H.Ctx,
        groups: Sequence[tuple[str, list[MenuEntry]]],
    ) -> str:
        """Direct links in the top row from the menu (Overview, All modules) and open alerts."""
        entries = [e for _grp, rows in groups for e in rows if e.kind == "panel" and e.href]
        links: list[str] = []
        main_id = str(doc.get("main") or "")
        overviews = [e for e in entries if e.panel == "exceptions"]
        overview = next(
            (e for e in overviews if e.id in (main_id, "overview")),
            overviews[0] if overviews else None,
        )
        if overview is not None:
            links.append(f'<a class="home" href="{esc(overview.href)}">{esc(overview.title)}</a>')
        grids = [e for e in entries if e.panel == "grid" and not self._view_select(e.id)]
        modules = next(
            (e for e in grids if e.id == "modules"),
            grids[0] if grids else None,
        )
        if modules is not None:
            links.append(f'<a class="home" href="{esc(modules.href)}">{esc(modules.title)}</a>')
        if sid := self._alerts_source(ctx):
            rows, _silent, _srcs = H.pick({"sources": [sid]}, ctx.obs, ctx.sources)
            href = f"{H.LIST}?source={H._q(sid)}"
            links.append(f'<a class="home" href="{esc(href)}">Open alerts ({len(rows)})</a>')
        return "".join(links)

    @staticmethod
    def _pages_fold(doc: Mapping[str, Any], address: _Address) -> str:
        """The fold holding every entry of the menu in its groups, kept open via the address."""
        opened = PAGES in address.opened
        href = esc(address.to(close=PAGES) if opened else address.to(open_=PAGES))
        arrow = "\u25b4" if opened else "\u25be"
        listed = menu_list_html(doc, live=True, private=True, panels=H.PANELS)
        foot = f'<p class="pgfoot"><a href="{H.CLASSIC}">The old start page</a></p>'
        return (
            f'<details class="pages"{" open" if opened else ""}>'
            f'<summary><a class="home" href="{href}">All pages {arrow}</a></summary>'
            f'<div class="pgbox">{listed}{foot}</div></details>'
        )

    def _header(
        self,
        doc: Mapping[str, Any],
        ctx: H.Ctx,
        board: L.Board,
        levels: Sequence[str],
        dismissed: int,
        address: _Address,
    ) -> str:
        chips = []
        for level, one, more in (("alert", "alert", "alerts"), ("warning", "warning", "warnings")):
            n = levels.count(level)
            chips.append(
                f'<span class="n{"" if n else " zero"}">{L.icon(level if n else "fine")}{n} '
                f"{one if n == 1 else more}</span>"
            )
        if dismissed:
            href = esc(address.to(open_=DISMISSED))
            chips.append(f'<a class="gray" href="{href}#dismissed">{dismissed} dismissed</a>')
        machines, whole = L.unread(board)
        if unread := len(machines) + len(whole):
            chips.append(
                f'<a class="gray" href="{L.ROUTE}?readings=silent">{unread} without a reading</a>'
            )
        approvals = ""
        if ctx.waiting is not None:
            count = "?" if ctx.waiting_count is None else ctx.waiting_count
            approvals = f'<a class="home" href="/approvals">Approvals ({count})</a>'
        groups = menu_groups(doc, live=True, private=True, panels=H.PANELS)
        top = self._top_links(doc, ctx, groups)
        fold = self._pages_fold(doc, address)
        return (
            f"<header><h1>Lab</h1>{approvals}{top}{fold}"
            f'<p class="counts">{"".join(chips)}</p>'
            f'<span class="clock">As of {board.clock.now_words(board.now)}</span></header>'
        )

    # ------------------------------------------------------------ Dismiss and Undo
    def _said(self, ctx: H.Ctx, shown: Any, actor: str | None, address: _Address) -> str:
        """What became of the last press, with its Undo; and a list that cannot be read."""
        if shown is None:
            return ""
        if shown.error:
            return f'<p class="just">{esc(dismiss.UNREADABLE)}</p>'
        if mark := shown.hidden.get(address.dismissed):
            return (
                f'<div class="just" role="status"><span>Dismissed: <b>{esc(mark.card.title)}</b>. '
                f"{esc(mark.said)}</span>{self.hud.dismissals.undo_form(mark.handle, actor)}</div>"
            )
        return ""

    def _dismissed(self, marks: Sequence[Any], actor: str, address: _Address) -> str:
        if not marks or DISMISSED not in address.opened:
            return ""
        rows = "".join(
            f'<li class="just"><span><b>{esc(m.card.title)}</b>. Still {m.colour}. '
            f"{esc(m.said)}</span>{self.hud.dismissals.undo_form(m.handle, actor)}</li>"
            for m in marks
        )
        return (
            f'<section id="dismissed"><h3>Dismissed ({len(marks)}) '
            f'<a href="{esc(address.to(close=DISMISSED))}">Hide</a></h3><ul>{rows}</ul></section>'
        )

    def _closing(self, i: H.Item, ctx: H.Ctx) -> str:
        """In the place of Dismiss on a card of a security alert: the way to where it is closed.
        ADR-0072 part 2: "Close this alert" where the closer can close it."""
        if i.kind == "source":
            return ""
        views = self.hud.views
        for key in i.of:
            sid, _module, item = key.split("/", 2)
            spec = ctx.specs.get(sid)
            if spec is None or not dismiss.security(views, sid, spec, item):
                continue
            r = ctx.readings[key]
            if i.kind == "group":
                return f'<a class="btn" href="{H.LIST}?card={i.id}">See the alerts</a>'
            if self.hud.closer is not None and (link := self.hud.closer.link(r.key)):
                return link
            there = self.hud.open_there(ctx, r) or (H.reading_href(r), "See the alert")
            return f'<a class="btn" href="{esc(there[0])}">{esc(there[1])}</a>'
        return ""

    def _dismiss(
        self,
        i: H.Item,
        signs: Sequence[H.Item],
        facts: Any,
        shown: Any,
        actor: str | None,
        address: _Address,
    ) -> tuple[str, str]:
        """``(the Dismiss button, the question it opens in the card's place of buttons)``.  It
        names the card and each of its ``signs`` that may be dismissed, so one press takes the
        whole card."""
        if shown is None or shown.error or not facts.dismissable(dismiss.members(i)):
            return "", ""
        if address.why != i.id:
            href = esc(address.to(why=i.id))
            label = f"Dismiss: {esc(i.title)}"
            return f'<a class="btn" href="{href}#p-{i.id}" aria-label="{label}">Dismiss</a>', ""
        handle = shown.handle(facts, i.id, dismiss.members(i))
        fields = {
            **self.hud.dismissals.fields(dismiss.DISMISS, handle, actor),
            "back": "home",
        }
        carried = "".join(
            f'<input type="hidden" name="{k}" value="{esc(v)}">' for k, v in fields.items()
        )
        also = [s for s in signs if facts.dismissable(dismiss.members(s))]
        for field, s in zip(dismiss.ALSO, also, strict=False):  # more than these stay
            other = shown.handle(facts, s.id, dismiss.members(s))
            value = self.hud.dismissals.also_value(other, actor)
            carried += f'<input type="hidden" name="{field}" value="{esc(value)}">'
        taken = 1 + min(len(also), dismiss.MAX_ALSO)
        every = ""
        if signs:
            shows = 1 + len(signs)
            every = f"All {shows} readings of this card. "
            if taken < shows:
                every = f"{taken} of the {shows} readings of this card; the others stay. "
        choices = "".join(
            f'<button type="submit" class="btn pick" name="why" value="{why}" '
            f'title="{esc(dismiss.CHOICES[how][1])}">{esc(label)}</button>'
            for why, (label, how) in dismiss.REASONS.items()
        )
        return "", (
            f'<form class="do why" method="post" action="{dismiss.DISMISS}">{carried}'
            f"<b>Why?</b>{choices}"
            f'<p class="said">{every}Back when it gets worse or comes back; Fixed: after one '
            f"day too. "
            f'<a href="{esc(address.to(why=""))}">Cancel</a></p></form>'
        )

    # ------------------------------------------------------------ one card
    def _item(
        self,
        fold: tuple[H.Item, list[H.Item]],
        ctx: H.Ctx,
        board: L.Board,
        facts: Any,
        shown: Any,
        actor: str | None,
        may_send: bool,
        address: _Address,
    ) -> str:
        i, signs = fold
        level = _worst(fold)
        rows, where = _machines(i, board)
        words = _plain(i, ctx, list(dict.fromkeys(n for r in rows for n in r.machines)))
        named = esc(i.title)  # the whole name, for those who hear the page
        sent, why = H.card_send(ctx, i)
        # One that went for a sign is on this problem: no second one, and its words, with the way
        # to the request it waits for.  Its offer is of that reading, so it is not borrowed.
        borrowed = None
        if sent is None or sent.state not in _SENT:
            others = (H.card_send(ctx, sign)[0] for sign in signs)
            borrowed = next((s for s in others if s is not None and s.state in _SENT), None)
        send = ""
        if may_send and borrowed is None and sent is not None and sent.offer:
            send = H.step_link(i, ctx, sent)
        elif may_send and ctx.can_send and (borrowed or (sent and sent.state in _SENT)):
            send = '<span class="btn off" aria-disabled="true">Agent sent</span>'
        button, question = "", ""
        if _names_all(i, ctx):
            button, question = self._dismiss(i, signs, facts, shown, actor, address)
        detail = (
            H.reading_href(ctx.readings[i.key]) if i.kind == "status" else f"{H.LIST}?card={i.id}"
        )
        if question:
            foot = question
        else:
            said = self._who(i, board, rows, where, borrowed or sent)
            said = said or ("" if borrowed else why) or NO_AGENT_ON
            asked = borrowed or sent
            link = H._request_link(asked) if asked is not None else ""
            foot = (
                f'<div class="do"><span class="said">{esc(said)}{link}</span>{self._closing(i, ctx)}'
                f"{send}{button}</div>"
            )
        return (
            f'<li class="it {level}" id="p-{i.id}">{L.icon(level)}<div class="b"><p class="w">'
            f'<b><a href="{esc(detail)}" title="{named}" aria-label="{esc(where)}: {named}">'
            f"{esc(where)}</a></b> "
            f'<span class="ago2">{L.age(board.now, i.since)}</span></p>'
            f'<p class="t" title="{esc(_whole_words(i, ctx))}"><span class="sr">{L.LEVELS[level][1]}: </span>'
            f"{esc(words)}</p>{self._signs(i, signs, ctx, address)}{foot}</div></li>"
        )

    @staticmethod
    def _signs(i: H.Item, signs: Sequence[H.Item], ctx: H.Ctx, address: _Address) -> str:
        """The other readings of the same endpoint, unfolded on asking.  A link and not
        ``<details>``: the address keeps it open when the page reloads itself."""
        if not signs:
            return ""
        said = f"and {len(signs)} more sign{'' if len(signs) == 1 else 's'} of the same"
        if i.id not in address.opened:
            href = esc(address.to(open_=i.id))
            return f'<p class="signs"><a href="{href}#p-{i.id}">{said} \u25be</a></p>'
        rows = "".join(
            f'<li><a href="{esc(H.reading_href(ctx.readings[s.key]))}">{esc(_plain(s, ctx))}</a></li>'
            for s in signs
        )
        href = esc(address.to(close=i.id))
        return (
            f'<div class="signs"><a href="{href}#p-{i.id}">{said} \u25b4</a><ul>{rows}</ul></div>'
        )

    @staticmethod
    def _who(i: H.Item, board: L.Board, rows: Sequence[L.Row], where: str, sent: Any) -> str:
        """Who is on it: what was sent, else what the map's list says of its readings."""
        if sent is not None and sent.said:
            return sent.said
        if not rows:
            return ""
        key = rows[0].key
        line = L._Line(_level(i), where, "", i.since, 0, board.agent(key), "")
        machine = rows[0].machines[0] if rows[0].machines else ""
        line = L._with_agents(line, board, rows, machine)
        return L._with_sessions(line, board, rows, machine).agent

    # ------------------------------------------------------------ who is working
    def _working(self, board: L.Board, address: _Address) -> str:
        roster, sessions = board.roster, board.sessions
        if roster is None:
            return ""
        agents = roster.working
        out = []
        if roster.error:
            out.append(f"<p>{esc(roster.error)}</p>")
        if sessions is not None and sessions.error:
            out.append(f"<p>{esc(sessions.error)}</p>")
        busy = sessions.working if sessions is not None else []
        said = f"{sum(a.working for a in roster.agents.values())} of {len(roster.agents)} agents"
        if busy:
            said += f", {len(busy)} session{'' if len(busy) == 1 else 's'}"
        if agents:
            out.extend(self._runs(agents, board, address))
        out.extend(self._session(card, s) for card, s in busy)
        if not agents and not busy and not roster.error:
            out.append('<p class="none">Nothing is working right now.</p>')
        legend = "".join(
            f'<span><i class="{cls}"></i>{THINKING if kind == "model-call" else words}</span>'
            for kind, (cls, words, _noun) in KINDS.items()
        )
        return (
            f'<section class="nowcol" aria-label="Working now"><h3>Working now '
            f'<span>{said}</span></h3>{"".join(out)}<p class="legend">{legend}</p></section>'
        )

    def _runs(self, agents: Sequence[AG.Agent], board: L.Board, address: _Address) -> list[str]:
        layout = self.site.layout
        assert layout is not None
        store, now = self.site.agents.store, self.site.agents.clock()
        events = {a.name: self.site.events_of(a.session) for a in agents}
        own = AG.own_words(store, [a.session for a in agents])
        known = self._filed()
        out = []
        for a in agents:
            steps = steps_of(events[a.name], own, layout.tool_words, now)
            opened = a.session in address.opened
            colour = a.card.colour if a.card is not None else "blue"
            job = f'<p class="job2">{esc(a.job)}</p>' if a.job else ""
            listed = steps if opened else steps[:ROWS]
            rows = "".join(
                _row(s, now if n == 0 and s["running"] else 0, board.clock)
                for n, s in enumerate(listed)
            )
            foot = ""
            if opened:
                page = (
                    f'<a class="btn" href="{RUN_ROUTE}?{urllib.parse.urlencode({"id": a.session})}">'
                    "Open the full page</a>"
                    if a.session in known
                    else '<span class="said">Its full page is there once it has finished.</span>'
                )
                foot = (
                    f'<p class="first">started {board.clock.started(a.started)}</p><p class="more">'
                    f'<a class="btn" href="{esc(address.to(close=a.session))}">Show fewer \u25b4</a>'
                    f"{page}</p>"
                )
            elif len(steps) > ROWS:
                href = esc(address.to(open_=a.session))
                foot = (
                    f'<p class="more"><a class="btn" href="{href}#r-{esc(a.session)}">'
                    f"Show all {len(steps)} steps \u25be</a></p>"
                )
            out.append(
                f'<article class="run c-{colour}" id="r-{esc(a.session)}"><h2>'
                f'<span class="pulse"></span>{esc(a.name)}<span class="since">'
                f"{_took(max(0, int((now - a.started) * 1000)))}</span></h2>{job}"
                f"<ol>{rows}</ol>{foot}</article>"
            )
        return out

    def _filed(self) -> set[str]:
        """The runs that have a page on Agent runs: the file holds a run once it has finished."""
        if self.site.runs is None:
            return set()
        try:
            return {r["run_id"] for r in self.site.runs._load()["runs"]}
        except Exception:  # its own page says what is wrong with the file
            return set()

    def _session(self, card: Any, s: Any) -> str:
        """A working session: one line, no steps and no page."""
        where = f"{s.where} \u00b7 {s.program}" if s.used else s.program
        since = _took(max(0, int((self.site.agents.clock() - s.started) * 1000)))
        return (
            f'<article class="run c-{card.colour}"><h2><span class="pulse"></span>'
            f'{esc(card.title)}<span class="since">{since}</span></h2>'
            f'<p class="job2">{esc(s.line)}</p><p class="first">{esc(where)}</p></article>'
        )


# ---------------------------------------------------------------- the steps of a working agent
def steps_of(
    events: Sequence[Mapping[str, Any]],
    own: Mapping[str, str],
    words: Mapping[str, str],
    now: float,
) -> list[dict[str, Any]]:
    """A session's steps from its events, the newest first, each as a step of the run page
    (:mod:`.agent_runs`) with ``words`` (what it did), ``running`` and ``at`` (when it began).
    A model call runs from its ``prompt`` to its ``usage``, or to the next tool call; a tool call
    from its ``tool_start`` to its ``tool_end``."""
    steps: list[dict[str, Any]] = []
    thinking: dict[str, Any] | None = None
    calls: list[dict[str, Any]] = []

    def begin(kind: str, at: float, component: str = "", name: str | None = None) -> dict[str, Any]:
        step = {"kind": kind, "component": component, "name": name, "status": "ok", "code": None}
        step.update(at=at, duration_ms=None, running=True, words="")
        steps.append(step)
        return step

    def end(step: dict[str, Any], at: float, status: str = "ok") -> None:
        step.update(
            running=False, status=status, duration_ms=max(0, round((at - step["at"]) * 1000))
        )

    for e in sorted(events, key=AG.event_order):
        kind, at, tool = e["kind"], parse_iso(e["time"]), e.get("tool")
        outcome = {"error": "error", "denied": "refused"}.get(e.get("outcome"), "ok")
        if kind in ("prompt", "usage", "error", "tool_start", "session_end") and thinking:
            end(thinking, at, "error" if kind == "error" else "ok")
            thinking = None
        if kind == "prompt":
            thinking = begin("model-call", at)
        elif kind == "tool_start" and tool:
            parts = tool.split("__", 2)
            server, name = parts[1:] if len(parts) == 3 and parts[0] == "mcp" else ("", tool)
            server_key = server.replace("-", "_")
            asks = server_key == "broker" and name in _REQUESTS
            step = begin("broker-request" if asks else "tool-call", at, server, name)
            said = own.get(e["event_id"]) or AG.tool_of(tool, words)[0]
            step["words"] = said or ("" if server else name)  # a tool of the runtime: its name
            step["tool"] = tool
            calls.append(step)
        elif kind == "tool_end" and tool:
            if (step := next((s for s in calls if s["tool"] == tool), None)) is not None:
                calls.remove(step)
                end(step, at, outcome)
        elif kind == "approval_response" and outcome == "refused" and calls:
            end(calls.pop(), at, "refused")
    steps.sort(key=lambda s: -s["at"])
    return steps


def _row(step: Mapping[str, Any], now: float, clock: LocalClock) -> str:
    """One row; ``now``: the time, for the step that is going on, else 0."""
    cls = KINDS[step["kind"]][0]
    words = step["words"] or (THINKING if step["kind"] == "model-call" else _name(step))
    flag = ""
    if step["status"] == "error":
        flag = "<em>did not work</em>"
    elif step["status"] != "ok":
        flag = f"<em>{_problem_word(step).lower()}</em>"
    if now:
        took = f"{_took(max(0, round((now - step['at']) * 1000)))} so far"
    else:  # a step whose end nobody reported says no time
        took = "" if step["running"] else _took(step["duration_ms"])
    return (
        f'<li class="{"now" if now else ""}"><span class="hh">{clock.seconds(step["at"])}</span>'
        f'<i class="{cls}"></i><span>{esc(words)}{flag}</span><span class="du">{took}</span></li>'
    )


_CSS = (
    L._CSS
    + AG.CSS
    + """
header{position:relative}
.home{max-width:100%;overflow-wrap:anywhere}
.pages>summary{list-style:none;cursor:pointer}
.pages>summary::-webkit-details-marker{display:none}
.pages>summary>a{display:inline-block}
.pgbox{position:absolute;top:100%;left:16px;right:16px;max-width:960px;z-index:20;
background:var(--panel);border:1px solid #52525b;border-radius:10px;
padding:14px 16px;box-shadow:0 12px 32px rgba(0,0,0,.65);
max-height:75vh;overflow-y:auto}
.pglist{columns:13rem;column-gap:20px}
.pggroup{margin:0 0 12px}
.pggroup h4{margin:0 0 4px;font-size:12px;text-transform:uppercase;letter-spacing:.05em;
color:var(--mute);break-after:avoid}
.pglist ul{list-style:none;margin:0;padding:0}
.pglist li{break-inside:avoid}
.pglist a,.pglist .off{display:block;padding:5px 6px;border-radius:6px;font-size:14px;
text-decoration:none;overflow-wrap:anywhere}
.pglist a:hover{background:var(--up)}
.pglist .ext::after{content:" \\2197";color:var(--mute)}
.pglist .off{color:var(--mute)}
.pgfoot{margin:10px 0 0;padding-top:8px;border-top:1px solid var(--line);font-size:13px}
.thread{display:none}
.gray{color:var(--mute);font-weight:400;font-size:14px;text-decoration:underline dotted;padding:4px 0}
#items{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;padding:0 10px 10px}
#items.none{display:block;padding:0 16px 10px;color:var(--mute)}
.it{display:flex;gap:10px;padding:9px 12px;border:1px solid var(--red);background:#2a0d0f;
border-radius:9px;scroll-margin-top:60px}
.it.warning{border-color:#7a6410;background:#1b170a}.it .b{flex:1;display:flex;flex-direction:column}
.it p,.just p{margin:0}.w b{font-size:16px}.w b a{color:var(--ink);text-decoration:none}
.ago2{color:var(--mute);font-size:13px;margin-left:6px;white-space:nowrap}
.it .t{font-size:15px;line-height:1.35;margin:2px 0 7px;overflow-wrap:anywhere;
display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}
.do{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:0}
.it .do{margin-top:auto}.it .signs{font-size:13px;margin:0 0 7px;overflow-wrap:anywhere}
.signs ul{margin:4px 0 0;padding-left:18px}
.said{flex:1 1 9rem;color:#c4c4cc;font-size:13px;overflow-wrap:anywhere}
.btn{display:inline-block;border:1px solid #52525b;background:#1f1f23;border-radius:7px;
padding:5px 11px;font:14px/1.3 "DejaVu Sans",Verdana,system-ui,sans-serif;color:var(--ink);
text-decoration:none;cursor:pointer}
.btn:hover{border-color:#8b8b95}.btn.off{border-style:dashed;color:var(--mute);background:none;cursor:default}
.why{justify-content:flex-end}.why b{margin-right:auto;font-size:14px}
.why .btn{background:#3a3a41;border-color:#8b8b95}.why .said{flex:1 0 100%}
.just{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:0 10px 8px;padding:6px 12px;
border:1px solid var(--line);background:var(--panel);border-radius:8px;overflow-wrap:anywhere}
.just span{flex:1 1 14rem}.just form,.just form p{margin:0}
#dismissed h3{margin:0 10px 6px;font-size:15px}#dismissed h3 a{font-weight:400;font-size:13px;margin-left:8px}
.start{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);align-items:start}
.nowcol{padding:4px 10px 8px;display:flex;flex-direction:column;gap:8px}
.nowcol h3{margin:0;font-size:16px}.nowcol h3 span{color:var(--mute);font-weight:400;font-size:13px;margin-left:6px}
.nowcol .none{color:var(--mute);margin:0}
.run{background:var(--panel);border:1px solid var(--line);border-left:5px solid var(--c);
border-radius:8px;padding:8px 12px 10px;scroll-margin-top:60px}
.run h2{display:flex;align-items:center;gap:8px;margin:0;font-size:16px}
.since{margin-left:auto;color:var(--mute);font-weight:400;font-size:13px;white-space:nowrap}
.pulse{width:9px;height:9px;border-radius:50%;background:var(--c);flex:none}
.job2{margin:3px 0 6px;font-size:14px;color:#d4d4d8;overflow-wrap:anywhere}
.run ol{list-style:none;margin:0;padding:0}
.run li{display:grid;grid-template-columns:5.4rem 10px minmax(0,1fr) auto;gap:8px;align-items:center;
font-size:14px;padding:4px 0;border-top:1px solid #1d1d21;color:#c9c9d0;overflow-wrap:anywhere}
.run li.now{color:var(--ink);font-weight:700}
.hh{color:var(--mute);font-size:12.5px;font-weight:400;font-variant-numeric:tabular-nums}
.run li i,.legend i{display:inline-block;width:10px;height:10px;border-radius:3px}
i.smodel{background:#3987e5}i.stool{background:#199e70}i.sbroker{background:#d95926}
.run em{font-style:normal;color:#ff8587;font-weight:600;margin-left:8px}.run em:before{content:"! "}
.du{color:var(--mute);font-size:13px;font-weight:400;white-space:nowrap}
.first{margin:4px 0 0;color:var(--mute);font-size:12.5px}
.more{display:flex;flex-wrap:wrap;align-items:center;gap:8px;margin:8px 0 0}
.legend{display:flex;flex-wrap:wrap;gap:4px 14px;margin:0;font-size:12.5px;color:var(--mute)}
.legend i{margin-right:5px}
@media (min-width:1100px){
.start{grid-template-areas:"working working" "stage cards";
grid-template-columns:minmax(0,1fr) clamp(300px,27vw,360px)}
.start .nowcol{grid-area:working;flex-direction:row;flex-wrap:wrap;align-items:flex-start}
.nowcol h3,.nowcol .legend{flex:1 0 100%}.nowcol .run{flex:1 1 320px}
.start .stage{grid-area:stage;display:block;height:744px;position:relative;overflow:hidden}
.start .cards{grid-area:cards;padding-left:0}}
@media (min-width:1400px){
.start{grid-template-areas:"working stage cards";
grid-template-columns:clamp(330px,23vw,410px) minmax(0,1fr) clamp(300px,21vw,360px)}
.start .nowcol{flex-direction:column;flex-wrap:nowrap;align-items:stretch;padding-right:0}
.nowcol h3,.nowcol .legend,.nowcol .run{flex:none}}
@media (min-width:1400px) and (min-height:1300px){.start .stage{height:960px}}
@media (max-width:1699px){#items{grid-template-columns:repeat(3,minmax(0,1fr))}}
@media (max-width:1099px){
#items{grid-template-columns:minmax(0,1fr);order:0}
.start{display:flex;flex-direction:column;align-items:stretch}
.start .nowcol{order:0}.start .stage{order:1}.start .cards{order:2}}
@media (max-width:700px){h1{font-size:18px}.clock{display:none}
.said{flex:1 0 100%}
header{gap:4px 12px;padding:8px 12px}.home{padding:6px 0}
.pgbox{left:10px;right:10px;padding:10px 12px}.pglist{columns:1}}
@media (pointer:coarse),(max-width:700px){
.pglist a,.pglist .off,.pgfoot a{display:flex;align-items:center;min-height:44px;padding:8px 6px}}
"""
)
CSP = (
    "default-src 'none'; style-src 'sha256-"
    + base64.b64encode(hashlib.sha256(_CSS.encode("utf-8")).digest()).decode("ascii")
    + "'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)
