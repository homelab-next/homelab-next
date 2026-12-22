# SPDX-License-Identifier: Apache-2.0
"""The named view: the hub's panels (Overview, module cards, Sources) for a signed-in viewer.

``/index.html`` and ``/hud/panels`` serve it to a request the front door admitted
(:mod:`homelabnext.status.serve` decides that); everybody else gets the public page, which counts
and never names.  A public tile can say no more than "FAIL 16"; a card here says **what** the thing
is (a title and one line of plain English), **how it stands** (the state word with its shape and
colour), and, when it is not OK, **which** readings are the reason and why.

"Nothing to show" is never one word.  :func:`source_fact` keeps apart:

* *not connected yet*: the hub has never read the source; the card says what is missing;
* *no fresh data since ...*: it was read before and has gone quiet;
* *connected, but no data yet*: it answers, and its answer lists nothing.

Titles and descriptions are the lab's data (``words:`` in ``views.yml``), never a list in this
file.  Everything a page holds goes through :func:`~homelabnext.status.hud_words.esc`.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any

from . import hud as H
from . import hud_words as W
from .hud_words import Reading, esc, not_connected_html, state_html
from .mapping import age_text
from .model import SEVERITY
from .render import _link
from .views import _selected

if TYPE_CHECKING:  # pragma: no cover
    from .hud import Ctx, Group, HudSite

#: the readings a card names before the rest fold away
SHOWN = 6
#: the state order of cards and rows: what needs the person first
_ORDER = {s: -v for s, v in SEVERITY.items()}

Drawer = Callable[[str, Mapping[str, Any]], str]


@dataclass(frozen=True)
class Gap:
    """One thing that is not connected yet."""

    title: str
    what: str
    needs: str
    where: str
    href: str = ""


# ---------------------------------------------------------------- facts about a source
def _error_text(error: str) -> str:
    """The collector's error without its class name; a missing file named as what it means."""
    head, sep, rest = error.partition(": ")
    text = rest if sep and head.isidentifier() else error
    path, sep, why = text.partition(": ")
    if sep and why.strip() == "No such file or directory":
        return f"nothing delivers its file yet ({path})"
    return text


def missing(ctx: Ctx, s: Mapping[str, Any]) -> str:
    """Why a source was never read: the lab's own words, else what the last try said."""
    if needs := ctx.source_words(s["id"]).get("needs"):
        return str(needs).rstrip(".")
    if error := str(s.get("error") or "").strip():
        return _error_text(error).rstrip(".")
    return "the hub has not tried to read it yet"


def source_fact(ctx: Ctx, s: Mapping[str, Any], readings: int) -> tuple[str, str]:
    """``(tag, sentence)``: how one source stands, as a fact."""
    last, error = str(s.get("last_ok") or ""), str(s.get("error") or "").strip()
    if H.never_read(s):
        return not_connected_html(), f"Not connected yet: {missing(ctx, s)}."
    if not last:
        return state_html("fail"), f"No answer yet, every try has failed: {_error_text(error)}."
    if s["state"] == "stale":
        why = f" The last try said: {_error_text(error)}." if error else ""
        return (
            state_html("stale"),
            f"No fresh data since {W.stamp_text(ctx.now, last)}.{why}",
        )
    if error:
        return state_html(s["state"]), (
            f"The last try failed: {_error_text(error)}. Last good reading "
            f"{W.ago(ctx.now, last)} ago."
        )
    if not readings:
        empty = str(ctx.source_words(s["id"]).get("empty") or "").rstrip(".")
        return (
            state_html("ok" if empty else "unknown"),
            (empty or "Connected, but no data yet") + f". Last read {W.ago(ctx.now, last)} ago.",
        )
    word = "reading" if readings == 1 else "readings"
    return state_html(s["state"]), f"{readings} {word}, last read {W.ago(ctx.now, last)} ago."


def gaps(site: HudSite, ctx: Ctx, doc: Mapping[str, Any]) -> list[Gap]:
    """Everything nothing feeds yet, in one list: the registered sources never read, then the home
    page's sections, stations and cards no source is mapped to."""
    out = [
        Gap(
            ctx.source_title(s["id"]) if ctx.source_words(s["id"]).get("title") else W.humanize(s["id"]),
            str(s.get("what") or ""),
            missing(ctx, s),
            "a status source",
            f"{H.LIST}?source={H._q(s['id'])}",
        )
        for s in ctx.sources
        if H.never_read(s)
    ]  # fmt: skip
    menu = site._menu(doc)

    def add(g: Group, title: str, what: str, where: str) -> None:
        if not g.mapped:
            out.append(Gap(title, what, g.feed.rstrip("."), where, g.href))

    pages = set()
    for g in site.sections(ctx, menu):
        pages.add(g.href)
        add(g, g.title, f"Watches {H.SECTION_WORDS[g.id][1]}.", "a light on the home page")
    for title, _note, stations in site.lines(ctx, menu):
        for g in stations:
            if g.href not in pages or not g.href.startswith("/approvals"):
                add(g, f"{title}: {g.title}", "", "a step on the home page")
    for g in site.cards(ctx, doc, menu):
        if g.href not in pages:
            add(g, g.title, "The page works; its card has no light.", "a card on the home page")
    return out


# ---------------------------------------------------------------- cards
def _reasons(ctx: Ctx, bad: Sequence[Reading], mixed: bool) -> str:
    """The readings that are not OK: name (a link to the reading's own page), reason, when and
    where.  With several sources the source is part of "where": one guest's copies on two stores
    are two lines.  One source alone goes without: the card's title is about the same thing."""
    if not bad:
        return ""

    def _reason(r: Reading) -> str:
        name = f'<a href="{esc(H.reading_href(r))}"><b>{esc(r.name)}</b></a>'
        more = esc(W.after_name(r))
        meta = " \u00b7 ".join(x for x in (ctx.when(r), ctx.where(r, source=mixed)) if x)
        return f'<li>{state_html(r.state)} {name}{more}<div class="meta">{esc(meta)}</div></li>'

    rest = bad[SHOWN:]
    more = (
        f"<details><summary>and {len(rest)} more</summary>"
        f'<ul class="why">{"".join(_reason(r) for r in rest)}</ul></details>'
        if rest
        else ""
    )
    return f'<ul class="why">{"".join(_reason(r) for r in bad[:SHOWN])}</ul>{more}'


def _lead(ctx: Ctx, g: Group, sources: Sequence[Mapping[str, Any]], bad: int) -> str:
    """The card's sentence: what is silent, then how the readings stand (the list below names
    them, so no "worst" here)."""
    parts = W.silence_words([(ctx.source_title(sid), last) for sid, last in g.silent], ctx.now)
    n = len(g.readings)
    if bad:
        parts.append(W.attention(bad, n, "reading" if n == 1 else "readings"))
    elif n > 1:
        parts.append(W.all_ok(n, "readings") if not parts else f"The other {n} readings are OK")
    elif n == 1:
        parts.append(W.alone(g.readings[0]))
    elif not parts:
        parts.append(g.sentence.rstrip("."))
    failing = [s for s in sources if s["state"] in ("warn", "fail") and s.get("error")]
    parts += [
        f"The last try to read {ctx.source_title(s['id'])} failed: {_error_text(str(s['error']))}"
        for s in failing
    ]
    return ". ".join(p.rstrip(".") for p in parts) + "."


@dataclass(frozen=True)
class Card:
    order: tuple[Any, ...]
    state: str
    connected: bool
    html: str


def card(site: HudSite, ctx: Ctx, module: str, select: Mapping[str, Any]) -> Card:
    """One module: title, what it is, how it stands, and what is wrong with the reason."""
    view = {"select": {k: v for k, v in select.items() if k in ("sources", "modules")}}
    srcs = [s for s in ctx.sources if s["module"] == module and _selected(view, s, source_key="id")]
    # a source may report readings of another module than its own: take what the readings say too
    seen = {
        r["source"]
        for r in ctx.obs
        if r["module"] == module and _selected(view, r, source_key="source")
    }
    ids = [s["id"] for s in ctx.sources if s["id"] in seen or s in srcs]
    title, what = H.module_words(ctx, module)
    href = f"{H.LIST}?module={H._q(module)}"
    g = H.make_group(ctx, module, title, {"sources": ids or [""]}, href)
    readings = tuple(r for r in g.readings if r.key.split("/", 2)[1] == module)
    bad = ctx.newest_first([r for r in readings if r.state != "ok"])
    mixed = len({r.source for r in readings}) > 1
    mine = [s for s in ctx.sources if s["id"] in ids]
    # an alert that fires by design is in the list and in no count, as on the home page
    counted = tuple(r for r in readings if not H.by_design(ctx, r.source, r.state))
    g = replace(g, readings=counted)
    last = max((str(s.get("last_ok") or "") for s in mine), default="")
    ok = len(counted) - len(bad)
    meta = [f"{ok} OK"] if bad and ok else []
    if last:
        meta.append(f"last read {W.ago(ctx.now, last)} ago")
    links = [f'<a href="{esc(href)}">see every reading</a>'] if readings else []
    if "://" in site.docs_base and mine:  # a site that publishes its docs; else the link is dead
        links.append(_link(f"svc:{mine[0]['service']}", site.docs_base))
    foot = " &middot; ".join([*(esc(m) for m in meta), *links])
    state = W.clean_state(g.state)
    body = (
        f'<div class="hcard {state}"><div class="mh"><b class="t">{esc(title)}</b>{g.tag}</div>'
        + (f'<p class="what">{esc(what)}</p>' if what else "")
        + f"<p>{esc(_lead(ctx, g, mine, len(bad)))}</p>{_reasons(ctx, bad, mixed)}"
        + (f'<div class="meta">{foot}</div>' if foot else "")
        + "</div>"
    )
    return Card((_ORDER[state], title.lower()), state, g.connected, body)


def _gap_card(g: Gap) -> str:
    title = f'<a href="{esc(g.href)}">{esc(g.title)}</a>' if g.href else esc(g.title)
    return (
        f'<div class="hcard unknown"><div class="mh"><b class="t">{title}</b>'
        f"{not_connected_html()}</div>"
        + (f'<p class="what">{esc(g.what)}</p>' if g.what else "")
        + f"<p>What is missing: {esc(g.needs)}.</p>"
        + f'<div class="meta">{esc(g.where)}</div></div>'
    )


def _cards_html(cards: Sequence[Card]) -> str:
    return f'<div class="cards">{"".join(c.html for c in cards)}</div>' if cards else ""


def _tally(cards: Sequence[Card], n_gaps: int) -> str:
    n = {s: sum(1 for c in cards if c.state == s) for s in _ORDER}
    parts = [
        (n["fail"], "need you now"),
        (n["warn"], "to watch"),
        (n["stale"] + n["unknown"], "the hub cannot fully read"),
        (n["ok"], "OK"),
    ]
    said = ", ".join(f"{k} {w}" for k, w in parts if k) or "nothing is connected yet"
    lead = f"{len(cards)} part{'' if len(cards) == 1 else 's'} of the lab: {said}."
    if n_gaps:
        lead += f" {n_gaps} thing{' is' if n_gaps == 1 else 's are'} not connected yet, listed at the end."
    return lead


# ---------------------------------------------------------------- the three panels
def drawers(site: HudSite, ctx: Ctx, doc: Mapping[str, Any]) -> dict[str, Drawer]:
    """The drawing functions of the named view, by panel kind (``render_html(draw=)``)."""
    open_gaps = gaps(site, ctx, doc)
    modules_view = next(
        (
            m["id"]
            for m in doc["menu"]
            if m.get("panel") == "grid" and not site._view_select(m["id"])
        ),
        None,
    )

    def module_cards(vid: str, p: Mapping[str, Any]) -> list[Card]:
        select = site._view_select(vid) or {}
        out = [card(site, ctx, m["module"], select) for m in p["modules"]]
        return sorted(out, key=lambda c: c.order)

    def grid(vid: str, p: Mapping[str, Any]) -> str:
        cards = module_cards(vid, p)
        live = [c for c in cards if c.connected]
        if vid == modules_view:
            tail = (
                f'<h3 id="not-connected">Not connected yet ({len(open_gaps)})</h3>'
                f'<div class="cards">{"".join(_gap_card(g) for g in open_gaps)}</div>'
                if open_gaps
                else ""
            )
            return (
                f'<p class="lead">{esc(_tally(live, len(open_gaps)))}</p>{_cards_html(live)}{tail}'
            )
        return _cards_html(cards) or '<p class="calm">Nothing is selected here.</p>'

    def exceptions(vid: str, p: Mapping[str, Any]) -> str:
        select = site._view_select(vid) or {}
        ok, total = p["ok"], p["total"]
        if total and ok == total:
            lead = f"All {total} readings are OK."
        else:
            lead = f"{ok} of {total} readings are OK." if total else "Connected, but no data yet."
        out = [f'<p class="lead">{esc(lead)}</p>']
        if p.get("live"):
            rows = "".join(
                f"<li>{esc(H.module_words(ctx, r['module'])[0])}: {esc(r['summary'])}</li>"
                for r in p["live"]
            )
            out.append(f'<h3>Running now</h3><ul class="live">{rows}</ul>')
        names = sorted({r["module"] for r in p.get("attention", ())})
        cards = sorted((card(site, ctx, m, select) for m in names), key=lambda c: c.order)
        bad = [c for c in cards if c.connected]
        if bad:
            out.append(f"<h3>Needs attention ({len(bad)})</h3>{_cards_html(bad)}")
        if open_gaps:
            link = (
                f' <a href="#view-{esc(modules_view)}">See what each one needs</a>.'
                if modules_view
                else ""
            )
            titles = "; ".join(g.title for g in open_gaps)
            out.append(f"<h3>Not connected yet ({len(open_gaps)})</h3><p>{esc(titles)}.{link}</p>")
        return "".join(out)

    def sources(_vid: str, p: Mapping[str, Any]) -> str:
        count: dict[str, int] = {}
        for r in ctx.obs:
            count[r["source"]] = count.get(r["source"], 0) + 1
        shown = {s["id"] for s in p["sources"]}
        rows = sorted(
            (s for s in ctx.sources if s["id"] in shown),
            key=lambda s: (_ORDER[s["state"]], ctx.source_title(s["id"]).lower()),
        )
        never = sum(1 for s in rows if H.never_read(s))
        quiet = sum(1 for s in rows if s["state"] == "stale")
        down = sum(1 for s in rows if s["state"] == "fail")
        lead = f"The hub reads {len(rows)} sources: {len(rows) - never - quiet - down} answer"
        lead += f", {down} do not answer" if down else ""
        lead += f", {quiet} went quiet" if quiet else ""
        lead += f", {never} not connected yet" if never else ""
        return f'<p class="lead">{esc(lead)}.</p>' + "".join(
            _source_row(ctx, s, count.get(s["id"], 0)) for s in rows
        )

    return {"grid": grid, "exceptions": exceptions, "sources": sources}


def _source_row(ctx: Ctx, s: Mapping[str, Any], readings: int) -> str:
    sid = s["id"]
    title = ctx.source_title(sid)
    title = title if title != sid else W.humanize(sid)
    tag, said = source_fact(ctx, s, readings)
    error = str(s.get("error") or "").strip()
    lines = [
        s.get("what") or "",
        f"Part of: {H.module_words(ctx, s['module'])[0]}",
        f"Read every {age_text(s['interval_s'])}; called quiet after {age_text(s['stale_after_s'])}",
        f"Last answer: {W.stamp_text(ctx.now, str(s['last_ok']))}" if s.get("last_ok") else "",
        f"Last try said: {error}" if error else "",
    ]
    body = "".join(f"<div>{esc(x)}</div>" for x in lines if x)
    link = (
        f'<a href="{H.LIST}?source={esc(H._q(sid))}">see its readings</a> &middot; '
        if readings
        else ""
    )
    return (
        f'<details class="row"><summary><span class="rt">{esc(title)}</span> {tag} '
        f'<span class="rs full">{esc(said)}</span></summary><div class="body">{body}'
        f"<div>{link}id <code>{esc(sid)}</code>, kind {esc(s.get('kind'))}</div></div></details>"
    )
