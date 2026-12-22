# SPDX-License-Identifier: Apache-2.0
"""The daily brief's page and archive (docs/status.md, "Daily brief page").

Read only: the job (``hnx brief write``) writes one dated file a day into a folder, and this site
renders it.  A missing, oversized or malformed file is a banner on its page, never a 500, and a
brief older than :data:`STALE_AFTER` is named as old when the page is read.  Every status is a
word with a shape, so colour is never the only signal; every value is escaped; a class name comes
only from the tables here.  Built for a phone first: cards, no wide table.
"""

from __future__ import annotations

import datetime as dt
import threading
import urllib.parse
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from homelabnext.brief import store, words

from .hud_words import esc, state_html
from .render import nav_html, shell_html

__all__ = ["ARCHIVE", "ROUTES", "BriefSite"]

ROOT_ROUTE = "/brief"
ARCHIVE = "/brief/archive"
ROUTES = (ROOT_ROUTE, ARCHIVE)
HTML = "text/html; charset=utf-8"
Response = tuple[int, str, bytes, dict[str, str]]
STALE_AFTER = dt.timedelta(hours=36)
PAGE_SIZE = 60
MAX_CACHED = 400

#: a section's status -> (css class, shape and word); the class and word are fixed here
STATUS = {
    "ok": ("ok", "● WORKING"),
    "stale": ("warn", "▲ STALE"),
    "empty": ("warn", "▲ EMPTY"),
    "failed": ("fail", "■ FAILED"),
    "no_source": ("unknown", "? NOT CONNECTED"),
}
#: severity id -> the card's edge; the word is always written beside it
EDGE = {6: "fail", 5: "fail", 4: "warn"}


def _day(date: str) -> str:
    d = dt.date.fromisoformat(date)
    return f"{d.day} {d:%B %Y}"


def _when(iso: str) -> str:
    """``YYYY-MM-DDTHH:MM:SSZ`` as ``2 Mar 12:00``."""
    t = dt.datetime.fromisoformat(iso.replace("Z", "+00:00"))
    return f"{t.day} {t:%b %H:%M}"


def _badge(status: str) -> str:
    cls, word = STATUS[status]
    return f'<span class="s {cls}">{word}</span>'


def _card(cls: str, *lines: str) -> str:
    """``cls`` comes from the tables above; the lines are already escaped."""
    return f'<div class="hcard {cls}">{"".join(lines)}</div>'


def _banner(word: str, text: str) -> str:
    return f'<div class="pane private"><b class="s fail">{word}</b> {esc(text)}</div>'


def _who(written_by: Mapping[str, Any]) -> str:
    source = written_by["source"]
    if source == "model":
        name = written_by.get("model") or written_by.get("provider") or "not recorded"
        role = written_by.get("model_role", "")
        return f"Written by model {name}" + (f" ({role})" if role else "") + "."
    if source == "human":
        return "Written by the operator."
    return f"Written by code ({written_by['producer']}), no model."


def _href(route: str, **params: str) -> str:
    q = urllib.parse.urlencode(params)
    return f"{route}?{q}" if q else route


def _fired_cards(section: Mapping[str, Any]) -> str:
    out = []
    for row in section["rows"]:
        where = words.where_text(row["hosts"], row["host"])
        techniques = ", ".join(row["techniques"])
        out.append(
            _card(
                EDGE.get(row["severity_id"], ""),
                f'<span class="k"><span class="s {EDGE.get(row["severity_id"], "unknown")}">'
                f"{esc(words.SEVERITY[row['severity_id']])}</span>"
                f"<span>{esc(techniques)}</span></span>",
                f'<b class="t">{esc(row["title"] or row["rule"])}</b>',
                f"<p>{esc(words.reading_text(row['reading'], row['trend'], row['first_in_window']))}"
                "</p>",
                f'<p class="meta">{esc(where)} · {row["count_24h"]:,} in 24 h · '
                f"{row['count_8d']:,} in 8 days</p>",
            )
        )
    if section["more"]:
        out.append(f'<p class="muted">{section["more"]:,} more kinds of alert are not shown.</p>')
    out.append(
        f'<p class="muted">Alerts of one rule are one card. {section["left_out"]:,} findings '
        f"below {esc(words.SEVERITY[section['bar']])} are not shown. New: not seen on any earlier "
        "day of the week. Chronic: seen on most of them. Recurring: on some.</p>"
    )
    return "".join(out)


def _blind_cards(section: Mapping[str, Any]) -> str:
    out = []
    quiet = len(section["silent"]) + section["silent_more"]
    if quiet:
        names = "".join(
            f'<p><b>{esc(s["name"])}</b> <span class="muted">last seen '
            f"{esc(_when(s['last_seen']))} UTC</span></p>"
            for s in section["silent"]
        )
        more = (
            f'<p class="muted">and {section["silent_more"]:,} more</p>'
            if section["silent_more"]
            else ""
        )
        title = f'<b class="t">{quiet:,} went silent in the last 24 hours</b>'
        out.append(_card("warn", state_html("warn"), title, names, more))
    elif section["status"] == "ok" and section["seen_week"]:
        out.append(
            _card(
                "ok",
                f'<b class="t">All {section["seen_week"]:,} senders seen this week reported '
                "in the last 24 hours.</b>",
                '<p class="meta">A sender not seen all week is not listed: there is no list '
                "of hosts that should report.</p>",
            )
        )
    elif section["status"] == "ok":
        out.append(_card("warn", "<p>No event of this week names its sender.</p>"))
    if section["unnamed"]:
        out.append(f'<p class="muted">{section["unnamed"]:,} events carry no sender name.</p>')
    for line in section["not_covered"]:
        out.append(
            _card(
                "unknown",
                '<span class="k"><span>Not covered</span></span>',
                f"<p>{esc(line['text'])}</p>",
                f'<p class="meta">{esc(_who(line["written_by"]))}</p>',
            )
        )
    return "".join(out)


def _section(name: str, section: Mapping[str, Any]) -> str:
    status = section["status"]
    head = f"<h3>{esc(words.NAMES[name])} {_badge(status)}</h3>"
    if status == "no_source":
        return head + _card(
            "unknown", f"<p>{esc(words.NO_SOURCE_TEXT.get(name, 'Not connected.'))}</p>"
        )
    if status == "failed":
        return head + _card("fail", f"<p>Could not be read: {esc(section['error'])}.</p>")
    note = ""
    if status == "stale":
        what = "finding" if name == "fired" else "event"
        newest = esc(_when(section["newest"]))
        note = _card("warn", f"<p>The newest {what} is from {newest} UTC.</p>")
    if status == "empty":
        note = _card(
            "warn",
            "<p>The source holds nothing for these 24 hours. That is not the same as all "
            "clear.</p>",
        )
    if name == "fired" and status != "empty":
        if not section["rows"] and status == "ok":
            note += _card("ok", "<p>No alert at or above the bar fired.</p>")
        return head + note + _fired_cards(section)
    if name == "blind_spots":
        return head + note + _blind_cards(section)
    return head + note


def _needs(doc: Mapping[str, Any]) -> str:
    items = doc["needs_you"]
    if not items:
        return "<h3>Needs you</h3>" + _card(
            "ok", "<p>Nothing needs you from what this brief can see.</p>"
        )
    cards = "".join(
        _card(cls, state_html(cls), f"<p>{esc(i['text'])}</p>")
        for i in items
        for cls in ["fail" if i["kind"] == "section-failed" else "warn"]
    )
    return f"<h3>Needs you ({len(items)})</h3>{cards}"


class BriefSite:
    """``/brief`` (``?date=``) and ``/brief/archive`` (``?page=``) over one folder of briefs."""

    def __init__(self, root: str | Path, *, clock: Callable[[], float]):
        self.root, self.clock = Path(root), clock
        self._lock = threading.Lock()
        self._cache: dict[str, tuple[tuple, dict[str, Any] | str]] = {}
        self.parses = 0

    def _load(self, date: str) -> dict[str, Any]:
        """One brief, parsed once per change of its file; errors are cached too."""
        try:
            st = (self.root / f"{date}.json").stat()
            # ctime too: a repaired owner or mode must clear a cached read error
            sig: tuple = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
        except OSError:
            sig = ()
        with self._lock:
            hit = self._cache.get(date)
            if hit is None or hit[0] != sig:
                self.parses += 1
                try:
                    value: dict[str, Any] | str = store.read(self.root, date)
                except store.BriefError as exc:
                    value = str(exc)
                if len(self._cache) >= MAX_CACHED:
                    self._cache.clear()
                self._cache[date] = hit = (sig, value)
        if isinstance(hit[1], str):
            raise store.BriefError(hit[1])
        return hit[1]

    def _stale(self, newest: str) -> str:
        try:
            end = dt.datetime.fromisoformat(
                self._load(newest)["window"]["end"].replace("Z", "+00:00")
            )
        except (store.BriefError, ValueError):
            end = dt.datetime.combine(dt.date.fromisoformat(newest), dt.time(), tzinfo=dt.UTC)
        if dt.datetime.fromtimestamp(self.clock(), dt.UTC) - end <= STALE_AFTER:
            return ""
        return _banner("STALE", f"No brief since {_day(newest)}: the job has not written one.")

    def _page(self, date: str, found: list[str]) -> str:
        if not found:
            return _banner("EMPTY", "No brief has been written yet.")
        newest = found[0]
        day = date or newest
        stale = self._stale(newest)
        if day not in found:
            return (
                stale
                + _banner("MISSING", f"No brief was written for {day}.")
                + f'<p><a href="{ARCHIVE}">Archive</a></p>'
            )
        try:
            doc = self._load(day)
        except store.BriefError as exc:
            return stale + _banner("ERROR", str(exc)) + f'<p><a href="{ARCHIVE}">Archive</a></p>'
        at = found.index(day)
        links = []
        if at + 1 < len(found):
            links.append(f'<a href="{esc(_href(ROOT_ROUTE, date=found[at + 1]))}">earlier</a>')
        if at:
            links.append(f'<a href="{esc(_href(ROOT_ROUTE, date=found[at - 1]))}">later</a>')
        links.append(f'<a href="{ARCHIVE}">Archive</a>')
        window = doc["window"]
        return "".join(
            [
                stale,
                f"<h2>Daily brief, {esc(_day(day))}</h2>",
                f'<p class="muted">Covers {esc(_when(window["start"]))} to '
                f"{esc(_when(window['end']))} UTC. Written {esc(_when(doc['generated_at']))} "
                f"UTC.</p><p>{' · '.join(links)}</p>",
                f"<p>{esc(doc['summary']['text'])}</p>",
                f'<p class="muted">{esc(_who(doc["summary"]["written_by"]))}</p>',
                _needs(doc),
                *(_section(n, doc["sections"][n]) for n in words.NAMES),
            ]
        )

    def _archive(self, page: int, found: list[str]) -> str:
        out = ["<h2>Daily brief archive</h2>", f'<p><a href="{ROOT_ROUTE}">Newest brief</a></p>']
        if not found:
            return "".join([*out, _banner("EMPTY", "No brief has been written yet.")])
        first, last = dt.date.fromisoformat(found[-1]), dt.date.fromisoformat(found[0])
        have = set(found)
        total = (last - first).days + 1
        pages = max(1, -(-total // PAGE_SIZE))
        page = min(max(page, 1), pages)
        start = (page - 1) * PAGE_SIZE
        for i in range(start, min(start + PAGE_SIZE, total)):
            day = (last - dt.timedelta(days=i)).isoformat()
            if day not in have:
                out.append(_card("unknown", f"<p>{esc(_day(day))}: no brief was written</p>"))
                continue
            link = f'<a href="{esc(_href(ROOT_ROUTE, date=day))}"><b class="t">{esc(_day(day))}</b></a>'
            try:
                doc = self._load(day)
            except store.BriefError:
                out.append(_card("fail", link, "<p>This file cannot be read.</p>"))
                continue
            fired = doc["sections"]["fired"]
            kinds = (
                f"{len(fired['rows']) + fired['more']:,} kinds of alert"
                if "rows" in fired
                else "alerts not read"
            )
            need = len(doc["needs_you"])
            out.append(
                _card(
                    "warn" if need else "ok", link, f'<p class="meta">{kinds}, {need} need you</p>'
                )
            )
        nav = []
        if page > 1:
            nav.append(f'<a href="{_href(ARCHIVE, page=str(page - 1))}">newer</a>')
        if page < pages:
            nav.append(f'<a href="{_href(ARCHIVE, page=str(page + 1))}">older</a>')
        out.append(f'<p class="muted">Page {page} of {pages} {" · ".join(nav)}</p>')
        return "".join(out)

    def handle(self, route: str, query: str, doc: Mapping[str, Any]) -> Response | None:
        if route not in ROUTES:
            return None
        params = urllib.parse.parse_qs(query)
        date = params.get("date", [""])[0]
        if not store.DATE.fullmatch(date) or not _real_date(date):
            date = ""
        number = params.get("page", ["1"])[0]
        page = int(number) if number.isascii() and number.isdigit() and len(number) < 6 else 1
        try:
            found = store.dates(self.root)
            found = [d for d in found if _real_date(d)]
            body = self._archive(page, found) if route == ARCHIVE else self._page(date, found)
        except store.BriefError as exc:
            body = _banner("ERROR", str(exc))
        except Exception as exc:  # a brief must never become a 500 for its page
            body = _banner("ERROR", f"the brief could not be rendered ({type(exc).__name__})")
        html = shell_html(doc, "Daily brief", body, nav=nav_html(doc, live=True, private=True))
        return 200, HTML, html.encode("utf-8"), {}


def _real_date(text: str) -> bool:
    try:
        dt.date.fromisoformat(text)
    except ValueError:
        return False
    return True
