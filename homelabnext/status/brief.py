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
from typing import Any, NamedTuple

from homelabnext.brief import store, words

from .hud_words import esc, state_html, tag_html
from .render import nav_html, shell_html

__all__ = ["ARCHIVE", "ROUTES", "BriefSite", "Newest", "Row", "needs_rows", "section_words"]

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
    return tag_html(*STATUS[status])


class Row(NamedTuple):
    """One card of a section, as plain text; ``look`` comes from the tables above."""

    look: str
    tag: str
    title: str
    said: str
    meta: str
    also: str = ""  # said under the title of a closed card
    opens: dict[str, Any] | None = None  # what the card shows when it is opened


#: what the page says before a day has a brief
NONE_YET = "No brief has been written yet."
NO_NEED = "Nothing needs you from what this brief can see."
NOTHING_FIRED = "No alert at or above the bar fired."
EMPTY = "The source holds nothing for these 24 hours. That is not the same as all clear."
UNNAMED = "No event of this week names its sender."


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


def _opens(row: Mapping[str, Any]) -> dict[str, Any] | None:
    """The alerts behind one card; None for a card of a file that holds none."""
    alerts = row.get("alerts") or []
    why = row.get("alerts_why")
    if not alerts and not why:
        return None
    note = "" if row["title"] == words.WITHHELD_TITLE else words.WITHHELD
    return {
        "id": row["rule"],
        "alerts": [
            {
                "where": f"{_when(a['time'])} UTC · {a['host'] or '(no name)'}",
                "title": note if a.get("withheld") else a["title"],
            }
            for a in alerts
        ],
        "more": words.unread_text(why) if why else words.more_text(row["count_24h"] - len(alerts)),
        "rule": words.rule_text(row["rule"], row["techniques"]),
    }


def _fired_rows(section: Mapping[str, Any]) -> list[Row]:
    return [
        Row(
            EDGE.get(row["severity_id"], ""),
            words.SEVERITY[row["severity_id"]],
            row["title"] or row["rule"],
            words.reading_text(row["reading"], row["trend"], row["first_in_window"]),
            f"{words.where_text(row['hosts'], row['host'], row.get('host_names', ()))} · "
            f"{row['count_24h']:,} in 24 h · {row['count_8d']:,} in 8 days",
            words.titles_text(row.get("titles", 0)),
            _opens(row),
        )
        for row in section["rows"]
    ]


def _fired_notes(section: Mapping[str, Any]) -> list[str]:
    more = section["more"]
    return ([f"{more:,} more kinds of alert are not shown."] if more else []) + [
        f"Alerts of one rule are one card. {section['left_out']:,} findings below "
        f"{words.SEVERITY[section['bar']]} are not shown. New: not seen on any earlier day of the "
        "week. Chronic: seen on most of them. Recurring: on some."
    ]


def _opened(opens: Mapping[str, Any]) -> str:
    alerts = []
    for a in opens["alerts"]:
        title = f"<span>{esc(a['title'])}</span>" if a["title"] else ""
        alerts.append(f'<p class="al"><span class="meta">{esc(a["where"])}</span>{title}</p>')
    if opens["more"]:
        alerts.append(f'<p class="muted">{esc(opens["more"])}</p>')
    rule = f'<p class="meta">{esc(opens["rule"])}</p>'
    return f'<div class="als">{"".join(alerts)}{rule}</div>'


def _fired_card(row: Row, techniques: str) -> str:
    """A card that has alerts is a ``<details>``: it opens without a script."""
    tag = (
        f'<span class="k"><span class="s {row.look or "unknown"}">{esc(row.tag)}</span>'
        f"<span>{esc(techniques)}</span></span>"
    )
    title = f'<b class="t">{esc(row.title)}</b>'
    also = f'<span class="l muted">{esc(row.also)}</span>' if row.also else ""
    if row.opens is None:
        said, meta = f"<p>{esc(row.said)}</p>", f'<p class="meta">{esc(row.meta)}</p>'
        return _card(row.look, tag, title, also, said, meta)
    return (
        f'<details class="hcard bc {row.look}"><summary>{tag}{title}{also}'
        f'<span class="l">{esc(row.said)}</span><span class="l meta">{esc(row.meta)}</span>'
        f"</summary>{_opened(row.opens)}</details>"
    )


def _fired_cards(section: Mapping[str, Any]) -> str:
    cards = "".join(
        _fired_card(row, ", ".join(raw["techniques"]))
        for row, raw in zip(_fired_rows(section), section["rows"], strict=True)
    )
    return cards + "".join(f'<p class="muted">{esc(n)}</p>' for n in _fired_notes(section))


def _silent_words(section: Mapping[str, Any]) -> tuple[str, str]:
    """``(title, the end of a cut list)`` of the senders that went silent; empty for none."""
    more = section["silent_more"]
    quiet = len(section["silent"]) + more
    title = f"{quiet:,} went silent in the last 24 hours" if quiet else ""
    return title, f"and {more:,} more" if more else ""


def _silent_rows(section: Mapping[str, Any]) -> list[Row]:
    return [
        Row("warn", "", s["name"], f"last seen {_when(s['last_seen'])} UTC", "")
        for s in section["silent"]
    ]


def _all_reported(section: Mapping[str, Any]) -> tuple[str, str]:
    return (
        f"All {section['seen_week']:,} senders seen this week reported in the last 24 hours.",
        "A sender not seen all week is not listed: there is no list of hosts that should report.",
    )


def _unnamed(section: Mapping[str, Any]) -> str:
    n = section["unnamed"]
    return f"{n:,} events carry no sender name." if n else ""


def _uncovered_rows(section: Mapping[str, Any]) -> list[Row]:
    return [
        Row("unknown", "Not covered", "", line["text"], _who(line["written_by"]))
        for line in section["not_covered"]
    ]


def _blind_cards(section: Mapping[str, Any]) -> str:
    out = []
    title, more = _silent_words(section)
    if title:
        names = "".join(
            f'<p><b>{esc(r.title)}</b> <span class="muted">{esc(r.said)}</span></p>'
            for r in _silent_rows(section)
        )
        end = f'<p class="muted">{esc(more)}</p>' if more else ""
        out.append(_card("warn", state_html("warn"), f'<b class="t">{esc(title)}</b>', names, end))
    elif section["status"] == "ok" and section["seen_week"]:
        said, meta = _all_reported(section)
        out.append(_card("ok", f'<b class="t">{esc(said)}</b>', f'<p class="meta">{esc(meta)}</p>'))
    elif section["status"] == "ok":
        out.append(_card("warn", f"<p>{UNNAMED}</p>"))
    if unnamed := _unnamed(section):
        out.append(f'<p class="muted">{esc(unnamed)}</p>')
    for r in _uncovered_rows(section):
        out.append(
            _card(
                r.look,
                f'<span class="k"><span>{esc(r.tag)}</span></span>',
                f"<p>{esc(r.said)}</p>",
                f'<p class="meta">{esc(r.meta)}</p>',
            )
        )
    return "".join(out)


def _note(name: str, section: Mapping[str, Any]) -> tuple[str, str]:
    """``(look, sentence)`` that a section says of itself before its cards; empty for none."""
    status = section["status"]
    if status == "no_source":
        return "unknown", words.NO_SOURCE_TEXT.get(name, "Not connected.")
    if status == "failed":
        return "fail", f"Could not be read: {section['error']}."
    if status == "stale":
        what = "finding" if name == "fired" else "event"
        return "warn", f"The newest {what} is from {_when(section['newest'])} UTC."
    if status == "empty":
        return "warn", EMPTY
    if name == "fired" and not section["rows"]:
        return "ok", NOTHING_FIRED
    return "", ""


def _section(name: str, section: Mapping[str, Any]) -> str:
    status = section["status"]
    head = f"<h3>{esc(words.NAMES[name])} {_badge(status)}</h3>"
    look, said = _note(name, section)
    note = _card(look, f"<p>{esc(said)}</p>") if said else ""
    if name == "fired" and status in ("ok", "stale"):
        return head + note + _fired_cards(section)
    if name == "blind_spots" and status in ("ok", "stale", "empty"):
        return head + note + _blind_cards(section)
    return head + note


def section_words(name: str, section: Mapping[str, Any]) -> tuple[str, str, list[str], list[Row]]:
    """``(look, tag, sentences, cards)``: what the page says of one section, in its order, for the
    phone app (:mod:`homelabnext.status.app`)."""
    status = section["status"]
    said, rows = [_note(name, section)[1]], []
    if name == "fired" and status in ("ok", "stale"):
        rows, said = _fired_rows(section), said + _fired_notes(section)
    if name == "blind_spots" and status in ("ok", "stale", "empty"):
        title, more = _silent_words(section)
        said += [title, more]
        if not title and status == "ok":
            said += _all_reported(section) if section["seen_week"] else [UNNAMED]
        said.append(_unnamed(section))
        rows = _silent_rows(section) + _uncovered_rows(section)
    return *STATUS[status], [s for s in said if s], rows


def needs_rows(doc: Mapping[str, Any]) -> list[tuple[str, str]]:
    """``(look, sentence)`` of each thing the brief says needs the person."""
    return [
        ("fail" if i["kind"] == "section-failed" else "warn", i["text"]) for i in doc["needs_you"]
    ]


def _needs(doc: Mapping[str, Any]) -> str:
    rows = needs_rows(doc)
    if not rows:
        return "<h3>Needs you</h3>" + _card("ok", f"<p>{NO_NEED}</p>")
    cards = "".join(_card(look, state_html(look), f"<p>{esc(said)}</p>") for look, said in rows)
    return f"<h3>Needs you ({len(rows)})</h3>{cards}"


def head_words(doc: Mapping[str, Any]) -> tuple[str, str, str]:
    """``(title, what it covers and when it was written, who wrote its summary)``."""
    window = doc["window"]
    return (
        f"Daily brief, {_day(doc['date'])}",
        f"Covers {_when(window['start'])} to {_when(window['end'])} UTC. "
        f"Written {_when(doc['generated_at'])} UTC.",
        _who(doc["summary"]["written_by"]),
    )


class Newest(NamedTuple):
    """The newest stored brief.  ``doc`` is None without a readable one, and ``why`` says why;
    ``stale`` says that no newer one was written, or is empty."""

    doc: dict[str, Any] | None
    why: str
    stale: str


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
        """What is said of a newest brief that is old; empty for one that is not."""
        try:
            end = dt.datetime.fromisoformat(
                self._load(newest)["window"]["end"].replace("Z", "+00:00")
            )
        except (store.BriefError, ValueError):
            end = dt.datetime.combine(dt.date.fromisoformat(newest), dt.time(), tzinfo=dt.UTC)
        if dt.datetime.fromtimestamp(self.clock(), dt.UTC) - end <= STALE_AFTER:
            return ""
        return f"No brief since {_day(newest)}: the job has not written one."

    def _found(self) -> list[str]:
        return [d for d in store.dates(self.root) if _real_date(d)]

    def newest(self) -> Newest:
        """The newest stored brief, for the phone app (:mod:`homelabnext.status.app`)."""
        stale = ""
        try:
            found = self._found()
            if not found:
                return Newest(None, NONE_YET, "")
            stale = self._stale(found[0])
            return Newest(self._load(found[0]), "", stale)
        except store.BriefError as exc:
            return Newest(None, str(exc), stale)

    def _page(self, date: str, found: list[str]) -> str:
        if not found:
            return _banner("EMPTY", NONE_YET)
        newest = found[0]
        day = date or newest
        old = self._stale(newest)
        stale = _banner("STALE", old) if old else ""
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
        title, covers, who = head_words(doc)
        return "".join(
            [
                stale,
                f"<h2>{esc(title)}</h2>",
                f'<p class="muted">{esc(covers)}</p><p>{" · ".join(links)}</p>',
                f"<p>{esc(doc['summary']['text'])}</p>",
                f'<p class="muted">{esc(who)}</p>',
                _needs(doc),
                *(_section(n, doc["sections"][n]) for n in words.NAMES),
            ]
        )

    def _archive(self, page: int, found: list[str]) -> str:
        out = ["<h2>Daily brief archive</h2>", f'<p><a href="{ROOT_ROUTE}">Newest brief</a></p>']
        if not found:
            return "".join([*out, _banner("EMPTY", NONE_YET)])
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
            found = self._found()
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
