# SPDX-License-Identifier: Apache-2.0
"""The page "Approved, not done yet": the approved items that wait (docs/status.md, "Approved, not
done yet page").

Read only.  The builder's host writes one JSON document (``schemas/status/approved_items``), and
something delivers it into one folder.  The page has three states: a normal day, nothing is waiting,
and "cannot tell".  A record that is missing, older than one hour, malformed or cut is always the
third one and never reads as "nothing is waiting".

Titles, sentences and findings are text that an agent or a proposal wrote: cleaned, bounded and
escaped here.  A link is made only from an id of a fixed form, to this hub's own pages, and the
words, the group and the colour of a card come from the tables below, never from the record.
"""

from __future__ import annotations

import datetime as dt
import functools
import json
import os
import stat
import sys
import urllib.parse
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, NamedTuple

from .. import paths
from . import mdsafe
from .changes import HTML, OPEN_FLAGS, Response, _clean, _stamp, _time
from .hud_words import esc
from .render import nav_html, shell_html

__all__ = ["FILE", "ROUTES", "ApprovedSite"]

ROUTE = "/approved"
ROUTES = (ROUTE,)
FILE = "approved-items.json"
TITLE = "Approved, not done yet"
#: a record written longer ago than this is old (it is written and fetched every few minutes)
STALE_AFTER = dt.timedelta(hours=1)
#: two clocks may differ by this much; a record written later than that cannot be right
SKEW = dt.timedelta(minutes=5)
MAX_BYTES = 4 * 1024 * 1024
MAX_TITLE, MAX_SAID = 200, 400

HEAD = (
    f'<h2>{TITLE}</h2><p class="muted">The approved items the builder handles. Items about a '
    "person\u2019s account or sign-in are not part of this list. Items on hold or not yet sorted "
    "are not listed. An answer here is advice: it releases, builds and closes nothing.</p>"
)
CANNOT_SAY = "This page cannot say what is waiting."
YOU, SESSION, NOBODY = "For you", "For a Claude session", "Nobody has looked yet"
GROUPS = (YOU, SESSION, NOBODY)
CLOSE = "A session asks you to close it."
WAITS_FOR = {"hunt": "This is a hunt idea; the hunt has not run yet."}


class _Kind(NamedTuple):
    look: str
    word: str
    said: str  # used where the record has no words of its own
    next: Mapping[str, tuple[str, str]]  # who acts next -> (group, next step); "" for any other


KINDS: Mapping[str, _Kind] = {
    "decide": _Kind(
        "warn",
        "\u25b2 YOU DECIDE",
        "The investigator says that a person decides first.",
        {"": (YOU, "You decide.")},
    ),
    "build": _Kind(
        "ok",
        "\u25cf CAN BE BUILT",
        "The investigator says that it can be built as described.",
        {
            "": (SESSION, "A session builds it and shows you the result."),
            "person": (YOU, "You say whether a session builds it."),
        },
    ),
    "done": _Kind(
        "ok",
        "\u25cf ALREADY DONE",
        "The investigator says that it is already done.",
        {"": (SESSION, CLOSE)},
    ),
    "moot": _Kind(
        "ok",
        "\u25cf NO LONGER NEEDED",
        "The investigator says that its subject is gone.",
        {"": (SESSION, CLOSE)},
    ),
    "unknown": _Kind(
        "unknown",
        "\u25cb NO ANSWER YET",
        "The investigator looked and could not find out.",
        {
            "": (YOU, "You say what is missing."),
            "session": (SESSION, "A session looks into it."),
        },
    ),
    "none": _Kind(
        "unknown",
        "\u25cb NO ANSWER YET",
        "The investigator takes one item at a time; this one has its turn later.",
        {"": (NOBODY, "Nothing for you to do now.")},
    ),
}


class _Record(NamedTuple):
    written: dt.datetime
    total: int
    rest_in_work: bool
    items: list[dict[str, Any]]


class _Bad(ValueError):
    """The record is there and cannot be believed."""


@functools.cache
def _validator():
    import jsonschema

    schema = json.loads(
        paths.schema_file("status", "approved_items.schema.json").read_text("utf-8")
    )
    return jsonschema.Draft202012Validator(schema)


def _bytes(root: Path) -> bytes:
    """The record's bytes: a plain file of the folder itself, never what a link points to."""
    folder = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        fd = os.open(FILE, OPEN_FLAGS, dir_fd=folder)
    finally:
        os.close(folder)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _Bad("not a plain file")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > MAX_BYTES:
        raise _Bad("too large")
    return data


def _read(root: Path) -> _Record:
    """The record, whole and checked.  ``FileNotFoundError``: there is none; any other exception:
    it cannot be believed."""
    doc = json.loads(_bytes(root).decode("utf-8"))
    if next(_validator().iter_errors(doc), None) is not None:
        raise _Bad("not the record's schema")
    items = doc["items"]
    written = _time(doc["written_at"])
    since = [_time(i["waiting_since"]) for i in items]
    if written is None or None in since:
        raise _Bad("a time that is none")
    if doc["total"] < len(items) or len({i["id"] for i in items}) < len(items):
        raise _Bad("counts that do not add up")
    return _Record(written, doc["total"], doc["rest_in_work"], items)


def _log(exc: Exception) -> None:
    """Its type only: the text of an error may quote the record."""
    print(f"hnx status serve: {ROUTE}: {type(exc).__name__}", file=sys.stderr)


def _notice(last: str, what: str, more: str) -> str:
    """The third state's card.  All three are this page's own words."""
    seen = f"<span>last read {last} UTC</span>" if last else ""
    return (
        '<div class="hcard fail"><span class="k"><span class="s fail">\u25a0 CANNOT TELL</span>'
        f'{seen}</span><b class="t">{what}</b><p>{more}</p></div>'
    )


def _ago(age: dt.timedelta) -> str:
    hours = int(age.total_seconds() // 3600)
    n, unit = (hours, "hour") if hours < 48 else (hours // 24, "day")
    return f"{n} {unit}{'' if n == 1 else 's'}"


def _card(item: Mapping[str, Any], *, approvals: bool) -> tuple[str, str]:
    """(its group, its card)."""
    kind = KINDS[item["answer"]]
    group, step = kind.next.get(item.get("next", ""), kind.next[""])
    if item["answer"] == "decide":
        step = _clean(item.get("step"), MAX_SAID) or step
    title = _clean(item["title"], MAX_TITLE) or "An item without a readable title"
    said = _clean(item.get("said"), MAX_SAID) or kind.said
    waits = f"<p>{WAITS_FOR[item['waits_for']]}</p>" if "waits_for" in item else ""
    links = []
    if approvals and "request" in item:  # the schema allows "req-" and hex digits only
        links.append(f'<a href="/approvals?request={item["request"]}">What was approved</a>')
    if "found" in item:  # an id is 12 hex digits
        links.append(f'<a href="{ROUTE}?item={item["id"]}">What the investigator found</a>')
    joined = " \u00b7 ".join(links)
    meta = f'<p class="meta">{joined}</p>' if links else ""
    since = _time(item["waiting_since"])
    return group, (
        f'<div class="hcard {kind.look}"><span class="k"><span class="s {kind.look}">{kind.word}'
        f"</span><span>waiting since {_stamp(since)} UTC</span></span>"
        f'<b class="t">{esc(title)}</b><p>{esc(said)}</p>'
        f"{waits}<p><b>Next:</b> {esc(step)}</p>{meta}</div>"
    )


class ApprovedSite:
    """``/approved`` (``?item=``: one finding) over the folder the record is delivered into."""

    def __init__(self, root: str | Path, *, clock: Callable[[], float]):
        self.root, self.clock = Path(root), clock

    def _state(self) -> tuple[_Record | None, bool, str]:
        """(the record, whether it is old, the third state's card or nothing)."""
        try:
            record = _read(self.root)
            age = dt.datetime.fromtimestamp(self.clock(), dt.UTC) - record.written
            if age < -SKEW:
                raise _Bad("a time still to come")
        except FileNotFoundError:
            return None, False, _notice("", "The builder\u2019s record has not arrived", CANNOT_SAY)
        except Exception as exc:  # whatever a record does to its reader, it is a record not read
            _log(exc)
            return None, False, _notice("", "The builder\u2019s record cannot be read", CANNOT_SAY)
        stamp, notice = _stamp(record.written), ""
        if old := age > STALE_AFTER:
            state = stamp if age >= dt.timedelta(hours=24) else f"{record.written:%H:%M}"
            notice = _notice(
                stamp,
                f"The builder\u2019s record has not arrived for {_ago(age)}",
                f"What is below is the state of {state} UTC. It may have changed since.",
            )
        if (held := len(record.items)) < record.total:
            notice += _notice(
                stamp,
                "The builder\u2019s record is not whole",
                f"It counts {record.total} items and holds {held}. This page cannot say what the "
                "others are.",
            )
        return record, old, notice

    def _body(self, approvals: bool) -> str:
        record, old, notice = self._state()
        if record is None:
            return HEAD + notice
        if record.total == 0:
            if old:
                return f'{HEAD}{notice}<p class="lead">Then nothing was waiting on this list.</p>'
            said = (
                "Nothing is waiting. Every approved item of the builder is done or being built."
                if record.rest_in_work
                else "Nothing is waiting on this list. Some approved items are on hold or not yet sorted."
            )
            read = f'<p class="muted">Read {_stamp(record.written)} UTC.</p>'
            return f'{HEAD}<p class="lead">{said}</p>{read}'
        cards: dict[str, list[str]] = {g: [] for g in GROUPS}
        for item in sorted(record.items, key=lambda i: (i["waiting_since"], i["id"])):
            group, card = _card(item, approvals=approvals)
            cards[group].append(card)
        # as drawn: the cards of a record that cannot be relied on stand without the groups' names
        return (
            HEAD
            + notice
            + "".join(
                ("" if notice else f"<h3>{group}</h3>") + "".join(cards[group])
                for group in GROUPS
                if cards[group]
            )
        )

    def _finding(self, ident: str) -> str:
        record, _, notice = self._state()
        head = f'<p><a href="{ROUTE}">{TITLE}</a></p><h2>What the investigator found</h2>{notice}'
        if record is None:
            return head
        item = next((i for i in record.items if i["id"] == ident and "found" in i), None)
        if item is None:
            return f'{head}<p class="lead">The record holds no finding for this item.</p>'
        title = _clean(item["title"], MAX_TITLE) or "An item without a readable title"
        # as it was written: not :func:`mdsafe.literal`, which makes a link of a Markdown link
        found = mdsafe.marked(item["found"])
        return (
            f'{head}<p class="lead">{esc(title)}</p><p class="muted">Text of an agent: advice, '
            f"not a decision. Read {_stamp(record.written)} UTC.</p>"
            f'<pre class="md lit">{found}</pre>'
        )

    def handle(self, route: str, query: str, doc: Mapping[str, Any]) -> Response | None:
        if route not in ROUTES:
            return None
        ident = urllib.parse.parse_qs(query).get("item", [""])[0]
        approvals = any(m.get("panel") == "approvals" and m.get("available") for m in doc["menu"])
        try:
            body = self._finding(ident) if ident else self._body(approvals)
        except Exception as exc:  # a record must never become a 500 for its page
            _log(exc)
            body = HEAD + _notice("", "This page could not be made", CANNOT_SAY)
        html = shell_html(doc, TITLE, body, nav=nav_html(doc, live=True, private=True))
        return 200, HTML, html.encode("utf-8"), {}
