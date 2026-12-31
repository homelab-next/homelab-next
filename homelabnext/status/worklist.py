# SPDX-License-Identifier: Apache-2.0
"""The unfinished work of the kanban register as plain data: ``/app/projects.json`` of the phone
app (docs/status.md, "The hub's data for the phone app").

The page ``/kanban`` and this answer read one loaded file (:class:`homelabnext.status.registers.
RegistersSite`), and every count, age and order here comes from the functions the page uses.  Three
optional fields are for a small screen: ``short`` (a name in plain words) and, for the next step of a
project or for a single card, ``waits_on`` (whose turn it is: ``operator``, ``lab``, ``other``) with
``waits_for``.  A card without them is not hidden: its whole title stands in for the short name, and
whose turn it is stays unknown, never "the lab's".

The design decisions come from their own list in the same snapshot.  Accepted does not say built: one
that nobody wrote a ``build`` for stays open here and says so."""

from __future__ import annotations

import html
import re
from collections import Counter
from collections.abc import Iterator, Mapping
from typing import Any

from . import questions as Q
from . import registers as R
from .model import parse_iso

WAITS_ON = ("operator", "lab", "other")
_PRIORITY = {
    "tag-priority-critical": "critical",
    "tag-priority-high": "high",
    "tag-priority-medium": "medium",
    "tag-priority-med": "medium",
    "tag-priority-low": "low",
}
_ORDER = ("critical", "high", "medium", "low", None)
_NAMED = re.compile(r"\bADR-(\d{4})\b")


def plain(v: Any) -> str:
    """A text of the register without its formatting tags, on one line."""
    s = R._STRIP_TAG.sub("", html.unescape(R._t(v)))
    return re.sub(r"\s+", " ", R._ALLOWED_TAG.sub("", s)).strip()


def _turn(d: Mapping[str, Any]) -> dict[str, Any]:
    who = d.get("waits_on")
    return {
        "waits_on": who if who in WAITS_ON else None,
        "waits_for": plain(d.get("waits_for")) or None,
    }


def _named(d: Mapping[str, Any]) -> dict[str, Any]:
    """The short name, and the whole title where that says more."""
    title = plain(d.get("title")) or "a card without a title"
    short = plain(d.get("short")) or title
    return {"short": short, "title": title if title != short else None}


def _website(d: Mapping[str, Any], cid: str) -> str:
    """The card on the website: by its id, or by a search for the reference it has instead."""
    key = "id" if d.get("id") else "q" if d.get("ref") else None
    return R._href("/kanban", {}, **{key: cid}) if key and R._VALUE.fullmatch(cid) else "/kanban"


def _held(d: Mapping[str, Any]) -> str | None:
    """What keeps the card from moving, as the board marks it."""
    return (
        "parked" if d.get("parked") else "blocked" if R._t(d.get("column")) == "blocked" else None
    )


def _step(s: Mapping[str, Any], n: int) -> dict[str, Any]:
    """``n`` is the step's place in the list; the register may number its steps otherwise."""
    done = R._t(s.get("status")) == "done"
    date = R._t(s.get("date"), 40)
    return {
        "n": n,
        "short": plain(s.get("short")) or plain(s.get("text")) or "a step without a text",
        "done": done,
        "date": date if done and R._ISO_DATE.fullmatch(date) else None,
    }


def _project(d: Mapping[str, Any], cid: str, now: float) -> dict[str, Any]:
    raw = R._steps_of(d)
    steps = [_step(s, n) for n, s in enumerate(raw, 1)]
    next_ = next((s["n"] for s in steps if not s["done"]), None)
    idle = R._project_idle_days(d, now)
    turn = _turn(raw[next_ - 1]) if next_ else {"waits_on": None, "waits_for": None}
    return {
        "id": cid,
        **_named(d),
        **turn,
        "held": _held(d),
        "done": sum(s["done"] for s in steps),
        "total": len(steps),
        "next": next_,
        "idle_days": None
        if idle is None or idle < 0
        else idle,  # a date ahead of the clock says nothing
        "not_moving": R._not_moving(idle),
        "steps": steps,
        "decisions": sorted({int(n) for text in _texts(d) for n in _NAMED.findall(text)}),
        "href": _website(d, cid),
    }


def _task(d: Mapping[str, Any], cid: str) -> dict[str, Any]:
    classes = [t.get("class") for t in R._list(d.get("tags")) if isinstance(t, Mapping)]
    found = {_PRIORITY[c] for c in classes if isinstance(c, str) and c in _PRIORITY}
    return {
        "id": cid,
        **_named(d),
        **_turn(d),
        "priority": next((p for p in _ORDER if p in found), None),
        "held": _held(d),
        "href": _website(d, cid),
    }


def _marked(row: dict[str, Any], d: Mapping[str, Any], board: Q.Board) -> None:
    """Put on a row, and on its steps, the open questions it carries, and where one is owed."""
    found: list[str] = []
    for item, n, unit, waits in Q.units(d):
        ids = board.of(item, unit)
        owed = waits and board.missing(item, unit)
        if n:
            step = row["steps"][n - 1]
            if ids:
                step["question"] = ids[0]
            elif owed:
                step["no_question"] = True
        if ids and n == row.get("next"):
            found[:0] = ids  # the next step's question first
        else:
            found += ids
        if owed and (n is None or n == row.get("next")):
            row["no_question"] = True
    if found:
        row["questions"] = list(dict.fromkeys(found))


def open_work(site: R.RegistersSite, board: Q.Board | None = None) -> dict[str, Any]:
    """``projects`` and ``tasks`` of the open cards: what waits for the operator first and parked
    ones last, tasks then by priority, else in the board's order.  Raises
    :class:`homelabnext.status.registers.RegisterError`."""
    projects, tasks = [], []
    seen: Counter[str] = Counter()
    now = site.clock()
    for n, d in enumerate(site.open_cards(), 1):
        # an id tells cards apart in the app's address: a card without one gets its place
        cid = R._t(d.get("id"), 64) or R._t(d.get("ref"), 64) or f"card {n}"
        row = _project(d, cid, now) if R._is_project(d) else _task(d, cid)
        if board is not None:
            _marked(row, d, board)
        seen[cid] += 1
        if seen[cid] > 1:  # two cards with one reference: each opens as itself
            row["id"] = f"{cid} ({seen[cid]})"
        (projects if "steps" in row else tasks).append(row)
    tasks.sort(key=lambda t: _ORDER.index(t["priority"]))
    for rows in (projects, tasks):
        rows.sort(key=lambda r: (r["held"] == "parked", r["waits_on"] != "operator"))
    return {"projects": projects, "tasks": tasks}


def _asked(q: Mapping[str, Any], board: Q.Board, now: float) -> dict[str, Any]:
    about, inside = board.about(q)
    age = R._days(q["since"], now)
    keys = ("id", "since", "kind", "kind_said", "ask", "why", "facts", "holds", "options", "pick",
            "how", "state", "answer", "result", "partly_unread")  # fmt: skip
    return {
        **{k: q[k] for k in keys},
        "about": about,
        "about_in": inside,
        "age_days": None if age is None or age < 0 else age,
    }


def questions(site: R.RegistersSite) -> tuple[dict[str, Any], Q.Board | None]:
    """The fields about questions of ``/app/projects.json``, and the board that places them on the
    rows.  A hub that is given no ``questions.yml`` gets no field at all; a file that cannot be
    read gives ``questions_why`` and no list, never an empty one."""
    none = dict.fromkeys(("questions", "questions_why", "questions_unread", "question_counts",
                          "no_question"))  # fmt: skip
    try:
        found = site.questions()
    except R.RegisterError as exc:
        return {**none, "questions_why": f"{exc}"}, None
    if found is None:
        return {}, None
    now, board = site.clock(), Q.Board(found[0], site.cards())
    rows = [_asked(q, board, now) for q in board.ordered()]
    said = {**none, "questions": rows, "questions_unread": found[1]}
    try:
        cards = site.open_cards()
    except R.RegisterError:  # the questions stand without the board; what is owed is not known
        unasked = None
    else:
        unasked = board.unasked(cards)
        for u in unasked:
            card = u.pop("card")
            u["project"] = next(
                (card for d in cards if Q.card_id(d) == card and R._is_project(d)), None
            )
    said["no_question"] = unasked
    said["question_counts"] = {
        "open": len(rows),
        **{k: sum(r["kind"] == k for r in rows) for k in Q.KINDS},
        "no_question": None if unasked is None else len(unasked),
    }
    return said, board


def replies(answers: Any, board: Q.Board, said: Mapping[str, Any], user: str) -> dict[str, Any]:
    """What a hub that takes answers adds to the questions of :func:`questions`: per question what
    was recorded and, for an approver (``user``), what a form for it carries; and the answered ones
    the lab has taken up.  The counts are then of what still waits for a person."""
    rows = answers.rows()
    if rows is None:
        return {"answering": False}
    now = answers.clock()

    def more(row: dict[str, Any], q: Mapping[str, Any]) -> dict[str, Any]:
        held = rows.get(q["id"], [])
        box = answers.box(q, board, held, user) if user else None
        return {
            **row,
            "recorded": answers.recorded(q, board, held),
            "reply": box,
            "hard_in_chat": not answers.hard_ok,
            "messages": [{"at": r["at"], "text": r["text"]} for r in held if r["then"] != "open"],
        }

    open_ = [more(row, board.open[row["id"]]) for row in said["questions"]]
    answered = []
    for q in board.all:
        held = rows.get(q["id"])
        if not held or q["state"] not in ("picked_up", "done"):
            continue
        if q["state"] == "done" and now - parse_iso(held[-1]["at"]) > answers.finished_s:
            continue
        answered.append(more(_asked(q, board, now), q))
    waits = [r for r in open_ if not (r["recorded"] and r["recorded"]["stands"])]
    counts = {
        **said["question_counts"],
        "open": len(waits),
        **{k: sum(r["kind"] == k for r in waits) for k in Q.KINDS},
    } if said.get("question_counts") else None  # fmt: skip
    return {"answering": True, "questions": open_, "answered": answered, "question_counts": counts}


def _texts(v: Any) -> Iterator[str]:
    """Every text of a card, however deep."""
    if isinstance(v, str):
        yield v
    elif isinstance(v, Mapping | list | tuple):
        for x in v.values() if isinstance(v, Mapping) else v:
            yield from _texts(x)


def _finished(d: Mapping[str, Any]) -> bool:
    """Nothing is left to do about it: replaced, turned down, or accepted and *said to be* built."""
    return d["status"] in ("superseded", "rejected") or (
        d["status"] == "accepted" and d["build"] in ("built", "not_needed")
    )


def _decision(d: Mapping[str, Any], pages: Mapping[str, str]) -> dict[str, Any]:
    pull = d["pull_request"]
    base, last = (pages.get("pull"), pull) if pull else (pages.get("main"), d["file"])
    keys = ("number", "title", "summary", "status", "status_text", "date", "build", "build_done",
            "build_total", "build_as_of", "pull_request")  # fmt: skip
    return {
        # two open pull requests may bring the same number
        "id": f"{d['number']}-{pull}" if pull else f"{d['number']}",
        **{k: d[k] for k in keys},
        "open": not _finished(d),
        "href": f"{base}{last}" if base else None,
    }


def decisions(site: R.RegistersSite) -> dict[str, Any]:
    """``decisions``: every one of the list, those that wait for a yes first, then the other open
    ones, by number; None with ``decisions_why`` when it cannot be read, without it where the hub
    is given no list."""
    try:
        found = site.decisions()
    except R.RegisterError as exc:
        return {"decisions": None, "decisions_why": f"{exc}"}
    rows = [_decision(d, found[1]) for d in found[0]] if found else None
    if rows:
        taken = Counter(r["id"] for r in rows)
        for r, d in zip(rows, found[0], strict=True):
            if taken[r["id"]] > 1:  # two pages with one number: each is told apart by its file
                pull = f".{d['pull_request']}" if d["pull_request"] else ""
                r["id"] = d["file"].removesuffix(".md") + pull
        rows.sort(key=lambda r: (not r["open"], r["status"] != "proposed", r["number"], r["id"]))
    return {"decisions": rows, "decisions_why": None}
