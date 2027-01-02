# SPDX-License-Identifier: Apache-2.0
"""The questions register, ``questions.yml``: what the lab asks its owner, **read only**
(docs/status.md, "Questions for the owner").

One reader for the website (``/kanban``) and the phone app (``/app/projects.json``).  Every value is
plain text: nothing of it is markup, a link or a command.  An entry that cannot be read is counted
and said, never dropped in silence, and a field this module does not know is ignored.  A card or
step of the board that waits on the owner and has no question says so."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

from . import registers as R
from .render import _e

__all__ = ["ANSWER_LATER", "NO_QUESTION", "Board", "parse", "question_html", "section_html"]

NO_QUESTION = "No question is written yet"
ANSWER_LATER = "Answering here comes later. For now, answer in the chat."
HARD = "Hard to undo"
KINDS = {"decide": "Decide", "tell": "Tell the lab", "do": "Do by hand"}
STATES = ("open", "picked_up", "done", "withdrawn")
STATE_WORDS = {
    "open": "Waits for an answer",
    "picked_up": "Answer picked up",
    "done": "Finished",
    "withdrawn": "Withdrawn",
}
_ID = re.compile(r"[A-Za-z0-9-]{1,40}")
_ITEM = re.compile(r"(PRJ-\d+|C-\d+)(\.\d+)?")
_GONE = "something no longer on the board"


def _readable(v: Any) -> bool:
    return isinstance(v, (str, int, float)) and not isinstance(v, bool)


def _text(v: Any) -> str:
    return R._t(v).strip() if _readable(v) else ""


def _opt_text(v: Any) -> tuple[str, bool]:
    if v is None:
        return "", True
    if not _readable(v):
        return "", False
    return R._t(v).strip(), True


def _strings(v: Any) -> tuple[list[str], bool]:
    """A list of texts, and whether all of it could be read."""
    if v is None:
        return [], True
    if not isinstance(v, list):
        return [], False
    out = [_text(x) for x in v]
    return [x for x in out if x], all(out)


def _question(d: Any) -> dict[str, Any] | None:
    """One entry as plain data; None where it cannot be told what is asked or whether it is open."""
    if not isinstance(d, Mapping):
        return None
    qid, ask, state = _text(d.get("id")), _text(d.get("ask")), d.get("state")
    if not (_ID.fullmatch(qid) and ask and isinstance(state, str) and state in STATES):
        return None
    whole = True
    about, ok = _opt_text(d.get("about"))
    whole = whole and ok
    why, ok = _opt_text(d.get("why"))
    whole = whole and ok
    holds, ok = _opt_text(d.get("holds"))
    whole = whole and ok
    facts = d.get("facts")
    pairs = []
    if isinstance(facts, Mapping):
        pairs = [[_text(k), _text(v)] for k, v in facts.items()]
        whole = whole and all(k and v for k, v in pairs)
    elif facts is not None:
        whole = False
    given = d.get("options")
    options = []
    if isinstance(given, list):
        seen_labels: set[str] = set()
        for o in given:
            label = _text(o.get("label")) if isinstance(o, Mapping) else ""
            if not label:
                whole = False
                continue
            folded = label.casefold()
            if folded in seen_labels:
                whole = False
            seen_labels.add(folded)
            then, ok = _opt_text(o.get("then"))
            whole = whole and ok
            # only a plain "false" says it can be undone: anything else is warned about
            hard = o.get("hard_to_undo") is not False
            options.append({"label": label, "then": then, "hard_to_undo": hard})
    elif given is not None:
        whole = False
    pick = d.get("pick")
    if isinstance(pick, Mapping) and _text(pick.get("option")) in {o["label"] for o in options}:
        because, ok = _opt_text(pick.get("because"))
        whole = whole and ok
        pick = {"option": _text(pick.get("option")), "because": because}
    else:
        whole = whole and pick is None
        pick = None
    how, all_how = _strings(d.get("how"))
    kind = d.get("kind") if isinstance(d.get("kind"), str) and d.get("kind") in KINDS else None
    if kind == "decide" and not options:
        whole = False
    asked = _text(d.get("asked"))[:10]
    return {
        "id": qid,
        "about": about,
        "since": asked if R._ISO_DATE.fullmatch(asked) else None,
        "kind": kind,
        "kind_said": KINDS.get(kind or "", "Question"),
        "ask": ask,
        "why": why,
        "facts": pairs,
        "holds": holds,
        "options": options,
        "pick": pick,
        "how": how,
        "state": state,
        "answer": _text(d.get("answer")) or None,
        "answer_seq": seq if type(seq := d.get("answer_seq")) is int and seq > 0 else None,
        "result": _text(d.get("result")) or None,
        "partly_unread": not (whole and all_how and kind),
    }


def parse(entries: Sequence[Any]) -> tuple[list[dict[str, Any]], int]:
    """The questions of the file's list, and how many entries could not be read."""
    ids = Counter(
        qid for e in entries if isinstance(e, Mapping) and _ID.fullmatch(qid := _text(e.get("id")))
    )
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for entry in entries:
        q = _question(entry)
        if q is None or q["id"] in seen:
            continue
        seen.add(q["id"])
        if ids[q["id"]] > 1:
            q["partly_unread"] = True
        out.append(q)
    return out, len(entries) - len(out)


@dataclass(frozen=True)
class _Item:
    """A card, or a step of one."""

    id: str
    short: str
    card: str  # the card's id as the board writes it
    card_short: str
    step: bool


def card_id(d: Mapping[str, Any]) -> str:
    return R._t(d.get("id"), 64) or R._t(d.get("ref"), 64)


def units(d: Mapping[str, Any]) -> Iterator[tuple[str, int | None, Mapping[str, Any], bool]]:
    """What of one open card may carry a question: ``(item id, place of the step, mapping, whether
    it waits on the owner)``.  A card with steps carries no turn of its own."""
    cid, steps = card_id(d), R._steps_of(d)
    yield cid, None, d, not steps and d.get("waits_on") == "operator"
    for n, s in enumerate(steps, 1):
        if R._t(s.get("status")) != "done":
            item = f"{cid}.{R._t(s.get('n'), 6)}" if cid and s.get("n") is not None else ""
            yield item, n, s, s.get("waits_on") == "operator"


class Board:
    """The questions beside the cards of the board: which item carries which, and what is missing.
    ``cards``: every card of the register, the done ones too, for the names."""

    def __init__(self, questions: Sequence[Mapping[str, Any]], cards: Sequence[Mapping[str, Any]]):
        self.items: dict[str, _Item] = {}
        named: dict[str, str] = {}  # question id -> the item that names it
        for d in cards:
            cid = card_id(d)
            short = R._words(d.get("short") or d.get("title"))
            steps = R._steps_of(d)
            if cid:
                self.items[cid] = _Item(cid, short, cid, short, False)
            if d.get("question"):
                named.setdefault(R._t(d.get("question"), 40), cid)
            for s in steps:
                item = f"{cid}.{R._t(s.get('n'), 6)}" if cid and s.get("n") is not None else ""
                if item:
                    words = R._words(s.get("short") or s.get("text"))
                    self.items[item] = _Item(item, words, cid, short, True)
                if s.get("question"):
                    named.setdefault(R._t(s.get("question"), 40), item or cid)
        self.all = list(questions)
        self.named = named
        self.open = {q["id"]: q for q in self.all if q["state"] == "open"}
        self._taken = {q["id"] for q in self.all if q["state"] == "picked_up"}
        self._taken_about = {q["about"] for q in self.all if q["state"] == "picked_up"}

    def of(self, item: str, unit: Mapping[str, Any]) -> list[str]:
        """The open questions of one card or step: the one it names, and those about it."""
        name = R._t(unit.get("question"), 40)
        ids = [name] if name in self.open else []
        ids += [i for i, q in self.open.items() if item and q["about"] == item and i not in ids]
        return ids

    def missing(self, item: str, unit: Mapping[str, Any]) -> bool:
        """Whether nothing was written for something that waits on the owner.  A question whose
        answer is being worked on is not missing."""
        return not (
            self.of(item, unit)
            or R._t(unit.get("question"), 40) in self._taken
            or (item and item in self._taken_about)
        )

    def about(self, q: Mapping[str, Any]) -> tuple[str, str | None]:
        """``(what it is about, the project it belongs to)`` in words, never an id alone."""
        about = q["about"]
        item = self.items.get(about)
        if item is None and not _ITEM.fullmatch(about):  # a plain name
            item = self.items.get(self.named.get(q["id"], ""))
            if item is None:
                return about or _GONE, None
            return about or _GONE, item.short
        if item is None:
            item = self.items.get(self.named.get(q["id"], ""))
        if item is None:
            return _GONE, None
        return item.short, item.card_short if item.step else None

    def ordered(self) -> list[Mapping[str, Any]]:
        """The open questions, the longest waiting first."""
        return sorted(self.open.values(), key=lambda q: (q["since"] or "", q["id"]))

    def unasked(self, cards: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        """Every open card and step that waits on the owner with no question written."""
        out = []
        for d in cards:
            name = R._words(d.get("short") or d.get("title")) or "a card without a title"
            for item, n, unit, waits in units(d):
                if not waits or not self.missing(item, unit):
                    continue
                step = R._words(unit.get("short") or unit.get("text")) if n else name
                out.append(
                    {
                        "card": card_id(d),
                        "short": step or "a step without a text",
                        "in": name if n else None,
                        "parked": bool(d.get("parked")),
                    }
                )
        return out


# ---------------------------------------------------------------- the website


def _href(qid: str) -> str:
    return "/kanban?" + urlencode({"question": qid})


def _where(board: Board, q: Mapping[str, Any]) -> str:
    about, inside = board.about(q)
    parts = [f"About: {about}" + (f" (part of {inside})" if inside else "")]
    if q["since"]:
        parts.append(f"asked {q['since']}")
    return _e(" \u00b7 ".join(parts))


def section_html(board: Board, unread: int, cards: Sequence[Mapping[str, Any]]) -> str:
    """The questions on the board's page."""
    rows = board.ordered()
    out = [f"<h3>Questions for you ({len(rows)})</h3>"]
    if unread:
        out.append(
            f'<p><span class="s warn">Not all read:</span> {unread} entries of the question '
            "list could not be read.</p>"
        )
    if rows:
        items = "".join(
            f'<li><a href="{_e(_href(q["id"]))}">{_e(q["ask"])}</a> '
            f'<span class="muted">{_e(q["kind_said"])} \u00b7 {_where(board, q)}</span></li>'
            for q in rows
        )
        out.append(f'<ul class="rsteps">{items}</ul>')
    elif not unread:
        out.append('<p class="muted">No open question.</p>')
    if unasked := board.unasked(cards):
        items = "".join(
            f"<li>{_e(u['short'])}"
            + (f' <span class="muted">(part of {_e(u["in"])})</span>' if u["in"] else "")
            + (' <span class="s unknown">parked</span>' if u["parked"] else "")
            + "</li>"
            for u in unasked
        )
        out.append(f'<h3>{NO_QUESTION} ({len(unasked)})</h3><ul class="rsteps">{items}</ul>')
    return "".join(out)


def question_html(board: Board, qid: str, *, foot: str | None = None) -> str:
    """The page of one question, top to bottom as the app has it.  ``foot``: what a hub that takes
    answers puts below it (:mod:`.answers`); without it, no form."""
    back = '<p><a href="/kanban">Back to the board</a></p>'
    q = next((q for q in board.all if q["id"] == qid), None)
    if q is None:
        return f"{back}<p>This question is not on the list, or could not be read.</p>"
    out = [
        back,
        f'<p class="muted">{_where(board, q)}</p>',
        f"<h3>{_e(q['ask'])}</h3>",
        f'<p><span class="s unknown">{_e(q["kind_said"])}</span> \u00b7 '
        f'<span class="s unknown">{_e(STATE_WORDS[q["state"]])}</span></p>',
    ]
    if q["partly_unread"]:
        out.append('<p><span class="s warn">Part of this question could not be read.</span></p>')
    if q["why"]:
        out.append(f"<p>{_e(q['why'])}</p>")
    if q["facts"]:
        rows = "".join(f"<li>{_e(k)}: <code>{_e(v)}</code></li>" for k, v in q["facts"])
        out.append(f'<h4>Facts</h4><ul class="rsteps">{rows}</ul>')
    if q["holds"]:
        out.append(f"<h4>What waits for it</h4><p>{_e(q['holds'])}</p>")
    if q["how"]:
        rows = "".join(f"<li>{_e(step)}</li>" for step in q["how"])
        out.append(f"<h4>How to do it</h4><ol>{rows}</ol>")
    if q["options"]:
        pick = q["pick"] or {}
        rows = []
        for o in q["options"]:
            hard = f' <span class="s warn">{HARD}</span>' if o["hard_to_undo"] else ""
            mine = (
                f"<br><b>The lab would pick this:</b> {_e(pick['because'])}"
                if pick.get("option") == o["label"]
                else ""
            )
            rows.append(f"<li><b>{_e(o['label'])}</b>{hard}<br>{_e(o['then'])}{mine}</li>")
        out.append(f'<h4>Options</h4><ul class="rsteps">{"".join(rows)}</ul>')
    for label, value in (("Answer", q["answer"]), ("Result", q["result"])):
        if value:
            out.append(f"<h4>{label}</h4><p>{_e(value)}</p>")
    if foot is not None:
        out.append(foot)
    elif q["state"] == "open":
        out.append(f'<p class="muted">{_e(ANSWER_LATER)}</p>')
    return "".join(out)
