# SPDX-License-Identifier: Apache-2.0
"""The owner's answers to the written questions: ``POST /question/answer`` (ADR-0072 part 1;
docs/status.md, "Answering a question").

Off unless ``hnx status serve`` is given ``--answers``.  The write adds one row to the append-only
table ``question_answers`` of the person store and makes ``answers.json`` anew from the table; the
lab reads that file.  **An answer is not an approval**: nothing here calls the broker, starts
anything or runs anything, and what a person typed stays a string.

An option that is hard to undo is taken by a hub that says it may be (``hard_ok``): normally its
message reaches somebody, and with ``--answers-hard-without-messages`` the site says so itself and no
message is made (``tells``).  The collector makes the file anew too (:func:`refresh`), so that it says
when a question changed after its answer."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import sys
import threading
import unicodedata
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from . import door, messages
from . import questions as Q
from . import registers as R
from .model import parse_iso
from .person_store import _SCHEMA as _SETTINGS
from .person_store import PersonStore, StoreError
from .render import _e, nav_html, shell_html

__all__ = ["AnswerFile", "AnswerSite", "AnswerStore", "Limits", "announce", "refresh"]

VIEW = "question-answer"
FIELDS = frozenset({"token", "question", "digest", "options", "text", "mode"})
REQUIRED = frozenset({"token", "question", "digest", "mode"})
MODES = ("answer", "done", "explain")
MAX_FORM_BYTES = 16 * 1024
MAX_TEXT = 1000
#: of a message's body, what the picked options' labels may take before the question
_LABELS_MAX = 120
#: how old the file's ``checked`` may grow before an unchanged file is written again
RECHECK_S = 300
MAX_FILE_BYTES = 4 * 1024 * 1024
FILE_SCHEMA = "homelabnext.answers/1"
#: how long a finished question that was answered here stays in the app's list
FINISHED_S = 7 * 86400
_DIGEST = re.compile(r"[0-9a-f]{64}")  # fullmatch
_OPTIONS = re.compile(r"[1-9][0-9]?(,[1-9][0-9]?){0,49}")  # fullmatch
_PAGE = "/kanban"
_HEADERS = {
    "Content-Security-Policy": R.CSP,
    # under ``no-referrer`` a browser posts ``Origin: null``
    "Referrer-Policy": "same-origin",
}
_HTML = "text/html; charset=utf-8"
BEHIND = "The answer is saved, but it has not reached the lab yet. The hub tries again by itself."
_SAID = {"recorded": "Recorded.", "already": "Already recorded.", "saved": BEHIND}
_HARD_EXTRA = 5
CHANGED = "the question changed or was already answered: read it again"
HARD_IN_CHAT = "This choice is hard to undo. Give it to the lab in the chat."
#: what of a question is its state, not what was asked
_NOT_ASKED = frozenset({"state", "answer", "answer_seq", "result"})

_TABLES = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS question_answers(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, "by" TEXT NOT NULL,
  question TEXT NOT NULL, digest TEXT NOT NULL, mode TEXT NOT NULL, options TEXT NOT NULL,
  hard INTEGER NOT NULL, text TEXT NOT NULL, "then" TEXT NOT NULL, asked TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS question_answers_no_update BEFORE UPDATE ON question_answers
  BEGIN SELECT RAISE(ABORT, 'question_answers is append-only'); END;
CREATE TRIGGER IF NOT EXISTS question_answers_no_delete BEFORE DELETE ON question_answers
  BEGIN SELECT RAISE(ABORT, 'question_answers is append-only'); END;
CREATE TRIGGER IF NOT EXISTS question_answers_no_replace BEFORE INSERT ON question_answers
  WHEN EXISTS(SELECT 1 FROM question_answers WHERE seq = NEW.seq)
  BEGIN SELECT RAISE(ABORT, 'question_answers is append-only'); END;
CREATE TABLE IF NOT EXISTS answer_messages(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, answer INTEGER NOT NULL, text TEXT NOT NULL,
  told_at TEXT);
COMMIT;
"""
_COLUMNS = (
    "seq",
    "at",
    "by",
    "question",
    "digest",
    "mode",
    "options",
    "hard",
    "text",
    "then",
    "asked",
)
_SELECT = f"SELECT {', '.join(chr(34) + c + chr(34) for c in _COLUMNS)} FROM question_answers"


@dataclass(frozen=True)
class Limits:
    """Site data (ADR-0072 decisions 4, 5 and 6)."""

    per_question: int = 20
    per_day: int = 200  # rows of one person in 24 hours
    wait_s: int = 600  # before a hard-to-undo answer may be picked up
    late_s: int = 4 * 3600  # after this an answer nobody picked up says so


class _Stale(Exception):
    """What the person saw no longer holds."""


class _Full(Exception):
    """A limit is reached."""


def _row(values: Sequence[Any]) -> dict[str, Any]:
    row = dict(zip(_COLUMNS, values, strict=True))
    row["options"] = json.loads(row["options"])
    row["hard"] = bool(row["hard"])
    return row


class AnswerStore(PersonStore):
    """The answers in the person store's file.  The hub's process is the only writer of
    ``question_answers``; the collector only marks a message told."""

    # the file is the person store's: whoever makes it, its settings tables are there too
    schema = _SETTINGS + _TABLES

    def _made(self, db: Any) -> bool:
        return bool(
            db.execute("SELECT 1 FROM sqlite_master WHERE name = 'question_answers'").fetchone()
        )

    def prepare(self) -> None:
        with self._db(write=True):
            pass

    def rows(self) -> dict[str, list[dict[str, Any]]]:
        """Question id to its rows, the oldest first."""
        if not self._exists():
            return {}
        with self._db() as db:
            if not self._made(db):
                return {}
            out: dict[str, list[dict[str, Any]]] = {}
            told = dict(db.execute("SELECT answer, told_at FROM answer_messages"))
            for values in db.execute(f"{_SELECT} ORDER BY seq"):
                row = _row(values)
                if row["hard"]:
                    # "" where no message row was made for it: its wait runs from the answer
                    row["told_at"] = told.get(row["seq"], "")
                out.setdefault(row["question"], []).append(row)
            return out

    def add(
        self,
        new: Mapping[str, Any],
        judge: Callable[[list[dict[str, Any]]], bool],
        *,
        limits: Limits,
        message: str | None,
    ) -> tuple[int, bool]:
        """Add one row, in one transaction with every check of the table: ``judge`` gets the
        question's rows, returns True for the same answer again and raises where the answer may
        not be written.  ``(number of the row, whether it was written)``."""
        with self._db(write=True) as db:
            values = db.execute(f"{_SELECT} WHERE question = ? ORDER BY seq", (new["question"],))
            rows = [_row(v) for v in values]
            if judge(rows):
                return rows[-1]["seq"], False
            now = self.clock()
            at = datetime.fromtimestamp(now, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            since = datetime.fromtimestamp(now - 86400, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
            (today,) = db.execute(
                'SELECT count(*) FROM question_answers WHERE "by" = ? AND at > ? AND at <= ?',
                (new["by"], since, at),
            ).fetchone()
            over_q = len(rows) >= limits.per_question
            over_d = today >= limits.per_day
            if (over_q or over_d) and not self._may_change_hard(db, rows, new, limits, now):
                if over_q:
                    raise _Full("this question has had as many answers as it takes")
                raise _Full("that is as many answers as one person gives in a day")
            seq = db.execute(
                'INSERT INTO question_answers(at, "by", question, digest, mode, options, hard,'
                ' text, "then", asked) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                (at, new["by"], new["question"], new["digest"], new["mode"],
                 json.dumps(new["options"], ensure_ascii=False), int(new["hard"]), new["text"],
                 new["then"], new["asked"]),
            ).lastrowid  # fmt: skip
            if message is not None:
                db.execute(
                    "INSERT INTO answer_messages(answer, text) VALUES (?, ?)", (seq, message)
                )
            return int(seq), True

    @staticmethod
    def _may_change_hard(
        db: Any,
        rows: Sequence[dict[str, Any]],
        new: Mapping[str, Any],
        limits: Limits,
        now: float,
    ) -> bool:
        """Whether ``new`` changes a hard-to-undo answer that is still in its waiting time, within
        :data:`_HARD_EXTRA` such changes beyond the limit on this question."""
        answers = [r for r in rows if r["then"] == "open"]
        if new["then"] != "open" or not answers or not answers[-1]["hard"]:
            return False
        last = dict(answers[-1])
        msg = db.execute(
            "SELECT told_at FROM answer_messages WHERE answer = ?", (last["seq"],)
        ).fetchone()
        last["told_at"] = msg[0] if msg is not None else ""
        if not _waiting(last, limits.wait_s, now):
            return False
        changed = new["mode"] == "explain" or (
            new["mode"] == "answer"
            and bool(new["options"])
            and set(new["options"]) != set(last["options"])
        )
        if not changed:
            return False
        beyond = 0
        for i, r in enumerate(rows):
            if i >= limits.per_question:
                beyond += 1
                continue
            rsince = datetime.fromtimestamp(parse_iso(r["at"]) - 86400, UTC).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            (before,) = db.execute(
                "SELECT count(*) FROM question_answers"
                ' WHERE "by" = ? AND seq < ? AND at > ? AND at <= ?',
                (r["by"], r["seq"], rsince, r["at"]),
            ).fetchone()
            if before >= limits.per_day:
                beyond += 1
        return beyond < _HARD_EXTRA

    def untold(self) -> list[tuple[int, str]]:
        if not self._exists():
            return []
        with self._db() as db:
            if not self._made(db):
                return []
            return list(
                db.execute(
                    "SELECT seq, text FROM answer_messages WHERE told_at IS NULL ORDER BY seq"
                )
            )

    def told(self, seq: int) -> None:
        with self._db(write=True) as db:
            db.execute("UPDATE answer_messages SET told_at = ? WHERE seq = ?", (self._now(), seq))


def message_body(ask: str, hard: Sequence[str], others: Sequence[str]) -> str:
    """What the message about a hard-to-undo answer says, in the room a message has: the hard
    options first, in a share of their own, then as much of the question as is left."""
    from .message_words import BODY_MAX, clean, clip

    labels = [clean(label) for label in (*hard, *others)]
    shown: list[str] = []
    for i, label in enumerate(labels):
        rest = len(labels) - i - 1
        tail = f" and {rest} more" if rest else ""
        if len("; ".join([*shown, label])) + len(tail) > _LABELS_MAX:
            if not shown:
                shown.append(clip(label, _LABELS_MAX - len(tail)))
            break
        shown.append(label)
    names = "; ".join(shown)
    if left := len(labels) - len(shown):
        names += f" and {left} more"
    lead = f"{names}. Question: "
    return lead + clip(ask, BODY_MAX - len(lead))


def announce(store: AnswerStore, views: Mapping[str, Any], sender: Any) -> int:
    """One loud message per hard-to-undo answer not yet told, whatever the persons' settings say;
    how many were sent.  Marked told only after it went, as a change of settings is, and never
    where the channel's ceiling would put its notice in the message's place."""
    from homelabnext.notify import Message

    block = views.get("messages")
    if not block:
        return 0
    from .message_words import BODY_MAX, clip

    admits = getattr(sender, "admits", None)
    count = 0
    for seq, text in store.untold():
        message = Message(
            key=f"{messages.PREFIX}-answer/{seq}",
            title="A hard-to-undo answer",
            body=clip(text, BODY_MAX),
            level="warn",
            priority=messages.PRIORITY["loud"],
            tags=("status", "answers"),
            topic=messages.topic_of(views, block["change_category"]),
        )
        if admits and not admits(message):
            _say(f"message {seq}", ValueError("above the channel's ceiling: not sent, not told"))
            continue
        sender.send(message)
        store.told(seq)
        count += 1
    return count


def digest_of(q: Mapping[str, Any], about: tuple[str, str | None], seqs: Sequence[int]) -> str:
    """Of everything the person saw: the question as the reader parsed it, what it is about in
    words, and the numbers of the answers already recorded for it."""
    seen = json.dumps([dict(q), list(about), list(seqs)], sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(seen.encode("ascii")).hexdigest()


def asked_of(q: Mapping[str, Any], board: Q.Board) -> str:
    """Of what was asked alone: not the question's state, not the answers on record, and not a
    card's title in words, only ``about`` and the id of the card or step that names it."""
    asked = {k: v for k, v in q.items() if k not in _NOT_ASKED}
    seen = json.dumps([asked, board.named.get(q["id"], "")], sort_keys=True, ensure_ascii=True)
    return hashlib.sha256(seen.encode("ascii")).hexdigest()


def _asked_hashes(q: Mapping[str, Any], board: Q.Board) -> frozenset[str]:
    """Current and pre-update fingerprints of ``q``, so old rows do not all turn stale."""
    asked = {k: v for k, v in q.items() if k not in _NOT_ASKED}
    old = json.dumps([asked, [board.about(q)[0], None]], sort_keys=True, ensure_ascii=True)
    return frozenset({asked_of(q, board), hashlib.sha256(old.encode("ascii")).hexdigest()})


def closed(q: Mapping[str, Any], hard_ok: bool) -> bool:
    """A choice to be made of which this hub can take none: it gets no form."""
    return bool(
        not hard_ok
        and q["state"] == "open"
        and q["kind"] == "decide"
        and q["options"]
        and all(o["hard_to_undo"] for o in q["options"])
    )


def answerable(q: Mapping[str, Any]) -> bool:
    return q["state"] in ("open", "picked_up") and not q["partly_unread"]


def unfit(
    q: Mapping[str, Any], mode: str, positions: Sequence[int], text: str, *, hard_ok: bool
) -> str | None:
    """Why these values are no answer to this question, or None."""
    if any(p > len(q["options"]) for p in positions):
        return "no such option"
    if closed(q, hard_ok) or (
        not hard_ok and any(q["options"][p - 1]["hard_to_undo"] for p in positions)
    ):
        return HARD_IN_CHAT
    if q["state"] == "picked_up":
        if mode != "answer" or positions or not text:
            return "after pick-up only a message in words can be sent"
        return None
    if mode == "explain":
        return "asking for a better question takes no option" if positions else None
    if mode == "done":
        if q["kind"] != "do" or positions:
            return "only a job by hand can be done"
        return None
    if q["kind"] == "do":
        return "a job by hand takes done"
    if q["kind"] == "decide" and len(positions) != 1:
        return "pick exactly one option"
    if q["kind"] == "tell" and not (positions or text):
        return "pick an option or write something"
    return None


def clean_text(raw: str) -> str | None:
    """The typed text as it is kept, or None where it may not be: at most :data:`MAX_TEXT`
    characters and no control character but a line break.  Nothing else is changed."""
    text = raw.replace("\r\n", "\n")
    if len(text) > MAX_TEXT:
        return None
    if any(c != "\n" and unicodedata.category(c) in ("Cc", "Cs") for c in text):
        return None
    return text if text.strip() else ""


def _clock_words(iso: str) -> str:
    return f"{iso[:10]} {iso[11:16]}Z"


def _what_words(row: Mapping[str, Any]) -> str:
    return ", ".join(row["options"]) or (
        "you asked for a better question" if row["mode"] == "explain"
        else "you said it is done" if row["mode"] == "done"
        else "in your own words"
    )  # fmt: skip


def _waiting(row: Mapping[str, Any], wait_s: int, now: float) -> bool:
    if not row["hard"]:
        return False
    due = _due(row, wait_s)
    return due is None or now < parse_iso(due)


def _due(row: Mapping[str, Any], wait_s: int) -> str | None:
    """When a row may be picked up; None while the message about a hard one has not gone."""
    if not row["hard"]:
        return row["at"]
    if row["told_at"] is None:  # a message was made for it and has not gone: wait for that
        return None
    # told_at, or "" where no message was made: then the wait runs from the answer
    return _after(row["told_at"] or row["at"], wait_s)


def _after(iso: str, wait_s: int) -> str:
    """``iso`` plus ``wait_s``, in the file's words."""
    due = datetime.fromtimestamp(parse_iso(iso) + wait_s, UTC)
    return due.strftime("%Y-%m-%dT%H:%M:%SZ")


def _say(what: str, exc: Exception) -> None:
    print(f"hnx status: answers: {what}: {type(exc).__name__}: {exc}", file=sys.stderr)


class AnswerFile:
    """``answers.json``, made from the table and the registers.  Two processes write it (the hub
    after a row and at start, the collector on each pass), one at a time."""

    def __init__(
        self,
        registers: R.RegistersSite | None,
        store: AnswerStore,
        path: str | os.PathLike[str],
        *,
        wait_s: int,
    ) -> None:
        self.registers, self.store, self.wait_s = registers, store, wait_s
        self.path = os.fspath(path)

    def export(self, *, only_new: bool = False) -> bool:
        """Make the file anew; False where that failed.  ``only_new``: leave a file that already
        says the same, apart from when it was written."""
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
            with os.fdopen(os.open(f"{self.path}.lock", flags, 0o600), "wb") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                data = self._document()
                if only_new:
                    data = self._renewed(data)
                    if data is None:
                        return True
                new = f"{self.path}.new"
                fd = os.open(new, flags | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "wb") as f:
                    os.fchmod(f.fileno(), 0o640)  # the unit's umask would take the group's bit
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(new, self.path)
        except (OSError, StoreError) as exc:
            _say("answers.json", exc)
            return False
        return True

    def _renewed(self, data: bytes) -> bytes | None:
        """``data``, or for a file that already says the same: None while it was checked lately,
        else that file with only ``checked`` new (``written`` stays)."""
        with contextlib.suppress(OSError, ValueError, KeyError, TypeError):
            with open(self.path, "rb") as f:
                old = json.loads(f.read(MAX_FILE_BYTES + 1))
            new = json.loads(data)
            written, checked = old.pop("written"), old.pop("checked")
            now = new.pop("checked")
            del new["written"]
            if old == new:
                if 0 <= parse_iso(now) - parse_iso(checked) < RECHECK_S:
                    return None
                return data.replace(
                    f'"written": "{now}"'.encode(), f'"written": "{written}"'.encode(), 1
                )
        return data

    def _as_asked(self) -> tuple[dict[str, frozenset[str]], set[str], bool]:
        """Question id to its valid ``asked`` hashes now, the finished ones, and whether the
        register was read without error.  Nothing where it cannot be read: every answer then stays
        and counts as changed."""
        if self.registers is None:
            return {}, set(), False
        try:
            found = self.registers.questions()
            if found is None:
                return {}, set(), False
            board = Q.Board(found[0], self.registers.cards())
        except R.RegisterError as exc:
            _say("the registers", exc)
            return {}, set(), False
        now = {q["id"]: _asked_hashes(q, board) for q in found[0]}
        over = {q["id"] for q in found[0] if q["state"] in ("done", "withdrawn")}
        return now, over, found[1] == 0

    def _document(self) -> bytes:
        by_question = self.store.rows()
        now, over, whole = self._as_asked()
        entries = []
        for qid, rows in by_question.items():
            if qid in over or (whole and qid not in now):
                continue
            full = [
                {
                    **{k: v for k, v in r.items() if k not in ("asked", "told_at")},
                    "not_before": _due(r, self.wait_s),
                }
                for r in rows
            ]
            answers = [r for r in full if r["then"] == "open"]
            # the answer, or without one (it was given in the chat) the newest message
            judged = [r for r in rows if r["then"] == "open"] or rows
            changed = judged[-1]["asked"] not in now.get(qid, ())
            entry = {
                "question": qid,
                "changed": changed,
                "answer": answers[-1] if answers else None,
                "earlier": [r["seq"] for r in answers[:-1]],
                "messages": [r for r in full if r["then"] != "open"],
            }
            entries.append((not changed, rows[-1]["seq"], json.dumps(entry, ensure_ascii=False)))
        entries.sort(reverse=True)  # those that still stand first, then the newest: the rest cut
        written = datetime.fromtimestamp(self.store.clock(), UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        head = (
            f'{{"schema": "{FILE_SCHEMA}", "written": "{written}", "checked": "{written}", '
            '"left_out": '
        )
        room = MAX_FILE_BYTES - len(head) - 64
        kept: list[str] = []
        for _, _, text in entries:
            room -= len(text.encode("utf-8")) + 2
            if room < 0:
                break
            kept.append(text)
        body = f'{head}{len(entries) - len(kept)}, "questions": [{", ".join(kept)}]}}\n'
        return body.encode("utf-8")


def refresh(
    registers: R.RegistersSite | None,
    store: AnswerStore,
    path: str | os.PathLike[str],
    *,
    wait_s: int,
) -> bool:
    """The collector's part, in the pass that reads the registers: the file says it when a question
    changed after its answer."""
    return AnswerFile(registers, store, path, wait_s=wait_s).export(only_new=True)


class AnswerSite:
    """The write, what the pages show of the answers, and the file the lab reads."""

    def __init__(
        self,
        approvals: Any,
        registers: R.RegistersSite,
        store: AnswerStore,
        path: str | os.PathLike[str],
        *,
        limits: Limits | None = None,
        hard_ok: bool = False,
        tells: bool = True,
    ) -> None:
        """``approvals``: its front door, approver group, access log, refusal limit and token key
        are this write's too.  ``path``: ``answers.json``.  ``hard_ok``: an option that is hard to
        undo may be picked.  ``tells``: the hub's messages reach somebody, so one is made for such
        an answer; without it no message is made and the ten minutes count from the answer."""
        self.approvals = approvals
        self.registers = registers
        self.store = store
        self.path = os.fspath(path)
        self.limits = limits or Limits()
        self.hard_ok = hard_ok
        self.tells = tells
        self.finished_s = FINISHED_S
        self.clock = store.clock
        self._file = threading.Lock()
        self._behind = False  # the file is older than the table

    # ---------------------------------------------------------------- the file the lab reads
    def start(self) -> None:
        try:
            self.store.prepare()
        except StoreError as exc:
            _say("the store", exc)
        self.export()

    def export(self) -> bool:
        """Make ``answers.json`` anew; False where that failed (tried again)."""
        with self._file:
            file = AnswerFile(self.registers, self.store, self.path, wait_s=self.limits.wait_s)
            self._behind = not file.export()
            return not self._behind

    # ---------------------------------------------------------------- what a page shows
    def rows(self) -> dict[str, list[dict[str, Any]]] | None:
        """The table; None where it cannot be read.  Also writes a file that is behind."""
        if self._behind:
            self._behind = not self.export()
        try:
            return self.store.rows()
        except StoreError as exc:
            _say("the store", exc)
            return None

    def recorded(
        self, q: Mapping[str, Any], board: Q.Board, rows: Sequence[Mapping[str, Any]]
    ) -> dict[str, Any] | None:
        """What became of the latest answer to ``q``, in the hub's words; None without one."""
        answers = [r for r in rows if r["then"] == "open"]
        if not answers:
            return None
        row = answers[-1]
        now = self.clock()
        stands = q["state"] != "open" or row["asked"] in _asked_hashes(q, board)
        note = None
        if q["state"] in ("picked_up", "done"):
            if q["answer_seq"] == row["seq"]:
                if q["state"] == "done":
                    state, said = "finished", "Finished"
                else:
                    state, said = "picked_up", "Picked up"
            else:
                state, said = "recorded", "Recorded"
                if q["answer_seq"] is None:
                    note = "The lab took this question up; it did not say which answer it used."
                elif used := next((r for r in answers if r["seq"] == q["answer_seq"]), None):
                    note = (
                        f"The lab used an earlier answer ({_what_words(used)}, "
                        f"{_clock_words(used['at'])}), not this one."
                    )
                else:
                    note = (
                        "The lab took this question up; the answer it named is not on record here."
                    )
        else:
            state, said = "recorded", "Recorded"
            if self._behind:
                note = BEHIND
            elif not stands:
                note = "The question changed after this answer."
            elif row["hard"] and row["told_at"] is None:
                note = (
                    "Not picked up until the message about it has gone out: "
                    "you can still change it."
                )
            elif row["hard"] and (due := _due(row, self.limits.wait_s)) and now < parse_iso(due):
                note = f"Not picked up before {_clock_words(due)}: you can still change it."
            elif now - parse_iso(row["at"]) >= self.limits.late_s:
                note = "Nobody picked it up yet."
        return {
            "seq": row["seq"],
            "at": row["at"],
            "by": row["by"],
            "mode": row["mode"],
            "options": row["options"],
            "text": row["text"],
            "state": state,
            "said": said,
            "note": note,
            "stands": stands,
        }

    def box(
        self, q: Mapping[str, Any], board: Q.Board, rows: Sequence[Mapping[str, Any]], user: str
    ) -> dict[str, Any] | None:
        """What an approver's form for ``q`` carries; None where it takes no answer."""
        if not answerable(q) or closed(q, self.hard_ok):
            return None
        digest = digest_of(q, board.about(q), [r["seq"] for r in rows])
        return {
            "digest": digest,
            "token": self.approvals.door().item_token(door.ANSWER, q["id"], digest, user),
            "text_only": q["state"] == "picked_up",
        }

    def waiting(
        self, found: Sequence[Mapping[str, Any]], cards: Sequence[Mapping[str, Any]]
    ) -> int:
        """How many open questions still wait for the owner."""
        board, rows = Q.Board(found, cards), self.rows() or {}
        count = 0
        for q in board.open.values():
            said = self.recorded(q, board, rows.get(q["id"], []))
            count += not (said and said["stands"])
        return count

    # ---------------------------------------------------------------- the website
    def listed_html(self, board: Q.Board) -> str:
        """On the board's page, below the open questions: those answered here that the lab has
        taken up, so that a message can still be sent."""
        rows = self.rows() or {}
        taken = [q for q in board.all if q["state"] == "picked_up" and q["id"] in rows]
        if not taken:
            return ""
        items = "".join(
            f'<li><a href="{_e(Q._href(q["id"]))}">{_e(q["ask"])}</a> '
            '<span class="muted">Picked up</span></li>'
            for q in taken
        )
        return f'<h3>Answered ({len(taken)})</h3><ul class="rsteps">{items}</ul>'

    def handle(
        self, route: str, query: str, doc: Mapping[str, Any], *, user: str, may: bool
    ) -> door.Response | None:
        """``/kanban?question=`` with the answers and the form; None for every other page."""
        if route != _PAGE:
            return None
        asked = urllib.parse.parse_qs(query)
        qid = (asked.get("question") or [""])[0]
        said = _SAID.get((asked.get("said") or [""])[0], "")
        return self._page(200, doc, qid, user if may else "", said)

    def _find(self, qid: str) -> tuple[dict[str, Any] | None, Q.Board]:
        found = self.registers.questions()
        board = Q.Board(found[0] if found else [], self.registers.cards())
        return next((q for q in board.all if q["id"] == qid), None), board

    def _page(
        self, code: int, doc: Mapping[str, Any], qid: str, user: str, banner: str
    ) -> door.Response | None:
        try:
            q, board = self._find(qid)
        except R.RegisterError:
            return None  # the register's page says it
        if q is None:
            return None
        rows = self.rows()
        if banner in _SAID.values():
            if self._behind:
                banner = BEHIND
            elif banner == BEHIND:
                banner = _SAID["recorded"]
        top = f'<p role="status" class="calm">{_e(banner)}</p>' if banner else ""
        main = top + Q.question_html(board, qid, foot=self._foot(q, board, rows, user))
        return self._shell(code, doc, "Question", main)

    def _shell(self, code: int, doc: Mapping[str, Any], title: str, main: str) -> door.Response:
        html = shell_html(
            doc,
            title,
            f"<h2>{_e(title)}</h2>{self.registers._snapshot()}{main}",
            nav=nav_html(doc, live=True, private=True),
        )
        return code, _HTML, html.encode("utf-8", "backslashreplace"), dict(_HEADERS)

    def _foot(
        self,
        q: Mapping[str, Any],
        board: Q.Board,
        by_question: Mapping[str, Sequence[Mapping[str, Any]]] | None,
        user: str,
    ) -> str:
        if by_question is None:
            return '<p><span class="s warn">The answers cannot be read just now.</span></p>'
        rows = by_question.get(q["id"], [])
        out = []
        said = self.recorded(q, board, rows)
        if said:
            what = _what_words(said)
            out.append(
                f'<h4>Your answer</h4><p><span class="s unknown">{_e(said["said"])}</span> '
                f"{_e(what)} \u00b7 {_e(said['by'])}, {_e(_clock_words(said['at']))}</p>"
            )
            if said["text"]:
                out.append(f"<pre>{_e(said['text'])}</pre>")
            if said["note"]:
                out.append(f'<p class="muted">{_e(said["note"])}</p>')
        elif q["state"] in ("picked_up", "done"):
            out.append(
                '<p class="muted">The lab took this question up without an answer given here.</p>'
            )
        for r in rows:
            if r["then"] != "open":
                when = _e(_clock_words(r["at"]))
                out.append(f"<h4>Your message, {when}</h4><pre>{_e(r['text'])}</pre>")
        if not answerable(q):
            return "".join(out)
        if closed(q, self.hard_ok):
            return "".join([*out, f'<p class="muted">{_e(HARD_IN_CHAT)}</p>'])
        if not user:
            return "".join([*out, '<p class="muted">Only an approver can answer here.</p>'])
        box = self.box(q, board, rows, user)
        taken = bool(said and q["answer_seq"] == said["seq"])
        return "".join([*out, self._forms(q, box, taken=taken)])

    @staticmethod
    def _form(hidden: Mapping[str, str], inner: str) -> str:
        fields = "".join(
            f'<input type="hidden" name="{_e(k)}" value="{_e(v)}">' for k, v in hidden.items()
        )
        return f'<form method="post" action="{door.ANSWER}">{fields}{inner}</form>'

    def _forms(self, q: Mapping[str, Any], box: Mapping[str, Any], *, taken: bool = False) -> str:
        hidden = {"token": box["token"], "question": q["id"], "digest": box["digest"]}

        def words(label: str) -> str:
            return (
                f"<p><label>{_e(label)}<br>"
                f'<textarea name="text" rows="4" cols="40" maxlength="{MAX_TEXT}"></textarea>'
                "</label></p>"
            )

        def press(mode: str, said: str) -> str:
            return (
                f'<p><button type="submit" class="btn" name="mode" value="{mode}">'
                f"{_e(said)}</button></p>"
            )

        if box["text_only"]:
            inner = words("A message to the lab") + press("answer", "Send the message")
            head = "<h4>The lab has your answer</h4>" if taken else ""
            return head + self._form(hidden, inner)
        inner = ""
        if q["kind"] == "decide":
            for n, o in enumerate(q["options"], 1):
                hard = f" ({Q.HARD})" if o["hard_to_undo"] else ""
                no = o["hard_to_undo"] and not self.hard_ok
                why = f'<br><span class="muted">{_e(HARD_IN_CHAT)}</span>' if no else ""
                inner += (
                    f'<p><label><input type="radio" name="options" value="{n}"'
                    f"{' disabled' if no else ''}> {_e(o['label'])}{_e(hard)}</label>{why}</p>"
                )
        elif q["kind"] == "tell" and q["options"]:
            listed = ""
            for o in q["options"]:
                hard = f" ({Q.HARD})" if o["hard_to_undo"] else ""
                no = o["hard_to_undo"] and not self.hard_ok
                why = f'<br><span class="muted">{_e(HARD_IN_CHAT)}</span>' if no else ""
                listed += f"<li>{_e(o['label'])}{_e(hard)}{why}</li>"
            inner += (
                f"<ol>{listed}</ol><p><label>Which ones? Their numbers, with commas "
                '<input type="text" name="options" inputmode="numeric" autocomplete="off">'
                "</label></p>"
            )
        if q["kind"] == "do":
            inner += words("A note for the lab (never write a password here)")
            inner += press("done", "I have done it")
        else:
            inner += words("In your own words") + press("answer", "Send my answer")
        unclear = words("What is not clear? You can leave this empty.")
        unclear += press("explain", "I can't answer this yet")
        return (
            "<h4>Answer</h4>"
            + self._form(hidden, inner)
            + "<p class='muted'>Your words answer this question. They allow nothing beyond it.</p>"
            + self._form(hidden, unclear)
        )

    def _confirm(
        self,
        doc: Mapping[str, Any],
        q: Mapping[str, Any],
        hidden: Mapping[str, str],
        positions: Sequence[int],
    ) -> door.Response:
        """The second page of an answer that is hard to undo.  Nothing is written yet."""
        chosen = [q["options"][p - 1] for p in positions if 1 <= p <= len(q["options"])]
        listed = "".join(
            f"<li><b>{_e(o['label'])}</b>"
            f"{f' <span class={chr(34)}s warn{chr(34)}>{Q.HARD}</span>' if o['hard_to_undo'] else ''}"
            f"<br>{_e(o['then'])}</li>"
            for o in chosen
        )
        text = f"<pre>{_e(hidden['text'])}</pre>" if hidden.get("text") else ""
        back = f"{_PAGE}?" + urllib.parse.urlencode({"question": q["id"]})
        button = (
            '<p><button type="submit" class="btn">Yes, send this answer</button> '
            f'<a href="{_e(back)}">Cancel</a></p>'
        )
        main = (
            f"<h3>{_e(q['ask'])}</h3><p>This is hard to undo. Send it?</p>"
            f'<ul class="rsteps">{listed}</ul>{text}{self._form(hidden, button)}'
        )
        return self._shell(200, doc, "Send this answer?", main)

    # ---------------------------------------------------------------- POST /question/answer
    def write(
        self,
        client: str | None,
        headers: Any,
        read_body: Callable[[int], bytes],
        *,
        document: Callable[[], Mapping[str, Any]],
    ) -> door.Response:
        """The checks in ADR-0072 decision 2's order: the door, the values, the token, whether
        what the person saw still holds, the limits; then the one row."""
        gate = self.approvals.door()
        app = "application/json" in (headers.get("Accept") or "")  # else a browser's form
        attempt = gate.attempt(client, headers)
        f = attempt.form(
            VIEW, read_body, max_bytes=MAX_FORM_BYTES, fields=FIELDS, required=REQUIRED
        )
        if not isinstance(f, dict):
            return f
        user = attempt.user
        qid, mode, digest = f["question"], f["mode"], f["digest"]
        options = f.get("options", "").replace(" ", "")  # typed by hand on the website
        if not Q._ID.fullmatch(qid):
            return attempt.refuse(400, VIEW, "malformed question")
        attempt.log["question"] = qid
        if mode not in MODES:
            return attempt.refuse(400, VIEW, "a mode is answer, done or explain")
        attempt.log["mode"] = mode
        if not _DIGEST.fullmatch(digest):
            return attempt.refuse(400, VIEW, "malformed digest")
        if options and not _OPTIONS.fullmatch(options):
            return attempt.refuse(400, VIEW, "options are numbers joined by commas")
        positions = [int(p) for p in options.split(",")] if options else []
        if len(set(positions)) != len(positions):
            return attempt.refuse(400, VIEW, "an option comes once")
        text = clean_text(f.get("text", ""))
        if text is None:
            return attempt.refuse(
                400,
                VIEW,
                f"at most {MAX_TEXT} characters and no control character but a line break",
            )
        try:
            q, board = self._find(qid)
        except R.RegisterError:
            return attempt.refuse(503, VIEW, "the questions cannot be read")
        try:
            rows = self.store.rows().get(qid, [])
        except StoreError as exc:
            _say("the store", exc)
            return attempt.refuse(503, VIEW, "the answer could not be saved")

        def current(held: Sequence[Mapping[str, Any]]) -> bool:
            return bool(
                q
                and answerable(q)
                and digest == digest_of(q, board.about(q), [r["seq"] for r in held])
            )

        if current(rows) and (why := unfit(q, mode, positions, text, hard_ok=self.hard_ok)):
            return attempt.refuse(400, VIEW, why)

        said = json.dumps([mode, options, text])
        confirm = "confirmed:" + hashlib.sha256(said.encode("utf-8")).hexdigest()
        confirmed = gate.item_token_ok(f["token"], door.ANSWER, qid, digest, user, confirm)
        if not (confirmed or gate.item_token_ok(f["token"], door.ANSWER, qid, digest, user)):
            return attempt.refuse(403, VIEW, door.STALE_FORM)

        known = q["options"] if q else []
        labels = [known[p - 1]["label"] for p in positions if p <= len(known)]
        hard = any(known[p - 1]["hard_to_undo"] for p in positions if p <= len(known))

        def judge(held: list[dict[str, Any]]) -> bool:
            last = held[-1] if held else None
            if last and (
                last["by"],
                last["digest"],
                last["mode"],
                last["options"],
                last["text"],
            ) == (
                user,
                digest,
                mode,
                labels,
                text,
            ):
                return True  # a browser may send the same request twice
            if not current(held):
                raise _Stale
            return False

        try:
            if hard and not app and not confirmed and not judge(rows):
                token = gate.item_token(door.ANSWER, qid, digest, user, confirm)
                hidden = {"token": token, "question": qid, "digest": digest, "options": options,
                          "text": text, "mode": mode}  # fmt: skip
                self.approvals.access_log.append(user, VIEW, outcome="confirm", question=qid)
                return self._confirm(document(), q, hidden, positions)
            message = None
            if hard and self.tells:
                picked = [known[p - 1] for p in positions]
                message = message_body(
                    q["ask"],
                    [o["label"] for o in picked if o["hard_to_undo"]],
                    [o["label"] for o in picked if not o["hard_to_undo"]],
                )
            new = {"by": user, "question": qid, "digest": digest, "mode": mode, "options": labels,
                   "hard": hard, "text": text, "then": q["state"] if q else "",
                   "asked": asked_of(q, board) if q else ""}  # fmt: skip
            seq, written = self.store.add(new, judge, limits=self.limits, message=message)
            if written:
                self._behind = True
        except _Stale:
            refused = attempt.refuse(409, VIEW, CHANGED)
            if app:
                return refused
            banner = f"Nothing was recorded: {CHANGED}."
            return self._page(409, document(), qid, user, banner) or refused
        except _Full as exc:
            return attempt.refuse(429, VIEW, str(exc))
        except StoreError as exc:
            _say("the store", exc)
            return attempt.refuse(503, VIEW, "the answer could not be saved")
        try:
            self.approvals.access_log.append(
                user,
                VIEW,
                outcome="ok" if written else "already",
                question=qid,
                mode=mode,
                answer=str(seq),
            )
        except OSError as exc:
            _say("the access log", exc)
        if written or self._behind:
            self._behind = not self.export()
        if self._behind:
            if app:
                doc = {"ok": False, "saved": True, "said": BEHIND, "seq": seq}
                return 503, "application/json", json.dumps(doc).encode("utf-8"), {}
            outcome = "saved"
        else:
            outcome = "recorded" if written else "already"
        if app:
            doc = {"ok": True, "said": _SAID[outcome], "seq": seq}
            return 200, "application/json", json.dumps(doc).encode("utf-8"), {}
        where = f"{_PAGE}?" + urllib.parse.urlencode({"question": qid, "said": outcome})
        return 303, "text/plain; charset=utf-8", b"see the question\n", {"Location": where}

    def refuse(self, client: str | None, headers: Any, code: int, reason: str) -> door.Response:
        return self.approvals.door().refuse_host(client, headers, VIEW, code, reason)
