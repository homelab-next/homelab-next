# SPDX-License-Identifier: Apache-2.0
"""The item store and the dismissals (ADR-0065 decisions 3 and 4), in the person store's file.

``items`` holds every item that was ever not OK: a reading (``source/module/item``) or a source the
hub could not read (``source/_source``).  An item's **occurrence** is ``<item id>.<episode>``: a new
episode begins only when the item is not OK again after :data:`OK_PASSES` passes of its source in
which it was OK or not listed.  A **pass** is a new read that worked (the source's ``last_ok``
moved), not a run of the collector.  ``item_events`` says what happened and is append-only.

``dismissals`` holds one open row per person and item.  A row that has returned is removed by a
later sweep, once it is older than the collector keeps them and its occurrence is over;
``item_events`` is kept.  :func:`ended` says whether such a row has
ended: a page asks it while it is drawn and writes nothing; the collector writes the return once,
so a dismissal returns an item at most once.  Only :meth:`HudStore.undo` deletes an open row.
A dismissal also ends when the agent sent to its item hands it to the person (:func:`hands_over`):
that ends the row of this item alone, every other reason ends the whole tap.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

from .person_store import _SCHEMA as _SETTINGS
from .person_store import PersonStore

#: how long a dismissal that has returned is kept, unless the collector is told otherwise
KEEP_RETURNED_DAYS = 30
#: the passes of its source an item has to be OK for before it can occur anew
OK_PASSES = 3
TEXT_MAX = 500
_TABLES = """
BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS items(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, key TEXT NOT NULL, title TEXT NOT NULL,
  state TEXT NOT NULL, lane TEXT NOT NULL, summary TEXT NOT NULL,
  phase TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
  cleared_at TEXT, closed_at TEXT, episodes INTEGER NOT NULL DEFAULT 1,
  content_hash TEXT NOT NULL, ok_passes INTEGER NOT NULL DEFAULT 0, pass_mark TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS item_events(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT NOT NULL, item_id TEXT NOT NULL,
  actor TEXT NOT NULL, action TEXT NOT NULL, state TEXT NOT NULL, summary TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT '');
CREATE TRIGGER IF NOT EXISTS item_events_no_update BEFORE UPDATE ON item_events
  BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TRIGGER IF NOT EXISTS item_events_no_delete BEFORE DELETE ON item_events
  BEGIN SELECT RAISE(ABORT,'append-only'); END;
CREATE TABLE IF NOT EXISTS dismissals(
  seq INTEGER PRIMARY KEY AUTOINCREMENT, tap TEXT NOT NULL, actor TEXT NOT NULL,
  item_id TEXT NOT NULL, member TEXT NOT NULL, card TEXT NOT NULL, folded INTEGER NOT NULL,
  occurrence INTEGER NOT NULL, state TEXT NOT NULL, value REAL, step REAL,
  below INTEGER NOT NULL, how TEXT NOT NULL, until TEXT NOT NULL, at TEXT NOT NULL,
  returned_at TEXT, returned_why TEXT, beside INTEGER NOT NULL DEFAULT 0,
  turn TEXT NOT NULL DEFAULT '');
CREATE UNIQUE INDEX IF NOT EXISTS dismissals_open ON dismissals(actor, item_id)
  WHERE returned_at IS NULL;
COMMIT;
"""
_ORDER = {"ok": 0, "warn": 1, "fail": 2}
_BLIND = ("stale", "unknown")
#: the state of an agent's turn (:attr:`.send_site.Sent.turn`) to why the dismissal ended
TURNS = {
    "asks-approval": "its agent asks for an approval",
    "needs-hands": "its agent is done and it is still wrong",
    "failed": "its agent gave up or failed",
}


def stamp(at: float) -> str:
    return datetime.fromtimestamp(at, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def item_id(member: str) -> str:
    """The id of a member as :func:`.hud.item_id` gives it to the card of that one item."""
    kind = "source" if member.endswith("/_source") else "status"
    return hashlib.sha256(f"{kind}\n{member}".encode("utf-8", "surrogatepass")).hexdigest()[:16]


@dataclass(frozen=True)
class Thing:
    """One member as it reads now."""

    member: str
    state: str
    title: str = ""
    value: float | None = None
    step: float | None = None  # how far from good the value has to move to count as worse
    below: bool = False  # good is above: a smaller value is worse
    lane: str = ""


@dataclass(frozen=True)
class Dismissal:
    tap: str
    actor: str
    member: str
    card: str
    folded: bool
    occurrence: int
    state: str
    value: float | None
    step: float | None
    below: bool
    how: str
    until: str
    at: str
    #: not dismissed: a reading that stood beside the folded card because an agent was sent to it,
    #: or whose dismissal ended because of its agent.  It only keeps its return to the card from
    #: counting as a new member.
    beside: bool = False
    #: the agent's turns (:attr:`.send_site.Sent.turn`) the person had seen when they dismissed it,
    #: at this press and at earlier ones; with ``beside``, the turn that brought the item back
    turn: str = ""


def episode(row: tuple[str, int] | None) -> int:
    """The episode an item that is not OK now is in, from its ``(phase, episodes)``."""
    if row is None:
        return 1
    phase, episodes = row
    return episodes + 1 if phase == "closed" else episodes


def ended(d: Dismissal, thing: Thing | None, now_episode: int, now: str) -> str | None:
    """Why ``d`` no longer holds, or None.  ``thing``: the item now, None when it is not listed."""
    if d.until and now >= d.until:
        return "its time is over"
    if thing is None or thing.state == "ok":
        return None  # nothing to show: the episode says later whether it is the same one
    if now_episode != d.occurrence:
        return "it was over and is back"
    if d.state in _BLIND:
        return "its state changed" if thing.state != d.state else None
    if thing.state in _BLIND:
        return "the hub cannot read it"
    if _ORDER.get(thing.state, 2) > _ORDER.get(d.state, 0):
        return "it got worse"
    if d.step and d.value is not None and thing.value is not None:
        moved = d.value - thing.value if d.below else thing.value - d.value
        if moved >= d.step * (1 - 1e-9):
            return "its value moved a step further from good"
    return None


def hands_over(turn: str, seen: str) -> bool:
    """Whether ``turn``, what the item's agent wants of the person now, is news to somebody who
    dismissed the item having seen the turns ``seen``.  Each request that waits is a turn: one that
    was not there is news, one that was decided meanwhile is not."""
    return not set(turn.split()) <= set(seen.split())


def _cut(text: str) -> str:
    return str(text)[:TEXT_MAX].encode("utf-8", "replace").decode("utf-8")


class HudStore(PersonStore):
    """:class:`.person_store.PersonStore` with the item tables: one file, one switch each."""

    schema = _SETTINGS + _TABLES

    def __init__(self, path: str, *, clock: Callable[[], float]) -> None:
        super().__init__(path, clock=clock)

    @staticmethod
    def _has_turn(db: Any) -> bool:
        """Whether the file's dismissals have the column ``turn``, which came later."""
        return "turn" in {r[1] for r in db.execute("PRAGMA table_info(dismissals)")}

    def _prepare(self, db: Any) -> None:
        super()._prepare(db)
        if self._has_turn(db):
            return
        db.execute("BEGIN IMMEDIATE")  # and look again: another writer may have been first
        if not self._has_turn(db):
            db.execute("ALTER TABLE dismissals ADD COLUMN turn TEXT NOT NULL DEFAULT ''")
        db.execute("COMMIT")

    # ---------------------------------------------------------------- reads
    @staticmethod
    def _has_tables(db: Any) -> bool:
        return (
            db.execute("SELECT 1 FROM sqlite_master WHERE name = 'dismissals'").fetchone()
            is not None
        )

    @staticmethod
    def _items(db: Any) -> dict[str, tuple[str, int]]:
        return {r[0]: (r[1], r[2]) for r in db.execute("SELECT id, phase, episodes FROM items")}

    @classmethod
    def _open(cls, db: Any) -> list[Dismissal]:
        turn = "turn" if cls._has_turn(db) else "''"  # a reader changes no file
        rows = db.execute(
            "SELECT tap, actor, member, card, folded, occurrence, state, value, step, below, how, "
            f"until, at, beside, {turn} FROM dismissals WHERE returned_at IS NULL ORDER BY seq"
        )
        return [
            Dismissal(*r[:4], bool(r[4]), *r[5:9], bool(r[9]), *r[10:13], bool(r[13]), r[14])  # type: ignore[call-arg]
            for r in rows
        ]

    def read(self) -> tuple[dict[str, tuple[str, int]], list[Dismissal]]:
        """``(item id to (phase, episodes), the open dismissals)``; raises
        :class:`.person_store.StoreError`.  Never creates or writes the file."""
        if not self._exists():
            return {}, []
        with self._db() as db:
            if not self._has_tables(db):
                return {}, []
            return self._items(db), self._open(db)

    def followers(self) -> set[str]:
        """Who saved message settings."""
        if not self._exists():
            return set()
        with self._db() as db:
            return {r[0] for r in db.execute("SELECT actor FROM notify_people")}

    # ---------------------------------------------------------------- writes
    def _event(
        self,
        db: Any,
        member: str,
        actor: str,
        action: str,
        state: str,
        summary: str,
        note: str = "",
    ) -> None:
        db.execute(
            "INSERT INTO item_events(at, item_id, actor, action, state, summary, note) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (self._now(), item_id(member), actor, action, state, _cut(summary), _cut(note)),
        )

    def _bad(self, db: Any, t: Thing, mark: str) -> int:
        """Record that ``t`` is not OK; the episode it is in."""
        at, key, ident = self._now(), t.member, item_id(t.member)
        kind = "source" if key.endswith("/_source") else "status"
        digest = hashlib.sha256(f"{t.state}\n{_cut(t.title)}".encode()).hexdigest()
        row = db.execute(
            "SELECT phase, episodes, state FROM items WHERE id = ?", (ident,)
        ).fetchone()
        if row is None:
            db.execute(
                "INSERT INTO items VALUES (?, ?, ?, ?, ?, ?, ?, 'open', ?, ?, NULL, NULL, 1, ?, 0, ?)",
                (
                    ident,
                    kind,
                    key,
                    _cut(t.title),
                    t.state,
                    t.lane,
                    _cut(t.title),
                    at,
                    at,
                    digest,
                    mark,
                ),
            )
            self._event(db, key, "system", "appeared", t.state, t.title)
            return 1
        phase, episodes, was = row
        now_episode = episode((phase, episodes))
        if now_episode != episodes:
            self._event(db, key, "system", "returned", t.state, t.title)
        elif phase == "cleared":  # not over long enough to be a new episode: still to be said
            self._event(db, key, "system", "back", t.state, t.title)
        elif phase == "open" and was != t.state:
            worse = _ORDER.get(t.state, 1.5) > _ORDER.get(was, 1.5)
            self._event(db, key, "system", "worse" if worse else "better", t.state, t.title)
        db.execute(
            "UPDATE items SET title = ?, state = ?, lane = ?, summary = ?, phase = 'open', "
            "last_seen = ?, cleared_at = NULL, closed_at = NULL, episodes = ?, content_hash = ?, "
            "ok_passes = 0, pass_mark = ? WHERE id = ?",
            (_cut(t.title), t.state, t.lane, _cut(t.title), at, now_episode, digest, mark, ident),
        )
        return now_episode

    def sweep(
        self,
        bad: Iterable[Thing],
        reads: Mapping[str, str],
        unmeasured: Iterable[str],
        judge: Callable[[Mapping[str, tuple[str, int]], list[Dismissal]], Mapping[str, str]],
        turned: Mapping[tuple[str, str], str] = MappingProxyType({}),
        *,
        keep_days: int = KEEP_RETURNED_DAYS,
    ) -> int:
        """One pass of the collector, one transaction.  ``bad``: every item that is not OK.
        ``reads``: source id to its last read that worked, for the sources that can be read now.
        ``unmeasured``: the sources whose readings cannot be judged (their readings are left as
        they are).  ``judge``: given the items and the open dismissals, tap to why it ended.
        ``turned``: ``(tap, member)`` to the agent's turn that ends this row alone, unless its tap
        ended.  ``keep_days``: see :data:`KEEP_RETURNED_DAYS`.  The number of dismissals that
        returned something."""
        with self._db(write=True) as db:
            seen = set()
            for t in bad:
                sid = t.member.split("/", 1)[0]
                seen.add(item_id(t.member))
                self._bad(db, t, reads.get(sid, ""))
            blind = set(unmeasured)
            rows = db.execute(
                "SELECT id, key, state, title, phase, ok_passes, pass_mark FROM items "
                "WHERE phase != 'closed'"
            ).fetchall()
            for ident, key, state, title, phase, passes, mark in rows:
                sid = key.split("/", 1)[0]
                if ident in seen or (sid in blind and not key.endswith("/_source")):
                    continue
                if phase == "open":
                    self._event(db, key, "system", "cleared", state, title)
                    db.execute(
                        "UPDATE items SET phase = 'cleared', cleared_at = ? WHERE id = ?",
                        (self._now(), ident),
                    )
                new = reads.get(sid, "")
                if not new or new == mark:
                    continue
                db.execute(
                    "UPDATE items SET ok_passes = ?, pass_mark = ? WHERE id = ?",
                    (passes + 1, new, ident),
                )
                if passes + 1 >= OK_PASSES:
                    db.execute(
                        "UPDATE items SET phase = 'closed', closed_at = ? WHERE id = ?",
                        (self._now(), ident),
                    )
                    self._event(db, key, "system", "closed", "ok", title)
            open_rows = self._open(db)
            over = judge(self._items(db), open_rows)
            returned = set()
            for d in open_rows:
                turn = turned.get((d.tap, d.member))
                if turn and not d.beside and d.tap not in over:
                    self._hand_over(db, d, turn)
                    returned.add(d.tap)
            for tap, why in over.items():
                for d in (d for d in open_rows if d.tap == tap and not d.beside):
                    self._event(db, d.member, "system", "dismissal-returned", d.state, d.actor, why)
                    returned.add(tap)
                db.execute(
                    "UPDATE dismissals SET returned_at = ?, returned_why = ? "
                    "WHERE tap = ? AND returned_at IS NULL",
                    (self._now(), why, tap),
                )
            # Data retention, as of the other records.  A returned row of an occurrence that is not
            # over stays: it says what the person had seen of the agent (:meth:`dismiss`).
            db.execute(
                "DELETE FROM dismissals WHERE returned_at < ? AND NOT EXISTS (SELECT 1 FROM items "
                "WHERE items.id = dismissals.item_id AND items.phase != 'closed' "
                "AND items.episodes = dismissals.occurrence)",
                (stamp(self.clock() - keep_days * 86400),),
            )
            return len(returned)

    def _hand_over(self, db: Any, d: Dismissal, turn: str) -> None:
        """End the row ``d`` alone.  What the item leaves is a row ``beside``: its agent may go, and
        then it is back in a card this person dismissed, where it is no new member."""
        why = TURNS[turn.partition(":")[0]]
        self._event(db, d.member, "system", "dismissal-returned", d.state, d.actor, why)
        row = (d.tap, item_id(d.member))
        db.execute(
            "UPDATE dismissals SET returned_at = ?, returned_why = ? "
            "WHERE tap = ? AND item_id = ? AND returned_at IS NULL",
            (self._now(), why, *row),
        )
        db.execute(
            "INSERT INTO dismissals(tap, actor, item_id, member, card, folded, occurrence, state, "
            "value, step, below, how, until, at, beside, turn) SELECT tap, actor, item_id, member, "
            "card, folded, occurrence, state, NULL, NULL, 0, how, until, at, 1, ? FROM dismissals "
            "WHERE tap = ? AND item_id = ? AND beside = 0",
            (turn, *row),
        )

    def dismiss(
        self,
        actor: str,
        card: str,
        things: Sequence[Thing],
        marks: Mapping[str, str],
        *,
        how: str,
        until: str,
        tap: str,
        beside: Sequence[Thing] = (),
        turns: Mapping[str, str] = MappingProxyType({}),
    ) -> None:
        """Dismiss the card ``card``, which stands for ``things``, for ``actor``.  An open row of
        the person's for one of them is replaced.  ``beside``: see :class:`Dismissal`; a person's
        own open row for one of those stays.  ``turns``: member to what its agent wants now;
        what the person had seen at an earlier press in this episode stays seen."""
        with self._db(write=True) as db:
            for t in things:
                now_episode = self._bad(db, t, marks.get(t.member.split("/", 1)[0], ""))
                last = db.execute(
                    "SELECT turn FROM dismissals WHERE actor = ? AND item_id = ? AND "
                    "occurrence = ? AND beside = 0 ORDER BY seq DESC LIMIT 1",
                    (actor, item_id(t.member), now_episode),
                ).fetchone()
                seen = {*turns.get(t.member, "").split(), *(last[0] if last else "").split()}
                db.execute(
                    "UPDATE dismissals SET returned_at = ?, returned_why = 'dismissed again' "
                    "WHERE actor = ? AND item_id = ? AND returned_at IS NULL",
                    (self._now(), actor, item_id(t.member)),
                )
                db.execute(
                    "INSERT INTO dismissals(tap, actor, item_id, member, card, folded, occurrence, "
                    "state, value, step, below, how, until, at, turn) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        tap, actor, item_id(t.member), t.member, card, len(things) > 1,
                        now_episode, t.state, t.value, t.step, t.below, how, until, self._now(),
                        " ".join(sorted(seen)),
                    ),
                )  # fmt: skip
                self._event(db, t.member, actor, "dismissed", t.state, t.title, until or how)
            for t in beside:
                db.execute(
                    "INSERT OR IGNORE INTO dismissals(tap, actor, item_id, member, card, folded, "
                    "occurrence, state, value, step, below, how, until, at, beside) "
                    "VALUES (?, ?, ?, ?, ?, 1, ?, ?, NULL, NULL, 0, ?, ?, ?, 1)",
                    (
                        tap, actor, item_id(t.member), t.member, card,
                        self._bad(db, t, marks.get(t.member.split("/", 1)[0], "")),
                        t.state, how, until, self._now(),
                    ),
                )  # fmt: skip

    def undo(self, actor: str, members: Iterable[str], card: str) -> int:
        """Delete the person's own open dismissals that cover one of ``members`` or were made on
        ``card``, each tap whole.  The number of rows deleted."""
        wanted = set(members)
        with self._db(write=True) as db:
            mine = [d for d in self._open(db) if d.actor == actor]
            taps = {d.tap for d in mine if not d.beside and (d.member in wanted or d.card == card)}
            count = 0
            for d in mine:
                if d.tap in taps and not d.beside:
                    self._event(db, d.member, actor, "undone", d.state, actor)
                    count += 1
            for tap in taps:
                db.execute(
                    "DELETE FROM dismissals WHERE tap = ? AND actor = ? AND returned_at IS NULL",
                    (tap, actor),
                )
            return count
