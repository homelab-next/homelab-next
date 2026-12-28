# SPDX-License-Identifier: Apache-2.0
"""The state of the records tree, folded from notes and their events (ADR-0044 decision 2).

A note is never edited: what changes is an event file in ``<note name without .md>.events/``
(``schemas/records/record_event``).  :func:`fold` turns notes and events into state.  It is pure:
the clock is a parameter and nothing is written.  :func:`read_tree` reads a tree into its input.
It generalises :func:`homelabnext.registers.events.derive` to a transition table per note type
(:data:`TRANSITIONS`); the registers keep their own fold.

Events apply in the order of ``at``, then the name's sequence, then the name, whatever order they
are given in.  What cannot be read, is unknown, or does not fit is reported in ``problems`` and
never dropped.  A record with a problem is never :attr:`Record.clear`.

Trusted as written: an event's ``by`` and a note's ``placed_by`` and ``requesting_agent``.
Whoever writes the tree (the broker) sets them itself and never takes them from a caller.  A
hold without ``placed_by`` counts as its requesting agent's own, which that agent may release, so
the writer always sets ``placed_by`` on a person's hold.

A revision covers the note and the events applied to it, so a record decided only by its folder
has the same revision before and after the decision.

Open cases take the answer that stops:

* Any denial wins over approvals and completions, whatever their times or the directory.
* A decision by an agent is refused; so is an event by an actor the record does not name.
* A release, resolution or approval dated after ``now`` is not applied yet.
* A note's name in two directories is reported; each hold and recall among the copies stays.
* A hold released twice stays released and the second release is reported.
* Targets are compared casefolded; a note's name without ``.md`` names that note.
* A hold that looks like it names a note, and no record has that name, holds everything.  Any
  other target (a request id, an action name) is checked against ``known_targets``: unknown
  there, it holds everything; with no ``known_targets`` it is reported as not checkable.
* A hold that cannot be read holds its target if it still names one that is written correctly,
  else everything; so does any other note in ``holds/``, a directory of the tree that cannot be
  read, a folder that differs from one of the tree's only by case, a stray entry in ``holds/``
  and an event in ``holds/`` whose note is gone.
* A recall that cannot be read, any other note but an ack in ``incidents/``, or anything
  unreadable there, counts as active.
* A stray entry, and an events folder of no note, whose name contains a record's (case, blanks
  and punctuation aside) are that record's problem.
* A note the decider is moving (claimed in ``decided/.claims/``) reads ``moving``: it is there, so
  a hold on it does not hold everything, and it is never clear.
* A hold whose ``until`` is no time holds until it is released.
* A record that cannot be folded is reported and holds everything.
* A hold or recall outside its directory is reported and still works; a ledger entry outside
  ``deconfliction/`` is reported and never clear.
* A hold still holds at its ``until``; a task is expired at its ``expires``; a ledger window is
  overdue at its ``window_end``.
* Of two closes of one entry at the same second the first by file name lands.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from homelabnext.registers import events as register_events

from .notes import ALL_LANES, NoteError, parse_note, validate_note

__all__ = [
    "NOTE_DIRS",
    "TRANSITIONS",
    "EventSource",
    "Folded",
    "Record",
    "Source",
    "Tree",
    "Unreadable",
    "event_problems",
    "fold",
    "next_sequence",
    "note_problems",
    "read_record",
    "read_tree",
    "target_key",
]

NOTE_DIRS = (*ALL_LANES, "findings", "tasks", "holds", "incidents", "deconfliction")
MAX_WINDOW = timedelta(days=90)
#: at the tree's root: a legacy id -> the record an import made of it
ALIASES_FILE = "aliases.yml"
MAX_FILE_BYTES = 1024 * 1024
#: where :mod:`homelabnext.records.decider` keeps a note while it moves it
CLAIMS_DIR = "decided/.claims"
#: a claimed entry's name: the note's name and the move's random part
_CLAIMED = re.compile(r"(?P<name>.+\.md)\.[0-9a-f]{16}\Z", re.S)

#: types a person approves or denies; a task or finding under ``decided/`` is one too
DECISION_TYPES = (
    *("proposal", "completion-request", "escalation", "register-transition"),
    *("strategy-transition", "strategy-rfi"),
)
_HOMES = {
    "hold": ("holds",),
    "recall": ("incidents",),
    "recall-ack": ("incidents",),
    "deconfliction": ("deconfliction",),
    "task": ("tasks", *ALL_LANES),
    "finding": ("findings", *ALL_LANES),
    **dict.fromkeys(DECISION_TYPES, ALL_LANES),
}
_RANK = ("pending", "approved", "completed", "denied")
_DIR_DECISION = dict(zip(ALL_LANES, ("pending", "approved", "denied", "completed"), strict=True))
_DECISION = {"approve": "approved", "deny": "denied", "complete": "completed"}
_NOTE_LIKE = re.compile(r"^\d{4}-\d{2}-\d{2}-|.*\.md\Z", re.S)
#: a hold's target as the note schema writes it
_TARGET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,199}")


def target_key(target: str) -> str:
    """What two spellings of one target share."""
    key = target.casefold()
    if _NOTE_LIKE.match(key) and not key.endswith(".md"):
        key += ".md"
    return key


# ---------------------------------------------------------------- input and output
@dataclass(frozen=True)
class Source:
    """One note file as read; ``text`` is None when it could not be, and ``error`` says why."""

    dir: str
    name: str
    text: str | None
    error: str = ""
    channel: str = ""  # of a decided note's decision sidecar: relay, cli or import


@dataclass(frozen=True)
class EventSource:
    """One entry of a note's events directory; ``record`` is the note's file name."""

    dir: str
    record: str
    name: str
    text: str | None
    error: str = ""
    folder: str = ""  # the events folder's name as it stands on disk


@dataclass(frozen=True)
class Unreadable:
    """A directory or stray entry: ``dir`` is the note directory it is in or is."""

    path: str
    dir: str
    why: str
    holds: bool = False  # it may hide a hold


@dataclass(frozen=True)
class Tree:
    notes: tuple[Source, ...] = ()
    events: tuple[EventSource, ...] = ()
    unreadable: tuple[Unreadable, ...] = ()


@dataclass(frozen=True)
class Record:
    name: str
    type: str
    dirs: tuple[str, ...]
    #: pending, approved, denied, completed; open, closed, expired; released; active, resolved;
    #: planned, overdue; filed; moving, invalid, unreadable
    state: str
    frontmatter: Mapping[str, Any]
    revision: str  # what a close names as ``expected_revision``; the clock is no part of it
    own_holds: tuple[str, ...] = ()  # the holds that name this record
    blockers: tuple[str, ...] = ()  # one tuple, shared by every record it holds
    acked_by: tuple[str, ...] = ()
    applied: int = 0  # events that took effect
    problems: tuple[str, ...] = ()
    #: it reads approved by what an import wrote and nothing the broker saw (ADR-0044 decision 10)
    imported_approval: bool = False

    @property
    def held_by(self) -> tuple[str, ...]:
        if not self.own_holds:
            return self.blockers
        return (*self.own_holds, *self.blockers) if self.blockers else self.own_holds

    @property
    def _permits(self) -> bool:
        wanted = {"deconfliction": "active", "task": "open"}.get(self.type, "approved")
        return self.state == wanted and self.type != "completion-request"

    @property
    def clear(self) -> bool:
        """This record lets something go ahead: an approval, an active ledger entry or an open
        task, with no hold on it and nothing wrong with it.  Recalls are no part of it: ask
        :meth:`Folded.may_proceed`, or check ``active_recalls`` too."""
        said = self.own_holds or self.blockers or self.problems or self.imported_approval
        return self._permits and not said


@dataclass(frozen=True)
class Folded:
    records: Mapping[str, Record] = field(default_factory=dict)
    problems: tuple[str, ...] = ()
    #: open holds by target, casefolded, a note's name with its ``.md``
    holds: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    blockers: tuple[str, ...] = ()  # what may hold anything
    active_recalls: tuple[str, ...] = ()
    #: hold name -> the agent whose own hold it is; every other hold is a person's
    agent_holds: Mapping[str, str] = field(default_factory=dict)

    def whose(self, hold: str, *, action: str | None = None) -> str:
        """Whose ``hold`` is and, as a hold on ``action``, for whom it counts."""
        if hold in self.blockers:
            return "for everyone"
        agent = self.agent_holds.get(hold)
        if agent is None:
            return "a person's hold, for everyone"
        on_action = action is not None and hold in self.holds.get(target_key(action), ())
        return f"{agent}'s hold" + (", for its own requests only" if on_action else "")

    def holds_on(self, target: str) -> tuple[str, ...]:
        """The holds on a record's name, a request id or an action name."""
        own = self.holds.get(target_key(target), ())
        return (*own, *self.blockers) if own else self.blockers

    def may_proceed(
        self,
        name: str | None,
        *,
        action: str | None = None,
        request: str | None = None,
        recalls: bool = True,
        actor: str | None = None,
    ) -> tuple[str, ...]:
        """Why something may not go ahead; empty when it may.  ``name`` is the record it carries
        out (None: it carries none out), ``action`` and ``request`` what else a hold may name.
        ``recalls`` False leaves the active recalls out, for a gate that does not divert.
        ``actor`` is who asks: an agent's hold on an action name counts for that agent alone, so
        that no agent stops an action for the others (ADR-0044 decision 6)."""
        why: list[str] = []
        held: list[str] = []
        if name is not None:
            record = self.records.get(name)
            if record is None:
                why.append(f"there is no record {name}")
                held += self.holds_on(name)
            else:
                if not record._permits:
                    why.append(f"a {record.type} that reads {record.state}")
                if record.imported_approval:
                    why.append(
                        f"record-imported: {name} was approved in an imported vault; a new note "
                        "that names it is filed and a person approves that"
                    )
                held += record.held_by
                why += record.problems
        if action is not None:
            held += [
                h
                for h in self.holds.get(target_key(action), ())
                if actor is None or self.agent_holds.get(h, actor) == actor
            ]
        if request is not None:
            held += self.holds.get(target_key(request), ())
        held += self.blockers
        why += [f"held by {h}" for h in dict.fromkeys(held)]
        active = self.active_recalls if recalls else ()
        return (*why, *(f"recall {r} is active" for r in active))


# ---------------------------------------------------------------- what a note says
def _time(value: Any) -> datetime | None:
    try:
        when = datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None
    return when if when.tzinfo else None


def note_problems(fm: Mapping[str, Any]) -> list[str]:
    """What JSON Schema cannot say about a note that passes it, as ``field: why``."""
    kind, out = fm.get("type"), []
    timed = {"hold": "until", "task": "expires", "recall-ack": "recalled_at"}
    name = timed.get(kind) if isinstance(kind, str) else None
    if name in fm and _time(fm[name]) is None:
        out.append(f"{name}: not a time")
    if kind == "deconfliction":
        start, end = _time(fm.get("window_start")), _time(fm.get("window_end"))
        if start is None:
            out.append("window_start: not a time")
        elif end is None:
            out.append("window_end: not a time")
        elif end <= start:
            out.append("window_end: not after window_start")
        elif end - start > MAX_WINDOW:
            out.append("window_end: more than 90 days after window_start")
        if fm.get("executed_by") != fm.get("requesting_agent"):
            out.append("executed_by: is not the requesting_agent")
    return out


def _read_note(src: Source) -> tuple[dict[str, Any], str]:
    """(front matter as far as it could be read, why it is not a valid note or "")."""
    if src.text is None:
        return {}, src.error or "could not be read"
    fm: dict[str, Any] = {}
    try:
        fm = parse_note(src.text)[0]
        validate_note(fm)
        json.dumps(fm, default=_plain, sort_keys=True)
    except NoteError as exc:
        return fm, str(exc)
    except Exception as exc:  # what was parsed still says what it may have been
        return fm, f"not a readable note ({type(exc).__name__})"
    return fm, ""


def _plain(value: Any) -> Any:
    if isinstance(value, (set, frozenset)):
        return sorted(map(repr, value))
    return repr(value)


def _revision(name: str, fm: Mapping[str, Any], applied: list[dict[str, Any]]) -> str:
    """Empty when the note or an event cannot be serialised: no close can name that."""
    try:
        text = json.dumps([name, fm, applied], sort_keys=True, default=_plain)
    except Exception:
        return ""
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


# ---------------------------------------------------------------- events
@lru_cache(maxsize=1)
def _event_validator():
    from homelabnext.schema_registry import validator

    return validator("records", "record_event.schema.json")


def event_problems(data: Mapping[str, Any]) -> list[str]:
    """What ``schemas/records/record_event`` refuses in one event."""
    return sorted(e.message for e in _event_validator().iter_errors(data))


@dataclass(frozen=True)
class _Event:
    at: datetime
    seq: int
    name: str
    data: dict[str, Any]
    text: str


def _read_event(src: EventSource) -> _Event | str:
    """The event of one file, or why it is none."""
    import yaml

    from homelabnext._yaml import UniqueKeyStrDateLoader

    if src.text is None:
        return src.error or "could not be read"
    try:
        data = yaml.load(src.text, Loader=UniqueKeyStrDateLoader)
        if not isinstance(data, dict):
            return "not an event (torn or empty?)"
        bad = event_problems(data)
        if bad:
            return f"not a record event: {bad[0]}"
        at = _time(data["at"])
        if at is None:
            return "at: not a time"
        base = register_events.event_name(data, at)
    except Exception as exc:  # a file's content never stops the fold
        return f"not readable ({type(exc).__name__})"
    if src.name == base:
        return _Event(at, 1, src.name, data, src.text)
    seq = re.fullmatch(re.escape(base[: -len(".yml")]) + r"-([2-9]|[1-9]\d{1,8})\.yml", src.name)
    if not seq:
        return f"the name does not say what the file says (expected {base})"
    return _Event(at, int(seq[1]), src.name, data, src.text)


def next_sequence(events: Iterable[EventSource], when: datetime) -> int:
    """The sequence a new event at ``when`` needs to sort after every event of its second: the
    names alone would put a ``close`` before the ``update`` written before it."""
    read = (_read_event(src) for src in events)
    return 1 + max((e.seq for e in read if not isinstance(e, str) and e.at == when), default=0)


def _person(by: str, fm: Mapping[str, Any]) -> bool:
    return not by.startswith("profile:")  # the schema allows human:, legacy: (imports), profile:


def _task_party(by: str, fm: Mapping[str, Any]) -> bool:
    named = (fm.get("requesting_agent"), f"profile:{fm.get('assigned_to')}")
    return _person(by, fm) or by in named


def _holder(by: str, fm: Mapping[str, Any]) -> bool:
    return _person(by, fm) or ("placed_by" not in fm and by == fm.get("requesting_agent"))


def _ledger_party(by: str, fm: Mapping[str, Any]) -> bool:
    return _person(by, fm) or by == fm.get("requesting_agent")


_VERDICT = ("verdict", "time_to_detect_s", "outcome", "expected_revision")
#: (note type, event) -> (from, to, who may write it, the fields it must carry)
TRANSITIONS: dict[tuple[str, str], tuple[str, str, Callable, tuple[str, ...]]] = {
    ("task", "update"): ("open", "open", _task_party, ("note",)),
    ("task", "close"): ("open", "closed", _task_party, ("evidence",)),
    ("hold", "released"): ("open", "released", _holder, ()),
    ("recall", "resolved"): ("active", "resolved", _person, ()),
    ("deconfliction", "close"): ("open", "closed", _ledger_party, _VERDICT),
}
#: events that let something go ahead: not applied before their time
_PERMITS = ("released", "resolved")


def _transitions(
    name: str, kind: str, fm: Mapping[str, Any], events: list[_Event], now: datetime
) -> tuple[str, list[dict[str, Any]], list[str]]:
    """(the state by events alone, the events applied, problems)."""
    state = {"recall": "active"}.get(kind, "open")
    if kind == "task" and fm.get("status") == "closed":
        state = "closed"
    applied: list[dict[str, Any]] = []
    out: list[str] = []
    for event in events:
        ev, by = event.data["event"], event.data["by"]
        row = TRANSITIONS.get((kind, ev))
        if row is None:
            out.append(f"{event.name}: {ev} does not fit a {kind}")
            continue
        start, end, allowed, needed = row
        if not allowed(by, fm):
            out.append(f"{event.name}: record-event-not-allowed, {by} may not write {ev} here")
        elif missing := [f for f in needed if f not in event.data]:
            out.append(f"{event.name}: {ev} of a {kind} needs {', '.join(missing)}")
        elif kind == "deconfliction" and event.data["expected_revision"] != _revision(
            name, fm, applied
        ):
            out.append(f"{event.name}: record-revision-conflict, the entry is not as it was seen")
        elif state != start:
            out.append(f"{event.name}: {ev}, but the record is already {state}")
        elif ev in _PERMITS and event.at > now:
            out.append(f"{event.name}: {ev} is dated after now and does not count yet")
        else:
            state = end
            applied.append(event.data)
    return state, applied, out


def _decisions(
    kind: str, dirs: tuple[str, ...], events: list[_Event], now: datetime
) -> tuple[str, list[dict[str, Any]], list[str]]:
    applied: list[dict[str, Any]] = []
    out: list[str] = []
    said: set[str] = set()
    for event in events:
        ev, by, what = event.data["event"], event.data["by"], event.data.get("decision")
        if ev != "decision" or (kind == "completion-request" and what == "approve"):
            out.append(f"{event.name}: {what or ev} does not fit a {kind}")
        elif not _person(by, {}):
            out.append(f"{event.name}: record-event-not-allowed, {by} decides no record")
        elif what == "approve" and event.at > now:
            out.append(f"{event.name}: the approval is dated after now and does not count yet")
        elif _DECISION[what] in said:
            out.append(f"{event.name}: a second {what}")
        else:
            said.add(_DECISION[what])
            applied.append(event.data)
    words = said | {_DIR_DECISION[d] for d in dirs if d in _DIR_DECISION} or {"pending"}
    if "denied" in words and words & {"approved", "completed"}:
        out.append("decisions disagree: denied wins")
    approved = "approved" in words or "decided/completed" in dirs
    if "completed" in said and kind != "completion-request" and not approved:
        out.append("completed without an approval")
    return max(words, key=_RANK.index), applied, out


def _state(
    name: str,
    fm: Mapping[str, Any],
    dirs: tuple[str, ...],
    events: list[_Event],
    now: datetime,
) -> tuple[str, list[dict[str, Any]], list[str]]:
    kind = fm["type"]
    homes = _HOMES.get(kind, ())
    out = [f"a {kind} does not belong in {d}/" for d in dirs if d not in homes]
    decided = any(d.startswith("decided/") for d in dirs)
    if kind in DECISION_TYPES or (decided and kind in ("task", "finding")):
        state, applied, more = _decisions(kind, dirs, events, now)
        return state, applied, out + more
    state, applied, more = _transitions(name, kind, fm, events, now)
    out += more
    if kind in ("finding", "recall-ack"):
        return "filed", applied, out
    wrong = note_problems(fm)
    out += wrong
    if kind == "task" and state == "open":
        expires = _time(fm["expires"])
        if expires is None:  # reported by note_problems
            state = "invalid"
        elif fm.get("status") == "expired" or now >= expires:
            state = "expired"
    elif kind == "hold" and state == "open":
        until = _time(fm.get("until"))
        if until is not None and now > until:
            state = "released"
    elif kind == "deconfliction" and state == "open":
        if wrong:
            state = "invalid"
        elif now < _time(fm["window_start"]):
            state = "planned"
        else:
            state = "active" if now < _time(fm["window_end"]) else "overdue"
    return state, applied, out


# ---------------------------------------------------------------- the fold
@dataclass
class _Stops:
    """What the fold has found that holds or diverts."""

    holds: dict[str, set[str]] = field(default_factory=dict)  # key -> holds
    targets: dict[str, set[str]] = field(default_factory=dict)  # key -> as written
    blockers: set[str] = field(default_factory=set)
    recalls: set[str] = field(default_factory=set)

    def hold(self, target: Any, name: str, where: str) -> None:
        """Hold what ``target`` names; written any other way it may mean anything."""
        if isinstance(target, str) and _TARGET.fullmatch(target):
            self.holds.setdefault(target_key(target), set()).add(name)
            self.targets.setdefault(target_key(target), set()).add(target)
        else:
            self.blockers.add(where)

    def copy(self, name: str, d: str, fm: Mapping[str, Any], broken: bool, many: bool) -> None:
        """What one note file stops by itself, whatever becomes of the record (``many``: the
        record's own state will not be asked, being in two places or being moved)."""
        kind = fm.get("type")
        hold, recall = kind == "hold", kind == "recall"
        if (broken and (d == "holds" or hold)) or (d == "holds" and not hold) or (many and hold):
            self.hold(fm.get("target"), name, f"{d}/{name}")
        if (
            (broken and (d == "incidents" or recall))
            or (d == "incidents" and not recall and kind != "recall-ack")
            or (many and recall)
        ):
            self.recalls.add(f"{d}/{name}")


def _record(
    name: str,
    found: list[tuple[str, dict[str, Any], str]],
    events: list[_Event],
    own: list[str],
    now: datetime,
) -> Record:
    dirs = tuple(sorted({d for d, _, _ in found}))
    if CLAIMS_DIR in dirs:
        fm = next((fm for _, fm, why in found if not why), found[0][1])
        kind = fm.get("type") if isinstance(fm.get("type"), str) else ""
        own.append("being moved by the decider")
        return Record(name, kind, dirs, "moving", fm, "", problems=tuple(own))
    if len(found) > 1:
        own.append(f"the note is in more than one place: {', '.join(d for d, _, _ in found)}")
    own += [f"{d}/: {why}" for d, _, why in found if why]
    valid = next((fm for _, fm, why in found if not why), None)
    if valid is None:
        # its events are kept in the report: nothing says what they did
        own += [f"event {e.name}: the note cannot be read" for e in events]
        kind = found[0][1].get("type")
        kind = kind if isinstance(kind, str) else ""
        return Record(name, kind, dirs, "unreadable", found[0][1], "", problems=tuple(own))
    ordered = sorted(events, key=lambda e: (e.at, e.seq, e.name, e.text))
    state, applied, more = _state(name, valid, dirs, ordered, now)
    return Record(
        name,
        valid["type"],
        dirs,
        state,
        valid,
        _revision(name, valid, applied),
        applied=len(applied),
        problems=(*own, *more),
    )


def _by_import(record: Record, sidecars: set[str], events: list[_Event]) -> bool:
    if record.state != "approved" or not isinstance(record.frontmatter.get("imported"), Mapping):
        return False
    said = {e.data.get("channel") for e in events if e.data.get("decision") == "approve"}
    return not (sidecars | said) & {"relay", "cli"}


def _squash(name: str) -> str:
    """A file or folder name with case, blanks and punctuation taken out."""
    return re.sub(r"[\W_]+", "", name.casefold())


def _stems(names: Iterable[str]) -> list[tuple[str, str]]:
    """(squashed stem, record name) of each record."""
    return [(_squash(name.removesuffix(".md")), name) for name in names]


def _meant(entry: str, stems: list[tuple[str, str]]) -> list[str]:
    """The records an entry or folder of this name may have been meant for."""
    base = _squash(entry)
    return [name for stem, name in stems if stem and stem in base]


def _strays(tree: Tree, stems: list[tuple[str, str]]) -> dict[str, list[str]]:
    """Record name -> the stray entries whose name contains its stem."""
    out: dict[str, list[str]] = {}
    for bad in tree.unreadable:
        for name in _meant(os.path.basename(bad.path), stems):
            out.setdefault(name, []).append(f"{bad.path}: stray entry under this name")
    return out


def _agent_holds(copies: Mapping[str, list[tuple[str, dict[str, Any], str]]]) -> dict[str, str]:
    """The holds that are one agent's own: every copy reads, carries no ``placed_by`` and names
    the same ``profile:``.  Anything else is taken for a person's, which stops everyone."""
    out = {}
    for name, found in copies.items():
        said = {
            fm.get("requesting_agent") if not why and "placed_by" not in fm else None
            for d, fm, why in found
            if d == "holds" or fm.get("type") == "hold"
        }
        who = said.pop() if len(said) == 1 else None
        if isinstance(who, str) and who.startswith("profile:"):
            out[name] = who
    return out


def fold(
    tree: Tree,
    *,
    now: datetime,
    known_targets: Iterable[str] | None = None,
    elsewhere: Collection[str] = (),
    parsed: dict[Source | EventSource, Any] | None = None,
) -> Folded:
    """The state of every record of ``tree`` at ``now`` (timezone-aware).  ``known_targets``
    names the request ids and actions a hold may mean.  A caller that folds part of a tree names
    in ``elsewhere`` the :func:`target_key` of every record it left out, and may keep what each
    file says in ``parsed`` between folds.  No content of a tree makes it raise."""
    if now.tzinfo is None:
        raise ValueError("now is timezone-aware (UTC)")
    known = None if known_targets is None else {target_key(t) for t in known_targets}
    problems: list[str] = []
    stops = _Stops()

    for bad in tree.unreadable:
        problems.append(f"{bad.path}: {bad.why}")
        if bad.holds:
            stops.blockers.add(bad.path)
        if bad.dir in ("incidents", "."):
            stops.recalls.add(bad.path)

    copies: dict[str, list[tuple[str, dict[str, Any], str]]] = {}
    channels: dict[str, set[str]] = {}
    cache = {} if parsed is None else parsed
    for src in sorted(tree.notes, key=lambda s: (s.name, s.dir, s.text or "", s.error)):
        if src not in cache:
            cache[src] = _read_note(src)
        copies.setdefault(src.name, []).append((src.dir, *cache[src]))
        channels.setdefault(src.name, set()).add(src.channel)
    orphaned = any(src.record not in copies for src in tree.events)
    stems = _stems(copies) if tree.unreadable or orphaned else []

    events: dict[str, list[_Event]] = {}
    bad_events = _strays(tree, stems)
    for src in sorted(tree.events, key=lambda s: (s.record, s.name, s.dir, s.text or "", s.error)):
        where = f"{src.dir}/{src.record}: event {src.name}"
        if src.record not in copies:
            problems.append(f"{where}: its note does not exist")
            for name in _meant(src.record.removesuffix(".md"), stems):
                bad_events.setdefault(name, []).append(f"{where}: filed beside this record")
            if src.dir == "holds":
                stops.blockers.add(f"holds/{src.record}")
            continue
        if src not in cache:
            cache[src] = _read_event(src)
        got = cache[src]
        if isinstance(got, str):
            bad_events.setdefault(src.record, []).append(f"event {src.name}: {got}")
        else:
            events.setdefault(src.record, []).append(got)

    records: dict[str, Record] = {}
    for name, found in copies.items():
        try:
            moving = any(d == CLAIMS_DIR for d, _, _ in found)
            for d, fm, why in found:
                stops.copy(name, d, fm, bool(why), moving or len(found) > 1)
            records[name] = _record(
                name, found, events.get(name, []), list(bad_events.get(name, [])), now
            )
            if _by_import(records[name], channels.get(name, set()), events.get(name, [])):
                records[name] = replace(records[name], imported_approval=True)
        except Exception as exc:  # a fault in this module: stop, do not raise
            dirs = tuple(sorted({d for d, _, _ in found}))
            why = f"could not be folded in {', '.join(dirs)} ({type(exc).__name__})"
            records[name] = Record(name, "", dirs, "unreadable", {}, "", problems=(why,))
            stops.blockers.add(name)
            stops.recalls.add(name)

    acks: dict[str, set[str]] = {}
    for name, record in records.items():
        fm = record.frontmatter
        if record.type == "hold" and record.state == "open":
            stops.hold(fm.get("target"), name, f"holds/{name}")
        if record.type == "recall" and record.state == "active":
            stops.recalls.add(name)
        if record.type == "recall-ack" and record.state == "filed" and "incidents" in record.dirs:
            of, who = fm["recall"], fm["requesting_agent"]
            wrong = ""
            if of not in records or records[of].type != "recall":
                wrong = f"there is no recall {of}"
            elif who in acks.setdefault(of, set()):
                wrong = f"a second ack of {of} by {who}"
            else:
                acks[of].add(who)
            if wrong:
                problems.append(f"{name}: {wrong}")

    there = {target_key(name) for name in records}
    for key, names in stops.holds.items():
        if key in there or key in elsewhere:
            continue
        said = ", ".join(sorted(stops.targets[key]))
        if _NOTE_LIKE.match(key):
            why = f"there is no record {said} to hold"
        elif known is None:
            problems.append(f"{', '.join(sorted(names))}: cannot tell whether {said} exists")
            continue
        elif key in known:
            continue
        else:
            why = f"nothing known is called {said}"
        problems.append(f"{', '.join(sorted(names))}: {why}; holds everything")
        stops.blockers.update(f"holds/{n}" for n in names)

    holds = {key: tuple(sorted(n)) for key, n in sorted(stops.holds.items())}
    blockers = tuple(sorted(stops.blockers))
    for name, record in records.items():
        problems += [f"{name}: {p}" for p in record.problems]
        held = record.type != "hold"
        records[name] = replace(
            record,
            own_holds=holds.get(target_key(name), ()) if held else (),
            blockers=blockers if held else (),
            acked_by=tuple(sorted(acks.get(name, ()))),
        )
    return Folded(
        records=records,
        problems=tuple(sorted(problems)),
        holds=holds,
        blockers=blockers,
        active_recalls=tuple(sorted(stops.recalls)),
        agent_holds=_agent_holds(copies),
    )


# ---------------------------------------------------------------- the reader
def _read(path: Path) -> tuple[str | None, str]:
    """(text, "") of a regular file that is not a link, else (None, why)."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        return None, f"cannot be opened ({exc.strerror})"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, "not a regular file"
        with os.fdopen(fd, "rb", closefd=False) as handle:
            data = handle.read(MAX_FILE_BYTES + 1)
        if len(data) > MAX_FILE_BYTES:
            return None, f"larger than {MAX_FILE_BYTES} bytes"
        return data.decode("utf-8"), ""
    except OSError as exc:
        return None, f"cannot be read ({exc.strerror})"
    except UnicodeDecodeError:
        return None, "not UTF-8"
    finally:
        os.close(fd)


def _channel(directory: Path, d: str, name: str) -> str:
    if not d.startswith("decided/"):
        return ""
    text, _ = _read(directory / f"{name}.decision.json")
    try:
        return str(json.loads(text or "")["channel"])
    except (ValueError, KeyError, TypeError):
        return ""


def _listed(name: str) -> bool:
    """Hidden entries are writers' temporary files, but never an events folder or an event."""
    return not name.startswith(".") or name.rstrip().casefold().endswith((".events", ".yml"))


def _entries(path: Path) -> list[str] | str:
    """The names in a directory that is not a link, hidden ones left out (:func:`_listed`);
    else why it cannot be listed."""
    try:
        if not stat.S_ISDIR(path.lstat().st_mode):
            return "not a directory"
        return sorted(n for n in os.listdir(path) if _listed(n))
    except OSError as exc:
        return f"cannot be listed ({exc.strerror})"


def _folder(path: Path, d: str, name: str) -> list[EventSource]:
    """The events of the folder ``name`` in the note directory ``d``."""
    # <stem>.events as the registers have it; <name>.md.events is read too
    record = name.removesuffix(".events").removesuffix(".md") + ".md"
    inside = _entries(path)
    if isinstance(inside, str):  # the record's problem: it may hide a denial
        return [EventSource(d, record, name, None, inside, name)]
    out = []
    for entry in inside:
        text, why = _read(path / entry)
        if not entry.endswith(".yml"):
            text, why = None, "not a .yml event file"
        out.append(EventSource(d, record, entry, text, why, name))
    return out


def read_record(
    root: str | os.PathLike, d: str, name: str
) -> tuple[list[Source], list[EventSource]]:
    """The note ``name`` of the note directory ``d`` and its events there, as
    :func:`read_tree` would read them (for a writer that has just changed one of them)."""
    base = Path(root) / d
    notes = []
    if os.path.lexists(base / name):
        notes.append(Source(d, name, *_read(base / name), _channel(base, d, name)))
    events = []
    for folder in (f"{name.removesuffix('.md')}.events", f"{name}.events"):
        if os.path.lexists(base / folder):
            events += _folder(base / folder, d, folder)
    return notes, events


def read_tree(root: str | os.PathLike) -> Tree:
    """Everything under the records directory ``root`` as :func:`fold` takes it.  Reads only."""
    root = Path(root)
    notes: list[Source] = []
    events: list[EventSource] = []
    bad: list[Unreadable] = []
    if not root.is_dir():
        return Tree(unreadable=(Unreadable(str(root), ".", "no records directory", True),))
    tops = {d.split("/")[0] for d in NOTE_DIRS}
    subs = {d.split("/")[1] for d in ALL_LANES[1:]}
    there: set[str] = set()  # by the parents' listings: a failed stat must not read as absent
    for base, expected in ((".", tops), ("decided", subs)):
        if base != "." and base not in there:
            continue
        names = _entries(root.resolve() if base == "." else root / base)
        if isinstance(names, str):
            bad.append(Unreadable(base, base, names, True))
            there.discard(base)
            continue
        for n in names:
            if base == "." and n == ALIASES_FILE:  # an import's legacy ids, no record
                continue
            path = os.path.normpath(f"{base}/{n}")
            meant = os.path.normpath(f"{base}/{n.casefold()}")
            if n in expected:
                there.add(path)
            elif n.casefold() in expected:  # what it holds is not read
                bad.append(Unreadable(path, meant, f"not {meant}/, which it looks like", True))
            else:
                bad.append(Unreadable(path, base, "not part of the records tree"))
    for d in NOTE_DIRS:
        if d not in there:
            continue  # nothing was filed there yet
        names = _entries(root / d)
        if isinstance(names, str):
            bad.append(Unreadable(d, d, names, True))
            continue
        for name in names:
            path = root / d / name
            if name.endswith(".events"):
                events += _folder(path, d, name)
            elif name.endswith(".md"):
                text, why = _read(path)
                notes.append(Source(d, name, text, why, _channel(root / d, d, name)))
            elif not (d.startswith("decided/") and name.endswith(".decision.json")):
                bad.append(Unreadable(f"{d}/{name}", d, "not a note", d == "holds"))
    claims = root / CLAIMS_DIR
    lanes = any(p.startswith("decided") for p in there)
    if lanes and os.path.lexists(claims):
        try:
            names = sorted(os.listdir(claims))
        except OSError as exc:  # it may hide any note of the lanes, a hold too
            why = f"cannot be listed ({exc.strerror})"
            bad.append(Unreadable(CLAIMS_DIR, CLAIMS_DIR, why, True))
            names = []
        for entry in names:
            claimed = _CLAIMED.fullmatch(entry)
            if claimed:
                notes.append(Source(CLAIMS_DIR, claimed["name"], *_read(claims / entry)))
    return Tree(tuple(notes), tuple(events), tuple(bad))
