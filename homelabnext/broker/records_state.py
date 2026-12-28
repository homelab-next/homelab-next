# SPDX-License-Identifier: Apache-2.0
"""The broker's kept state of its records tree (ADR-0044 decisions 2, 4 and 6).

A fold of a large tree takes many seconds, so the broker reads the tree once, keeps what each
file says, and folds only what an answer can depend on: every file that may hold or divert
something (``holds/``, ``incidents/``, holds and recalls anywhere, stray entries, events of no
note) and the records asked about.  Expiry and windows are computed on asking.

The broker is the tree's one writer and folds a record again when it writes it.  A change by hand
is seen by a check on each request: the times of the tree's directories and of every file the
answer reads.  A file edited in place that no answer reads is seen at the next start.

When the state cannot be built every answer is :class:`StateUnavailable`, never "go ahead"."""

from __future__ import annotations

import logging
import os
import stat
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext import tlp
from homelabnext._yaml import safe_load
from homelabnext.records import state
from homelabnext.records.notes import DECIDED_LANES, parse_note

from . import grant_for
from . import lanes as _lanes
from .common import _stamp
from .preconditions import exemption

__all__ = [
    "KeptRecords",
    "StateUnavailable",
    "lane_overlaps",
    "records_lanes",
    "stopping_files",
    "tree_problem",
    "tree_problems",
]

log = logging.getLogger(__name__)


class StateUnavailable(Exception):
    """The records tree cannot be folded; the message says why."""


def tree_problem(path: Path, owner: int) -> str:
    """Why ``path`` is not a records tree only the user ``owner`` can reach, else ""."""
    try:
        st = path.lstat()
    except OSError as exc:
        return f"records tree {path} cannot be read ({exc.strerror})"
    if not stat.S_ISDIR(st.st_mode):
        return f"records tree {path} is not a directory"
    if st.st_uid != owner:
        return f"records tree {path} belongs to user {st.st_uid}, not to the broker's ({owner})"
    if stat.S_IMODE(st.st_mode) != 0o700:
        return (
            f"records tree {path} has mode {stat.S_IMODE(st.st_mode):04o}, not 0700: "
            "chmod 700 it as the broker's user, then nobody else reads it"
        )
    return ""


def stopping_files(folded: state.Folded) -> list[str]:
    """What holds everything or counts as an active recall without being an open one."""
    out = [f"{path}: holds everything" for path in folded.blockers]
    for name in folded.active_recalls:
        record = folded.records.get(name)
        if record is None or record.type != "recall" or record.problems:
            out.append(f"{name}: counts as an active recall")
    return out


def _signature(path: Path) -> tuple[int, ...] | None:
    """What tells a changed file from the one that was read.  Known limit: the file system stamps
    times in ticks of a few milliseconds, so an edit in place of the same length, in the tick of the
    broker's own write, is not seen; only the broker's own user can make one."""
    try:
        st = path.lstat()
    except OSError:
        return None
    return (st.st_mode, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def _names(path: Path) -> frozenset[str]:
    """The entries of a directory, without a write's temporary files; empty when not there."""
    try:
        return frozenset(n for n in os.listdir(path) if not n.startswith("."))
    except OSError:
        return frozenset()


#: the states a record ends in: a hold on one would stop nothing
_ENDED = frozenset({"denied", "completed", "released", "resolved", "closed", "expired"})


@dataclass(frozen=True)
class Summary:
    """What a list asks of a record, good from ``since`` to ``until``."""

    dirs: tuple[str, ...]
    state: str
    label: tlp.Label
    blind: frozenset[str] | None  # who filed it, while it is a blind entry that is not closed
    since: datetime
    until: datetime | None
    recall: bool  # a recall or an ack of one: its title and name are words of the incident


class KeptRecords:
    """The records tree ``path``.  ``known`` gives the action names and request ids a hold may
    name; ``may_hold`` says whether an agent may hold the action or request of that name,
    ``hold_spent`` why a hold on one could stop nothing.  One lock: a write is checked and made
    as one."""

    def __init__(
        self,
        path: str | os.PathLike[str],
        *,
        known: Callable[[], Iterable[str]],
        may_hold: Callable[[str, str], bool],
        hold_spent: Callable[[str], tuple[str, str] | None],
        graders: Callable[[], Iterable[str]] = tuple,
        assignees: Callable[[], Iterable[str]] = tuple,
    ):
        self.path = Path(path)
        self.known = known
        self.may_hold = may_hold
        self.hold_spent = hold_spent
        self.graders = graders
        self.assignees = assignees
        self.lock = threading.RLock()
        self.builds = 0
        self._parsed: dict[Any, Any] = {}
        self._runs: dict[Any, tuple] = {}  # a source -> (type, requesting agent, run id)
        self._built = False
        #: one :class:`Summary` a record, kept while its files and its time allow it
        self._summaries: dict[str, Summary] = {}
        self._by_key: dict[str, str] = {}

    # ---------------------------------------------------------------- building
    def _top(self) -> dict[Path, tuple[int, ...] | None]:
        dirs = [self.path, self.path / "decided", self.path / state.CLAIMS_DIR]
        dirs += [self.path / d for d in state.NOTE_DIRS]
        return {d: _signature(d) for d in dirs}

    def _walk(self) -> dict[Path, tuple[int, ...] | None]:
        """The signature of everything under the note directories and the claims."""
        out: dict[Path, tuple[int, ...] | None] = {}
        for d in (*state.NOTE_DIRS, state.CLAIMS_DIR):
            for base, dirs, files in os.walk(self.path / d):
                for name in (*dirs, *files):
                    out[Path(base, name)] = _signature(Path(base, name))
        return out

    def _build(self) -> None:
        self._built = False
        if not os.path.lexists(self.path):
            self.path.mkdir(mode=0o700, parents=True)
            self.path.chmod(0o700)  # whatever the umask says
        problem = tree_problem(self.path, os.geteuid())
        if problem:
            raise StateUnavailable(problem)
        top = self._top()  # before the reads: a change during them is seen at the next check
        listed = {d: _names(d) for d in top}
        sigs = self._walk()
        tree = state.read_tree(self.path)
        notes: dict[str, list[state.Source]] = {}
        events: dict[str, list[state.EventSource]] = {}
        for src in tree.notes:
            notes.setdefault(src.name, []).append(src)
        for event in tree.events:
            events.setdefault(event.record, []).append(event)
        if tree.unreadable or any(record not in notes for record in events):
            self._summaries = {}  # a stray may bear on any record
        elif self._summaries:
            self._summaries = {
                name: summary
                for name, summary in self._summaries.items()
                if notes.get(name) == self._notes.get(name)
                and events.get(name) == self._events.get(name)
            }
        was, parsed = self._parsed, {}
        for src in (*tree.notes, *tree.events):
            if src in was:
                parsed[src] = was[src]
        self._top_sigs, self._sigs, self._listed = top, sigs, listed
        self._unreadable = tree.unreadable
        self._notes, self._events, self._parsed = notes, events, parsed
        self._keys = Counter(state.target_key(n) for n in notes)
        self._by_key = {state.target_key(n): n for n in notes}
        self._always: set[str] = set()
        for name in notes:
            self._classify(name)
        self.builds += 1
        self._built = True

    def _classify(self, name: str) -> None:
        """Whether the note ``name`` can stop something besides itself."""
        self._always.discard(name)
        sources = self._notes.get(name, [])
        tree = state.Tree(tuple(sources), tuple(self._events.get(name, ())))
        got = state.fold(
            tree, now=datetime.min.replace(tzinfo=UTC), parsed=self._parsed, elsewhere=self._keys
        )
        stops = any(s.dir in ("holds", "incidents") for s in sources)
        stops = stops or any(self._parsed[s][0].get("type") in ("hold", "recall") for s in sources)
        if stops or name in got.blockers:  # (the last: a record the fold cannot fold)
            self._always.add(name)

    # ---------------------------------------------------------------- staying current
    def _files(self, names: Iterable[str]) -> Iterable[Path]:
        for name in names:
            for src in self._notes.get(name, ()):
                if src.dir == state.CLAIMS_DIR:
                    continue  # its directory's time says when it goes
                yield self.path / src.dir / name
            for event in self._events.get(name, ()):
                folder = self.path / event.dir / event.folder
                yield folder
                if event.name != event.folder:
                    yield folder / event.name

    def _orphans(self) -> set[str]:
        return {record for record in self._events if record not in self._notes}

    def _current(self, names: Iterable[str]) -> None:
        """Build, or build again when the tree is not the one that was read."""
        try:
            # what can stop is listed too: a directory's time is coarse, its names are not
            stops = (self.path / "holds", self.path / "incidents")
            if (
                self._built
                and self._top() == self._top_sigs
                and all(_names(d) == self._listed[d] for d in stops)
            ):
                subset = self._always | self._orphans() | set(names)
                odd = (self.path / u.path for u in self._unreadable)
                read = [*self._files(subset), *(p for p in odd if p in self._sigs)]
                if all(_signature(p) == self._sigs.get(p) for p in read):
                    return
            self._build()
        except StateUnavailable:
            raise
        except Exception as exc:  # whatever it is, the answer is a refusal
            self._built = False
            log.exception("the records state could not be built")
            raise StateUnavailable(
                f"the records tree could not be read ({type(exc).__name__})"
            ) from None

    def _refresh(self, d: str, name: str) -> None:
        """Read one record again after the broker's own write in ``d``.  Only what the write
        changed gets a new signature: every other directory keeps the one from before it, so
        what a person put there meanwhile is found at the next question."""
        written = self.path / d
        folder = f"{name.removesuffix('.md')}.events"
        # signed before they are read: a change during the reads is seen at the next question
        early = (written / name, written / folder)
        before = {path: _signature(path) for path in early}
        fresh, events = state.read_record(self.path, d, name)
        notes = [s for s in self._notes.get(name, []) if s.dir != d] + fresh
        if name not in self._notes and notes:
            self._keys[state.target_key(name)] += 1
            self._by_key[state.target_key(name)] = name
        self._summaries.pop(name, None)
        self._notes[name] = notes
        self._events[name] = [e for e in self._events.get(name, []) if e.dir != d] + events
        if not self._events[name]:
            del self._events[name]
        for path in self._files([name]):
            self._sigs[path] = before[path] if path in before else _signature(path)
        self._classify(name)
        # the written directory, and the root when the write made the directory: new signatures,
        # unless more than the broker's own entry is there now
        for where, made in ((written, {name, folder}), (self.path, {d})):
            signed, names = _signature(where), _names(where)
            added = names - self._listed[where]
            if added <= made and self._listed[where] <= names:
                self._top_sigs[where], self._listed[where] = signed, names
            else:
                self._built = False

    # ---------------------------------------------------------------- asking
    def _subtree(self, names: Iterable[str], extra: tuple = ()) -> state.Tree:
        subset = self._always | self._orphans() | set(names)
        notes = tuple(s for n in subset for s in self._notes.get(n, ()))
        events = tuple(e for n in subset for e in self._events.get(n, ()))
        notes += tuple(s for s in extra if isinstance(s, state.Source))
        events += tuple(s for s in extra if isinstance(s, state.EventSource))
        return state.Tree(notes, events, self._unreadable)

    def _fold(self, names: Iterable[str], now: datetime, extra: tuple = ()) -> state.Folded:
        return state.fold(
            self._subtree(names, extra),
            now=now,
            known_targets=self.known(),
            elsewhere=self._keys,
            parsed=dict(self._parsed) if extra else self._parsed,
        )

    def fold(self, names: Iterable[str] = (), *, now: datetime) -> state.Folded:
        """The fold of what bears on ``names``: their records, every hold and recall."""
        names = tuple(names)
        with self.lock:
            self._current(names)
            return self._fold(names, now)

    def may_proceed(
        self,
        name: str | None,
        *,
        now: datetime,
        action: str | None = None,
        request: str | None = None,
    ) -> tuple[str, ...]:
        """:meth:`homelabnext.records.state.Folded.may_proceed` on the tree as it is now."""
        folded = self.fold([name] if name else [], now=now)
        return folded.may_proceed(name, action=action, request=request)

    def deconflicted(self, actor: str, target: Any, *, now: datetime) -> bool:
        """``actor`` has an active, clear ledger entry that names ``target``."""
        with self.lock:
            self._current(())
            names = [
                name
                for name, sources in self._notes.items()
                if any(s.dir == "deconfliction" for s in sources)
            ]
            folded = self.fold(names, now=now)
        return any(
            record.type == "deconfliction"
            and record.dirs == ("deconfliction",)
            and record.clear
            and record.frontmatter["requesting_agent"] == actor
            and target in record.frontmatter["targets"]
            for record in (folded.records[name] for name in names)
        )

    def fresh(self, keys: set[str], *, now: datetime) -> dict[str, Summary]:
        """The summaries of the records whose :func:`~homelabnext.records.state.target_key` is
        in ``keys``, their files looked at first: one changed by hand is read again."""
        with self.lock:
            names = [self._by_key[k] for k in self._by_key.keys() & keys]
            self._current(names)
            return self.summaries(names, now=now)

    def summaries(self, names: Iterable[str], *, now: datetime) -> dict[str, Summary]:
        """The :class:`Summary` of each of ``names`` that is there, as of the last fold; only
        those not kept, or whose state has moved with the time, are folded.  Under
        :attr:`lock`, after :meth:`fold`."""
        out, stale = {}, []
        for name in names:
            kept = self._summaries.get(name)
            if kept is not None and kept.since <= now and (kept.until is None or now < kept.until):
                out[name] = kept
            elif name in self._notes:
                stale.append(name)
        if stale:
            records = self._fold(stale, now).records
            for name in stale:
                out[name] = self._summaries[name] = self._summarise(records[name], now)
        return out

    def _summarise(self, record: state.Record, now: datetime) -> Summary:
        fronts = self.fronts(record.name)
        # a copy that cannot be read has no label, so it is the strictest one
        label = tlp.strictest(
            tlp.read(None if why else fm.get("tlp")).value for _, fm, why in fronts
        )
        blind: frozenset[str] | None = None
        authors = {
            str(fm.get("requesting_agent", ""))
            for d, fm, _ in fronts
            if (d == "deconfliction" or fm.get("type") == "deconfliction")
            and fm.get("blind") is not False
        }
        if authors and record.state != "closed":
            blind = frozenset(authors)
        said = [v for _, fm, _ in fronts for v in fm.values()]
        said += [e.data.get("at") for e in self.events(record.name)]
        times = [t for t in map(state._time, said) if t is not None and t >= now]
        dirs = tuple(record.dirs)
        recall = "incidents" in dirs or any(
            fm.get("type") in ("recall", "recall-ack") for _, fm, _ in fronts
        )
        return Summary(dirs, record.state, label, blind, now, min(times, default=None), recall)

    def sources(self) -> Mapping[str, list[state.Source]]:
        """Each record's files, as of the last fold.  Read under :attr:`lock`."""
        return self._notes

    def fronts(self, name: str) -> list[tuple[str, dict[str, Any], str]]:
        """(directory, front matter, why it is not valid or "") of each copy of ``name``."""
        return [
            (s.dir, *(self._parsed.get(s) or state._read_note(s)))
            for s in self._notes.get(name, ())
        ]

    def events(self, name: str) -> list[Any]:
        """The record's events that can be read."""
        read = (self._parsed.get(s) or state._read_event(s) for s in self._events.get(name, ()))
        return [e for e in read if not isinstance(e, str)]

    # ---------------------------------------------------------------- writing
    def changed(self) -> None:
        """Files were moved: build again at the next question."""
        with self.lock:
            self._built = False

    def wrote(self, d: str, name: str) -> None:
        """The record ``name`` of ``d`` was written by the broker."""
        with self.lock:
            self._refresh(d, name)

    def alias(self, name: str) -> str:
        """The record an imported legacy id stands for, else ``name`` as it is."""
        if name.endswith(".md"):
            return name
        try:
            path = self.path / state.ALIASES_FILE
            found = safe_load(path.read_text(encoding="utf-8"))["aliases"].get(name)
        except Exception:  # no file, or one that cannot be read: the name is what was asked
            return name
        return found if isinstance(found, str) else name

    def with_extra(self, names: Iterable[str], now: datetime, extra) -> state.Folded:
        """The fold as it would be once ``extra`` (a note or an event) were written."""
        with self.lock:
            return self._fold(tuple(names), now, (extra,))

    def event_file(self, d: str, record: str, data: Mapping[str, Any]) -> tuple[str, str, str]:
        """(file name, events folder, text) the event ``data`` on ``record`` would be."""
        when = datetime.fromisoformat(data["at"])
        with self.lock:
            n = state.next_sequence(self._events.get(record, ()), when)
        source = _as_source(d, record, data, n)
        return source.name, source.folder, source.text

    def write_note(
        self,
        lane: _lanes.Lane,
        data_root: Path,
        actor: str,
        params: Mapping[str, Any],
        now: str,
        *,
        key: bytes,
        at: float,
        ledger: Path,
    ) -> dict[str, Any]:
        """:func:`homelabnext.broker.lanes.write` of a note, once the note folded with the tree
        as it is stops nothing but what it says."""
        parts, name, data = _lanes._target(lane, actor, params, now, key)
        d = parts[-1]
        with self.lock:
            self._current([name])
            if name in self._notes:
                raise _lanes.LaneError(
                    "lane-exists", f"{name} already exists; file the note under another slug"
                )
            when = datetime.fromisoformat(now)
            text = data.decode("utf-8")
            fm = parse_note(text)[0]
            to = fm.get("assigned_to")
            if fm["type"] == "task" and f"profile:{to}" not in set(self.assignees()):
                raise _lanes.LaneError(
                    "task-assignee-unknown",
                    f"assigned_to: the manifest maps no profile:{to}",
                    "invalid",
                )
            blind = fm["type"] == "deconfliction" and fm.get("blind") is not False
            if blind and not self._tasked(actor, fm, when):
                raise _lanes.LaneError(
                    "deconfliction-blind-untasked",
                    "a blind entry names, in related, an open task that is assigned to you, covers "
                    "its targets and is a grader's or approved by a person",
                )
            if fm["type"] == "hold":
                real = self.held_thing(str(fm["target"]))
                if real is None:
                    raise _lanes.LaneError(
                        "hold-target-unknown",
                        f"there is no record, request or action called {fm['target']!r}",
                        "invalid",
                    )
                if not self._agent_may_hold(actor, real):
                    raise _lanes.LaneError(
                        "hold-target-not-allowed",
                        f"{actor} may hold what it wrote or is assigned, or a gated action it "
                        f"is granted, not {fm['target']!r}",
                    )
                if spent := self.spent_hold(real, fm.get("until"), now=when):
                    raise _lanes.LaneError(*spent, "invalid")
                if real != fm["target"]:  # filed in the spelling of the thing it names
                    params = {**params, "note": {**params["note"], "target": real}}
                    text = _lanes._target(lane, actor, params, now, key)[2].decode("utf-8")
            before = self._fold([name], when)
            after = self._fold([name], when, (state.Source(d, name, text),))
            wrong = _worse(before, after)
            record = after.records[name]
            if wrong or record.problems or record.state == "unreadable":
                why = "; ".join(wrong or record.problems)
                raise _lanes.LaneError("lane-content-invalid", f"note: {why}", "invalid")
            written = _lanes.write(
                lane, data_root, actor, params, now, key=key, at=at, ledger=ledger
            )
            self._refresh(d, name)
            return written

    def _tasked(self, actor: str, entry: Mapping[str, Any], now: datetime) -> bool:
        """``entry`` names in ``related`` a task that asks ``actor`` for it (ADR-0044 decision
        9): assigned to ``actor``, not over, every target of the entry among its ``targets``,
        and either a grader's own open task or one a person approved."""
        names = [str(r).rsplit("/", 1)[-1] for r in entry.get("related") or ()]
        self._current(names)
        records = self._fold(names, now).records
        graders = set(self.graders())
        for got in filter(None, map(records.get, names)):
            fm = got.frontmatter
            if got.type != "task" or got.problems:
                continue
            if "decided/approved" in got.dirs:
                asked = got.state == "approved"
            else:
                asked = got.state == "open" and fm.get("requesting_agent") in graders
            expires, targets = state._time(fm.get("expires")), fm.get("targets")
            if (
                asked
                and f"profile:{fm.get('assigned_to')}" == actor
                and expires is not None
                and now < expires
                and isinstance(targets, list)
                and all(t in targets for t in entry.get("targets") or ())
            ):
                return True
        return False

    def held_thing(self, target: str) -> str | None:
        """The one thing ``target`` names, folded as the fold compares targets, in its own
        spelling: a record, else an action or a request id.  None when there is none."""
        key = state.target_key(target)
        with self.lock:
            self._current(())
            for names in (self._notes, self.known()):
                found = sorted(n for n in names if state.target_key(n) == key)
                if found:
                    return target if target in found else found[0]
        return None

    def spent_hold(self, real: str, until: Any, *, now: datetime) -> tuple[str, str] | None:
        """(reason, why) when a hold on ``real`` until ``until`` could stop nothing from the
        next request on, else None."""
        ends = None if until is None else state._time(until)
        if ends is not None and ends <= now:
            return "records-hold-spent", "a hold until a time that is past would stop nothing"
        with self.lock:
            if real not in self._notes:
                return self.hold_spent(real)
            was = self.fold([real], now=now).records[real].state
        if was in _ENDED:
            return "records-hold-spent", f"a hold would stop nothing: {real} is {was}"
        return None

    def run_has_finding(self, actor: str, run_id: str) -> bool:
        """Whether a finding of ``actor``'s run ``run_id`` is in the tree, wherever a person
        has moved it since.  Raises :class:`StateUnavailable` when a file that may be it cannot
        be read."""
        slug = f"-{actor.removeprefix('profile:')}-"
        unknown = "cannot be read: whether this run has filed its finding is not known"
        with self.lock:
            self._current(())
            for odd in self._unreadable:
                if odd.dir not in ("findings", "inbox", *DECIDED_LANES):
                    continue
                if odd.path == odd.dir or Path(odd.path).name[10:].startswith(slug):
                    raise StateUnavailable(f"{odd.path} {unknown}")
            for name, sources in self._notes.items():
                if not name[10:].startswith(slug):
                    continue
                for src in sources:
                    got = self._runs.get(src)
                    if got is None:
                        front, problem = self._parsed.get(src) or state._read_note(src)
                        if problem and not front.get("type"):
                            raise StateUnavailable(f"{src.dir}/{name} {unknown}")
                        keys = ("type", "requesting_agent", "run_id")
                        got = self._runs[src] = tuple(front.get(k) for k in keys)
                    if got == ("finding", actor, run_id):
                        return True
        return False

    def _agent_may_hold(self, actor: str, target: str) -> bool:
        """Whether the agent ``actor`` may hold ``target``: a record it wrote or is assigned, its
        own request, or an action it is granted -- never one that a hold must not stop."""
        key = state.target_key(target)
        sources = [s for name in self._notes if state.target_key(name) == key
                   for s in self._notes[name]]  # fmt: skip
        if not sources:
            return self.may_hold(actor, target)
        slug = actor.removeprefix("profile:")
        for src in sources:
            front = (self._parsed.get(src) or state._read_note(src))[0]
            if front.get("requesting_agent") != actor and front.get("assigned_to") != slug:
                return False
        return True

    def write_event(
        self,
        lane: _lanes.Lane,
        data_root: Path,
        actor: str,
        params: Mapping[str, Any],
        now: str,
        *,
        key: bytes,
        at: float,
        ledger: Path,
    ) -> dict[str, Any]:
        """Append one event to a record of the lane's directory, once the fold applies it."""
        data = _lanes.event_data(lane, actor, params, now)
        record, d = params["record"], lane.record_dir
        with self.lock:
            self._current([record])
            if not any(s.dir == d for s in self._notes.get(record, ())):
                raise _lanes.LaneError("record-not-found", f"there is no record {d}/{record}")
            when = datetime.fromisoformat(now)
            before = self._fold([record], when)
            n = state.next_sequence(self._events.get(record, ()), when)
            after = self._fold([record], when, (_as_source(d, record, data, n),))
            wrong = _worse(before, after)
            if wrong or after.records[record].applied != before.records[record].applied + 1:
                why = "; ".join(wrong) or "it would not take effect"
                raise _lanes.LaneError(_event_reason(why), f"{record}: {why}")
            written = _lanes.write_event(
                lane, data_root, actor, record, data, n=n, at=at, ledger=ledger, key=key
            )
            self._refresh(d, record)
            return written


def _as_source(d: str, record: str, data: Mapping[str, Any], n: int):
    """The event as :func:`homelabnext.records.state.read_tree` would read it once written."""
    from homelabnext.registers.events import event_name, render_event

    name = event_name(data, datetime.fromisoformat(data["at"]), n)
    folder = f"{record.removesuffix('.md')}.events"
    return state.EventSource(d, record, name, render_event(data), "", folder)


def _worse(before: state.Folded, after: state.Folded) -> list[str]:
    """What the second fold reports or stops that the first did not."""
    out = [p for p in after.problems if p not in before.problems]
    out += [f"{b} would hold everything" for b in after.blockers if b not in before.blockers]
    had = before.active_recalls
    out += [f"{r} would be an active recall" for r in after.active_recalls if r not in had]
    return out


def _event_reason(why: str) -> str:
    for words, reason in (
        ("record-event-not-allowed", "record-event-not-allowed"),
        ("record-revision-conflict", "record-revision-conflict"),
        ("but the record is already", "record-state-conflict"),
    ):
        if words in why:
            return reason
    return "record-event-invalid"


# ---------------------------------------------------------------- the manifest and the service
def records_lanes(manifest: Mapping[str, Any]) -> list[_lanes.Lane]:
    """The manifest's lanes; with a ``records`` lane among them the records inbox has its
    lifecycle's checks too."""
    lanes = [_lanes.Lane.from_doc(ld) for ld in manifest.get("lanes", [])]
    if any(lane.kind == "records" for lane in lanes):
        lanes = [replace(a, lifecycle=True) if a.record_dir else a for a in lanes]
    return lanes


def tree_problems(lanes: Sequence[_lanes.Lane]) -> list[str]:
    """With a ``records`` lane there is one records tree: every records lane has its root."""
    if not any(a.kind == "records" for a in lanes):
        return []
    roots = sorted({a.root for a in lanes if a.record_dir})
    if len(roots) > 1:
        return [f"lanes: records lanes share one records tree, not {', '.join(roots)}"]
    return []


def lane_overlaps(lanes: Sequence[_lanes.Lane]) -> list[str]:
    """Two lanes whose roots are the same directory, or one inside the other, are refused: each
    would keep its own quota, share and write rate over the same files (an actor writing through
    both would get two of each), and one lane's actor directories could collide with the
    other's (a profile slug ``inbox``)."""
    out = []
    for i, a in enumerate(lanes):
        for b in lanes[i + 1 :]:
            pa, pb = a.root.split("/"), b.root.split("/")
            # two records lanes (the inbox's included) are apart by their directory
            if "records" in (a.kind, b.kind) and a.record_dir and b.record_dir:
                pa, pb = [*pa, a.record_dir], [*pb, b.record_dir]
            n = min(len(pa), len(pb))
            if pa[:n] == pb[:n]:
                out.append(f"lanes: {a.name} ({a.root}) and {b.name} ({b.root}) overlap")
    return out


class _RecordsMixin:
    """What :class:`~homelabnext.broker.service.BrokerService` does with a ``records`` lane."""

    def _open_records(self) -> KeptRecords | None:
        """The kept state of the manifest's records tree (ADR-0044); None without a ``records``
        lane.  A move that crashed is settled first: this process is the tree's one writer."""
        root = next((a.root for a in self._lanes.values() if a.kind == "records"), None)
        if root is None:
            return None
        from homelabnext.records.decider import recover_claims

        records = KeptRecords(
            self.data_root / root,
            known=self._hold_targets,
            may_hold=self._may_hold,
            hold_spent=self._hold_spent,
            graders=lambda: (self._view().get("deconfliction") or {}).get("graders", ()),
            assignees=self._mapped_profiles,
        )
        #: the request ids, listed again when their directory changes
        self._request_ids: tuple[int, tuple[str, ...]] = (-1, ())
        # an action a hold names stays known when the manifest drops it
        self._known_actions = self.state.known_actions(
            a["action"] for a in self.manifest["actions"]
        )
        try:
            for line in recover_claims(records.path):
                log.warning("records: %s", line)
            # the whole tree is read and summed here, before anything is served
            records.fold(now=self._now())
            with records.lock:
                records.summaries(records.sources(), now=self._now())
        except Exception as exc:  # the broker starts; what cannot be read is refused when asked
            log.error("records: %s; gated requests and records writes are refused", exc)
        return records

    def _mapped_profiles(self) -> set[str]:
        """The profiles an agent answers to: those the manifest maps a caller to, and with
        ``dev_identity`` every granted one, which the command line may then act as."""
        view = self._view()
        known = {c["profile"] for c in view.get("callers", ())}
        if view.get("dev_identity"):
            known |= {g["profile"] for g in view.get("grants", ())}
        return known

    def _may_hold(self, actor: str, target: str) -> bool:
        """An agent's hold on an action or a request (ADR-0044 decision 6): its own request, or
        an action it is granted; never a lane write or a stop, which no agent may stop."""
        stored = self.state.get_request(target)
        if stored and stored["request"]["actor"] != actor:
            return False
        action, why = self._stop_exemption(target)
        if why:
            return False
        return stored is not None or grant_for(self._view(), actor, action) is not None

    def _stop_exemption(self, target: str) -> tuple[str, str]:
        """(the action behind the action or request ``target``, why a hold does not stop it)."""
        stored = self.state.get_request(target)
        action = stored["request"]["action"] if stored else target
        entry = next((a for a in self._view()["actions"] if a["action"] == action), None)
        return action, exemption(entry or {"action": action})

    def _hold_spent(self, target: str) -> tuple[str, str] | None:
        """(reason, why) when a hold on the action or request ``target`` could stop nothing."""
        action, why = self._stop_exemption(target)
        if why:
            return "records-hold-exempt", f"a hold would not stop {action}: {why}"
        if self.state.get_request(target) is None:
            return None
        was = self.state.state_of(target)
        if was == "pending":  # approved and not run is pending too
            return None
        return "records-hold-spent", f"a hold would stop nothing: request {target} is {was}"

    def _hold_targets(self) -> set[str]:
        """What a hold may name besides a record: an action or a request id."""
        where = self.state.root / "requests"
        changed = where.stat().st_mtime_ns
        if changed != self._request_ids[0]:
            # a file system's clock is coarse: a time this fresh may not move at the next file
            fresh = time.time_ns() - changed < 1_000_000_000  # hermetic: allow file times
            found = tuple(p.stem for p in where.glob("*.json"))
            self._request_ids = (-1 if fresh else changed, found)
        return {*self._known_actions, *self._request_ids[1]}

    def _proposal_created(self, request: Mapping[str, Any], note: Mapping[str, Any], path: str):
        data = {
            "proposal_id": Path(path).stem,
            "note": path,
            "requesting_agent": request["actor"],
            "risk": note["risk"],
            "summary": str(note.get("title", ""))[:300],
        }
        if note.get("affects"):
            data["affects"] = list(note["affects"])
        self._emit(
            "homelabnext.proposal.created", data, request["request_id"], key=f"proposal:{path}"
        )

    def _file_note(
        self, lane: _lanes.Lane, request: Mapping[str, Any], args: Mapping[str, Any]
    ) -> dict[str, Any]:
        at = self._now()
        kw = {"at": at.timestamp(), "ledger": self._ledger(), "key": self._name_key()}
        actor, created = request["actor"], request["created"]
        return self._records.write_note(lane, self.data_root, actor, args, created, **kw)

    def _write_lane(
        self, lane: _lanes.Lane, request: Mapping[str, Any], args: Mapping[str, Any]
    ) -> dict[str, Any]:
        actor, at = request["actor"], self._now()
        kw = {"at": at.timestamp(), "ledger": self._ledger(), "key": self._name_key()}
        if lane.kind == "records" and "record" in args:
            # an event is dated when it lands, not when its request was made
            return self._records.write_event(lane, self.data_root, actor, args, _stamp(at), **kw)
        if self._records is not None and lane.record_dir:
            return self._write_gated(lane, request, args)
        return _lanes.write(lane, self.data_root, actor, args, request["created"], **kw)
