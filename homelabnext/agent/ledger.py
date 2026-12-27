# SPDX-License-Identifier: Apache-2.0
"""The fold of the coordinator's fleet ledger (ADR-0035, decisions 2 to 6 and 8): code, not
the model.

:func:`fold` is pure. It takes the ledger's live entries (the stored cursors among them) and what
each source gave after its cursor, and returns one batch of memory updates. No model call, no
network, no clock read (``now`` is an argument): the same input gives the same batch, byte for byte,
whatever the order of the records. :func:`apply` writes a batch as the platform writes a platform
scope (ADR-0037 decision 17), all or nothing, so a refused batch leaves the old cursors. An update
the store reports as ``dropped`` (decisions 10 and 14) is not written, and the cursor still moves.

**Sources read here:** the projects change feed (``changes_since``) and the data of finished-job
events (``homelabnext.agent.job.finished``, as the telemetry store keeps it). The caller reads them
and hands over each one's records with the cursor that follows them, **a page at a time**: at most
:data:`PAGE_RECORDS` records of a source (``changes_page(cursor, PAGE_RECORDS)``), so that
a page fits a batch, the cursor moves at every fold and only that page's items stay protected from
the caps.

**Not read yet:** the profiles' ``report_result``\\ s and the broker's audit trail. So a value's
assigned profile (for a work item), last report and ``blocked_on`` are null.

**No free text.** A value is the canonical JSON of a closed object
(:mod:`~homelabnext.agent.ledger_values`, schema ``agent/ledger_value``): ids of an exact form, a
status from a fixed list (else ``unknown``), times, counts and a label. A title, a summary or a
comment of a record is never read. A stored value that fails its schema is named in
:attr:`Batch.invalid` and not repaired: it changes only when a source gives its item a new state.

**Tiers** (:mod:`~homelabnext.agent.ledger_tiers`). An open item has a ``task-`` or ``run-`` key.
When it closes, that key is retired and ``warm-`` and the key is added, with its class. Past the
warm cap entries leave for the cold tier: ``count`` ones into ``rollup-`` counts, ``keep`` ones
into ``exc-`` keys. A reopened item loses its closed forms and counts one more in ``reopened``.

**Every state, in order.** The records of one key are folded one after another, so a feed gives
the same ledger however it is cut into folds (while no cap removes anything between them). A state
older than the stored one is ignored and counted.

**One close, counted once.** A record says an item is closed, not always that it closed now (an
edit of a closed item looks the same). A closed item the ledger does not hold is recorded only if
its uid was made after ``cursor-seen-projects`` less :data:`SEEN_SKEW`: the newest record time of
an earlier fold that had read the feed to its end, never later than that fold's ``now``.
Everything older was read then, and was either open (and so still held) or counted. A first fold
records all. Within the allowance for two clocks that disagree an item is recorded, since counting
one twice does less harm than losing one.

**What a batch cannot hold is counted.** A batch has at most :data:`~homelabnext.agent.memory.
MAX_UPDATES` updates. A source with items left over keeps its old cursor (:attr:`Batch.held`), so
the next run reads the same records and takes the rest. The closed items of this fold's records,
and of a source that was not read, are not removed for a cap, so none is counted twice.

**Not built:** no source opens a ``run-`` key, and nothing marks a run ``overdue``. No profile,
timer or right calls this module.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from homelabnext.identity.uid import UID_RE, uid_time
from homelabnext.orchestration.fleet_record import IDS, time_of
from homelabnext.projects.model import STATUSES, TERMINAL, Change

from . import ledger_values as values
from .compiler import VerifiedProfile
from .digest import canonical_json, digest_of
from .errors import AgentError
from .ledger_tiers import Caps, Plan, retention, source_of
from .memory import LEDGER_SCOPE, MAX_UPDATES, MemoryStore

__all__ = [
    "FIELDS",
    "PAGE_RECORDS",
    "SCOPE",
    "Batch",
    "Caps",
    "Feed",
    "LedgerError",
    "apply",
    "entries",
    "fold",
]

SCOPE = LEDGER_SCOPE
#: the most records of one source a fold should be given: two such pages fit a batch when each
#: item takes two updates, as a close does
PAGE_RECORDS = 15
#: how far the clock that makes uids and the source's clock may disagree
SEEN_SKEW = timedelta(hours=1)
#: the newest record time read from the projects feed; a cursor key, so it is never shown
SEEN = "cursor-seen-projects"
#: the same while the feed is not read to its end yet: it becomes ``SEEN`` there, also when the
#: last page is empty
PENDING = "cursor-pending-projects"
_STAMP = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:\.([0-9]{1,9}))?Z")
#: the whole of an open item's value; a field no source gives is null
FIELDS = (
    "blocked_on",
    "folded_at",
    "id",
    "profile",
    "reopened",
    "report_digest",
    "report_pack_id",
    "status",
    "tlp",
    "updated_at",
)
#: with the lab's own data the ledger's label is the strictest (decision 12)
TLP = "red"
UNKNOWN = "unknown"
#: a finished run's outcomes, as the event's schema lists them
OUTCOMES = ("completed", "failed", "cancelled", "timeout")
_PROFILE = re.compile(r"profile:[a-z][a-z0-9]*(?:-[a-z0-9]+)*")
#: a source's cursor: a position, with no room for a sentence
_CURSOR = re.compile(r"[A-Za-z0-9._:|,+-]{1,2000}")


class LedgerError(AgentError):
    """The fold or its write cannot go on; nothing was written."""


@dataclass(frozen=True)
class Feed:
    """What one source gave after its stored cursor, and the cursor that follows it. An empty
    cursor means the source has no position yet (an empty Markdown store); it gives no records."""

    records: Sequence[Any]
    cursor: str
    #: this page is full and the source may have more
    more: bool = False


@dataclass(frozen=True)
class Batch:
    updates: tuple[dict[str, Any], ...]
    #: items that did not fit; their sources are in ``held`` and give them again
    deferred: int = 0
    #: records with no id of the exact form: they cannot be keyed, now or later
    refused: int = 0
    #: closed items the ledger does not hold and had read before: they were counted then
    unrecorded: int = 0
    #: records older than the state the ledger holds
    ignored: int = 0
    #: sources whose cursor stays where it was
    held: tuple[str, ...] = ()
    #: keys whose stored value failed its schema when the fold began
    invalid: tuple[str, ...] = ()
    #: kind of removal -> how many (see :data:`_REMOVALS`)
    removed: Mapping[str, int] = field(default_factory=dict)
    #: ``(tier, entries, cap)`` for each tier the ledger is over after this batch
    over: tuple[tuple[str, int, int], ...] = ()
    #: nominations left unhonoured because the fold had honoured its limit
    nominations_over: int = 0

    @property
    def lines(self) -> tuple[str, ...]:
        """One line for each kind of removal, each tier over its cap and what was not taken."""
        out = [_REMOVALS[kind].format(n=n) for kind, n in sorted(self.removed.items()) if n]
        if self.unrecorded:
            out.append(f"{self.unrecorded} closed items were read before and not recorded again")
        if self.deferred:
            out.append(f"{self.deferred} items did not fit and will be read again")
        if self.refused:
            out.append(f"{self.refused} records have no id of the exact form and were refused")
        for tier, held, cap in self.over:
            why = " (open items are never removed)" if tier == "hot" else ""
            out.append(f"{tier} tier: {held} entries, over its cap of {cap}{why}")
        if self.invalid:
            out.append(f"{len(self.invalid)} stored values fail their schema and are not shown")
        if self.ignored:
            out.append(f"{self.ignored} states older than the stored one were ignored")
        if self.nominations_over:
            out.append(f"{self.nominations_over} nominations over the limit were ignored")
        return tuple(out)


_REMOVALS = {
    "exceptions-folded": "removed {n} exception keys into rollup counts",
    "reopened-exception": "removed {n} exception keys of reopened items",
    "reopened-warm": "removed {n} warm entries of reopened items",
    "rollups-merged": "merged {n} rollup keys into coarser periods",
    "superseded": "replaced {n} closed entries by a later state of the same item",
    "warm-count": "removed {n} warm entries of class count into rollup counts",
    "warm-keep": "removed {n} warm entries of class keep into exception keys",
}


@dataclass(frozen=True)
class _Item:
    """The latest state one source gives for one key."""

    source: str
    key: str
    value: Mapping[str, Any]
    closed: bool
    cites: str
    at: str
    order: tuple[Any, ...]


def _value(ident: str, profile: str | None, status: str, at: str | None) -> dict[str, Any]:
    value = dict.fromkeys(FIELDS)
    value.update(id=ident, profile=profile, reopened=0, status=status, tlp=TLP, updated_at=at)
    del value["folded_at"]  # the fold's own time, set when the value is written
    return value


def _project_item(change: Change, latest: str) -> _Item | None:
    uid = change.uid
    if not (isinstance(uid, str) and UID_RE.fullmatch(uid)):
        return None
    status = change.status if change.status in STATUSES else UNKNOWN
    at = time_of(change.at)
    value = _value(uid, None, status, at if at and at <= latest else None)
    version = change.version if type(change.version) is int else 0
    order = (version, at or "", canonical_json(value))
    return _Item("projects", f"task-{uid}", value, status in TERMINAL, uid, at or "", order)


def _job_item(data: Mapping[str, Any], latest: str) -> _Item | None:
    run = data.get("run_id") if isinstance(data, Mapping) else None
    if not (isinstance(run, str) and re.fullmatch(IDS["run"], run)):
        return None
    profile = data.get("profile")
    if not (isinstance(profile, str) and len(profile) <= 128 and _PROFILE.fullmatch(profile)):
        profile = None
    status = data.get("outcome")
    status = status if status in OUTCOMES else UNKNOWN
    at = time_of(data.get("finished_at"))
    at = at if at and at <= latest else None
    value = _value(run, profile, status, at)
    # the event says the run has ended, whatever word it has for how
    cites = digest_of({"run_id": run, "outcome": status, "finished_at": at})
    order = (at or "", canonical_json(value))
    return _Item("jobs", values.run_key(run), value, True, cites, at or "", order)


def _instant(text: Any) -> str | None:
    """A record time to the microsecond, as it sorts; None when it is no time."""
    found = _STAMP.fullmatch(text) if isinstance(text, str) else None
    if found is None or time_of(text) is None:
        return None
    return f"{found[1]}.{(found[2] or '')[:6].ljust(6, '0')}Z"


def _stored(plan: Plan, key: str) -> dict[str, Any] | None:
    """The state the ledger holds for an item, open or closed, when it passes."""
    found = (plan.load(p + key) for p in ("", "warm-", "exc-"))
    return next((v for v in found if v is not None), None)


def _older(at: str | None, than: str | None) -> bool:
    return bool(at and than) and at < than[: len(at)]


def _moves(
    plan: Plan, item: _Item, stamp: str, nominated: bool, new: bool
) -> tuple[dict[str, str | None], str | None, bool] | None:
    """What one state of an item changes in the ledger: the changes, the kind of removal among
    them (if any), and whether a nomination was what made it ``keep``. None for a closed item the
    ledger does not hold and may not record (``new`` is false)."""
    hot, warm, exc = item.key, f"warm-{item.key}", f"exc-{item.key}"
    live = plan.get(hot) is not None
    held = plan.load(hot) or {}
    closed = [k for k in (warm, exc) if plan.get(k) is not None]
    prior = [v for k in closed if (v := plan.load(k)) is not None]
    reopened = held.get("reopened", 0)
    stored = any(k in plan.stored for k in closed)
    if not item.closed:
        if closed:  # reopened: the closed forms leave at once
            reopened = max([reopened, *(v.get("reopened", 0) for v in prior)]) + 1
        kind = None
        if stored:
            kind = "reopened-warm" if warm in closed else "reopened-exception"
        value = {**item.value, "reopened": reopened}
        changes: dict[str, str | None] = dict.fromkeys(closed)
        if {k: v for k, v in held.items() if k != "folded_at"} != value:
            changes[hot] = canonical_json({**value, "folded_at": stamp})
        return changes, kind, False
    status = item.value["status"]
    kind = None
    if not live and closed:
        # the same end again, or a closed form that fails its schema: leave it
        if not prior or any(v["status"] == status for v in prior):
            return {}, None, False
        reopened = max(v.get("reopened", 0) for v in prior) + 1
        kind = "superseded" if stored else None
    elif not live and not new:
        return None
    # an open value that fails its schema may have hidden a reopen: keep
    cls = "keep" if live and not held else retention(status, reopened)
    chosen = nominated and cls == "count"
    value = {
        **item.value,
        "class": "keep" if chosen else cls,
        "closed_at": item.value["updated_at"] or stamp,
        "folded_at": stamp,
        "reopened": reopened,
    }
    changes = dict.fromkeys(closed)
    changes[warm] = canonical_json(value)
    if live:
        changes[hot] = None
    return changes, kind, chosen


def fold(
    entries: Mapping[str, str],
    *,
    now: datetime,
    projects: Feed | None = None,
    jobs: Feed | None = None,
    nominated: Iterable[str] = (),
    caps: Caps | None = None,
) -> Batch:
    """The batch that brings the ledger's live ``entries`` up to what the feeds say.

    ``projects`` holds :class:`~homelabnext.projects.model.Change` records, ``jobs`` the ``data``
    of finished-job events. A source that was not read is None: its cursor stays. A time more than
    an hour after ``now`` is written as null. ``nominated`` holds item keys the coordinator's
    model asks to keep; only the keys are read, and only for items that close in this fold."""
    if now.tzinfo is None:
        raise LedgerError("now must be an aware datetime")
    caps = caps if caps is not None else Caps()
    utc = now.astimezone(UTC)
    stamp = utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    latest = (utc + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    present = f"{stamp[:-1]}.000000Z"
    seen = entries.get(SEEN)
    pending = entries.get(PENDING)
    for name, mark in ((SEEN, seen), (PENDING, pending)):
        if mark is not None and _instant(mark) is None:
            raise LedgerError(f"{name} is not a time; nothing was folded")
    feeds = [
        (name, feed, read)
        for name, feed, read in (("jobs", jobs, _job_item), ("projects", projects, _project_item))
        if feed is not None
    ]
    since = datetime.fromisoformat(_instant(min(seen, present))) - SEEN_SKEW if seen else None
    items: dict[str, list[_Item]] = {}
    cursors: dict[str, str] = {}
    read_sources: set[str] = set()
    newest = before = max((m for m in (seen, pending) if m), default=None)
    caught_up = True
    refused = 0
    for name, feed, read in feeds:
        if feed.cursor == "" and not feed.records:
            continue
        if not (isinstance(feed.cursor, str) and _CURSOR.fullmatch(feed.cursor)):
            raise LedgerError(f"the cursor of {name} is not a position; nothing was folded")
        read_sources.add(name)
        if name == "projects":
            caught_up = not feed.more
        if entries.get(f"cursor-{name}") != feed.cursor:
            cursors[name] = feed.cursor
        for record in feed.records:
            item = read(record, latest)
            if item is None:
                refused += 1
                continue
            items.setdefault(item.key, []).append(item)
            at = _instant(record.at) if name == "projects" else None
            if at and item.at and (newest is None or at > newest):
                newest = min(at, present)

    # while part of the feed is unread, what is older than its end is not yet known
    marks: dict[str, str] = {}
    if newest and caught_up and "projects" in read_sources and newest != seen:
        marks[SEEN] = newest
    elif newest and not caught_up and newest != before:
        marks[PENDING] = newest

    def may_leave(key: str) -> bool:
        return source_of(key) in read_sources and key.split("-", 1)[1] not in items

    plan = Plan(entries)
    invalid = tuple(
        sorted(k for k in entries if not k.startswith("cursor-") and plan.load(k) is None)
    )
    wanted = {k for k in nominated if isinstance(k, str)}
    # the cursors take their places first: a full batch still moves every source it finishes
    room = MAX_UPDATES - len(cursors) - len(marks)
    held: set[str] = set()
    deferred = unrecorded = ignored = honoured = nominations_over = 0
    ordered = {key: sorted(found, key=lambda i: i.order) for key, found in items.items()}
    for key, states in sorted(ordered.items(), key=lambda kv: (kv[1][-1].at, kv[0])):
        # a fold that reads the same records again starts after the state it already holds
        have = _stored(plan, key)
        if have is not None:
            same = (have["status"], have["updated_at"])
            for n in range(len(states) - 1, -1, -1):
                if (states[n].value["status"], states[n].value["updated_at"]) == same:
                    states = states[n + 1 :]
                    break
        trial = plan.fork()
        touched: set[str] = set()
        kinds: list[str] = []
        chose = unknown = False
        for item in states:
            now_held = _stored(trial, key)
            if now_held and _older(item.value["updated_at"], now_held["updated_at"]):
                ignored += 1
                continue
            new = item.source != "projects" or since is None
            new = new or uid_time(item.value["id"]) > since
            allowed = honoured < caps.nominations
            moved = _moves(trial, item, stamp, allowed and key in wanted, new)
            if moved is None:
                unknown = True
                continue
            changes, kind, chosen = moved
            trial.commit(changes)
            trial.cites.update(dict.fromkeys(changes, item.cites))
            touched.update(changes)
            chose = chose or chosen
            if kind:
                kinds.append(kind)
        unrecorded += unknown
        changes = {k: trial.get(k) for k in touched}
        if not any(plan.cost(k, v) for k, v in changes.items()):
            continue
        if held or plan.size(changes) > room:
            deferred += 1
            held.add(states[0].source)
            continue
        plan.removed.update(kinds)
        honoured += chose
        warm = changes.get(f"warm-{key}")
        if honoured >= caps.nominations and not chose and key in wanted:
            nominations_over += bool(warm) and '"class":"count"' in warm
        plan.commit(changes)
        plan.cites.update({k: trial.cites[k] for k in changes})

    while plan.step(caps, may_leave, room):
        pass

    updates: list[dict[str, Any]] = []
    adds: list[dict[str, Any]] = []
    for key, value in sorted(plan.changed.items()):
        cost = plan.cost(key, value)
        if not cost:
            continue
        cite = {"sources": [plan.cites[key]]} if key in plan.cites else {}
        base = {"scope": SCOPE, "key": key, **cite}
        if value is None:
            updates.append({**base, "op": "retire"})
            continue
        if values.load(key, value) is None:
            raise LedgerError(f"a value the fold made for {key} fails its schema; nothing folded")
        if cost == 2:
            updates.append({**base, "op": "retire"})
        op = "replace" if cost == 1 and key in entries else "add"
        adds.append({**base, "op": op, "value": value})
    updates += adds
    positions = {f"cursor-{n}": c for n, c in cursors.items() if n not in held}
    if "projects" not in held:
        positions |= marks
    for key, position in sorted(positions.items()):
        op = "replace" if key in entries else "add"
        # a cursor is a position, not provenance: no sources (ADR-0037 decision 17)
        updates.append({"scope": SCOPE, "op": op, "key": key, "value": position})
    tiers = (
        ("hot", len(plan.keys(*values.OPEN_PREFIXES)), caps.hot),
        ("warm", len(plan.keys("warm-")), caps.warm),
        ("cold", len(plan.keys("exc-", "rollup-")), caps.cold),
    )
    return Batch(
        tuple(updates),
        deferred=deferred,
        refused=refused,
        unrecorded=unrecorded,
        ignored=ignored,
        held=tuple(sorted(held)),
        invalid=invalid,
        removed=dict(+plan.removed),
        over=tuple(t for t in tiers if t[1] > t[2]),
        nominations_over=nominations_over,
    )


def entries(store: MemoryStore, profile: VerifiedProfile) -> dict[str, str]:
    """The ledger's live entries, the cursors among them: what :func:`fold` starts from."""
    got = store.read(profile, SCOPE)
    if got["withheld"]:
        raise LedgerError(
            f"{got['withheld']} entries of {SCOPE} are above the profile's TLP ceiling: a fold "
            "that cannot see them would add them again"
        )
    return got["entries"]


def apply(store: MemoryStore, profile: VerifiedProfile, batch: Batch) -> dict[str, Any]:
    """Write ``batch``, all or nothing, with its cursors; the store's result, whose ``dropped``
    names updates a retraction or the closure cap refused (ADR-0037 decisions 10 and 14)."""
    return store.apply_updates(profile, [dict(u) for u in batch.updates], unchecked=True)
