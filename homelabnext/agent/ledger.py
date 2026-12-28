# SPDX-License-Identifier: Apache-2.0
"""The fold of the coordinator's fleet ledger (ADR-0035, decisions 2 to 6 and 8): code, not
the model.

:func:`fold` is pure. It takes the ledger's live entries (the stored cursors among them) and what
each source gave after its cursor, and returns one batch of memory updates. No model call, no
network, no clock read (``now`` is an argument): the same input gives the same batch, byte for byte,
whatever the order of the records. :func:`apply` writes a batch as the platform writes a platform
scope (ADR-0037 decision 17), all or nothing, so a refused batch leaves the old cursors. An update
the store reports as ``dropped`` (decisions 10 and 14) is not written, and the cursor still moves.

**Sources read here**, each with a cursor of its own (``cursor-<source>``): the projects change
feed (``changes_since``), the data of finished-job events (``jobs``, as the telemetry store keeps
it), job-started events (``starts``), the controller's job records (``reports``) and the broker's
audit records (``audit``); the last three are read by :mod:`~homelabnext.agent.ledger_sources`.
The caller reads them and hands over each one's records with the cursor that follows them, **a page
at a time**: at most :data:`PAGE_RECORDS` records of a source (``changes_page(cursor,
PAGE_RECORDS)``), so that a page fits a batch, the cursor moves at every fold and only that page's
items stay protected from the caps.

**Runs.** A start opens ``run-<id>``; it never changes a run the ledger already holds, open or
closed. The end closes it. A report's ``pack_id`` and digest are added to its run's value. The
audit trail adds that the run was refused something or needed an approval; either makes it
``keep``. A report or audit record for a run the ledger does not hold is counted
(:attr:`Batch.unattached`). Its source keeps its cursor, so the record comes again, while the
starts or the ends are not read to their end, and while the record is less than
:data:`SEEN_SKEW` old and no start newer than it has been read: the run's start may have been
published after the starts were read. A record dated more than :data:`SEEN_SKEW` ahead of ``now``
holds nothing: it is counted (:attr:`Batch.ahead`). A warm run leaves for the cold tier only while
the starts, the reports and the audit trail are read to their end (or the ledger never read that
source), so what is still to come finds it. A start more than :data:`SEEN_SKEW` older than
``cursor-seen-starts`` (the newest start of an earlier fold that had read them to their end) opens
nothing: it was read then. A start within that hour opens its run, since two may be published out
of order, so a closed run also stays warm until it ended more than an hour before the newest start:
read again, its start finds it. When the ends are read to their end, an open run past
its profile's ``max_runtime_s`` (``limits``; :data:`DEFAULT_RUNTIME_S` for a profile not named) is
marked ``overdue``, and :data:`LOST_AFTER` later it is closed as ``overdue``, class ``keep``. An
end that comes after that replaces it, without counting a reopen.

Of two reports of one run the ledger holds the one of the later job record (``finished_at``),
and without that the larger digest: the same one however the reports are paged.

**Not read:** a work item's assigned profile, last report and ``blocked_on`` stay null: a
``report_result`` names no work item and has no such field.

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

**What a caller must know.** Fold until no source says ``more``: while one does, no run leaves
the warm tier, which grows past its cap until the store's record cap refuses the writes. A jobs or
projects record delivered again after its item left the warm tier counts twice; the cursors are
written with the ledger, so that takes a lost cursor. A denial can be lost when the clocks of two
machines disagree by more than :data:`SEEN_SKEW`.

**Not built:** no profile, timer or right calls this module.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from homelabnext.identity.uid import UID_RE, uid_time
from homelabnext.orchestration.fleet_record import IDS
from homelabnext.projects.model import STATUSES, TERMINAL, Change

from . import ledger_sources as sources
from . import ledger_values as values
from .compiler import VerifiedProfile
from .digest import canonical_json, digest_of
from .errors import AgentError
from .ledger_tiers import Caps, Plan, cite_of, retention, source_of
from .memory import LEDGER_SCOPE, MAX_UPDATES, MemoryStore

__all__ = [
    "DEFAULT_RUNTIME_S",
    "FIELDS",
    "LOST_AFTER",
    "NOTES",
    "PAGE_RECORDS",
    "SCOPE",
    "Batch",
    "Caps",
    "Feed",
    "LedgerError",
    "apply",
    "cycle",
    "entries",
    "fold",
]

SCOPE = LEDGER_SCOPE
#: the reader's own notes; a live key of it that is a ledger key nominates that item
NOTES = "coordinator-notes"
#: the limit of a run whose profile ``limits`` does not name
DEFAULT_RUNTIME_S = 24 * 3600
#: how long past its limit a run waits for its end before it is closed as ``overdue``
LOST_AFTER = timedelta(days=1)
#: what the audit trail and a report add to a value; an open value keeps them until it closes
_REPORT = ("report_digest", "report_pack_id", "report_at")
_CARRIED = ("approval", "denied", *_REPORT)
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
#: the same two marks for the job-started events
SEEN_STARTS = "cursor-seen-starts"
PENDING_STARTS = "cursor-pending-starts"
_MARKS = {"projects": (SEEN, PENDING), "starts": (SEEN_STARTS, PENDING_STARTS)}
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
    #: records that do not fit their schema, as ``<source>:<id or digest>``; they are not read
    misfits: tuple[str, ...] = ()
    #: report and audit records of a run the ledger does not hold
    unattached: int = 0
    #: job records with no answer and audit records with nothing for a ledger value
    nothing: int = 0
    #: starts of runs the ledger does not hold that are not newer than what was read before
    old_starts: int = 0
    #: report and audit records dated past the clock whose run the ledger does not hold
    ahead: int = 0
    #: open runs this batch marked ``overdue``, and closed as ``overdue``
    overdue: int = 0
    lost: int = 0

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
        if self.misfits:
            names = ", ".join(self.misfits[:20])
            out.append(f"{len(self.misfits)} records do not fit their schema: {names}")
        if self.unattached:
            out.append(f"{self.unattached} records name a run the ledger does not hold")
        if self.nothing:
            out.append(f"{self.nothing} records have nothing a ledger value holds")
        if self.ahead:
            out.append(f"{self.ahead} records dated ahead of the clock name no run of the ledger")
        if self.old_starts:
            out.append(f"{self.old_starts} starts older than what was read were ignored")
        if self.overdue:
            out.append(f"{self.overdue} open runs are past their limit and marked overdue")
        if self.lost:
            out.append(f"{self.lost} runs with no end were closed as overdue")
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
    #: a start's own time, to the microsecond
    instant: str = ""


def _value(ident: str, profile: str | None, status: str, at: str | None) -> dict[str, Any]:
    value = dict.fromkeys(FIELDS)
    value.update(id=ident, profile=profile, reopened=0, status=status, tlp=TLP, updated_at=at)
    del value["folded_at"]  # the fold's own time, set when the value is written
    return value


def _project_item(change: Change, latest: str) -> _Item | None:
    uid = change.uid
    if not (isinstance(uid, str) and UID_RE.fullmatch(uid)):
        return None
    uid_time(uid)  # raises for a uid whose time no clock holds: the record is refused here
    status = change.status if change.status in STATUSES else UNKNOWN
    at = sources.when(change.at)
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
    at = sources.when(data.get("finished_at"))
    at = at if at and at <= latest else None
    value = _value(run, profile, status, at)
    # the event says the run has ended, whatever word it has for how
    cites = digest_of({"run_id": run, "outcome": status, "finished_at": at})
    order = (at or "", canonical_json(value))
    return _Item("jobs", values.run_key(run), value, True, cites, at or "", order)


def _start_item(record: Any, latest: str) -> _Item | None:
    got = sources.start(record, latest)
    if got is None:
        return None
    profile = got.profile if len(got.profile) <= 128 else None
    value = _value(got.run, profile, "in_progress", got.at)
    cites = sources.start_cite(got.run, got.at)
    order = (got.at or "", canonical_json(value))
    at = got.at or ""
    own = sources.instant(record.get("time")) if got.at else None
    return _Item("starts", values.run_key(got.run), value, False, cites, at, order, own or "")


def _instant(text: Any) -> str | None:
    """A record time to the microsecond, as it sorts; None when it is no time."""
    found = _STAMP.fullmatch(text) if isinstance(text, str) else None
    if found is None or sources.when(text) is None:
        return None
    return f"{found[1]}.{(found[2] or '')[:6].ljust(6, '0')}Z"


def _stored(plan: Plan, key: str) -> dict[str, Any] | None:
    """The state the ledger holds for an item, open or closed, when it passes."""
    found = (plan.load(p + key) for p in ("", "warm-", "exc-"))
    return next((v for v in found if v is not None), None)


def _before_skew(at: str) -> str:
    """:data:`SEEN_SKEW` before the instant ``at``, as :func:`_instant` writes it; "" for none."""
    if not at:
        return ""
    return (datetime.fromisoformat(at) - SEEN_SKEW).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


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
    if item.source == "starts" and (live or closed):
        return {}, None, False  # a start only opens: it changes no run the ledger holds
    if not item.closed:
        if closed:  # reopened: the closed forms leave at once
            reopened = max([reopened, *(v.get("reopened", 0) for v in prior)]) + 1
        kind = None
        if stored:
            kind = "reopened-warm" if warm in closed else "reopened-exception"
        value = {**item.value, "reopened": reopened}
        value.update({f: held[f] for f in _CARRIED if held.get(f) is not None})
        changes: dict[str, str | None] = dict.fromkeys(closed)
        if {k: v for k, v in held.items() if k != "folded_at"} != value:
            changes[hot] = canonical_json({**value, "folded_at": stamp})
        return changes, kind, False
    status = item.value["status"]
    kind = None
    late = held.get("status") == "overdue"
    if not live and closed:
        # the same end again, or a closed form that fails its schema: leave it
        if not prior or any(v["status"] == status for v in prior):
            return {}, None, False
        # the end of a run that was closed as overdue is its first end, not a reopen
        late = any(v["status"] == "overdue" for v in prior)
        reopened = max(v.get("reopened", 0) for v in prior) + (not late)
        kind = "superseded" if stored else None
    elif not live and not new:
        return None
    # an open value that fails its schema may have hidden a reopen: keep
    linked = late or held.get("approval") or held.get("denied")
    cls = "keep" if (live and not held) or linked else retention(status, reopened)
    chosen = nominated and cls == "count"
    # the run's report, from the open value or from the closed one this end replaces
    have = [v for v in (held, *prior) if v.get("report_digest")]
    best = max(have, key=_rank, default={})
    reported = {f: best[f] for f in _REPORT if best.get(f) is not None}
    value = {
        **item.value,
        **reported,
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


def _rank(value: Mapping[str, Any]) -> tuple[str, str]:
    """Which of two reports of a run is held: the later job record, then the larger digest."""
    return value.get("report_at") or "", value.get("report_digest") or ""


def _attach(plan: Plan, key: str, mark: sources.Mark, stamp: str) -> dict[str, str] | None:
    """The change that adds ``mark`` to the run's value: none when the value has it already, None
    when the ledger holds no value of the run that passes."""
    for name in (key, f"warm-{key}", f"exc-{key}"):
        value = plan.load(name)
        if value is None:
            continue
        fields = dict(mark.fields)
        if "report_digest" in fields and _rank(fields) < _rank(value):
            fields = {f: v for f, v in fields.items() if f not in _REPORT}
        if name == key:
            new = {**value, **fields}
        else:
            # a closed value has no flags: what they say is its class, and an exception is kept
            take = {f for f in fields if f in value or f == "report_at"}
            new = {**value, **{f: fields[f] for f in take}}
            if name.startswith("warm-") and ("approval" in fields or "denied" in fields):
                new["class"] = "keep"
        if new == value:
            return {}
        if not name.startswith("exc-"):
            new["folded_at"] = stamp
        return {name: canonical_json(new)}
    return None


def _cite(key: str, value: str | None, plan: Plan) -> str | None:
    """The source of a value an attached record changed."""
    doc = None if value is None else values.load(key, value)
    if doc is None:
        return None
    if values.tier_of(key) == "hot":
        return sources.start_cite(doc["id"], doc["updated_at"])
    return cite_of(key, doc)


def _expire(
    plan: Plan,
    now: datetime,
    stamp: str,
    limits: Mapping[str, int],
    skip: set[str],
    room: int,
) -> tuple[set[str], int, int]:
    """Mark the open runs past their limit and close those past :data:`LOST_AFTER` more: the keys
    changed, how many were marked and how many closed. What does not fit waits for the next run."""
    touched: set[str] = set()
    marked = lost = 0
    for key in plan.keys("run-", "runx-"):
        value = plan.load(key)
        if key in skip or value is None or value["updated_at"] is None:
            continue
        limit = timedelta(seconds=limits.get(value["profile"], DEFAULT_RUNTIME_S))
        since = datetime.fromisoformat(value["updated_at"])
        since = since if since.tzinfo else since.replace(tzinfo=UTC)
        age = now - since
        if age <= limit:
            continue
        gone = age > limit + LOST_AFTER
        if gone:
            closed = {f: v for f, v in value.items() if f not in ("approval", "denied")}
            closed.update(
                {"class": "keep", "closed_at": stamp, "folded_at": stamp, "status": "overdue"}
            )
            changes = {key: None, f"warm-{key}": canonical_json(closed)}
        elif value["status"] != "overdue":
            changes = {key: canonical_json({**value, "status": "overdue", "folded_at": stamp})}
        else:
            continue
        if plan.size(changes) > room:
            continue
        plan.commit(changes)
        for name, text in changes.items():
            cite = _cite(name, text, plan)
            if cite:
                plan.cites[name] = cite
        touched.add(key)
        lost += gone
        marked += not gone
    return touched, marked, lost


def fold(
    entries: Mapping[str, str],
    *,
    now: datetime,
    projects: Feed | None = None,
    jobs: Feed | None = None,
    starts: Feed | None = None,
    reports: Feed | None = None,
    audit: Feed | None = None,
    limits: Mapping[str, int] | None = None,
    nominated: Iterable[str] = (),
    caps: Caps | None = None,
) -> Batch:
    """The batch that brings the ledger's live ``entries`` up to what the feeds say.

    ``projects`` holds :class:`~homelabnext.projects.model.Change` records, ``jobs`` the ``data``
    of finished-job events, ``starts`` job-started events, ``reports`` controller job records,
    ``audit`` broker audit records. A source that was not read is None: its cursor stays.
    ``limits`` is profile id -> ``budgets.max_runtime_s``. A time more than an hour after ``now``
    is written as null. ``nominated`` holds item keys the coordinator's
    model asks to keep; only the keys are read, and only for items that close in this fold."""
    if now.tzinfo is None:
        raise LedgerError("now must be an aware datetime")
    caps = caps if caps is not None else Caps()
    utc = now.astimezone(UTC)
    stamp = utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    latest = (utc + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    present = f"{stamp[:-1]}.000000Z"
    for name in (mark for pair in _MARKS.values() for mark in pair):
        if name in entries and _instant(entries[name]) is None:
            raise LedgerError(f"{name} is not a time; nothing was folded")
    seen = entries.get(SEEN)
    starts_seen = _instant(entries.get(SEEN_STARTS)) or ""
    feeds = [
        (name, feed, read)
        for name, feed, read in (
            ("starts", starts, _start_item),
            ("jobs", jobs, _job_item),
            ("projects", projects, _project_item),
            ("reports", reports, None),
            ("audit", audit, None),
        )
        if feed is not None
    ]
    since = datetime.fromisoformat(_instant(min(seen, present))) - SEEN_SKEW if seen else None
    items: dict[str, list[_Item]] = {}
    marks_of: dict[str, list[tuple[str, sources.Mark]]] = {}
    misfits: list[str] = []
    nothing = 0
    cursors: dict[str, str] = {}
    read_sources: set[str] = set()
    before = {
        name: max((entries[m] for m in pair if m in entries), default=None)
        for name, pair in _MARKS.items()
    }
    newest = dict(before)
    caught_up: dict[str, bool] = {}
    refused = 0
    for name, feed, read in feeds:
        if feed.cursor == "" and not feed.records:
            continue
        if not (isinstance(feed.cursor, str) and _CURSOR.fullmatch(feed.cursor)):
            raise LedgerError(f"the cursor of {name} is not a position; nothing was folded")
        read_sources.add(name)
        caught_up[name] = not feed.more
        if entries.get(f"cursor-{name}") != feed.cursor:
            cursors[name] = feed.cursor
        for record in feed.records:
            # a memory pass is no run of the agent's: neither its end nor its answer is taken
            if (
                name in ("jobs", "reports")
                and isinstance(record, Mapping)
                and record.get("purpose")
            ):
                nothing += 1
                continue
            # a record no reader can take is counted: it must never stop the other sources
            try:
                if read is None:
                    got = (sources.report if name == "reports" else sources.audit)(record)
                else:
                    got = read(record, latest)
                at = _instant(record.at) if name == "projects" and got else None
            except Exception:
                got = at = None
            if got is None:
                if name in ("projects", "jobs"):
                    refused += 1
                else:
                    misfits.append(sources.name_of(name, record))
                continue
            if read is None:
                if got == sources.NOTHING:
                    nothing += 1
                else:
                    marks_of.setdefault(values.run_key(got.run), []).append((name, got))
                continue
            items.setdefault(got.key, []).append(got)
            at = got.instant if name == "starts" else at
            if at and got.at and (newest[name] is None or at > newest[name]):
                newest[name] = min(at, present)

    # while part of a feed is unread, what is older than its end is not yet known
    marks: dict[str, dict[str, str]] = {}
    for name, (seen_key, pending_key) in _MARKS.items():
        mark = newest.get(name)
        if not mark or name not in caught_up:
            continue
        if caught_up[name] and mark != entries.get(seen_key):
            marks[name] = {seen_key: mark}
        elif not caught_up[name] and mark != before[name]:
            marks[name] = {pending_key: mark}

    def may_leave(key: str) -> bool:
        item = key.split("-", 1)[1]
        if source_of(key) == "jobs" and not all(map(complete, ("starts", "reports", "audit"))):
            return False  # what is still to come of a run must find it here
        if source_of(key) == "jobs" and (floor := _before_skew(newest.get("starts") or "")):
            # a start this near the newest one would open the run again
            value = plan.load(key)
            if value is not None and value["closed_at"][:19] >= floor[:19]:
                return False
        return source_of(key) in read_sources and item not in items and item not in protected

    def complete(name: str) -> bool:
        """Whether nothing of ``name`` is left unread, or the ledger never read it."""
        if name not in given:
            return f"cursor-{name}" not in entries
        return not given[name].more and name not in held

    given = {n: f for n, f, _ in feeds}
    protected = set(marks_of)

    plan = Plan(entries)
    invalid = tuple(
        sorted(k for k in entries if not k.startswith("cursor-") and plan.load(k) is None)
    )
    wanted = {k for k in nominated if isinstance(k, str)}
    # the cursors take their places first: a full batch still moves every source it finishes
    room = MAX_UPDATES - len(cursors) - sum(map(len, marks.values()))
    held: set[str] = set()
    ends = jobs is not None and not jobs.more
    runs_read = ends and starts is not None and not starts.more
    # the newest start read: a record older than it cannot be of a run still unpublished
    horizon = newest.get("starts") or ""
    recent = (utc - SEEN_SKEW).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    ahead_of = (utc + SEEN_SKEW).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    old_below = _before_skew(starts_seen)
    unattached = ahead = old_starts = 0
    deferred = unrecorded = ignored = honoured = nominations_over = 0
    ordered = {key: sorted(found, key=lambda i: i.order) for key, found in items.items()}
    for key in marks_of:
        ordered.setdefault(key, [])
    for key, states in sorted(
        ordered.items(), key=lambda kv: (kv[1][-1].at if kv[1] else "", kv[0])
    ):
        found = sorted(marks_of.get(key, ()), key=lambda m: (m[0], canonical_json(m[1].fields)))
        gave = {i.source for i in states} | {name for name, _ in found}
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
            if item.source == "starts" and now_held is None and "" < item.instant <= old_below:
                old_starts += 1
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
        if found:
            merged = {f: v for _, mark in found for f, v in mark.fields if f not in _REPORT}
            reports = [dict(mark.fields) for name, mark in found if name == "reports"]
            if reports:
                best = max(reports, key=_rank)
                merged.update({f: best[f] for f in _REPORT if f in best})
            mark = sources.Mark(found[0][1].run, tuple(merged.items()))
            change = _attach(trial, key, mark, stamp)
            if change is None:
                for name, m in found:
                    if m.at is not None and m.at > ahead_of:
                        ahead += 1  # no source will reach it: holding would hold for ever
                        continue
                    unattached += 1
                    if not runs_read or (m.at is not None and m.at > recent and m.at >= horizon):
                        held.add(name)
            else:
                trial.commit(change)
                for k, v in change.items():
                    cite = _cite(k, v, trial)
                    if cite:
                        trial.cites.setdefault(k, cite)
                touched.update(change)
        changes = {k: trial.get(k) for k in touched}
        if not any(plan.cost(k, v) for k, v in changes.items()):
            continue
        if deferred or plan.size(changes) > room:
            deferred += 1
            held |= gave
            continue
        plan.removed.update(kinds)
        honoured += chose
        warm = changes.get(f"warm-{key}")
        if honoured >= caps.nominations and not chose and key in wanted:
            nominations_over += bool(warm) and '"class":"count"' in warm
        plan.commit(changes)
        plan.cites.update({k: trial.cites[k] for k in changes if k in trial.cites})

    marked = lost = 0
    if ends and "jobs" not in held:
        ended = {k for k, found in items.items() if any(i.closed for i in found)}
        touched_runs, marked, lost = _expire(plan, utc, stamp, limits or {}, ended, room)
        protected |= touched_runs  # its end may still come: the warm value must be there then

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
    for name, found_marks in marks.items():
        if name not in held:
            positions |= found_marks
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
        misfits=tuple(sorted(misfits)),
        unattached=unattached,
        nothing=nothing,
        old_starts=old_starts,
        ahead=ahead,
        overdue=marked,
        lost=lost,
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


def cycle(
    store: MemoryStore,
    profile: VerifiedProfile,
    *,
    now: datetime,
    caps: Caps | None = None,
    limits: Mapping[str, int] | None = None,
    **feeds: Feed | None,
) -> tuple[Batch, dict[str, Any]]:
    """One fold and its write as the coordinator's reader: the nominated keys are the live keys of
    its :data:`NOTES` scope (a note's value is never read). ``feeds`` as :func:`fold` takes them."""
    nominated = store.read(profile, NOTES)["entries"]
    batch = fold(
        entries(store, profile),
        now=now,
        nominated=tuple(nominated),
        caps=caps,
        limits=limits,
        **feeds,
    )
    return batch, apply(store, profile, batch)
