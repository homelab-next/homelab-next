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
and hands over each one's records with the cursor that follows them.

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

**What a batch cannot hold is counted.** A batch has at most :data:`~homelabnext.agent.memory.
MAX_UPDATES` updates. A source with items left over keeps its old cursor (:attr:`Batch.held`), so
the next run reads the same records and takes the rest. The closed items of a held or unread
source are not removed for a cap until its cursor moves, so none is counted twice.

**Not built:** no source opens a ``run-`` key, and nothing marks a run ``overdue``. No profile,
timer or right calls this module.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from homelabnext.identity.uid import UID_RE
from homelabnext.orchestration.fleet_record import IDS, time_of
from homelabnext.projects.model import STATUSES, TERMINAL, Change

from . import ledger_values as values
from .compiler import VerifiedProfile
from .digest import canonical_json, digest_of
from .errors import AgentError
from .ledger_tiers import Caps, Plan, retention
from .memory import MAX_UPDATES, MemoryStore

__all__ = [
    "FIELDS",
    "SCOPE",
    "Batch",
    "Caps",
    "Feed",
    "LedgerError",
    "apply",
    "entries",
    "fold",
]

SCOPE = "fleet-ledger"
#: the whole of an open item's value; a field no source gives is null
FIELDS = (
    "blocked_on",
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


@dataclass(frozen=True)
class Batch:
    updates: tuple[dict[str, Any], ...]
    #: items that did not fit; their sources are in ``held`` and give them again
    deferred: int = 0
    #: records with no id of the exact form: they cannot be keyed, now or later
    refused: int = 0
    #: records of a closed item the ledger does not hold that say no close (an edit of it)
    unrecorded: int = 0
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
        for tier, held, cap in self.over:
            why = " (open items are never removed)" if tier == "hot" else ""
            out.append(f"{tier} tier: {held} entries, over its cap of {cap}{why}")
        if self.invalid:
            out.append(f"{len(self.invalid)} stored values fail their schema and are not shown")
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
    #: the records say the item was closed or made, not only edited
    ended: bool
    cites: str
    at: str
    order: tuple[Any, ...]


def _value(ident: str, profile: str | None, status: str, at: str | None) -> dict[str, Any]:
    value = dict.fromkeys(FIELDS)
    value.update(id=ident, profile=profile, reopened=0, status=status, tlp=TLP, updated_at=at)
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
    closed, ended = status in TERMINAL, change.op in ("created", "closed")
    return _Item("projects", f"task-{uid}", value, closed, ended, uid, at or "", order)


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
    return _Item("jobs", values.run_key(run), value, True, True, cites, at or "", order)


def _moves(
    plan: Plan, item: _Item, stamp: str, nominated: bool
) -> tuple[dict[str, str | None], str | None, bool]:
    """What ``item`` changes in the ledger: the changes, the kind of removal among them (if any),
    and whether a nomination was what made it ``keep``."""
    hot, warm, exc = item.key, f"warm-{item.key}", f"exc-{item.key}"
    live = plan.get(hot) is not None
    held = plan.load(hot) or {}
    closed = [k for k in (warm, exc) if plan.get(k) is not None]
    prior = [v for k in closed if (v := plan.load(k)) is not None]
    reopened = held.get("reopened", 0)
    if not item.closed:
        if closed:  # reopened: the closed forms leave at once
            reopened = max([reopened, *(v.get("reopened", 0) for v in prior)]) + 1
        kind = None
        if closed:
            kind = "reopened-warm" if warm in closed else "reopened-exception"
        value = canonical_json({**item.value, "reopened": reopened})
        return {**dict.fromkeys(closed), hot: value}, kind, False
    status = item.value["status"]
    kind = None
    if not live and closed:
        # the same end again, or a closed form that fails its schema: leave it
        if not prior or any(v["status"] == status for v in prior):
            return {}, None, False
        reopened = max(v.get("reopened", 0) for v in prior) + 1
        kind = "superseded"
    # an open value that fails its schema may have hidden a reopen: keep
    cls = "keep" if live and not held else retention(status, reopened)
    chosen = nominated and cls == "count"
    value = {
        **item.value,
        "class": "keep" if chosen else cls,
        "closed_at": item.value["updated_at"] or stamp,
        "reopened": reopened,
    }
    changes: dict[str, str | None] = dict.fromkeys(closed)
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
    feeds = [
        (name, feed, read)
        for name, feed, read in (("jobs", jobs, _job_item), ("projects", projects, _project_item))
        if feed is not None
    ]
    items: dict[str, _Item] = {}
    ended: set[str] = set()
    cursors: dict[str, str] = {}
    read_sources: set[str] = set()
    refused = 0
    for name, feed, read in feeds:
        if feed.cursor == "" and not feed.records:
            continue
        if not (isinstance(feed.cursor, str) and _CURSOR.fullmatch(feed.cursor)):
            raise LedgerError(f"the cursor of {name} is not a position; nothing was folded")
        read_sources.add(name)
        if entries.get(f"cursor-{name}") != feed.cursor:
            cursors[name] = feed.cursor
        for record in feed.records:
            item = read(record, latest)
            if item is None:
                refused += 1
                continue
            if item.ended:
                ended.add(item.key)
            if item.key not in items or item.order > items[item.key].order:
                items[item.key] = item

    plan = Plan(entries)
    invalid = tuple(
        sorted(k for k in entries if not k.startswith("cursor-") and plan.load(k) is None)
    )
    wanted = {k for k in nominated if isinstance(k, str)}
    # the cursors take their places first: a full batch still moves every source it finishes
    room = MAX_UPDATES - len(cursors)
    held: set[str] = set()
    deferred = unrecorded = honoured = nominations_over = 0
    for item in sorted(items.values(), key=lambda i: (i.at, i.key)):
        unknown = all(plan.get(p + item.key) is None for p in ("", "warm-", "exc-"))
        if item.closed and unknown and item.key not in ended:
            unrecorded += 1
            continue
        allowed = honoured < caps.nominations
        changes, kind, chosen = _moves(plan, item, stamp, allowed and item.key in wanted)
        if not any(plan.cost(k, v) for k, v in changes.items()):
            continue
        if held or plan.size(changes) > room:
            deferred += 1
            held.add(item.source)
            continue
        if kind:
            plan.removed[kind] += 1
        honoured += chosen
        warm = changes.get(f"warm-{item.key}")
        if not allowed and item.key in wanted and warm and '"class":"count"' in warm:
            nominations_over += 1
        plan.commit(changes)
        plan.cites.update(dict.fromkeys(changes, item.cites))

    while plan.step(caps, read_sources - held, room):
        pass

    updates: list[dict[str, Any]] = []
    adds: list[dict[str, Any]] = []
    for key, new in sorted(plan.changed.items()):
        cost = plan.cost(key, new)
        if not cost:
            continue
        cite = {"sources": [plan.cites[key]]} if key in plan.cites else {}
        base = {"scope": SCOPE, "key": key, **cite}
        if new is None:
            updates.append({**base, "op": "retire"})
            continue
        if values.load(key, new) is None:
            raise LedgerError(f"a value the fold made for {key} fails its schema; nothing folded")
        if cost == 2:
            updates.append({**base, "op": "retire"})
        op = "replace" if cost == 1 and key in entries else "add"
        adds.append({**base, "op": op, "value": new})
    updates += adds
    for name, cursor in sorted(cursors.items()):
        if name not in held:
            key = f"cursor-{name}"
            op = "replace" if key in entries else "add"
            # a cursor is a position, not provenance: no sources (ADR-0037 decision 17)
            updates.append({"scope": SCOPE, "op": op, "key": key, "value": cursor})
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
