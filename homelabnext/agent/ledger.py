# SPDX-License-Identifier: Apache-2.0
"""The fold of the coordinator's fleet ledger (ADR-0035, decisions 2 to 6): code, not the model.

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

**No free text.** A value is the canonical JSON of a closed object (:data:`FIELDS`): ids of an exact
form, a status from a fixed list (else ``unknown``), a time and a label. A title, a summary or a
comment of a record is never read.

**What a batch cannot hold is counted.** A batch has at most :data:`~homelabnext.agent.memory.
MAX_UPDATES` updates. A source with updates left over keeps its old cursor (:attr:`Batch.held`),
so the next run reads the same records and takes the rest.

**Not built** (decisions 3 and 8, amended): the warm and cold tiers. A closed item's key is retired
and nothing keeps what it was, and a finished run that had no live key leaves nothing. Both are
counted. No source here opens a ``run-`` key, and nothing marks a run ``overdue``. So nothing calls
this module: once cursors advance, what was not kept cannot be read again.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from homelabnext.identity.uid import UID_RE
from homelabnext.orchestration.fleet_record import IDS, time_of
from homelabnext.projects.model import STATUSES, TERMINAL, Change

from .compiler import VerifiedProfile
from .digest import canonical_json, digest_of
from .errors import AgentError
from .memory import MAX_UPDATES, MemoryStore

__all__ = ["FIELDS", "SCOPE", "Batch", "Feed", "LedgerError", "apply", "entries", "fold"]

SCOPE = "fleet-ledger"
#: the whole of a value; a field no source gives is null
FIELDS = (
    "blocked_on",
    "id",
    "profile",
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
#: a run id that may stand in a memory key as it is (a key is a slug of at most 64 characters)
_KEYABLE = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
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
    #: item updates that did not fit; their sources are in ``held`` and give them again
    deferred: int
    #: records with no id of the exact form: they cannot be keyed, now or later
    refused: int
    #: closed items that had no live key, so the ledger keeps nothing of them. A source that was
    #: held gives its records again, and an item retired the last time is then counted here
    unrecorded: int
    #: sources whose cursor stays where it was
    held: tuple[str, ...]


@dataclass(frozen=True)
class _Item:
    """The latest state one source gives for one key."""

    source: str
    key: str
    value: str
    closed: bool
    cites: str
    at: str
    order: tuple[Any, ...]


def _value(ident: str, profile: str | None, status: str, at: str | None) -> str:
    value = dict.fromkeys(FIELDS)
    value.update(id=ident, profile=profile, status=status, tlp=TLP, updated_at=at)
    return canonical_json(value)


def _project_item(change: Change, latest: str) -> _Item | None:
    uid = change.uid
    if not (isinstance(uid, str) and UID_RE.fullmatch(uid)):
        return None
    status = change.status if change.status in STATUSES else UNKNOWN
    at = time_of(change.at)
    value = _value(uid, None, status, at if at and at <= latest else None)
    version = change.version if type(change.version) is int else 0
    order = (version, at or "", value)
    return _Item("projects", f"task-{uid}", value, status in TERMINAL, uid, at or "", order)


def _job_item(data: Mapping[str, Any], latest: str) -> _Item | None:
    run = data.get("run_id") if isinstance(data, Mapping) else None
    if not (isinstance(run, str) and re.fullmatch(IDS["run"], run)):
        return None
    if len(run) <= 60 and _KEYABLE.fullmatch(run):
        key = f"run-{run}"
    else:
        key = f"runx-{hashlib.sha256(run.encode()).hexdigest()[:32]}"
    profile = data.get("profile")
    if not (isinstance(profile, str) and len(profile) <= 128 and _PROFILE.fullmatch(profile)):
        profile = None
    status = data.get("outcome")
    status = status if status in OUTCOMES else UNKNOWN
    at = time_of(data.get("finished_at"))
    value = _value(run, profile, status, at if at and at <= latest else None)
    # the event says the run has ended, whatever word it has for how
    cites = digest_of({"run_id": run, "outcome": status, "finished_at": at})
    return _Item("jobs", key, value, True, cites, at or "", (at or "", value))


def fold(
    entries: Mapping[str, str],
    *,
    now: datetime,
    projects: Feed | None = None,
    jobs: Feed | None = None,
) -> Batch:
    """The batch that brings the ledger's live ``entries`` up to what the feeds say.

    ``projects`` holds :class:`~homelabnext.projects.model.Change` records, ``jobs`` the ``data``
    of finished-job events. A source that was not read is None: its cursor stays. A time more than
    an hour after ``now`` is written as null."""
    if now.tzinfo is None:
        raise LedgerError("now must be an aware datetime")
    latest = (now.astimezone(UTC) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    feeds = [
        (name, feed, read)
        for name, feed, read in (("jobs", jobs, _job_item), ("projects", projects, _project_item))
        if feed is not None
    ]
    items: dict[str, _Item] = {}
    cursors: dict[str, str] = {}
    refused = 0
    for name, feed, read in feeds:
        if feed.cursor == "" and not feed.records:
            continue
        if not (isinstance(feed.cursor, str) and _CURSOR.fullmatch(feed.cursor)):
            raise LedgerError(f"the cursor of {name} is not a position; nothing was folded")
        if entries.get(f"cursor-{name}") != feed.cursor:
            cursors[name] = feed.cursor
        for record in feed.records:
            item = read(record, latest)
            if item is None:
                refused += 1
            elif item.key not in items or item.order > items[item.key].order:
                items[item.key] = item

    changes: list[tuple[_Item, str]] = []
    unrecorded = 0
    for item in sorted(items.values(), key=lambda i: (i.at, i.key)):
        live = item.key in entries
        if item.closed:
            if live:
                changes.append((item, "retire"))
            else:
                unrecorded += 1
        elif entries.get(item.key) != item.value:
            changes.append((item, "replace" if live else "add"))

    # the cursors take their places first: a full batch still moves every source it finishes
    room = MAX_UPDATES - len(cursors)
    held = {item.source for item, _ in changes[room:]}
    updates: list[dict[str, Any]] = []
    for item, op in changes[:room]:
        update = {"scope": SCOPE, "op": op, "key": item.key, "sources": [item.cites]}
        if op != "retire":
            update["value"] = item.value
        updates.append(update)
    for name, cursor in sorted(cursors.items()):
        if name not in held:
            key = f"cursor-{name}"
            op = "replace" if key in entries else "add"
            # a cursor is a position, not provenance: no sources (ADR-0037 decision 17)
            updates.append({"scope": SCOPE, "op": op, "key": key, "value": cursor})
    return Batch(tuple(updates), len(changes[room:]), refused, unrecorded, tuple(sorted(held)))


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
