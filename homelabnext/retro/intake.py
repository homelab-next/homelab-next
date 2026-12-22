# SPDX-License-Identifier: Apache-2.0
"""Intake: the platform's new attributes above a per-type watermark become stored indicators.

Per platform type: a first install asks for the single highest id, keeps it as the watermark and
takes nothing (older indicators are swept only by a person's own command).  Otherwise pages are
walked newest first until an id at or below the watermark; the watermark moves only when the walk
reached the old one.  Ids, not times: several feeds re-touch every attribute's time daily.

The platform pages by position, and attributes are added and deleted while a walk is under way (or
waits for the next run).  So a walk is resumed by the lowest id it has covered, not by a page
number: each further page starts a little above that place, and counts only when its first id is
at or above that id (otherwise the walk steps back).  Ids below it are new to the walk; an id the
lake already holds is not stored again.

Every attribute is stored.  A value that must not be searched (a private or documentation address,
an ignore-list entry, a malformed value) is stored with ``status = never_searched`` and its reason,
and is never part of a statement.  A page is written (``retro.indicator``) before its batches join
the queue, and the state is saved after every page.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any, Protocol

from .indicators import Ignore, normalise
from .intel import PAGE_SIZE, Attribute
from .model import IndicatorRow, Skipped, digest

__all__ = ["KIND_OF_TYPE", "MARKS", "IntakeResult", "Intel", "Lake", "intake"]

#: the platform types that are read, and the kind each one is stored as; composite types are left out
KIND_OF_TYPE = {
    "domain": "domain",
    "hostname": "domain",
    "ip-src": "ip",
    "ip-dst": "ip",
    "sha256": "sha256",
    "url": "url",
}
#: how the stored watermarks were established.  Unmarked ones were read before the search was asked
#: with ``order``: the platform answered oldest first, so they are not the highest ids
MARKS = 2
SEARCH = "search"
NEVER = "never_searched"
_MAX_SHOWN = 200


class Intel(Protocol):
    def highest_id(self, type_: str) -> int: ...

    def page(self, type_: str, page: int, limit: int) -> list[Attribute]: ...


class Lake(Protocol):
    def write(self, rows: Sequence[IndicatorRow], day: tuple[datetime, datetime]) -> None:
        """Store the rows of one batch."""

    def discard(self, batch_id: str, day: tuple[datetime, datetime]) -> None:
        """Remove the rows of a batch that was written and never queued."""

    def stored(self, type_: str, above: int) -> list[tuple[int, str, str]]:
        """``(attribute_id, kind, value)`` of the stored rows of a type with an id above ``above``."""


@dataclass
class IntakeResult:
    read: int = 0
    search: int = 0
    never_searched: int = 0
    by_reason: dict[str, int] = field(default_factory=dict)
    started_at_id: dict[str, int] = field(default_factory=dict)
    types_unfinished: list[str] = field(default_factory=list)
    pages: int = 0

    def as_dict(self) -> dict[str, Any]:
        return {
            "read": self.read,
            "search": self.search,
            "never_searched": self.never_searched,
            "by_reason": dict(sorted(self.by_reason.items())),
            "started_at_id": dict(self.started_at_id),
            "types_unfinished": list(self.types_unfinished),
        }


def _row(
    a: Attribute, ignore: Ignore, *, batch_id: str, seen_at: datetime, run_id: str
) -> IndicatorRow:
    kind = KIND_OF_TYPE[a.type]
    common = dict(  # noqa: C408
        intel_type=a.type, attribute_id=a.id, batch_id=batch_id, seen_at=seen_at, run_id=run_id
    )
    if a.warning:
        value = a.value.strip()[:_MAX_SHOWN]
        return IndicatorRow(
            digest(kind, value), kind, value, status=NEVER,
            reason=f"on a warning list: {a.warning}"[:_MAX_SHOWN], **common,
        )  # fmt: skip
    r = normalise(a.value, ignore, source=a.type)
    if isinstance(r, Skipped):
        return IndicatorRow(
            digest(kind, r.value), kind, r.value, status=NEVER, reason=r.reason, **common
        )
    if r.kind != kind:  # the platform's type and the value disagree: not searched under either
        shown = a.value.strip()[:_MAX_SHOWN]
        return IndicatorRow(
            digest(kind, shown), kind, shown, status=NEVER,
            reason=f"type says {kind}, value reads as {r.kind}", **common,
        )  # fmt: skip
    return IndicatorRow(digest(kind, r.value), kind, r.value, status=SEARCH, **common)


def _day(d: date) -> tuple[datetime, datetime]:
    lo = datetime.combine(d, datetime.min.time(), UTC)
    return lo, lo + timedelta(days=1)


def _window(rank: int) -> tuple[int, int]:
    """``(page, limit)`` of a search that starts a little above position ``rank`` of the list and
    reaches past it.  The platform takes only whole pages (``(page - 1) * limit`` rows are passed
    over), so the limit is the one, above half a page, that reaches furthest from a page border at or
    just below the wanted start.  At :data:`PAGE_SIZE` that always reaches well past ``rank``; with
    pages of a few rows it need not."""
    start = rank - max(1, PAGE_SIZE // 10)
    if start <= PAGE_SIZE // 2:
        return 1, PAGE_SIZE
    limit = max(range(PAGE_SIZE // 2 + 1, PAGE_SIZE + 1), key=lambda n: n - start % n)
    return start // limit + 1, limit


class _Walk:
    """One run's intake."""

    def __init__(self, intel, lake, *, ignore, batch_size, now, run_id, doc, save):
        self.intel, self.lake, self.ignore = intel, lake, ignore
        self.batch_size, self.now, self.run_id = batch_size, now, run_id
        self.day = _day(now.astimezone(UTC).date())
        self.doc, self.save = doc, save
        self.res = IntakeResult()
        self.seen: set[tuple[str, str]] = set()  # a value is stored once a run
        self._stored: dict[str, set[int]] = {}

    def discard_unqueued(self) -> None:
        """A run that died between writing a page's rows and saving the state left rows that no
        queue entry names; the page is read again, so they are removed first."""
        if not self.doc.get("writing"):
            return
        for batch_id, day in self.doc["writing"]:
            self.lake.discard(batch_id, _day(date.fromisoformat(day)))
        self.doc["writing"] = []
        self.save()

    def stored(self, t: str, mark: int) -> set[int]:
        if t not in self._stored:
            rows = self.lake.stored(t, mark)
            self._stored[t] = {i for i, _, _ in rows}
            self.seen.update((kind, value) for _, kind, value in rows)
        return self._stored[t]

    def page(self, t: str) -> bool:
        """Read one page of type ``t``; True when the walk continues, False when it is done."""
        entry = self.doc["types"][t]
        mark = entry["watermark_id"]
        prog = entry["in_progress"] or {}
        low = prog.get("low_id")  # the lowest id covered; every id above it is dealt with
        page, limit = _window(prog.get("rank", 0))
        attrs = self.intel.page(t, page, limit)
        offset = (page - 1) * limit
        newest = prog.get("newest_id") or max((a.id for a in attrs), default=mark)
        entry["read_at"] = self.run_id
        if page > 1 and low is not None and (not attrs or attrs[0].id < low):
            # the list lost rows above this place: ids between ``low`` and this page were not
            # read.  Step back, twice as far each time.
            skip = prog.get("skip", 0)
            entry["in_progress"] = {
                **prog,
                "rank": max(offset - skip, 0),
                "skip": max(2 * skip, PAGE_SIZE),
            }
            self.save()
            return True
        taken = [a for a in attrs if mark < a.id <= newest and (low is None or a.id < low)]
        if taken:
            have = self.stored(t, mark)
            taken = [a for a in taken if a.id not in have]
        self.res.read += len(taken)
        queued = self._store(taken)
        self.doc["queue"].extend(queued)
        self.doc["writing"] = []
        if len(attrs) < limit or any(a.id <= mark for a in attrs):
            entry["watermark_id"] = max(mark, newest)
            entry["in_progress"] = None
        else:
            entry["in_progress"] = {
                "newest_id": newest,
                "low_id": attrs[-1].id if low is None else min(low, attrs[-1].id),
                "rank": offset + len(attrs),
            }
        self.save()
        return entry["in_progress"] is not None

    def _store(self, taken: Sequence[Attribute]) -> list[dict[str, Any]]:
        """Write the rows of one page and return the queue entries of its batches.  The batches
        are named in the state before the first row is written."""
        by_kind: dict[str, list[Attribute]] = {}
        for a in taken:
            by_kind.setdefault(KIND_OF_TYPE[a.type], []).append(a)
        batches = []
        for kind, group in by_kind.items():
            for k in range(0, len(group), self.batch_size):
                chunk = group[k : k + self.batch_size]
                ids = [a.id for a in chunk]
                batch_id = digest(
                    kind, group[0].type, str(min(ids)), str(max(ids)), f"{self.day[0]:%Y-%m-%d}"
                )
                built = []
                for a in chunk:
                    r = _row(
                        a, self.ignore, batch_id=batch_id, seen_at=self.now, run_id=self.run_id
                    )
                    if (r.kind, r.value) in self.seen:
                        continue
                    self.seen.add((r.kind, r.value))
                    built.append(r)
                if built:
                    batches.append((batch_id, kind, built))
        if not batches:
            return []
        seen_day = f"{self.day[0]:%Y-%m-%d}"
        self.doc["writing"] = [[batch_id, seen_day] for batch_id, _, _ in batches]
        self.save()
        queued = []
        for batch_id, kind, built in batches:
            self.lake.write(built, self.day)  # the rows are stored before the batch is queued
            n_search = sum(1 for r in built if r.status == SEARCH)
            for r in built:
                if r.status == SEARCH:
                    self.res.search += 1
                else:
                    self.res.never_searched += 1
                    reason = r.reason or ""
                    self.res.by_reason[reason] = self.res.by_reason.get(reason, 0) + 1
            if n_search:
                queued.append(
                    {
                        "batch_id": batch_id, "kind": kind, "count": n_search,
                        "seen_day": seen_day, "seen_at": self.now.isoformat(), "tries": 0,
                    }
                )  # fmt: skip
        return queued


def intake(
    intel: Intel,
    *,
    types: Sequence[str],
    ignore: Ignore,
    batch_size: int,
    pages_left: int,
    now: datetime,
    run_id: str,
    doc: dict[str, Any],
    save: Callable[[], None],
    lake: Lake,
) -> IntakeResult:
    """Read new attributes of each type.  ``doc`` is the state's mapping (``types``, ``queue`` and
    ``writing``) and ``save()`` writes it."""
    walk = _Walk(
        intel, lake, ignore=ignore, batch_size=batch_size, now=now, run_id=run_id, doc=doc,
        save=save,
    )  # fmt: skip
    res = walk.res
    walk.discard_unqueued()
    if doc.get("marks") != MARKS:
        tops = {t: intel.highest_id(t) for t in doc["types"]}  # all of them, or nothing changes
        for t, top in tops.items():
            print(
                f"retro: {t}: watermark {doc['types'][t]['watermark_id']} is from before the search "
                f"was ordered; replaced once by the highest id {top}",
                file=sys.stderr,
            )
            doc["types"][t] = {"watermark_id": top, "in_progress": None}
            res.started_at_id[t] = top
        doc["marks"] = MARKS
        save()
    # the type that has waited longest for a page goes first, so a small page cap starves none
    for t in sorted(types, key=lambda t: doc["types"].get(t, {}).get("read_at", "")):
        if t not in doc["types"]:  # first install: the highest id is the watermark; take nothing
            top = intel.highest_id(t)
            doc["types"][t] = {"watermark_id": top, "in_progress": None}
            res.started_at_id[t] = top
            save()
            continue
        more = True
        while more and pages_left > 0:
            more = walk.page(t)
            pages_left -= 1
            res.pages += 1
        if more:  # cut short, or no page at all
            res.types_unfinished.append(t)
    return res
