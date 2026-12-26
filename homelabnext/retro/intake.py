# SPDX-License-Identifier: Apache-2.0
"""Intake: what changed on the platform since a per-type point in time becomes stored indicators.

**The mark** (``read_to``) says: every attribute of this type that carries a time up to here has been
read.  A walk reads from the mark, less the overlap, to the moment its run began, oldest first, in
time slices and pages; the mark moves when the walk has reached its end, and the place reached
(``walk``) after every page, each time after the page's rows are stored.  Times, not ids: the
platform has an index on the time and cannot be asked for "ids above N"; ordered by id it sorts
every attribute it holds.  An attribute's time is when it last *changed*, and the platform or a
feed sets it, so:

* **The first run** that reaches the platform sets the mark to now (or ``first_days`` back) and
  reads from there: no history.
* **A time in the past** (a feed or another server's copy that keeps the source's time, a long
  import that stamps its rows before they become visible) falls behind the mark.  Each walk starts
  ``overlap_hours`` before it.  What arrives later than that is not read; a person's sweep is the
  way for it.  A time in the future is read when that time has come, and never moves the mark.
* **What comes again** (the overlap, a feed that touches every attribute daily, the same value in
  another event or under a sibling type) is known by its *value*: kind and normalised value stored in
  the last year are not stored or searched again.  So an old attribute that changed is new when its
  value is new to the job (edited, or never read because it is older than the first run), and
  known when only its comment, category or time changed.  A value that was stored as never searched
  and may be searched now (it left the ignore list) is new.
* **A page border** never cuts a second in two: the next page starts again at the last second seen,
  and rows up to the place reached are passed over.  Only a second that fills a whole page is
  paged by position, and since rows leave it while it is read (every edit gives a new time), such a
  page starts a little above the place reached and counts only when its first row is at or above it.
* **A bulk import** is read as far as the run's page cap reaches; the next run goes on there and not
  at the overlap, so it always gets further.  Its end stays where the walk began: rows that came
  in meanwhile, late ones too, are the next walk's.  The summary names the types cut short, the place
  reached and the hours left (the platform cannot count the rows without reading them).
* **A search that gets no answer in time** is the run's last: it may still run in the platform's
  database, and a second one would only add to it.  What was stored is swept, then the run fails.
  From the next run on the type's slice is a quarter; the whole one is tried again after a week.
* **A wrong clock** would put the mark where nothing is read, or skip what lies between.  A run
  whose clock is ahead of the platform's, or behind a mark, is refused before anything moves.

Every value that is new to the job is stored.  One that must not be searched (a private or
documentation address, an ignore-list entry, a malformed value) is stored with ``status =
never_searched`` and its reason, and is never part of a statement.  A page is written (``retro.indicator``) before its batches join
the queue, and the state is saved after every page.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, timedelta
from typing import Any, Protocol

from .indicators import Ignore, normalise
from .intel import PAGE_SIZE, Attribute, IntelError, IntelTimeout, Page
from .model import IndicatorRow, RetroError, Skipped, digest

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
#: what the stored marks are: 3 is a time.  Earlier ones are attribute ids and say nothing about time
MARKS = 3
#: seconds of the platform's time one search covers: a daily run's walk is one search a type and its
#: further pages.  After a search that got no answer the type's slice shrinks, down to the least,
#: and stays small for a while: trying the whole one each day would leave a stuck search each day
SLICE_S = 2 * 86400
LEAST_SLICE_S = 3600
SHORT_FOR_S = 7 * 86400
#: seconds this host's clock may be ahead of the platform's (the overlap makes up for them)
CLOCK_AHEAD_S = 300
SEARCH = "search"
NEVER = "never_searched"
_MAX_SHOWN = 200


class Intel(Protocol):
    def page(self, type_: str, *, since: int, until: int, page: int, limit: int) -> Page: ...


class Lake(Protocol):
    def write(self, rows: Sequence[IndicatorRow], day: tuple[datetime, datetime]) -> None:
        """Store the rows of one batch."""

    def discard(self, batch_id: str, day: tuple[datetime, datetime]) -> None:
        """Remove the rows of a batch that was written and never queued."""

    def known(self, ids: Sequence[str]) -> set[tuple[str, str]]:
        """``(indicator_id, status)`` of those of these ids (kind and value) that are stored."""


@dataclass
class IntakeResult:
    read: int = 0  # = known + search + never_searched
    known: int = 0
    search: int = 0
    never_searched: int = 0
    flagged: int = 0  # of ``read``: those a warning list says not to search
    by_reason: dict[str, int] = field(default_factory=dict)
    started_at: dict[str, str] = field(default_factory=dict)
    types_unfinished: list[str] = field(default_factory=list)
    left: dict[str, dict[str, Any]] = field(default_factory=dict)
    pages: int = 0
    failed: IntelError | None = None  # the platform could not be read further

    def as_dict(self) -> dict[str, Any]:
        return {
            "read": self.read,
            "known": self.known,
            "search": self.search,
            "never_searched": self.never_searched,
            "by_reason": dict(sorted(self.by_reason.items())),
            "started_at": dict(self.started_at),
            "types_unfinished": list(self.types_unfinished),
            "left": dict(self.left),
        }


def _iso(at: int) -> str:
    return datetime.fromtimestamp(at, UTC).isoformat()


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


def _begin(at: int, to: int) -> dict[str, Any]:
    """A walk from ``at`` to ``to``.  Every row up to (``at``, ``id``) is dealt with; ``rank`` is how many
    rows from the second ``at`` on the search has passed."""
    return {"at": at, "to": to, "id": 0, "rank": 0}


class _Walk:
    """One run's intake."""

    def __init__(self, intel, lake, *, ignore, batch_size, overlap_s, now, run_id, doc, save):
        self.intel, self.lake, self.ignore = intel, lake, ignore
        self.batch_size, self.overlap, self.now, self.run_id = batch_size, overlap_s, now, run_id
        self.until = int(now.timestamp())
        self.day = _day(now.astimezone(UTC).date())
        self.doc, self.save = doc, save
        self.res = IntakeResult()
        self.answered = False

    def discard_unqueued(self) -> None:
        """A run that died between writing a page's rows and saving the state left rows that no
        queue entry names; the page is read again, so they are removed first."""
        if not self.doc.get("writing"):
            return
        for batch_id, day in self.doc["writing"]:
            self.lake.discard(batch_id, _day(date.fromisoformat(day)))
        self.doc["writing"] = []
        self.save()

    def set_marks(self, types: Sequence[str], first_s: int) -> None:
        """Give every type without a mark one, before the first search; id marks are dropped.
        Not saved here: a mark is kept once the platform has answered (:meth:`_check_clock`)."""
        if self.doc.get("marks") != MARKS:
            if self.doc["types"]:
                print(
                    f"retro: the marks of an earlier version ({', '.join(sorted(self.doc['types']))}) "
                    "are attribute ids, not times; ignored, each type starts as on a first run",
                    file=sys.stderr,
                )
            self.doc["types"], self.doc["marks"] = {}, MARKS
        for t in types:
            entry = self.doc["types"].get(t)
            if entry is None:
                at = self.until - first_s
                self.doc["types"][t] = {"read_to": at, "walk": _begin(at, self.until)}
                self.res.started_at[t] = _iso(at)
                continue
            read = max(entry["read_to"], (entry["walk"] or {}).get("to", 0))
            if read > self.until:
                raise RetroError(
                    f"{t}: the platform is read up to {_iso(read)}, and this run's clock says "
                    f"{_iso(self.until)}: nothing is read; put the clock right (docs/retro.md says "
                    "what to do when it was the earlier run's clock that was wrong)"
                )

    def _check_clock(self, platform: int | None) -> None:
        """An attribute's time is the platform's; a mark ahead of that clock would pass over all that
        comes until then.  Raised before anything is saved."""
        self.answered = True
        if platform is not None and self.until > platform + CLOCK_AHEAD_S:
            raise RetroError(
                f"this run's clock says {_iso(self.until)}, the platform's {_iso(platform)}: "
                "nothing is read; put the clock right"
            )

    def _slice(self, entry: dict[str, Any]) -> int:
        """The slice of the type; the whole one again when a walk begins long after a timeout."""
        short = entry.get("short")
        if short and entry["walk"] is None and self.until - short["since"] > SHORT_FOR_S:
            del entry["short"]
        return entry["short"]["slice_s"] if "short" in entry else SLICE_S

    def page(self, t: str) -> bool:
        """Read one page of type ``t``; True when more is to read, False when it is read to now."""
        entry = self.doc["types"][t]
        slice_s = self._slice(entry)
        walk = entry["walk"] = entry["walk"] or _begin(
            max(entry["read_to"] - self.overlap, 1), self.until
        )
        entry["read_at"] = self.run_id
        end = min(walk["to"], walk["at"] + slice_s - 1)  # both ends are included
        page, limit = _window(walk["rank"])
        try:
            got = self.intel.page(t, since=walk["at"], until=end, page=page, limit=limit)
        except IntelError as exc:
            if isinstance(exc, IntelTimeout):
                entry["short"] = {
                    "slice_s": max(slice_s // 4, LEAST_SLICE_S), "since": self.until,
                }  # fmt: skip
            if not self.answered:  # nothing vouches for this run's clock: no first mark is kept
                for new in self.res.started_at:
                    del self.doc["types"][new]
                self.res.started_at.clear()
            self.save()  # ``read_at`` too: the next run starts with another type
            raise
        self._check_clock(got.clock)
        place = (walk["at"], walk["id"])
        offset = (page - 1) * limit
        first = (got.rows[0].at, got.rows[0].id) if got.rows else None
        if offset and walk.get("firm") != self.run_id and (first is None or first > place):
            # the list lost rows above this place: some between it and this page were not read.
            # Step back, twice as far each time.
            skip = walk.get("skip", 0)
            walk.update(rank=max(offset - skip, 0), skip=max(2 * skip, PAGE_SIZE))
            self.save()
            return True
        taken = [a for a in got.rows if (a.at, a.id) > place]
        queued = self._store(taken)
        self.doc["queue"].extend(queued)
        self.doc["writing"] = []
        if not got.more:
            entry["walk"] = _begin(end + 1, walk["to"])
        elif taken and taken[-1].at > walk["at"]:
            last = taken[-1]
            entry["walk"] = {
                **_begin(last.at, walk["to"]),
                "id": last.id,
                "rank": sum(a.at == last.at for a in got.rows),
            }
        else:  # the whole page lies in one second, or holds nothing new
            entry["walk"] = {
                **_begin(walk["at"], walk["to"]),
                "id": taken[-1].id if taken else walk["id"],
                "rank": offset + limit,
            }
            if not taken:
                # The page holds the place reached and the platform says that rows follow: those
                # that do not show are on its allow list.  The next page follows on this one, so
                # its first row may lie beyond the place, and stepping back would never end.
                entry["walk"]["firm"] = self.run_id
        if entry["walk"]["at"] > walk["to"]:  # the end is reached, and its rows are stored
            entry.update(read_to=walk["to"], walk=None)
        self.save()
        return entry["walk"] is not None or entry["read_to"] < self.until

    def _store(self, taken: Sequence[Attribute]) -> list[dict[str, Any]]:
        """Write the rows of one page and return the queue entries of its batches.  The batches
        are named in the state before the first row is written."""
        self.res.read += len(taken)
        self.res.flagged += sum(a.warning is not None for a in taken)
        if not taken:
            return []
        kind, seen_day = KIND_OF_TYPE[taken[0].type], f"{self.day[0]:%Y-%m-%d}"
        new: dict[str, IndicatorRow] = {}
        for a in taken:
            r = _row(a, self.ignore, batch_id="", seen_at=self.now, run_id=self.run_id)
            new.setdefault(r.indicator_id, r)
        stored = self.lake.known(list(new))
        for i, r in list(new.items()):
            if (i, SEARCH) in stored or (i, r.status) in stored:
                del new[i]
        self.res.known += len(taken) - len(new)
        rows = list(new.values())
        batches = []
        for k in range(0, len(rows), self.batch_size):
            chunk = rows[k : k + self.batch_size]
            # named by what it holds: writing a batch replaces the rows of its name, and two pages of
            # one day may begin and end with the same attributes
            batch_id = digest(kind, taken[0].type, seen_day, *(r.indicator_id for r in chunk))
            batches.append((batch_id, [replace(r, batch_id=batch_id) for r in chunk]))
        if not batches:
            return []
        self.doc["writing"] = [[batch_id, seen_day] for batch_id, _ in batches]
        self.save()
        queued = []
        for batch_id, built in batches:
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
    first_s: int,
    overlap_s: int,
    now: datetime,
    run_id: str,
    doc: dict[str, Any],
    save: Callable[[], None],
    lake: Lake,
) -> IntakeResult:
    """Read what changed of each type.  ``doc`` is the state's mapping (``types``, ``queue`` and
    ``writing``) and ``save()`` writes it.  A platform that cannot be read is the result's
    ``failed``, not raised: what was stored before it is still to be swept."""
    walk = _Walk(
        intel, lake, ignore=ignore, batch_size=batch_size, overlap_s=overlap_s, now=now,
        run_id=run_id, doc=doc, save=save,
    )  # fmt: skip
    res = walk.res
    walk.discard_unqueued()
    walk.set_marks(types, first_s)
    # the type that has waited longest for a page goes first, so a small page cap starves none
    for t in sorted(types, key=lambda t: doc["types"][t].get("read_at", "")):
        more = True
        while more and pages_left > 0 and not res.failed:
            try:
                more = walk.page(t)
            except IntelError as exc:  # no further search in this run, for any type
                res.failed = exc
            pages_left -= 1
            res.pages += 1
        if more:  # cut short, or no page at all
            res.types_unfinished.append(t)
            if entry := doc["types"].get(t):
                at = entry["walk"]["at"] if entry["walk"] else entry["read_to"]
                res.left[t] = {"read_to": _iso(at), "hours": round((walk.until - at) / 3600, 1)}
    return res
