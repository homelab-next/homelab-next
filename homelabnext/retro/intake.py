# SPDX-License-Identifier: Apache-2.0
"""Intake: the platform's new attributes above a per-type watermark become stored indicators.

Per platform type: a first install asks for the single highest id, keeps it as the watermark and
takes nothing (older indicators are swept only by a person's own command).  Otherwise pages are
walked newest first until an id at or below the watermark; the watermark moves only when the walk
reached the old one, and a walk cut short resumes at its saved page.  Ids, not times: several
feeds re-touch every attribute's time daily.

Every attribute is stored.  A value that must not be searched (a private or documentation address,
an ignore-list entry, a malformed value) is stored with ``status = never_searched`` and its reason,
and is never part of a statement.  A page is written (``retro.indicator``) before its batches join
the queue, and the state is saved after every page.
"""

from __future__ import annotations

import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

from .indicators import Ignore, normalise
from .intel import PAGE_SIZE, Attribute
from .model import IndicatorRow, Skipped, digest

__all__ = ["KIND_OF_TYPE", "MARKS", "IntakeResult", "Intel", "intake"]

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

    def page(self, type_: str, page: int) -> list[Attribute]: ...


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


def _day(now: datetime) -> tuple[datetime, datetime]:
    d = now.astimezone(UTC).date()
    lo = datetime.combine(d, datetime.min.time(), UTC)
    return lo, lo + timedelta(days=1)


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
    write: Callable[[Sequence[IndicatorRow], tuple[datetime, datetime]], None],
) -> IntakeResult:
    """Read new attributes of each type.  ``doc`` is the state's mapping (``types`` and ``queue``),
    ``save()`` writes it, ``write(rows, day)`` stores the rows of one batch before it is queued."""
    res = IntakeResult()
    day = _day(now)
    seen: set[tuple[str, str]] = set()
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
    for t in types:
        entry = doc["types"].get(t)
        if entry is None:  # first install: the highest id is the watermark; take nothing
            top = intel.highest_id(t)
            doc["types"][t] = {"watermark_id": top, "in_progress": None}
            res.started_at_id[t] = top
            save()
            continue
        while pages_left > 0 and _page(
            intel, t, entry, res, ignore, seen, batch_size, now, day, run_id, doc, save, write
        ):
            pages_left -= 1
            res.pages += 1
        if entry["in_progress"] is not None:
            res.types_unfinished.append(t)
    return res


def _page(
    intel, t, entry, res, ignore, seen, batch_size, now, day, run_id, doc, save, write
) -> bool:
    """Read one page of type ``t``; True when the walk continues, False when it is done."""
    mark = entry["watermark_id"]
    prog = entry["in_progress"]
    page = prog["page"] if prog else 1
    attrs = intel.page(t, page)
    newest = prog["newest_id"] if prog else max((a.id for a in attrs), default=mark)
    done = len(attrs) < PAGE_SIZE
    taken: list[Attribute] = []
    for a in attrs:
        if a.id <= mark:
            done = True
            continue
        if a.id > newest:  # arrived after this walk began: the next walk takes it
            continue
        res.read += 1
        taken.append(a)
    by_kind: dict[str, list[Attribute]] = {}
    for a in taken:
        by_kind.setdefault(KIND_OF_TYPE[a.type], []).append(a)
    for kind, group in by_kind.items():
        for k in range(0, len(group), batch_size):
            chunk = group[k : k + batch_size]
            ids = [a.id for a in chunk]
            batch_id = digest(
                kind, group[0].type, str(min(ids)), str(max(ids)), f"{day[0]:%Y-%m-%d}"
            )
            built = []
            for a in chunk:
                r = _row(a, ignore, batch_id=batch_id, seen_at=now, run_id=run_id)
                if (r.kind, r.value) in seen:  # the same value twice in a run is stored once
                    continue
                seen.add((r.kind, r.value))
                built.append(r)
            if not built:
                continue
            write(built, day)  # the rows are stored before the batch is queued
            n_search = sum(1 for r in built if r.status == SEARCH)
            for r in built:
                if r.status == SEARCH:
                    res.search += 1
                else:
                    res.never_searched += 1
                    res.by_reason[r.reason or ""] = res.by_reason.get(r.reason or "", 0) + 1
            if n_search:
                doc["queue"].append(
                    {
                        "batch_id": batch_id, "kind": kind, "count": n_search,
                        "seen_day": f"{day[0]:%Y-%m-%d}", "seen_at": now.isoformat(), "tries": 0,
                    }
                )  # fmt: skip
    if done:
        entry["watermark_id"] = max(mark, newest)
        entry["in_progress"] = None
    else:
        entry["in_progress"] = {"page": page + 1, "newest_id": newest}
    save()
    return not done
