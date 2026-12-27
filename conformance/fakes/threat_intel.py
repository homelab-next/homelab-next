# SPDX-License-Identifier: Apache-2.0
"""An in-memory threat-intelligence platform, and the defective twins the suite must catch.

The contract reads only.  A suite needs records to read, so the fake also has the **seeding hooks**
``add``, ``edit``, ``delete``, ``now`` and ``future_mark``: they stand for what happens at the
platform and are no part of the contract.  Every change takes the next number of one sequence, and
a mark is that number, so nothing depends on how two times compare.
"""

from __future__ import annotations

import itertools
from collections.abc import Sequence
from dataclasses import replace

from conformance.protocols.threat_intel import (
    MAX_LIMIT,
    MAX_MATCHES,
    MIN_LIMIT,
    Changes,
    Indicator,
    InvalidMark,
    StixExport,
    TooManyMatches,
    normalise,
)
from homelabnext import stix, tlp

__all__ = [
    "BoundaryIntel",
    "EqualTimeIntel",
    "FakeThreatIntel",
    "FutureMarkIntel",
    "LoosenedLabelIntel",
    "NoDeletedIntel",
    "PartialMatchIntel",
    "UnboundedIntel",
    "UnmarkedExportIntel",
]

_NOW = 1_800_000_000


class FakeThreatIntel:
    features = frozenset()

    def __init__(self, *, declared: str = "red", honour_item_labels: bool = False) -> None:
        self._declared = tlp.parse(declared)
        self._honour = honour_item_labels
        self._rows: dict[str, tuple[int, Indicator]] = {}  # id -> (sequence, record)
        self._seq = itertools.count(1)
        self._ids = itertools.count(1)
        self._last = 0

    # -- seeding hooks ---------------------------------------------------------------------
    def now(self) -> int:
        return _NOW

    def add(
        self,
        type_: str,
        value: str,
        *,
        at: int | None = None,
        labels: Sequence[str] = (),
        sighted: bool = False,
    ) -> str:
        ident = f"rec-{next(self._ids)}"
        carried = [t for t in map(tlp.tag_label, labels) if t is not None]
        item = {} if not carried else {"item": max(carried)}
        label = tlp.item_label(self._declared, honour_item_labels=self._honour, **item)
        if sighted:
            label = tlp.Label.RED
        record = Indicator(
            ident, type_, normalise(type_, value), self.now() if at is None else at, label.value
        )
        self._put(record)
        return ident

    def edit(self, ident: str, value: str, *, at: int | None = None) -> None:
        old = self._rows[ident][1]
        when = self.now() if at is None else at
        self._put(replace(old, value=normalise(old.type, value), changed=when))

    def delete(self, ident: str, *, at: int | None = None) -> None:
        old = self._rows[ident][1]
        self._put(replace(old, deleted=True, changed=self.now() if at is None else at))

    def future_mark(self) -> str:
        return f"seq:{self._last + 1000}"

    def _put(self, record: Indicator) -> None:
        self._last = next(self._seq)
        self._rows[record.id] = (self._last, record)

    # -- the contract ----------------------------------------------------------------------
    def lookup(self, value: str, *, type: str) -> Sequence[Indicator]:
        wanted = normalise(type, value)
        found = [
            r
            for _, r in self._rows.values()
            if not r.deleted and r.type == type and self._matches(wanted, r.value)
        ]
        if len(found) > MAX_MATCHES:
            raise TooManyMatches(f"more than {MAX_MATCHES} records match")
        return tuple(found)

    def _matches(self, wanted: str, value: str) -> bool:
        return wanted == value

    def _limit(self, limit: int) -> int:
        if type(limit) is not int or not MIN_LIMIT <= limit <= MAX_LIMIT:
            raise ValueError(f"limit is {MIN_LIMIT} to {MAX_LIMIT}")
        return limit

    def _since(self, mark: str | None) -> int:
        if mark is None:
            return 0
        head, _, number = str(mark).partition(":")
        if head != "seq" or not number.isdecimal() or int(number) > self._last:
            raise InvalidMark("not a mark of this platform")
        return int(number)

    def changed_since(self, mark: str | None = None, *, limit: int = 500) -> Changes:
        limit = self._limit(limit)
        since = self._since(mark)
        rows = sorted((v for v in self._rows.values() if v[0] > since), key=lambda v: v[0])
        page = rows[:limit]
        last = self._mark_after(since, page, rows[limit:])
        return Changes(tuple(r for _, r in page), f"seq:{last}", len(rows) > len(page))

    def _mark_after(self, since: int, page: list, rest: list) -> int:
        """The sequence number a mark takes once ``page`` of the changes after ``since`` is given."""
        return page[-1][0] if page else since

    def export_stix(self, mark: str | None = None, *, limit: int = 500) -> StixExport:
        page = self.changed_since(mark, limit=limit)
        return StixExport(stix.indicator_bundle(page.indicators), page.mark, page.more)


# -- defective twins ---------------------------------------------------------------------------


class EqualTimeIntel(FakeThreatIntel):
    """The mark is the last record's time, and only later times follow it."""

    def changed_since(self, mark: str | None = None, *, limit: int = 500) -> Changes:
        limit = self._limit(limit)
        number = "0" if mark is None else str(mark).removeprefix("t:")
        if not number.isdecimal() or int(number) > self.now():
            raise InvalidMark("not a mark of this platform")
        since = int(number)
        rows = sorted(
            (r for _, r in self._rows.values() if r.changed > since), key=lambda r: r.changed
        )
        page = rows[:limit]
        last = page[-1].changed if page else since
        return Changes(tuple(page), f"t:{last}", len(rows) > len(page))

    def future_mark(self) -> str:
        return f"t:{self.now() + 1_000_000}"


class BoundaryIntel(FakeThreatIntel):
    """Looks one record ahead for ``more`` and marks that one, where its time differs."""

    def _mark_after(self, since: int, page: list, rest: list) -> int:
        if rest and rest[0][1].changed != page[-1][1].changed:
            return rest[0][0]
        return super()._mark_after(since, page, rest)


class FutureMarkIntel(FakeThreatIntel):
    """Takes any number as a mark, so a mark ahead of it reads as "nothing new"."""

    def _since(self, mark: str | None) -> int:
        return 0 if mark is None else int(str(mark).partition(":")[2] or 0)


class NoDeletedIntel(FakeThreatIntel):
    def delete(self, ident: str, *, at: int | None = None) -> None:
        self._rows.pop(ident)


class LoosenedLabelIntel(FakeThreatIntel):
    """Takes a record's own tag over the source's declaration."""

    def add(self, type_: str, value: str, **kw) -> str:
        ident = super().add(type_, value, **kw)
        carried = [t for t in map(tlp.tag_label, kw.get("labels", ())) if t is not None]
        if carried:
            seq, record = self._rows[ident]
            self._rows[ident] = (seq, replace(record, tlp=max(carried).value))
        return ident


class PartialMatchIntel(FakeThreatIntel):
    def _matches(self, wanted: str, value: str) -> bool:
        return wanted in value


class UnboundedIntel(FakeThreatIntel):
    """Takes any limit, a meaningless one as the nearest bound."""

    def _limit(self, limit: int) -> int:
        return min(max(limit, 1), 10**9)


class UnmarkedExportIntel(FakeThreatIntel):
    def export_stix(self, mark: str | None = None, *, limit: int = 500) -> StixExport:
        out = super().export_stix(mark, limit=limit)
        for obj in out.bundle["objects"]:
            obj.pop("object_marking_refs", None)
        return out
