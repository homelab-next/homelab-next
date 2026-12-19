# SPDX-License-Identifier: Apache-2.0
"""The retro vocabulary: indicator kinds, the look-back bounds, the sighting row and the errors."""

from __future__ import annotations

import hashlib
from dataclasses import asdict, dataclass, field
from datetime import datetime
from typing import Any

__all__ = [
    "DEFAULT_LOOKBACK_DAYS",
    "FOUND_HOW",
    "KINDS",
    "MAX_LOOKBACK_DAYS",
    "Indicator",
    "IndicatorRow",
    "RetroError",
    "Sighting",
    "SightingRow",
    "Skipped",
    "TooManyRows",
    "digest",
]

#: the indicator kinds the lake has clean columns for (decision 1)
KINDS = ("domain", "ip", "sha256", "url")
DEFAULT_LOOKBACK_DAYS = 30
#: the most a person-started sweep may read back (decision 2); the lake keeps 365 days
MAX_LOOKBACK_DAYS = 365
#: the only provenance this package can write
FOUND_HOW = "retro"


class RetroError(Exception):
    """Bad input or settings, or a refusal; nothing was read past it."""


class TooManyRows(RetroError):
    """A statement returned more rows than ``max_rows``: not searched whole, never a short answer."""


def digest(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


def _fixed(value: Any) -> Any:
    """A field fixed by the type, not by the caller: the job can write no other provenance."""
    return field(default=value, init=False)


@dataclass(frozen=True)
class Indicator:
    kind: str
    value: str  # normalised
    source: str = ""  # a person's own note: the MISP type, or "" when the kind was guessed

    @property
    def indicator_id(self) -> str:
        return digest(self.kind, self.value)


@dataclass(frozen=True)
class Skipped:
    """An indicator that was not searched, and why (never dropped silently)."""

    value: str
    reason: str
    kind: str = ""


@dataclass(frozen=True)
class Sighting:
    """One indicator seen in one table for one entity, in the window read."""

    indicator_id: str
    kind: str
    value: str
    table: str
    column: str
    entity_kind: str
    entity: str
    events: int
    first_event: datetime
    last_event: datetime
    found_at: datetime
    # fixed by the type, not by the caller: the job can write no other provenance
    found_how: str = _fixed(FOUND_HOW)
    caught_at_the_time: bool = _fixed(False)
    tlp: str = _fixed("red")  # ADR-0033: a lab sighting is red
    source: str = _fixed("retro")

    @property
    def sighting_id(self) -> str:
        return digest(self.indicator_id, self.table, self.column, self.entity)

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for k in ("first_event", "last_event", "found_at"):
            d[k] = d[k].isoformat()
        return {"sighting_id": self.sighting_id, **d}


@dataclass(frozen=True)
class IndicatorRow:
    """One row of ``retro.indicator``: a value the job read from the platform and what became of it.

    ``status`` is ``search`` (it goes into a sweep) or ``never_searched`` (stored with its reason,
    never part of a statement)."""

    indicator_id: str
    kind: str
    value: str
    intel_type: str
    attribute_id: int
    batch_id: str
    status: str
    seen_at: datetime
    run_id: str
    reason: str | None = None
    tlp: str = field(default="red", init=False)
    source: str = field(default="retro", init=False)

    def as_row(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class SightingRow:
    """One row of ``retro.sighting``: an indicator seen in one table for one entity (or, when
    ``noisy``, for more entities than the bound, as the one row for that table and column).  The
    provenance fields are fixed by the type: the job can write no other."""

    indicator_id: str
    kind: str
    value: str
    event_table: str
    event_column: str
    entity_kind: str
    entity: str
    events: int
    entities: int
    noisy: bool
    first_event: datetime
    last_event: datetime
    window_from: datetime
    window_to: datetime
    table_oldest: datetime | None
    intel_at: datetime
    found_at: datetime
    batch_id: str
    run_id: str
    found_how: str = _fixed(FOUND_HOW)
    caught_at_the_time: bool = _fixed(False)
    tlp: str = _fixed("red")  # ADR-0033: a lab sighting is red
    source: str = _fixed("retro")

    @property
    def sighting_id(self) -> str:
        return digest(self.indicator_id, self.event_table, self.event_column, self.entity)

    @property
    def lag_s(self) -> int:
        """``intel_at - first_event`` in seconds; negative when the event came after the indicator."""
        return int((self.intel_at - self.first_event).total_seconds())

    def as_row(self) -> dict[str, Any]:
        return {**asdict(self), "sighting_id": self.sighting_id, "lag_s": self.lag_s}
