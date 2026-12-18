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
    "RetroError",
    "Sighting",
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


@dataclass(frozen=True)
class Indicator:
    kind: str
    value: str  # normalised
    source: str = ""  # a person's own note: the intel type, or "" when the kind was guessed
    # where it came from in the threat-intel platform (empty for a person's own list)
    intel_attribute_id: str = field(default="", compare=False)
    intel_event_id: str = field(default="", compare=False)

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
    found_how: str = field(default=FOUND_HOW, init=False)
    caught_at_the_time: bool = field(default=False, init=False)
    tlp: str = field(default="red", init=False)  # ADR-0033: a lab sighting is red
    source: str = field(default="retro", init=False)

    @property
    def sighting_id(self) -> str:
        return digest(self.indicator_id, self.table, self.column, self.entity)

    def as_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for k in ("first_event", "last_event", "found_at"):
            d[k] = d[k].isoformat()
        return {"sighting_id": self.sighting_id, **d}
