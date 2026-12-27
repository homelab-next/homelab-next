# SPDX-License-Identifier: Apache-2.0
"""Contract for ``cases``: alerts become cases; every disposition has a reason.

Lifecycle: an *alert* is ``new`` -> ``promoted`` (a case exists) or ``dismissed`` (needs a
reason).  A *case* is ``open`` -> ``in_progress`` -> ``closed`` (needs a resolution); a closed
case accepts no new notes until reopened.  Alerts with the same ``dedup_key`` while one is still
``new`` collapse into one alert whose ``count`` grows.

**ADR-0040 decision 6 (leave-the-product export).** :class:`CasePortability` (contract 1.1,
optional, feature ``portable``), ``jsonl`` format.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:  # named in signatures only: not data types of this contract
    from collections.abc import Mapping
    from pathlib import Path

    from homelabnext.modules.importcheck import Limits

#: members newer than 1.0 (ADR-0041 decision 3)
SINCE = {
    "CasePortability.export": "1.1",
    "CasePortability.export_formats": "1.1",
    "CasePortability.import_": "1.1",
    "CasePortability.slot": "1.1",
}

__all__ = [
    "SEVERITIES",
    "Alert",
    "Case",
    "CaseClosed",
    "CasePortability",
    "CaseStore",
    "CasesError",
    "InvalidTransition",
    "NotFound",
]

SEVERITIES = ("low", "medium", "high", "critical")


class CasesError(Exception):
    pass


class NotFound(CasesError):
    pass


class InvalidTransition(CasesError):
    pass


class CaseClosed(CasesError):
    pass


@dataclass(frozen=True)
class Alert:
    id: str
    source: str
    title: str
    severity: str
    status: str  # new | promoted | dismissed
    count: int = 1
    case_id: str | None = None
    reason: str | None = None


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    status: str  # open | in_progress | closed
    alert_ids: tuple[str, ...] = ()
    notes: tuple[tuple[str, str], ...] = ()  # (author, text), oldest first
    resolution: str | None = None
    extra: dict = field(default_factory=dict)


@runtime_checkable
class CaseStore(Protocol):
    def create_alert(
        self, source: str, title: str, severity: str, *, dedup_key: str | None = None
    ) -> Alert: ...

    def get_alert(self, alert_id: str) -> Alert: ...

    def list_alerts(self, status: str | None = None) -> Sequence[Alert]: ...

    def promote(self, alert_id: str, title: str | None = None) -> Case:
        """Idempotent: promoting a promoted alert returns its existing case."""

    def dismiss(self, alert_id: str, reason: str) -> Alert:
        """Raises ValueError for an empty reason."""

    def get_case(self, case_id: str) -> Case: ...

    def add_note(self, case_id: str, author: str, text: str) -> Case: ...

    def set_status(self, case_id: str, status: str, *, resolution: str | None = None) -> Case: ...


@runtime_checkable
class CasePortability(Protocol):
    """Optional (feature ``portable``): leave this product with everything it holds (ADR-0040
    decision 6).  A provider without it claims the contract all the same.

    ``import_`` makes the store hold exactly what the export holds, ids and links unchanged, so
    running it twice changes nothing more.  It verifies the whole tree first and raises
    ``homelabnext.modules.importcheck.ImportRefused``, having changed nothing.

    **The conformance checks of this feature need a throwaway store of their own**, and a second
    one from the same factory: they import, which replaces all a store holds.  They write only
    into a store whose adapter has ``disposable = True``, set from the target's settings and never
    by default, and that shows nothing through this contract; else they fail as not proved.

    The shape is ``conformance.protocols.migration.Migratable``, written out here: a module may ship
    this file alone to a machine that holds neither that one nor what it imports."""

    slot: str
    export_formats: tuple[str, ...]

    def import_(self, src: Path, manifest: Mapping[str, Any], limits: Limits | None = None) -> int:
        """Import the tree at ``src`` against ``manifest`` and return the number of files read."""

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        """Write everything the store holds into the empty directory ``dest`` in ``fmt`` (one of
        ``export_formats``) and return its manifest."""
