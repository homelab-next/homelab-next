# SPDX-License-Identifier: Apache-2.0
"""Contract for ``detections``: an engine that evaluates detection rules on events.

Subject = :class:`DetectionTarget`: an ``engine`` with ``matches(rule, event) -> bool`` (the
``homelabnext.detections.runner.Engine`` protocol) and the ``root`` directory holding the rules
(``sigma/``) and fixtures (``fixtures/<slug>/{must_fire,must_not_fire,evasion}/``).  A SIEM
adapter implements ``matches`` by shipping the event to the engine's rule tester.

**ADR-0040 decision 6 (leave-the-product export).** :class:`DetectionPortability` (contract 1.1,
optional, feature ``portable``), ``sigma`` format.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from conformance.protocols.migration import Migratable
from homelabnext.detections.runner import Engine

#: members newer than 1.0 (ADR-0041 decision 3)
SINCE = {
    "DetectionPortability.export": "1.1",
    "DetectionPortability.export_formats": "1.1",
    "DetectionPortability.import_": "1.1",
    "DetectionPortability.slot": "1.1",
}

__all__ = ["DetectionPortability", "DetectionTarget", "Engine"]


@runtime_checkable
class DetectionTarget(Protocol):
    engine: Engine
    root: Path


@runtime_checkable
class DetectionPortability(Migratable, Protocol):
    """Optional (feature ``portable``): leave this product with every rule it holds (ADR-0040
    decision 6).  A provider without it claims the contract all the same.

    What moves is the rules directory: ``sigma/`` (the rules), ``fixtures/`` (their events) and
    ``mappings/`` (the engine's field names).  ``import_`` makes those three hold exactly what
    the export holds, so running it twice changes nothing more.  It verifies the whole tree and
    reads every rule, fixture and mapping first, and raises
    ``homelabnext.modules.importcheck.ImportRefused``, having changed nothing.  Alerts the rules
    raised and the engine's own settings are not moved.

    An import also undoes what a person changed since the export: a rule switched off (by its
    ``status``, or with its file removed) is on again, and one added or switched on is gone or
    off.  Neither direction is the safe one and the contract has no switch of its own, so export
    again after such a change.

    **The conformance checks of this feature need a throwaway store of their own**, and a second
    one from the same factory: they import, which replaces all a store holds.  They write only
    into a store whose adapter has ``disposable = True``, set from the target's settings and never
    by default, and that is empty; else they fail as not proved.  Empty here means: every file in
    the three folders is one this repository ships, byte for byte.  A store holding the shipped
    rules, or only some of them, counts as empty, because a checkout can restore what an import
    removes; one with any file added or edited does not.  A shipped rule a person removed is not
    noticed by this, and an import brings it back.
    """

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        """Write every rule with its fixtures and mappings into the empty directory ``dest`` in
        ``fmt`` (one of ``export_formats``) and return the manifest."""
