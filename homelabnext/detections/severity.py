# SPDX-License-Identifier: Apache-2.0
"""Alert severity at the automation seam is the OCSF ``severity_id`` (ADR-0006 decision 3).

OCSF ``severity_id`` values: 0 Unknown, 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical,
6 Fatal, 99 Other. Each native scale maps onto it here, once:

=============================  =======================================================
Native scale                   ``severity_id``
=============================  =======================================================
Sigma ``level``                informational 1, low 2, medium 3, high 4, critical 5
Alert event ``severity``       info 1, low 2, medium 3, high 4, critical 5
Engine rule level (0 to 15)    0-4 -> 1; 5-7 -> 2; 8-11 -> 3; 12-14 -> 4; 15 -> 5
=============================  =======================================================

Nothing here produces 6 (Fatal): no native scale reaches it. A value outside its scale, or of the
wrong type, is 99 (Other), never an exception: an alert is not dropped for an odd level.
"""

from __future__ import annotations

UNKNOWN, INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL, FATAL, OTHER = 0, 1, 2, 3, 4, 5, 6, 99

#: every legal OCSF ``severity_id``
OCSF_SEVERITY_IDS = (0, 1, 2, 3, 4, 5, 6, 99)

#: Sigma ``level`` (and the alert event's ``severity``, which spells informational ``info``)
SIGMA_LEVEL = {"informational": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}
EVENT_SEVERITY = {"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

#: engine rule level bands (inclusive upper bounds), checked in order; the same cut-offs as the
#: SIEM integration's severity names (5, 8, 12, 15)
_ENGINE_BANDS = ((4, 1), (7, 2), (11, 3), (14, 4), (15, 5))


def from_sigma_level(level: object) -> int:
    return SIGMA_LEVEL.get(level, OTHER) if isinstance(level, str) else OTHER


def from_event_severity(severity: object) -> int:
    return EVENT_SEVERITY.get(severity, OTHER) if isinstance(severity, str) else OTHER


def from_engine_level(level: object) -> int:
    if isinstance(level, bool) or not isinstance(level, int) or not 0 <= level <= 15:
        return OTHER
    return next(sid for top, sid in _ENGINE_BANDS if level <= top)
