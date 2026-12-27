# SPDX-License-Identifier: Apache-2.0
"""The broker suite's feature ``fleet-stop`` (ADR-0047 decision 11; broker contract 1.1).

A module of its own: the protocol module of the broker is shared with ``broker-tokens`` and
``codemode-runner``, whose contracts have no fleet stop.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol, runtime_checkable

__all__ = ["FleetStop"]


@runtime_checkable
class FleetStop(Protocol):
    """Feature ``fleet-stop`` (ADR-0047 decision 11): every agent request refused at once, until
    a person starts the fleet again."""

    #: a person the broker takes a stop and a start from (``issuer:subject``)
    fleet_operator: str

    def fleet_stop(self, operator: str) -> Mapping[str, Any]:
        """Stop: from now every request of a caller is Denied(reason="fleet-stopped"). A pending
        request is kept, the audit trail stays readable and each caller's refusal is in it. A
        second stop is no error."""

    def fleet_start(self, operator: str) -> Mapping[str, Any]:
        """End the stop."""
