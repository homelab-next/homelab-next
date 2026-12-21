# SPDX-License-Identifier: Apache-2.0
"""The event types a producer emits as one set, from one in-order outbox.

The orchestration controller sends its job events through a durable outbox, strictly in order,
and holds the head of the line on an answer that blames the configuration (401, 403): the
forwarder contract (docs/events.md) keeps such an event pending until the configuration is
fixed, because dropping it would lose exactly what the outbox exists to keep.  So an intake
caller that may publish *some* of the controller's types but not all of them is a configuration
that stops the controller's events at the first one it refuses, and every event behind it waits
with it (the first live deploy of the intake allowed ``agent.job.failed`` and ``.finished`` but
not ``.started``: the first job's ``started`` was refused and held everything else).

:func:`type_set_problems` refuses that configuration where it is written: the intake refuses it
at start (:func:`homelabnext.events.intake.parse_config`) and the ``events_bus`` role at
validation (filter ``hnx_bus_type_set_problems``, which restates :data:`TYPE_SETS` so the plugin
needs no package; a test holds the two, and the controller's own constants, equal).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

#: Producer -> the event types it emits, all of them from one in-order outbox.  The controller's
#: are every ``homelabnext.agent.job.*`` string in the controller's Go sources (a test reads
#: them from there, so a type added in any file under orchestrator/ fails it until it joins).
TYPE_SETS: Mapping[str, frozenset[str]] = {
    "the orchestration controller": frozenset(
        {
            "homelabnext.agent.job.started",
            "homelabnext.agent.job.finished",
            "homelabnext.agent.job.failed",
            "homelabnext.agent.job.accepted",
            "homelabnext.agent.job.rejected",
        }
    ),
}


def type_set_problems(types: Iterable[str]) -> list[str]:
    """One message per producer whose types ``types`` allows only in part (none, or all, is
    fine): the producer would send a type the caller is refused, and hold its outbox on it."""
    allowed = set(types)
    out = []
    for producer, emitted in TYPE_SETS.items():
        held = allowed & emitted
        if held and held != emitted:
            out.append(
                f"{producer} emits {sorted(emitted)} from one in-order outbox: a caller allowed "
                f"{sorted(held)} must also be allowed {sorted(emitted - held)}, or the first one "
                "refused (403) holds every event behind it"
            )
    return out
