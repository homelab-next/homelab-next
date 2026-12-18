# SPDX-License-Identifier: Apache-2.0
"""The ``ai_answer`` record: which kind of producer answered, and why a cheaper path was not enough.

Built from a cascade decision (ADR-0061, ``schemas/platform/ai_answer.schema.json``).  The record
holds names and numbers only: a tier name, a model role, and for each cheaper tier the outcome the
trace recorded.  No text from an item, a rationale or a trace detail is ever copied into it.

The backend model id and digest, and the gateway's request id, are not known to the cascade (the
role table and the gateway hold them), so a record built here has neither; a caller that knows
them adds them.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

#: the trace line for the impact scan is not a tier and is not a cheaper path
_NOT_A_TIER = frozenset({"impact-scan"})

#: cascade trace outcome -> the record's ``why`` vocabulary.  ``answered`` is the answer itself and
#: has no entry; a tier whose label was ``escalate`` handed the item on, which reads as abstained.
_WHY = {
    "abstained": "abstained",
    "escalated": "abstained",
    "below-threshold": "below-threshold",
    "error": "error",
    "timeout": "timeout",
    "invalid": "invalid",
    "uncorroborated": "uncorroborated",
    "budget": "budget",
}


def why_entries(trace: Iterable[Any]) -> list[dict]:
    """One ``{tier, outcome}`` per tier that did not answer, in trace order."""
    out: list[dict] = []
    for step in trace:
        if step.tier in _NOT_A_TIER or step.outcome == "answered":
            continue
        # an outcome this table does not know is recorded as an error, never dropped
        out.append({"tier": step.tier, "outcome": _WHY.get(step.outcome, "error")})
    return out


def from_decision(decision: Any, roles: Mapping[str, str] | None = None) -> dict:
    """The ``ai_answer`` record for one cascade decision.

    ``roles`` maps a tier name to its model role (``mdl:...``); a tier with a role is a model
    tier, any other tier is code, and an escalation to a person is ``human``.
    """
    roles = dict(roles if roles is not None else getattr(decision, "tier_roles", ()))
    why = why_entries(decision.trace)
    # the last grounding check on the way: the answering tier's, or the one that sent it on
    grounding = next((s.grounding for s in reversed(decision.trace) if s.grounding), None)
    extra = {"grounding": dict(grounding)} if grounding else {}
    if decision.escalated:
        return {"source": "human", "producer": "human", "why": why, **extra}
    role = roles.get(decision.tier)
    if role:
        return {
            "source": "model",
            "producer": decision.tier,
            "model_role": role,
            "why": why,
            **extra,
        }
    return {"source": "code", "producer": decision.tier, "why": why, **extra}
