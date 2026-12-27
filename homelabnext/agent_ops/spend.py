# SPDX-License-Identifier: Apache-2.0
"""What a run spent and how far past its budget it may be: the controller's arithmetic
(``orchestrator/internal/runspend``: ``Sum`` and ``Spend.Over``), held to it by the shared
vectors ``conformance/fixtures/runspend_vectors.json``."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

__all__ = ["Spend", "over", "total"]

#: the gateway lets one reply a call in flight through past a limit; two of the largest, at most
IN_FLIGHT = 2
#: the gateway's defaults: the tokens kept back for wrap-up, and wrap-up's tool calls
WRAP_RESERVE = 4096
WRAP_CALLS = 2
_KEYS = ("input_tokens", "output_tokens", "cost_usd", "tool_calls")


@dataclass
class Spend:
    total: dict[str, float] = field(default_factory=lambda: dict.fromkeys(_KEYS, 0))
    largest: dict[str, float] = field(default_factory=lambda: dict.fromkeys(_KEYS, 0))
    records: int = 0
    wrap_up: bool = False


def total(records: Iterable[Mapping[str, Any]], trace_id: str, tag: str, alias: str) -> Spend:
    """The verified records of the trace, and those of its trace or gateway tag sent with the
    profile's key alias, each turn once."""
    out, seen = Spend(), set()
    for r in records:
        of_trace = bool(trace_id) and r.get("trace_id") == trace_id
        verified = of_trace and r.get("trace_verified") is True
        tagged = bool(tag) and r.get("gateway_tag") == tag
        own = bool(alias) and r.get("key") == alias and (of_trace or tagged)
        turn = r.get("turn_id") or ""
        if not (verified or own) or (turn and turn in seen):
            continue
        seen.add(turn)
        out.records += 1
        out.wrap_up = out.wrap_up or (verified and r.get("budget_phase") == "wrap-up")
        for key in _KEYS:
            value = r.get(key) or 0
            out.total[key] += max(value, 0)
            out.largest[key] = max(out.largest[key], value)
    return out


def over(spend: Spend, budgets: Mapping[str, Any]) -> str:
    """The first budget ``spend`` is past by more than the replies in flight can be, else ''.
    ``budgets`` are a profile's: max_input_tokens, max_output_tokens, max_cost_usd,
    max_tool_calls, wrap_up_calls."""
    for key in ("input_tokens", "output_tokens"):
        limit = budgets.get(f"max_{key}") or 0
        if limit > 0:
            spare = min(IN_FLIGHT * spend.largest[key], limit)
            if spend.wrap_up:
                spare += spare + min(WRAP_RESERVE, limit // 4)
            if spend.total[key] - spare > limit:
                return key
    cost = budgets.get("max_cost_usd")
    if cost is not None:
        spare = min(IN_FLIGHT * spend.largest["cost_usd"], cost)
        if spend.wrap_up:
            spare += spare + cost / 4
        if spend.total["cost_usd"] - spare > cost + 1e-9:
            return "cost_usd"
    calls = budgets.get("max_tool_calls")
    if calls is not None:
        spare = min(IN_FLIGHT * spend.largest["tool_calls"], calls)
        if spend.wrap_up:
            wrap = budgets.get("wrap_up_calls")
            spare += WRAP_CALLS if wrap is None else wrap
        if spend.total["tool_calls"] - spare > calls:
            return "tool_calls"
    return ""
