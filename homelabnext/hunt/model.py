# SPDX-License-Identifier: Apache-2.0
"""The hypothesis card: its shape, its two digests and the strict loader.

A card is a plain mapping (JSON).  Every text in it that came from a web page has been through the
planner's ``clean`` and, when it is free text, stands in a quoted line (``> ...``).  The ``plan``
names what a hunt may read; it is rebuilt from the card's techniques and observables and the
built-in hunt map, so a card cannot name a table, a column or a way to match of its own.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from homelabnext.detections.attack import parent_of
from homelabnext.lake.blue_planner import DEFAULT_HUNTS, KINDS, clean

__all__ = [
    "COVERAGE",
    "DEFAULT_DAYS",
    "MAX_DAYS",
    "SCHEMA",
    "CardError",
    "build_plan",
    "check_card",
    "hypothesis_id",
    "plan_digest",
]

SCHEMA = "hnx-hunt-card/1"
#: the states the defence graph gives a technique, and ``unknown`` for a card that was told none
COVERAGE = ("covered", "rule_no_source", "source_no_rule", "blind", "unknown")
DEFAULT_DAYS = 30
MAX_DAYS = 90
MAX_TECHNIQUES = 20
MAX_OBSERVABLES = 20
MAX_VALUE = 200
_TECHNIQUE = re.compile(r"T[0-9]{4}(\.[0-9]{3})?\Z")
_KEYS = frozenset(
    {
        "schema", "hypothesis_id", "techniques", "what_to_look_for", "source", "confidence",
        "coverage", "already_checked", "plan", "tlp", "dropped", "not_hunted",
    }
)  # fmt: skip


class CardError(ValueError):
    """The card is not one a hunt may run."""


def _sha(doc: Any) -> str:
    text = json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(text.encode("ascii")).hexdigest()


def hypothesis_id(source_kind: str, source_id: str) -> str:
    """From the source alone, so the same report never makes a second card."""
    return _sha([source_kind, source_id])[:32]


def build_plan(
    techniques: Sequence[str], observables: Sequence[Mapping[str, str]], days: int
) -> dict[str, Any]:
    """What a hunt of these techniques and observables reads.  ``digest`` covers all the rest."""
    wanted = set(techniques)
    wanted |= {p for t in techniques if (p := parent_of(t))}
    reads = [
        {"kind": o["kind"], "value": o["value"], "table": table, "columns": list(cols), "how": how}
        for o in observables
        for table, cols, how in DEFAULT_HUNTS.get(o["kind"], ())
    ]
    plan = {"look_back_days": days, "technique_ids": sorted(wanted), "observable_reads": reads}
    return {**plan, "digest": _sha(plan)}


def plan_digest(plan: Mapping[str, Any]) -> str:
    return _sha({k: v for k, v in plan.items() if k != "digest"})


def check_card(doc: Any) -> dict[str, Any]:
    """``doc`` when it is a whole card whose plan is the plan the runner would run."""
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise CardError(f"not a card of schema {SCHEMA}")
    if set(doc) != _KEYS:
        raise CardError(f"a card has exactly these keys: {', '.join(sorted(_KEYS))}")
    techniques = doc["techniques"]
    if (
        not isinstance(techniques, list)
        or not 0 < len(techniques) <= MAX_TECHNIQUES
        or not all(isinstance(t, str) and _TECHNIQUE.match(t) for t in techniques)
    ):
        raise CardError(f"techniques: 1 to {MAX_TECHNIQUES} technique ids")
    coverage = doc["coverage"]
    if (
        not isinstance(coverage, dict)
        or set(coverage) != set(techniques)
        or not all(v in COVERAGE for v in coverage.values())
    ):
        raise CardError(f"coverage: one of {', '.join(COVERAGE)} for every technique")
    for key in ("what_to_look_for", "dropped", "not_hunted"):
        if not isinstance(doc[key], list) or not all(isinstance(v, str) for v in doc[key]):
            raise CardError(f"{key}: a list of texts")
    if not all(t.startswith("> ") for t in doc["what_to_look_for"]):
        raise CardError("what_to_look_for: quoted lines only")
    source = doc["source"]
    if (
        not isinstance(source, dict)
        or not isinstance(source.get("kind"), str)
        or not isinstance(source.get("lead_id"), str)
        or doc["hypothesis_id"] != hypothesis_id(source["kind"], source["lead_id"])
    ):
        raise CardError("hypothesis_id: not the id of the card's source")
    if doc["tlp"] != "amber":
        raise CardError("tlp: a card is amber")
    plan = doc["plan"]
    if not isinstance(plan, dict):
        raise CardError("plan: a mapping")
    days = plan.get("look_back_days")
    if type(days) is not int or not 1 <= days <= MAX_DAYS:
        raise CardError(f"plan.look_back_days: 1 to {MAX_DAYS}")
    reads = plan.get("observable_reads")
    if not isinstance(reads, list) or not all(isinstance(r, dict) for r in reads):
        raise CardError("plan.observable_reads: a list")
    seen: dict[tuple[str, str], None] = {}
    for r in reads:
        kind, value = r.get("kind"), r.get("value")
        if kind not in KINDS or not isinstance(value, str):
            raise CardError("plan.observable_reads: a known kind and a text value each")
        if not value or len(value) > MAX_VALUE or clean(value, len(value)) != value:
            raise CardError("plan.observable_reads: a value is short, plain text on one line")
        seen[(kind, value)] = None
    if len(seen) > MAX_OBSERVABLES:
        raise CardError(f"plan: at most {MAX_OBSERVABLES} observables")
    observables = [{"kind": k, "value": v} for k, v in seen]
    if plan != build_plan(techniques, observables, days):
        raise CardError("the plan is not the plan the runner would run for this card")
    return doc
