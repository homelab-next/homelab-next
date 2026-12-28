# SPDX-License-Identifier: Apache-2.0
"""Whether each stateful slot's export and import is there, waived or missing (ADR-0040 decision
6, checklist X-14).

For every ``stateful`` slot of ``examples/modules/slots.yml``:

* **there**: its suite has the two round-trip checks (:data:`ROUND_TRIP`) as MUSTs of the feature
  ``portable``, and the in-tree fake runs every ``portable`` check green;
* **broken**: the suite has ``portable`` checks and one of those things is not so;
* **waived**: no ``portable`` check, and ``tools/slot_exports.yml`` says why (``reference: why``);
* **missing**: no ``portable`` check and no such reason.

``python -m homelabnext.conform.portability ROOT`` prints the answer as one JSON line.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from homelabnext._yaml import safe_load

from .core import run_checks
from .registry import load_module, load_suite, names

__all__ = ["ROUND_TRIP", "SLOTS", "WAIVERS", "judge"]

SLOTS = "examples/modules/slots.yml"
WAIVERS = "tools/slot_exports.yml"
ROUND_TRIP = ("import-restores-every-record", "import-restores-into-a-second-store")


def _proof(capability: str, root: Path) -> str | None:
    """ "" when the suite proves export and import on its fake, a sentence when it does not, None
    when it has no ``portable`` check at all."""
    suite = load_suite(capability, root)
    specs = {s.id: s for s in suite.specs if "portable" in s.requires}
    if not specs:
        return None
    if lacking := [i for i in ROUND_TRIP if i not in specs or specs[i].severity != "must"]:
        return f"no MUST check {', '.join(lacking)}"
    factory = load_module(capability, root).make_fake
    features = getattr(factory(), "features", frozenset())
    if "portable" not in features:
        return "the in-tree fake does not declare `portable`"
    results = run_checks(suite, factory, features=features, only=list(specs))
    if failed := [r.check for r in results if r.status != "pass"]:
        return f"the in-tree fake does not pass {', '.join(failed)}"
    return ""


def judge(root: Path) -> dict[str, dict[str, Any]]:
    """slot -> ``{"state": there|broken|waived|missing, "why": str}`` for each stateful slot."""
    slots = safe_load((root / SLOTS).read_text(encoding="utf-8"))["slots"]
    listed = root / WAIVERS
    reasons = safe_load(listed.read_text(encoding="utf-8"))["slots"] if listed.is_file() else {}
    out = {}
    for slot, entry in sorted(slots.items()):
        if not entry.get("stateful"):
            continue
        contract = entry.get("contract")
        proof = None
        if contract:
            capability = slot
            if slot not in names(include_extended=True):
                capability = contract.removesuffix(".py").replace("_", "-")
            proof = _proof(capability, root)
        if proof is None:
            kind, _, why = str(reasons.get(slot, "")).partition(":")
            state = "waived" if kind == "reference" and why.strip() else "missing"
            out[slot] = {"state": state, "why": why.strip() if state == "waived" else ""}
        else:
            out[slot] = {"state": "broken" if proof else "there", "why": proof}
    return out


if __name__ == "__main__":
    print(json.dumps(judge(Path(sys.argv[1]).resolve())))
