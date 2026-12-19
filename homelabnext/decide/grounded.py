# SPDX-License-Identifier: Apache-2.0
"""``GroundedTier``: a tier whose answer must be grounded in the evidence it was given (ADR-0061).

It wraps a tier (usually a model tier).  The wrapped tier's rationale is the text the answer
cites from; ``homelabnext.grounding.check`` looks for every indicator in it in the evidence (by
default the item's text, the text the model was shown).  The outcome decides what the cascade sees:

* ``grounded``   - the answer passes unchanged;
* ``no-claims``  - the answer cites nothing checkable; it passes unchanged and is **not** marked
  grounded (the check adds nothing, and takes nothing away);
* ``review``     - an indicator is not in the evidence: the tier **abstains**, with the reason;
* ``error``      - the check failed, or there was no evidence: the same abstention.

The cascade already records an abstention as ``abstained``, moves to the next tier and ends at
``human`` with ``acted`` false, so this adds no way to a person and changes no cascade rule.
The rule is strict: one indicator not in the evidence is enough.  There is no score floor here (a
floor is for marking reports, ``grounding.check(floor=...)``).

A label in ``safe_labels`` (a safety spec's ``raise`` and ``hold``: they only move the impact up or
keep a hold, they never approve) is not held back: the answer passes and the check's result is
recorded on it, because refusing a raise would be the unsafe direction.  Opt in per tier by
wrapping it; nothing in a spec changes.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace

from homelabnext import grounding

from .tiers import Item, Tier, TierAnswer

EvidenceFn = Callable[[Item], "str | Sequence[str]"]

#: what a safety spec's tiers may say; neither approves anything
SAFETY_LABELS = ("raise", "hold")


def summary(result: grounding.Result) -> dict:
    """The check's outcome as names and counts only (the ``ai_answer`` record's ``grounding``)."""
    return {
        "outcome": result.outcome,
        "cited": result.cited,
        "grounded": result.grounded,
        "kinds_not_found": sorted(result.not_found()),
    }


class GroundedTier:
    """Wrap ``inner``; see the module docstring."""

    def __init__(
        self,
        inner: Tier,
        *,
        evidence: EvidenceFn | None = None,
        known: Iterable[str] = (),
        safe_labels: Iterable[str] = (),
    ):
        self.inner = inner
        self.name = inner.name
        self.evidence = evidence or (lambda item: item.text)
        self.known = tuple(known)
        self.safe_labels = frozenset(safe_labels)

    def decide(self, item: Item) -> TierAnswer:
        ans = self.inner.decide(item)  # a fault in the wrapped tier is the cascade's to record
        if ans.label is None:
            return ans  # already an abstention: nothing was claimed
        try:
            result = grounding.check(ans.rationale, self.evidence(item), self.known)
        except Exception as exc:  # the evidence supplier failing must never read as a pass
            result = grounding.Result("error", reason=f"check failed: {type(exc).__name__}")
        g = summary(result)
        if result.outcome in ("grounded", "no-claims") or ans.label in self.safe_labels:
            return replace(ans, grounding=g)
        return TierAnswer(None, rationale=f"not grounded: {result.reason}", grounding=g)
