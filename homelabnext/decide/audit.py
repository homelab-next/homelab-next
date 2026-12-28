# SPDX-License-Identifier: Apache-2.0
"""The audit of the fast tier's live answers (ADR-0055 decision 4d), so that a wrong or a silent
gate is seen.

Two things are measured, and neither of these keeps any text:

* **Silence.** A gate is a caller key of the gateway.  :func:`silent_gates` counts each one's
  answered decision calls in the gateway's usage log, which holds names and numbers only.  A gate
  with none inside its window is silent: its caller stopped asking, or stopped being answered.
* **Agreement.** The usage log holds no question and no answer, so only the caller can give a
  sample: :func:`sample_agreement` takes the answers it has at hand, asks the main reasoner a
  bounded random sample of the same questions and returns counts only.  The caller appends the
  record to its report file; :func:`agreement` reads it back.

For a registered question, ``homelabnext.decide.samples`` keeps a share of the live inputs until
the larger model is asked, and writes the same kind of record (``gate``: the question's id) with
the counts :func:`audit_counts` reads.

Agreement with the larger model is not correctness (a shared blind spot reads as agreement); a
drop is a reason to look, and only an operator-checked gold set grades (ADR-0055 decision 5)."""

from __future__ import annotations

import json
import random
from collections.abc import Callable, Iterable, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any

__all__ = ["CANNOT_MEASURE", "agreement", "audit_counts", "sample_agreement", "silent_gates"]

#: the lab-checks exit code for "could not measure" (0 pass, 1 fail)
CANNOT_MEASURE = 100


def _records(lines: Iterable[str]) -> Iterable[tuple[datetime, dict]]:
    """The readable JSON lines with their time (an offset is required); a broken line is skipped."""
    for line in lines:
        try:
            doc = json.loads(line)
            at = datetime.fromisoformat(doc["ts" if "ts" in doc else "at"])
        except (ValueError, TypeError, KeyError):
            continue
        if at.tzinfo is not None:
            yield at, doc


def silent_gates(
    lines: Iterable[str], gates: Mapping[str, float], now: datetime
) -> tuple[dict[str, int], list[str], list[str]]:
    """``(answered, silent, unknown)`` for ``gates``, ``{key name: window in hours}``.

    ``answered`` counts each gate's decision calls answered 200 inside its window.  A gate with
    none is ``silent``, unless the log does not reach back over the whole window (it was rotated,
    or the gateway is new), or holds no record at all: then nothing says it is silent and it is
    ``unknown``."""
    answered = dict.fromkeys(gates, 0)
    oldest: datetime | None = None
    for at, rec in _records(lines):
        oldest = at if oldest is None or at < oldest else oldest
        key = rec.get("key")
        if key not in gates or rec.get("call_type") != "decision" or rec.get("status") != 200:
            continue
        if now - timedelta(hours=gates[key]) <= at <= now:
            answered[key] += 1
    silent: list[str] = []
    unknown: list[str] = []
    for gate, hours in gates.items():
        if answered[gate]:
            continue
        covered = oldest is not None and oldest <= now - timedelta(hours=hours)
        (silent if covered else unknown).append(gate)
    return answered, silent, unknown


def sample_agreement(
    gate: str,
    answered: Sequence[tuple[str, Any]],
    ask: Callable[[Any], str | None],
    *,
    limit: int,
    now: datetime,
    rng: random.Random | None = None,
) -> dict[str, Any]:
    """Ask ``ask(state)`` (the main reasoner, the same question) at most ``limit`` of ``answered``,
    each ``(the fast tier's label, state)``, picked at random.  Returns the record to keep:
    ``{at, gate, asked, agreed, errors}``; a call that failed or gave no label is an error, not a
    disagreement."""
    picked = (rng or random.Random()).sample(list(answered), min(max(limit, 0), len(answered)))
    asked = agreed = errors = 0
    for label, state in picked:
        try:
            got = ask(state)
        except Exception:  # any fault of the reference call: nothing was compared
            got = None
        if got is None:
            errors += 1
            continue
        asked += 1
        agreed += got == label
    return {
        "at": now.isoformat(),
        "gate": gate,
        "asked": asked,
        "agreed": agreed,
        "errors": errors,
    }


def agreement(lines: Iterable[str], gate: str, days: float, now: datetime) -> tuple[int, int]:
    """``(asked, agreed)`` of ``gate`` summed over the report records of the last ``days``."""
    asked = agreed = 0
    for at, rec in _records(lines):
        if rec.get("gate") != gate or not now - timedelta(days=days) <= at <= now:
            continue
        a, g = rec.get("asked"), rec.get("agreed")
        if isinstance(a, int) and isinstance(g, int) and 0 <= g <= a:
            asked, agreed = asked + a, agreed + g
    return asked, agreed


def audit_counts(lines: Iterable[str], gate: str, days: float, now: datetime) -> dict[str, int]:
    """``sampled``, ``disagreed``, ``checked`` and ``dropped`` of ``gate`` over the records of the last
    ``days``; empty when no record has them."""
    out: dict[str, int] = {}
    for at, rec in _records(lines):
        if rec.get("gate") != gate or not now - timedelta(days=days) <= at <= now:
            continue
        for key in ("sampled", "disagreed", "checked", "dropped"):
            n = rec.get(key)
            if type(n) is int and n >= 0:
                out[key] = out.get(key, 0) + n
    return out
