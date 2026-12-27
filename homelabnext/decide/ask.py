# SPDX-License-Identifier: Apache-2.0
"""Ask a registered decision question at run time (ADR-0055 decision 7).

The fast role answers first.  An answer under the question's ``min_confidence``, an error, a
timeout or a label the caller cannot use asks ``fallback_role`` the same question with the same
definitions.  When that gives no confident answer either, a fail-closed question goes to a person
and a fail-open one lets the caller through; neither carries a label.

The fast role is used only for a question whose recorded result passes its bar: status ``live``,
a ``measured`` block within ``pass_bar`` and, when the caller hands one in, an eval report of this
version that passed.  Any other question is asked of ``fallback_role`` alone, as is a
``small-lora`` one (that serving path is not built).

Every ask is counted in a node-exporter textfile: names and numbers only, never the input.  The
judged text travels only as the request's ``state`` (fast) or the user message's input (fallback),
and only an exact label of the question is ever an answer.
"""

from __future__ import annotations

import fcntl
import json
import os
import time
from collections.abc import Collection, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from homelabnext.registry.models import Transport
from homelabnext.state.store import atomic_write_text

from .question_eval import Answer, Clock, make_asker
from .questions import Question

#: what an ask can end as; ``fallback_only``: answered, the fast role was not to be asked
RESULTS = ("fast", "fallback", "fallback_only", "person", "let_through")
_TIMEOUTS = ("timeout", "TimeoutError")


class CouldNotAsk(Exception):
    """The question was not put to a model (bad input or settings).  Never carries input text."""


@dataclass(frozen=True)
class Miss:
    """A tier whose answer did not count: ``low-confidence``, ``error``, ``timeout`` or
    ``unusable-label``; ``detail`` is the error's kind."""

    tier: str  # fast | fallback
    reason: str
    detail: str = ""


@dataclass(frozen=True)
class Outcome:
    question: str
    version: int
    result: str  # answered | person | let_through
    label: str | None = None  # only when answered
    confidence: float | None = None
    tier: str | None = None  # fast | fallback
    role: str | None = None
    skipped_fast: str = ""  # not-live | bar-not-met | serving-not-built
    misses: tuple[Miss, ...] = ()
    counted: bool = True  # False: the counters could not be written

    def to_dict(self) -> dict:
        return asdict(self)


def fast_refusal(q: Question, report: Mapping[str, Any] | None = None) -> str:
    """Why the fast role must not be asked, or ``""``.  Anything unclear refuses it."""
    if q.serving != "clef":
        return "serving-not-built"
    if q.status != "live":
        return "not-live"
    try:
        m = q.measured or {}
        ok = (
            float(m["headline"]) <= q.pass_bar["headline_max"]
            and float(m["macro_f1"]) >= q.pass_bar["macro_f1_min"]
        )
        if report is not None:
            ok = ok and (
                report["question"] == q.id
                and report["version"] == q.version
                and report["verdict"]["passed"] is True
            )
    except (KeyError, TypeError, ValueError):
        ok = False
    return "" if ok else "bar-not-met"


def _judge(q: Question, a: Answer, budget_ms: float, usable: Collection[str]) -> tuple[str, str]:
    """``(reason, detail)`` why ``a`` does not count, or ``("", "")``."""
    if a.label is None:
        return ("timeout" if a.error in _TIMEOUTS else "error"), a.error
    if a.latency_ms > budget_ms:
        return "timeout", "over-budget"
    if a.label not in q.label_ids or a.label not in usable:
        return "unusable-label", ""
    if not q.min_confidence <= a.confidence <= 1.0:  # also refuses NaN
        return "low-confidence", ""
    return "", ""


def ask_question(
    q: Question,
    state: Any,
    *,
    base_url: str,
    metrics: str | Path,
    api_key: str | None = None,
    allow_plaintext: bool = False,
    usable: Collection[str] | None = None,
    report: Mapping[str, Any] | None = None,
    fallback_timeout_ms: float | None = None,
    transport: Transport | None = None,
    clock: Clock = time.monotonic,
) -> Outcome:
    """Ask ``q`` about ``state``.  Each call's timeout is the question's ``latency_p95_ms``
    (``fallback_timeout_ms`` replaces it for the fallback role); an answer that comes later does
    not count.  ``usable``: the labels the caller can act on (default: all).  ``metrics`` is the
    ``.prom`` file the counts go to.  Raises :class:`CouldNotAsk`."""
    want = str if q.input["state"] == "string" else dict
    if not isinstance(state, want) or not state:
        raise CouldNotAsk(f"{q.id} takes a non-empty {q.input['state']} as its input")
    if not base_url.startswith(("http://", "https://")):
        raise CouldNotAsk("the base URL must start with http:// or https://")
    usable = q.label_ids if usable is None else tuple(usable)
    if not usable or set(usable) - set(q.label_ids):
        raise CouldNotAsk(f"usable labels must be labels of {q.id}: {list(q.label_ids)}")

    skipped = fast_refusal(q, report)
    budget = float(q.pass_bar["latency_p95_ms"])
    tiers = [] if skipped else [("fast", "systemone", q.model_role, budget)]
    tiers.append(("fallback", "chat", q.fallback_role, fallback_timeout_ms or budget))
    misses: list[Miss] = []
    found: dict[str, Any] = {}
    for tier, backend, role, limit in tiers:
        ask = make_asker(
            q,
            base_url,
            backend=backend,
            api_key=api_key,
            allow_plaintext=allow_plaintext,
            timeout=limit / 1000.0,
            transport=transport,
            clock=clock,
        )
        try:
            a = ask(state)
        except Exception as exc:  # any fault of a call falls through; its text is not kept
            a = Answer(None, error=type(exc).__name__)
        if a.error == "misconfigured":
            raise CouldNotAsk("the call was refused before it was sent (key or plain http)")
        reason, detail = _judge(q, a, limit, usable)
        if not reason:
            found = {"label": a.label, "confidence": a.confidence, "tier": tier, "role": role}
            break
        misses.append(Miss(tier, reason, detail))

    if found:
        result = "answered"
        counter = "fallback_only" if skipped else found["tier"]
    else:
        result = counter = "person" if q.fail_direction == "closed" else "let_through"
    try:
        count(metrics, q.id, counter, misses)
        counted = True
    except OSError:
        counted = False
    return Outcome(
        q.id,
        q.version,
        result,
        skipped_fast=skipped,
        misses=tuple(misses),
        counted=counted,
        **found,
    )


# ------------------------------------------------------------------ counters
def count(metrics: str | Path, question: str, result: str, misses: Collection[Miss]) -> None:
    """Add one ask to the totals kept beside ``metrics`` and rewrite the textfile.  The totals
    outlive a run; the lock makes concurrent asks add up."""
    prom = Path(metrics)
    state_path = prom.with_name(prom.name + ".state.json")
    fd = os.open(prom.with_name(prom.name + ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            doc = json.loads(state_path.read_text(encoding="utf-8"))
            asks, fell = dict(doc["asks"]), dict(doc["fallthrough"])
        except (FileNotFoundError, ValueError, KeyError, TypeError):
            asks, fell = {}, {}  # a counter that starts again is a reset, not a fault
        for r in RESULTS:  # from 0, so that a later increase is seen
            asks.setdefault(f"{question} {r}", 0)
        asks[f"{question} {result}"] += 1
        for m in misses:
            key = f"{question} {m.tier} {m.reason}"
            fell[key] = fell.get(key, 0) + 1
        atomic_write_text(state_path, json.dumps({"asks": asks, "fallthrough": fell}) + "\n")
        atomic_write_text(prom, _render(asks, fell), mode=0o644)  # the exporter's own user reads it
    finally:
        os.close(fd)


def _render(asks: Mapping[str, int], fell: Mapping[str, int]) -> str:
    lines = [
        "# HELP hnx_decide_asks_total Questions asked, by how each ended.",
        "# TYPE hnx_decide_asks_total counter",
    ]
    for key, n in sorted(asks.items()):
        q, result = key.split()
        lines.append(f'hnx_decide_asks_total{{question="{q}",result="{result}"}} {n}')
    lines += [
        "# HELP hnx_decide_fallthrough_total Answers that did not count, errors among them.",
        "# TYPE hnx_decide_fallthrough_total counter",
    ]
    for key, n in sorted(fell.items()):
        q, tier, reason = key.split()
        labels = f'question="{q}",tier="{tier}",reason="{reason}"'
        lines.append(f"hnx_decide_fallthrough_total{{{labels}}} {n}")
    return "\n".join(lines) + "\n"
