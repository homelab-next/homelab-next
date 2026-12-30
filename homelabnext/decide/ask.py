# SPDX-License-Identifier: Apache-2.0
"""Ask a registered decision question at run time (ADR-0055 decision 7).

The fast role answers first; ``fallback_role`` is asked the same question with the same
definitions when that answer does not count: under the question's ``min_confidence``, an error, a
timeout, a label the caller cannot use, or unusable (the reply does not itself state its
confidence, or, from a chat model, is more than the answer).  When the fallback's does not count
either, a fail-closed question goes to a person and a fail-open one lets the caller through;
neither carries a label.

The fast role is used only for a question whose recorded result passes its bar: status ``live``,
a ``measured`` block within ``pass_bar`` and, when the caller hands one in, an eval report of this
version that passed.  Any other question is asked of ``fallback_role`` alone, as is a
``small-lora`` one (that serving path is not built).

With a sample directory, a share of the fast role's answers (``sample_audit_pct``) is written down
for the audit (``homelabnext.decide.samples``).  The fallback role is not asked for it here, and a
sample that cannot be written changes nothing but a count and one line on stderr.

Every ask is counted in a node-exporter textfile: names and numbers only, never the input.  The
judged text travels only as the request's ``state`` (fast) or the user message's input (fallback),
and only an exact label of the question is ever an answer.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import re
import stat
import sys
import threading
import time
from collections.abc import Callable, Collection, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext.registry.models import Transport
from homelabnext.state.store import atomic_write_text

from . import samples as sample_store
from .cascade import audit_selected
from .question_eval import Answer, Clock, make_asker
from .questions import Question

#: what an ask can end as; ``fallback_only``: answered, the fast role was not to be asked
RESULTS = ("fast", "fallback", "fallback_only", "person", "let_through")
TIERS = ("fast", "fallback")
REASONS = ("low-confidence", "error", "timeout", "unusable-label", "unusable-answer")
#: the fallback role's time when neither the question nor the caller sets one
FALLBACK_TIMEOUT_MS = 60000
#: an object nested deeper than this is not asked about
MAX_DEPTH = 64
LOCK_WAIT_S = 2.0
SHARED_MODE = 0o660  # the lock and the totals: every user of the folder's group counts
_TIMEOUTS = ("timeout", "TimeoutError")
#: what became of an answer chosen for the audit
SAMPLE_RESULTS = ("sampled", "not_written")


class CouldNotAsk(Exception):
    """The question was not put to a model (bad input or settings).  Never carries input text."""


@dataclass(frozen=True)
class Miss:
    """A tier whose answer did not count, and why (:data:`REASONS`); ``detail`` is the error's
    kind, or what was wrong with the reply."""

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
    if not a.stated:
        return "unusable-answer", "confidence-not-stated"
    if not a.whole:
        return "unusable-answer", "not-only-the-answer"
    if a.confidence < q.min_confidence:
        return "low-confidence", ""
    return "", ""


def _within(call: Callable[[], Answer], seconds: float) -> Answer:
    """``call()``, or a timeout once ``seconds`` have passed in all: a socket timeout is per
    read, so a server that trickles would otherwise hold the caller.  The late call is left on a
    daemon thread, which ends with its connection or with the process; what it gets is dropped."""
    box: list[Answer] = []

    def run() -> None:
        try:
            box.append(call())
        except Exception as exc:  # any fault of a call falls through; its text is not kept
            box.append(Answer(None, error=type(exc).__name__))

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    worker.join(seconds)
    return box[0] if box else Answer(None, error="timeout")


def _too_deep(state: Any) -> bool:
    todo = [(state, 1)]
    while todo:
        value, depth = todo.pop()
        if isinstance(value, (dict, list)):
            if depth > MAX_DEPTH:
                return True
            items = value.values() if isinstance(value, dict) else value
            todo.extend((v, depth + 1) for v in items)
    return False


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _sample(
    q: Question,
    directory: str | Path,
    item_id: str | None,
    state: Any,
    found: Mapping[str, Any],
    now: Callable[[], datetime],
) -> str:
    """Write a chosen fast answer down for the audit; one of :data:`SAMPLE_RESULTS`, or ``""``.
    It never raises: the caller has its answer."""
    try:
        item = item_id or sample_store.default_item(state)
        if not audit_selected(q.id, item, q.sample_audit_pct):
            return ""
        args = (found["label"], found["confidence"], now())
        return "sampled" if sample_store.record(directory, q, item, state, *args) else ""
    except Exception as exc:  # only our own words or the fault's kind: never the input
        why = str(exc) if isinstance(exc, sample_store.SampleError) else type(exc).__name__
        with contextlib.suppress(OSError, ValueError):
            print(f"decide ask: the audit sample was not written: {why}", file=sys.stderr)
        return "not_written"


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
    samples: str | Path | None = None,
    item_id: str | None = None,
    now: Callable[[], datetime] = _utc_now,
    skip_count: Callable[[], bool] = lambda: False,
) -> Outcome:
    """Ask ``q`` about ``state``.  The fast call has the question's ``latency_p95_ms`` in all,
    the fallback call ``fallback_timeout_ms`` (the argument, else the question's, else
    :data:`FALLBACK_TIMEOUT_MS`); an answer that comes later does not count.  ``usable``: the labels the caller can act on (default: all).  ``metrics`` is the
    ``.prom`` file the counts go to.  ``samples``: the audit's private directory; ``item_id``
    names the item in the choice of what is sampled (default: a hash of ``state``).  ``skip_count``
    returns ``True`` when this ask must not be counted (a caller that waits out a retry): the
    counters are left alone and ``counted`` stays ``True``.  Raises :class:`CouldNotAsk`."""
    want = str if q.input["state"] == "string" else dict
    if not isinstance(state, want) or not state:
        raise CouldNotAsk(f"{q.id} takes a non-empty {q.input['state']} as its input")
    if _too_deep(state):
        raise CouldNotAsk(f"the input is nested more than {MAX_DEPTH} deep")
    if fallback_timeout_ms is None:
        fallback_timeout_ms = q.fallback_timeout_ms or FALLBACK_TIMEOUT_MS
    if not fallback_timeout_ms > 0:
        raise CouldNotAsk("the fallback timeout must be more than 0 ms")
    if not base_url.startswith(("http://", "https://")):
        raise CouldNotAsk("the base URL must start with http:// or https://")
    usable = q.label_ids if usable is None else tuple(usable)
    if not usable or set(usable) - set(q.label_ids):
        raise CouldNotAsk(f"usable labels must be labels of {q.id}: {list(q.label_ids)}")

    skipped = fast_refusal(q, report)
    budget = float(q.pass_bar["latency_p95_ms"])
    tiers = [] if skipped else [("fast", "systemone", q.model_role, budget)]
    tiers.append(("fallback", "chat", q.fallback_role, float(fallback_timeout_ms)))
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
        a = _within(lambda ask=ask: ask(state), limit / 1000.0)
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
    sampled = None
    if samples is not None:
        fast = found.get("tier") == "fast"
        sampled = _sample(q, samples, item_id, state, found, now) if fast else ""
    if skip_count():
        counted = True
    else:
        try:
            count(metrics, q.id, counter, misses, sampled)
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
_ASK_KEY = re.compile(rf"[a-z0-9-]+ ({'|'.join(RESULTS)})")
_FELL_KEY = re.compile(rf"[a-z0-9-]+ ({'|'.join(TIERS)}) ({'|'.join(REASONS)})")


_SAMPLE_KEY = re.compile(rf"[a-z0-9-]+ ({'|'.join(SAMPLE_RESULTS)})")


def _totals(path: Path) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    """The stored totals.  None yet, or a file that is not totals: they start again (a counter
    reset, which the rules allow for).  A file that may not be read raises OSError."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        found = (doc["asks"], doc["fallthrough"], doc.get("audit", {}))
        for table, shape in zip(found, (_ASK_KEY, _FELL_KEY, _SAMPLE_KEY), strict=True):
            for key, n in table.items():
                if not shape.fullmatch(key) or type(n) is not int or n < 0:
                    return {}, {}, {}
    except (FileNotFoundError, ValueError, KeyError, TypeError, AttributeError, RecursionError):
        return {}, {}, {}
    return found


def _open_own(path: Path, flags: int) -> int:
    """``path`` opened, or OSError when it is a link or no plain file: the folder's group can put
    a link there, and what follows would change the mode and group of the file it names.  A new
    file is its owner's alone until :func:`_share` gives it to the group."""
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
        os.close(fd)
        raise OSError(errno.EINVAL, "not a plain file with one name", str(path))
    return fd


def _share(fd: int, gid: int) -> None:
    """Give an open file to the folder's group, ``0660``.  Only its owner can, and need."""
    with contextlib.suppress(PermissionError):
        os.fchown(fd, -1, gid)
        os.fchmod(fd, SHARED_MODE)


def _lock(fd: int, clock: Clock = time.monotonic) -> None:
    """The lock, or OSError after :data:`LOCK_WAIT_S`: a count is worth less than the answer the
    caller waits for."""
    until = clock() + LOCK_WAIT_S
    while True:
        try:
            return fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if clock() >= until:
                raise
            time.sleep(0.02)


def count(
    metrics: str | Path,
    question: str,
    result: str,
    misses: Collection[Miss],
    sampled: str | None = None,
) -> None:
    """Add one ask to the totals kept beside ``metrics`` and rewrite the textfile.  The totals
    outlive a run; the lock makes concurrent asks add up.  ``sampled``: None without an audit
    directory, else one of :data:`SAMPLE_RESULTS` or ``""``."""
    prom = Path(metrics)
    state_path = prom.with_name(prom.name + ".state.json")
    gid = prom.parent.stat().st_gid
    fd = _open_own(prom.with_name(prom.name + ".lock"), os.O_RDWR | os.O_CREAT)
    try:
        _share(fd, gid)
        _lock(fd)
        asks, fell, audit = _totals(state_path)
        for r in RESULTS:  # from 0, so that a later increase is seen
            asks.setdefault(f"{question} {r}", 0)
        for tier in TIERS:
            for reason in REASONS:
                fell.setdefault(f"{question} {tier} {reason}", 0)
        asks[f"{question} {result}"] += 1
        for m in misses:
            fell[f"{question} {m.tier} {m.reason}"] += 1
        if sampled is not None:
            for r in SAMPLE_RESULTS:
                audit.setdefault(f"{question} {r}", 0)
            if sampled:
                audit[f"{question} {sampled}"] += 1
        totals = {"asks": asks, "fallthrough": fell} | ({"audit": audit} if audit else {})
        totals = json.dumps(totals) + "\n"
        atomic_write_text(state_path, totals, mode=SHARED_MODE)
        written = _open_own(state_path, os.O_RDONLY)
        try:
            _share(written, gid)
        finally:
            os.close(written)
        atomic_write_text(
            prom, _render(asks, fell, audit), mode=0o644
        )  # the exporter's own user reads it
    finally:
        os.close(fd)


def _render(asks: Mapping[str, int], fell: Mapping[str, int], audit: Mapping[str, int]) -> str:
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
    if audit:
        lines += [
            "# HELP hnx_decide_audit_samples_total Fast answers chosen for the audit.",
            "# TYPE hnx_decide_audit_samples_total counter",
        ]
    for key, n in sorted(audit.items()):
        q, result = key.split()
        lines.append(f'hnx_decide_audit_samples_total{{question="{q}",result="{result}"}} {n}')
    return "\n".join(lines) + "\n"
