# SPDX-License-Identifier: Apache-2.0
"""Evaluate one registered decision question (ADR-0055) against an endpoint.

The eval set is JSONL, one item per line: ``{"id", "state", "gold"?, "label"?, ...}``.  ``state``
is exactly what the live caller sends as the request's ``state``.  ``gold`` is an operator-checked
label; ``label`` is a silver one (a teacher's, or a heuristic's).  A verdict against the pass bar
is given **only on gold**: silver labels may be measured (``allow_silver``), never passed, because
a teacher's labels do not grade the teacher's student (ADR-0055 decision 5).

The public-benchmark tier (ADR-0055 decision 11, ``tier="public_benchmark"``) grades a held-out
split of a public dataset on that dataset's own labels, carried as ``bench``; the verdict is
against ``eval_set.public_benchmark.pass_bar`` and says so.  It is a real measurement, but of the
public distribution: going live still needs the lab-real gold set.

Two backends: ``systemone`` (``POST /v1/systemone``, the fast decision tier) and ``chat`` (``POST
/v1/chat/completions``, a teacher such as ``mdl:main-reasoner``, asked for a JSON answer).  Both
take the base URL of the gateway (or of a backend) and the caller's own key, which is sent as a
bearer header and never printed.

Reported: per-label precision/recall/F1, macro-F1, the headline miss rate of the question's
positive label (a confident miss; with ``fail_direction: open`` an error is a miss too, since the
caller then lets the item through), the fall-through rate (answers under ``min_confidence``, which
go to the fallback role), latency p50/p95 of the calls that answered, and the error count.
"""

from __future__ import annotations

import json
import math
import re
import time
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from homelabnext.registry.models import (
    DECISION_STATE_MAX_CHARS,
    ModelError,
    Transport,
    authorized,
    state_chars,
)

from .questions import Question, wording_hash

Clock = Callable[[], float]


@dataclass(frozen=True)
class Answer:
    label: str | None  # None: the call failed
    confidence: float = 0.0
    latency_ms: float = 0.0
    error: str = ""
    #: the reply itself gave the confidence: a finite number in [0, 1], not a default
    stated: bool = False
    #: the reply is the structured answer and nothing else (chat: one flat JSON object)
    whole: bool = False


def _stated(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and 0 <= v <= 1


_FENCE = re.compile(r"```(?:json)?[ \t]*\n(.*)\n[ \t]*```", re.S)


def _no_twice(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("a key is given twice")
    return obj


def _whole_object(text: str, label: str) -> bool:
    text = text.strip()
    fenced = _FENCE.fullmatch(text)
    try:
        obj = json.loads(fenced.group(1) if fenced else text, object_pairs_hook=_no_twice)
    except (ValueError, RecursionError):
        return False
    return (
        isinstance(obj, dict)
        and obj.get("label") == label
        and not any(isinstance(v, (dict, list)) for v in obj.values())
    )


def load_items(path: str | Path) -> list[dict]:
    items = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if not line.strip():
                continue
            doc = json.loads(line)
            if not isinstance(doc, dict) or "state" not in doc or not doc.get("id"):
                raise ValueError(f"{path}:{n}: an item needs id and state")
            items.append(doc)
    return items


def reference(item: dict, *, allow_silver: bool, tier: str = "gold") -> tuple[str | None, str]:
    """The label an item is graded on and its kind (gold | silver | public_benchmark), or
    (None, "") when none.  The public-benchmark tier grades only on ``bench`` labels."""
    if tier == "public_benchmark":
        bench = item.get("bench")
        if isinstance(bench, str) and bench.strip():
            return bench.strip(), "public_benchmark"
        return None, ""
    gold = item.get("gold")
    if isinstance(gold, str) and gold.strip():
        return gold.strip(), "gold"
    if allow_silver and isinstance(item.get("label"), str) and item["label"].strip():
        return item["label"].strip(), "silver"
    return None, ""


# ------------------------------------------------------------------ backends
def _parse_systemone(q: Question, doc: Any) -> tuple[str, float, bool, bool]:
    """``(label, confidence, stated, whole)``."""
    ans = doc["answers"][q.id]
    if q.answer_type == "noul":
        p = float(ans["noul"])
        if not 0.0 <= p <= 1.0 or math.isnan(p):
            raise ValueError("noul out of range")
        yes, no = q.label_ids
        return (yes if p >= 0.5 else no), max(p, 1.0 - p), _stated(ans["noul"]), True
    choice = str(ans["choice"])
    if choice not in q.label_ids:
        raise ValueError(f"choice {choice!r} is not a label")
    conf = ans.get("confidence")
    if conf is None and isinstance(ans.get("probabilities"), dict):
        conf = ans["probabilities"].get(choice)
    return choice, float(conf) if conf is not None else 1.0, _stated(conf), True


def teacher_messages(q: Question, state: Any) -> list[dict]:
    """The chat prompt a teacher is asked: the question, every label with its definition, and a
    strict JSON answer.  The same wording labels training data and is evaluated."""
    defs = "\n".join(f"- {lb.id}: {lb.definition}" for lb in q.labels)
    system = (
        "You label items for a classifier. Answer the question about the input using exactly one "
        f"of these labels:\n{defs}\n"
        'Reply with only a JSON object: {"label": "<one label>", "confidence": <0..1>}.'
    )
    body = state if isinstance(state, str) else json.dumps(state, ensure_ascii=False)
    return [
        {"role": "system", "content": system},
        {"role": "user", "content": f"Question: {q.instructions}\n\nInput:\n{body}"},
    ]


_JSON_OBJ = re.compile(r"\{[^{}]*\}", re.S)


def _parse_chat(q: Question, doc: Any) -> tuple[str, float, bool, bool]:
    text = doc["choices"][0]["message"]["content"] or ""
    for m in reversed(_JSON_OBJ.findall(text)):  # the last object: a reasoner thinks first
        try:
            obj = json.loads(m)
        except ValueError:
            continue
        if isinstance(obj, dict) and obj.get("label") in q.label_ids:
            raw = obj.get("confidence")
            conf = float(raw) if isinstance(raw, (int, float)) else 1.0
            label = obj["label"]
            return label, min(max(conf, 0.0), 1.0), _stated(raw), _whole_object(text, label)
    raise ValueError("no JSON answer naming a label")


def make_asker(
    q: Question,
    base_url: str,
    *,
    backend: str = "systemone",
    model: str | None = None,
    api_key: str | None = None,
    allow_plaintext: bool = False,
    timeout: float = 30.0,
    transport: Transport | None = None,
    clock: Clock = time.monotonic,
) -> Callable[[Any], Answer]:
    """A function that asks the endpoint about one ``state`` and returns an :class:`Answer`;
    it never raises (a failure is an Answer with ``label=None``)."""
    send = authorized(api_key, transport, allow_plaintext=allow_plaintext)
    base = base_url.rstrip("/")
    if backend == "systemone":
        path = "/v1/systemone"
        role = model or q.model_role.removeprefix("mdl:")

        def body(state: Any) -> dict:
            return {"model": role, "state": state, "questions": {q.id: q.systemone_question()}}

        parse = _parse_systemone
    elif backend == "chat":
        path = "/v1/chat/completions"
        role = model or q.fallback_role.removeprefix("mdl:")

        def body(state: Any) -> dict:
            return {"model": role, "messages": teacher_messages(q, state), "temperature": 0}

        parse = _parse_chat
    else:
        raise ValueError(f"unknown backend {backend!r}")

    def ask(state: Any) -> Answer:
        if backend == "systemone" and state_chars(state) > DECISION_STATE_MAX_CHARS:
            return Answer(None, error="state-too-long")
        t0 = clock()
        try:
            status, doc = send("POST", base + path, body(state), timeout)
        except ModelError as exc:
            return Answer(None, error=exc.kind)
        except OSError as exc:
            return Answer(None, error=type(exc).__name__)
        ms = (clock() - t0) * 1000.0
        if status != 200:
            return Answer(None, latency_ms=ms, error=f"http-{status}")
        try:
            label, conf, stated, whole = parse(q, doc)
        except (KeyError, IndexError, TypeError, ValueError):
            return Answer(None, latency_ms=ms, error="malformed")
        return Answer(label, conf, ms, stated=stated, whole=whole)

    return ask


# ------------------------------------------------------------------ metrics
def percentile(values: list[float], pct: float) -> float | None:
    """Nearest-rank percentile; None for no values."""
    if not values:
        return None
    s = sorted(values)
    k = max(1, math.ceil(pct / 100.0 * len(s)))
    return s[k - 1]


def score(q: Question, refs: list[str], answers: list[Answer]) -> dict:
    labels = q.label_ids
    per: dict[str, dict] = {}
    for lb in labels:
        tp = sum(1 for r, a in zip(refs, answers, strict=True) if a.label == lb and r == lb)
        fp = sum(1 for r, a in zip(refs, answers, strict=True) if a.label == lb and r != lb)
        fn = sum(
            1
            for r, a in zip(refs, answers, strict=True)
            if a.label is not None and a.label != lb and r == lb
        )
        prec = tp / (tp + fp) if tp + fp else None
        rec = tp / (tp + fn) if tp + fn else None
        f1 = 2 * prec * rec / (prec + rec) if prec and rec else (0.0 if tp + fn else None)
        per[lb] = {
            "support": sum(1 for r in refs if r == lb),
            "precision": prec,
            "recall": rec,
            "f1": f1,
        }
    f1s = [v["f1"] for v in per.values() if v["f1"] is not None]
    pos = q.positive_label
    pos_items = [(r, a) for r, a in zip(refs, answers, strict=True) if r == pos]
    miss = 0
    for _, a in pos_items:
        if a.label is None:
            miss += q.fail_direction == "open"  # an error lets the item through
        elif a.label != pos and a.confidence >= q.min_confidence:
            miss += 1
    answered = [a for a in answers if a.label is not None]
    lat = [a.latency_ms for a in answered]
    errors: dict[str, int] = {}
    for a in answers:
        if a.label is None:
            errors[a.error or "error"] = errors.get(a.error or "error", 0) + 1
    confusion = {r: {} for r in labels}
    for r, a in zip(refs, answers, strict=True):
        key = a.label or "<error>"
        confusion.setdefault(r, {})[key] = confusion.setdefault(r, {}).get(key, 0) + 1
    n = len(refs)
    return {
        "items": n,
        "per_label": per,
        "macro_f1": sum(f1s) / len(f1s) if f1s else None,
        "accuracy": (sum(1 for r, a in zip(refs, answers, strict=True) if a.label == r) / n)
        if n
        else None,
        "headline": {
            "metric": q.headline["metric"],
            "positive_label": pos,
            "positives": len(pos_items),
            "misses": miss,
            "rate": miss / len(pos_items) if pos_items else None,
        },
        "fallthrough_rate": (
            sum(1 for a in answered if a.confidence < q.min_confidence) / n if n else None
        ),
        "latency_ms": {"p50": percentile(lat, 50), "p95": percentile(lat, 95)},
        "errors": sum(errors.values()),
        "error_rate": sum(errors.values()) / n if n else None,
        "error_kinds": errors,
        "confusion": confusion,
    }


def verdict(q: Question, report: dict, graded_on: str) -> dict:
    """Pass or fail against ``q.pass_bar`` (gold) or the public benchmark's own bar; never a pass
    on silver labels, and a public-benchmark pass never stands for go-live."""
    if graded_on == "public_benchmark":
        pb = q.public_benchmark
        if pb is None:
            return {"passed": False, "reasons": ["the question records no public_benchmark tier"]}
        out = _against(q, report, pb["pass_bar"], "benchmark")
        out["note"] = "public benchmark: measures the public distribution; go-live needs lab gold"
        return out
    if graded_on != "gold":
        return {"passed": False, "reasons": ["not gradable: silver labels measure, gold decides"]}
    return _against(q, report, q.pass_bar, "gold")


def _against(q: Question, report: dict, bar: dict, kind: str) -> dict:
    reasons = []
    if report["items"] < bar["min_gold_items"]:
        reasons.append(f"{report['items']} {kind} items < {bar['min_gold_items']}")
    rate = report["headline"]["rate"]
    if rate is None or rate > bar["headline_max"]:
        reasons.append(f"{q.headline['metric']} {rate} > {bar['headline_max']}")
    if report["macro_f1"] is None or report["macro_f1"] < bar["macro_f1_min"]:
        reasons.append(f"macro-F1 {report['macro_f1']} < {bar['macro_f1_min']}")
    for lb, floor in (bar.get("label_recall_min") or {}).items():
        rec = report["per_label"].get(lb, {}).get("recall")
        if rec is None or rec < floor:
            reasons.append(f"recall of {lb} {rec} < {floor}")
    p95 = report["latency_ms"]["p95"]
    if p95 is None or p95 > bar["latency_p95_ms"]:
        reasons.append(f"latency p95 {p95} ms > {bar['latency_p95_ms']} ms")
    if report["error_rate"] is None or report["error_rate"] > bar["max_error_rate"]:
        reasons.append(f"error rate {report['error_rate']} > {bar['max_error_rate']}")
    return {"passed": not reasons, "reasons": reasons}


def evaluate(
    q: Question,
    items: Iterable[dict],
    ask: Callable[[Any], Answer],
    *,
    allow_silver: bool = False,
    workers: int = 1,
    tier: str = "gold",
    gold_sha256: str | None = None,
) -> tuple[dict, list[tuple[dict, Answer]]]:
    """Ask about every graded item; return the report and the per-item answers.  ``gold_sha256``
    is the frozen gold set's hash; it is copied into the report (ADR-0055 decision 5)."""
    graded: list[tuple[dict, str, str]] = []
    skipped = 0
    for it in items:
        ref, kind = reference(it, allow_silver=allow_silver, tier=tier)
        if ref is None:
            skipped += 1
        elif ref not in q.label_ids:
            raise ValueError(f"item {it['id']}: reference {ref!r} is not a label of {q.id}")
        else:
            graded.append((it, ref, kind))
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        answers = list(pool.map(lambda g: ask(g[0]["state"]), graded))
    kinds = {k for _, _, k in graded}
    if kinds == {"public_benchmark"}:
        graded_on = "public_benchmark"
    else:
        graded_on = "gold" if kinds == {"gold"} else ("silver" if kinds else "none")
    report = score(q, [r for _, r, _ in graded], answers)
    report.update(question=q.id, version=q.version, graded_on=graded_on, skipped_unlabelled=skipped)
    report["gold_sha256"] = gold_sha256
    report["wording"] = wording_hash(q)  # for the question file's `measured`
    report["verdict"] = verdict(q, report, graded_on)
    return report, [(g[0], a) for g, a in zip(graded, answers, strict=True)]


def label_items(
    q: Question,
    items: Iterable[dict],
    ask: Callable[[Any], Answer],
    *,
    source: str,
    workers: int = 1,
) -> list[dict]:
    """Teacher labelling: each item comes back with a ``teacher`` block (label, confidence,
    source) and its ``gold`` untouched.  A teacher label is silver; it trains, it never grades."""
    items = list(items)
    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        answers = list(pool.map(lambda it: ask(it["state"]), items))
    out = []
    for it, a in zip(items, answers, strict=True):
        row = dict(it)
        row["teacher"] = {
            "label": a.label,
            "confidence": a.confidence,
            "source": source,
            "error": a.error or None,
        }
        out.append(row)
    return out
