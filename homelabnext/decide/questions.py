# SPDX-License-Identifier: Apache-2.0
"""The decision-question registry (ADR-0055): one YAML file per question the fast decision tier
answers, under ``homelabnext/decide/questions/``.

A question names its labels and what each one means, the shape of its input, which way it fails,
the confidence below which it falls through to the large tier, where its evaluation set lives, the
bar it must clear and how it is served.  :func:`parse_question` checks a document and returns a
:class:`Question`; :func:`load_registry` loads every file and refuses a duplicate id.  The
registry is data: nothing here calls a model (``homelabnext.decide.question_eval`` does).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

QUESTIONS_DIR = Path(__file__).resolve().parent / "questions"

STATUSES = ("draft", "eval", "live-unvalidated", "live", "retired")
SERVING = ("clef", "small-lora")
ANSWER_TYPES = ("choice", "noul")
FAIL_DIRECTIONS = ("open", "closed")
SOURCE_KINDS = ("lab-real", "public", "teacher")
LICENCE_USE = ("yes", "research-only", "no", "unknown")
HEADLINES = ("false-approve-rate", "missed-duplicate-rate", "miss-rate")
ID_RE = re.compile(r"^[a-z][a-z0-9-]{1,62}$")
ROLE_RE = re.compile(r"^mdl:[a-z][a-z0-9-]*$")

_TOP = {
    "id",
    "version",
    "status",
    "summary",
    "serving",
    "adapter",
    "model_role",
    "fallback_role",
    "answer_type",
    "instructions",
    "labels",
    "input",
    "fail_direction",
    "headline",
    "min_confidence",
    "fallback_timeout_ms",
    "eval_set",
    "pass_bar",
    "training_sources",
    "measured",
    "notes",
    "sample_audit_pct",
}
_REQUIRED = _TOP - {
    "adapter",
    "fallback_timeout_ms",
    "training_sources",
    "measured",
    "notes",
    "sample_audit_pct",
}
#: the share of fast answers asked again when a file names none (ADR-0055 decision 4d)
SAMPLE_AUDIT_PCT = 10.0
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MEASURED_KEYS = {
    "wording",
    "version",
    "date",
    "gold_sha256",
    "served_by",
    "items",
    "headline",
    "macro_f1",
    "latency_p95_ms",
    "error_rate",
}


class QuestionError(ValueError):
    def __init__(self, where: str, problems: list[str]):
        self.problems = problems
        super().__init__(f"invalid question {where}:\n  - " + "\n  - ".join(problems))


@dataclass(frozen=True)
class Label:
    id: str
    definition: str


@dataclass(frozen=True)
class Question:
    id: str
    version: int
    status: str
    summary: str
    serving: str
    adapter: str | None
    model_role: str
    fallback_role: str
    answer_type: str
    instructions: str
    labels: tuple[Label, ...]
    input: dict
    fail_direction: str
    headline: dict
    min_confidence: float
    eval_set: dict
    pass_bar: dict
    training_sources: tuple[dict, ...] = ()
    notes: str = ""
    measured: dict | None = None
    #: the fallback role's time at run time, ms; None: the runtime's default
    fallback_timeout_ms: int | None = None
    sample_audit_pct: float = SAMPLE_AUDIT_PCT
    path: Path | None = field(default=None, compare=False)

    @property
    def label_ids(self) -> tuple[str, ...]:
        return tuple(lb.id for lb in self.labels)

    @property
    def positive_label(self) -> str:
        """The label whose misses are the headline metric."""
        return str(self.headline["positive_label"])

    @property
    def public_benchmark(self) -> dict | None:
        """The public-benchmark tier of the eval set, if the question has one."""
        pb = self.eval_set.get("public_benchmark")
        return dict(pb) if isinstance(pb, dict) else None

    def criteria(self) -> dict[str, str]:
        return {lb.id: lb.definition for lb in self.labels}

    def systemone_question(self) -> dict:
        """The question object a ``POST /v1/systemone`` request carries for this question."""
        if self.answer_type == "noul":
            return {"type": "noul", "instructions": self.instructions}
        return {"type": "choice", "instructions": self.instructions, "criteria": self.criteria()}


def wording_hash(q: Question) -> str:
    """The hash of a question's wording (ADR-0055 decision 2).  In: the request's question object; every label's id and definition in order (a ``noul``
    request omits them, but they are what a person grades by and what the fallback role is
    sent); the kind of ``state``.  Out: prose the model never sees (``summary``, ``notes``,
    ``input.description``) and how an answer is judged or routed (bar, confidence, roles)."""
    doc = {
        "sent": q.systemone_question(),
        "labels": [[lb.id, lb.definition] for lb in q.labels],
        "state": q.input["state"],
    }
    text = json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def _str(doc: dict, key: str, p: list[str]) -> str:
    v = doc.get(key)
    if not isinstance(v, str) or not v.strip():
        p.append(f"{key}: required non-empty string")
        return ""
    return v


def _num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _finite(v: Any) -> bool:
    return _num(v) and (isinstance(v, int) or math.isfinite(v))


def _check_labels(doc: dict, p: list[str]) -> tuple[Label, ...]:
    raw = doc.get("labels")
    if not isinstance(raw, list) or len(raw) < 2:
        p.append("labels: a list of at least two {id, definition}")
        return ()
    out: list[Label] = []
    for i, lb in enumerate(raw):
        if not isinstance(lb, dict) or set(lb) != {"id", "definition"}:
            p.append(f"labels[{i}]: exactly the keys id and definition")
            continue
        lid, d = lb["id"], lb["definition"]
        if not isinstance(lid, str) or not re.match(r"^[a-z][a-z0-9_]*$", lid):
            p.append(f"labels[{i}].id: lower_snake identifier")
            continue
        if not isinstance(d, str) or len(d.split()) < 3:
            p.append(f"labels[{i}].definition: a written definition (at least three words)")
        out.append(Label(lid, str(d)))
    ids = [lb.id for lb in out]
    if len(set(ids)) != len(ids):
        p.append("labels: ids must be unique")
    if doc.get("answer_type") == "noul" and len(out) != 2:
        p.append("labels: a noul question has exactly two labels (yes first, then no)")
    return tuple(out)


def _check_input(v: Any, p: list[str]) -> None:
    if not isinstance(v, dict):
        p.append("input: required mapping {state, description, max_tokens}")
        return
    if set(v) - {"state", "description", "max_tokens"}:
        p.append(f"input: unknown keys {sorted(set(v) - {'state', 'description', 'max_tokens'})}")
    if v.get("state") not in ("string", "object"):
        p.append("input.state: string | object (the request's `state` field)")
    if not isinstance(v.get("description"), str) or not v["description"].strip():
        p.append("input.description: required (what the state holds, field by field)")
    if not isinstance(v.get("max_tokens"), int) or v["max_tokens"] <= 0:
        p.append("input.max_tokens: positive integer (the largest state the question is sized for)")


def _check_headline(v: Any, labels: tuple[Label, ...], p: list[str]) -> None:
    if not isinstance(v, dict) or set(v) != {"metric", "positive_label"}:
        p.append("headline: exactly {metric, positive_label}")
        return
    if v["metric"] not in HEADLINES:
        p.append(f"headline.metric: one of {list(HEADLINES)}")
    if v["positive_label"] not in {lb.id for lb in labels}:
        p.append("headline.positive_label: must be one of the labels")


def _check_eval_set(v: Any, labels: tuple[Label, ...], p: list[str]) -> None:
    if not isinstance(v, dict) or not isinstance(v.get("gold"), str):
        p.append("eval_set: required {gold, fixture?}; gold is relative to HNX_DECIDE_DATA")
        return
    allowed = {"gold", "fixture", "public_benchmark", "gold_sha256"}
    if set(v) - allowed:
        p.append(f"eval_set: unknown keys {sorted(set(v) - allowed)}")
    sha = v.get("gold_sha256")
    if sha is not None and not (isinstance(sha, str) and SHA256_RE.match(sha)):
        p.append("eval_set.gold_sha256: 64 lower-case hex characters (the frozen gold set's hash)")
    gold = v["gold"]
    if not _private_jsonl(gold):
        p.append("eval_set.gold: a relative .jsonl path inside the private data directory")
    fx = v.get("fixture")
    if fx is not None and (not isinstance(fx, str) or not fx.endswith(".jsonl")):
        p.append("eval_set.fixture: a repository path to a synthetic .jsonl")
    if "public_benchmark" in v:
        _check_public_benchmark(v["public_benchmark"], labels, p)


def _private_jsonl(path: Any) -> bool:
    return (
        isinstance(path, str)
        and not path.startswith("/")
        and ".." not in Path(path).parts
        and path.endswith(".jsonl")
    )


_BENCH_KEYS = {"data", "dataset", "url", "licence", "citation", "holdout", "pass_bar"}


def _check_public_benchmark(v: Any, labels: tuple[Label, ...], p: list[str]) -> None:
    """The public-benchmark tier (ADR-0055 decision 11): a held-out split of a public dataset,
    graded on that dataset's own labels, with its licence and citation on record.  It measures;
    it never stands in for the lab-real gold set a question needs to go live."""
    where = "eval_set.public_benchmark"
    if not isinstance(v, dict):
        p.append(f"{where}: a mapping {sorted(_BENCH_KEYS)}")
        return
    if set(v) - _BENCH_KEYS:
        p.append(f"{where}: unknown keys {sorted(set(v) - _BENCH_KEYS)}")
    for k in ("dataset", "url", "licence", "citation", "holdout"):
        if not isinstance(v.get(k), str) or not v[k].strip():
            p.append(f"{where}.{k}: required (a public benchmark records its source and split)")
    if not _private_jsonl(v.get("data")):
        p.append(f"{where}.data: a relative .jsonl path inside the private data directory")
    if "pass_bar" not in v:
        p.append(f"{where}.pass_bar: required (the bar on the public held-out split)")
    else:
        _check_pass_bar(v["pass_bar"], labels, p, where=f"{where}.pass_bar")


def _check_measured(v: Any, doc: dict, p: list[str]) -> None:
    """A live question records the gold run that earned it: of this version, on the frozen set it
    names and within the file's own bar.  That the run had this wording is checked once the
    question is built."""
    eval_set, bar = doc.get("eval_set"), doc.get("pass_bar")
    where = "measured"
    if not isinstance(v, dict) or set(v) - {"label_recall"} != _MEASURED_KEYS:
        p.append(f"{where}: exactly {sorted(_MEASURED_KEYS)}, optionally ['label_recall']")
        return
    for k in ("date", "served_by"):
        ok = (isinstance(v[k], str) and v[k]) or _finite(v[k])
        if not ok:
            p.append(f"{where}.{k}: required")
    if type(v["version"]) is not int or v["version"] != doc.get("version"):
        p.append(
            f"{where}.version: this run was of another version; remove `measured` and set status "
            "`eval` until this version has its own gold run"
        )
    live = doc.get("status") == "live" and isinstance(bar, dict)
    recall = v.get("label_recall", {})
    if not isinstance(recall, dict) or not all(_num(r) and 0 <= r <= 1 for r in recall.values()):
        p.append(f"{where}.label_recall: a mapping label -> recall in [0, 1]")
        recall = {}
    # (key, the bar's key, 1 for a ceiling or -1 for a floor, the largest value the key can have)
    for k, limit, sign, top in (
        ("headline", "headline_max", 1, 1),
        ("macro_f1", "macro_f1_min", -1, 1),
        ("error_rate", "max_error_rate", 1, 1),
        ("latency_p95_ms", "latency_p95_ms", 1, math.inf),
        ("items", "min_gold_items", -1, math.inf),
    ):
        if k == "items" and not (type(v[k]) is int and v[k] >= 0):
            p.append(f"{where}.{k}: a whole number of 0 or more")
        elif not _finite(v[k]) or not 0.0 <= v[k] <= top:
            p.append(f"{where}.{k}: a number " + ("in [0, 1]" if top == 1 else "of 0 or more"))
        elif live and _num(bar.get(limit)) and sign * (v[k] - bar[limit]) > 0:
            _fails(p, f"{where}.{k}: {v[k]}", f"pass_bar.{limit} {bar[limit]}")
    floors = bar.get("label_recall_min") if live else None
    for lb, floor in floors.items() if isinstance(floors, dict) else ():
        if lb not in recall or (_num(floor) and recall[lb] < floor):
            _fails(
                p,
                f"{where}.label_recall.{lb}: {recall.get(lb, 'missing')}",
                f"pass_bar.label_recall_min.{lb} {floor}",
            )
    if not (isinstance(v["gold_sha256"], str) and SHA256_RE.match(v["gold_sha256"])):
        p.append(f"{where}.gold_sha256: 64 lower-case hex characters")
    elif isinstance(eval_set, dict) and v["gold_sha256"] != eval_set.get("gold_sha256"):
        p.append(f"{where}.gold_sha256: must equal eval_set.gold_sha256")


def _fails(p: list[str], got: str, bar: str) -> None:
    p.append(f"{got} does not pass {bar}; a question that fails its bar is `eval`, not `live`")


def _check_pass_bar(
    v: Any, labels: tuple[Label, ...], p: list[str], where: str = "pass_bar"
) -> None:
    keys = {"headline_max", "macro_f1_min", "latency_p95_ms", "min_gold_items", "max_error_rate"}
    optional = {"label_recall_min"}
    if not isinstance(v, dict) or not keys <= set(v) or set(v) - keys - optional:
        p.append(f"{where}: exactly {sorted(keys)}, optionally {sorted(optional)}")
        return
    for k in ("headline_max", "macro_f1_min", "max_error_rate"):
        if not _num(v[k]) or not 0.0 <= v[k] <= 1.0:
            p.append(f"{where}.{k}: a number in [0, 1]")
    for k in ("latency_p95_ms", "min_gold_items"):
        if not isinstance(v[k], int) or isinstance(v[k], bool) or v[k] <= 0:
            p.append(f"{where}.{k}: positive integer")
    lrm = v.get("label_recall_min")
    if lrm is not None:
        ids = {lb.id for lb in labels}
        if not isinstance(lrm, dict) or not lrm:
            p.append(f"{where}.label_recall_min: a mapping label -> minimum recall")
        else:
            for lb, r in lrm.items():
                if lb not in ids:
                    p.append(f"{where}.label_recall_min: {lb!r} is not a label")
                if not _num(r) or not 0.0 <= r <= 1.0:
                    p.append(f"{where}.label_recall_min.{lb}: a number in [0, 1]")


def _check_sources(v: Any, p: list[str]) -> tuple[dict, ...]:
    if v is None:
        return ()
    if not isinstance(v, list):
        p.append("training_sources: a list")
        return ()
    for i, s in enumerate(v):
        where = f"training_sources[{i}]"
        if not isinstance(s, dict) or s.get("kind") not in SOURCE_KINDS:
            p.append(f"{where}.kind: one of {list(SOURCE_KINDS)}")
            continue
        if not isinstance(s.get("name"), str) or not s["name"].strip():
            p.append(f"{where}.name: required")
        if s["kind"] == "public":
            for k in ("url", "licence", "use"):
                if not isinstance(s.get(k), str) or not s[k].strip():
                    p.append(f"{where}.{k}: required for a public dataset")
            if s.get("use") not in LICENCE_USE:
                p.append(f"{where}.use: one of {list(LICENCE_USE)} (may the licence train a model)")
            if s.get("in_gold") and not s.get("domain_match"):
                p.append(
                    f"{where}: public data enters the gold set only for a question about that "
                    "public domain (ADR-0055 decision 9): set domain_match with the reason"
                )
        if s["kind"] == "teacher" and not ROLE_RE.match(str(s.get("role", ""))):
            p.append(f"{where}.role: a teacher names its model role (mdl:<role>)")
    return tuple(v)


def parse_question(doc: Any, where: str = "<doc>") -> Question:
    p: list[str] = []
    if not isinstance(doc, dict):
        raise QuestionError(where, ["top level must be a mapping"])
    unknown = set(doc) - _TOP
    if unknown:
        p.append(f"unknown keys: {sorted(unknown)}")
    missing = _REQUIRED - set(doc)
    if missing:
        p.append(f"missing keys: {sorted(missing)}")
    qid = _str(doc, "id", p)
    if qid and not ID_RE.match(qid):
        p.append("id: lower-kebab, 2-63 characters")
    if not isinstance(doc.get("version"), int) or doc.get("version", 0) < 1:
        p.append("version: integer >= 1")
    if doc.get("status") not in STATUSES:
        p.append(f"status: one of {list(STATUSES)}")
    _str(doc, "summary", p)
    serving = doc.get("serving")
    if serving not in SERVING:
        p.append(f"serving: one of {list(SERVING)}")
    adapter = doc.get("adapter")
    if serving == "small-lora" and not (isinstance(adapter, str) and ID_RE.match(adapter)):
        p.append("adapter: required (lower-kebab adapter name) when serving is small-lora")
    if serving == "clef" and adapter is not None:
        p.append("adapter: only a small-lora question names an adapter")
    for k in ("model_role", "fallback_role"):
        if not ROLE_RE.match(str(doc.get(k, ""))):
            p.append(f"{k}: a model role, mdl:<role>")
    if doc.get("answer_type") not in ANSWER_TYPES:
        p.append(f"answer_type: one of {list(ANSWER_TYPES)}")
    _str(doc, "instructions", p)
    labels = _check_labels(doc, p)
    _check_input(doc.get("input"), p)
    if doc.get("fail_direction") not in FAIL_DIRECTIONS:
        p.append(f"fail_direction: one of {list(FAIL_DIRECTIONS)}")
    _check_headline(doc.get("headline"), labels, p)
    mc = doc.get("min_confidence")
    if not _num(mc) or not 0.0 <= mc <= 1.0:
        p.append("min_confidence: a number in [0, 1]")
    wait = doc.get("fallback_timeout_ms")
    if "fallback_timeout_ms" in doc and (type(wait) is not int or wait <= 0):
        p.append("fallback_timeout_ms: positive integer")
    _check_eval_set(doc.get("eval_set"), labels, p)
    _check_pass_bar(doc.get("pass_bar"), labels, p)
    status = doc.get("status")
    es = doc.get("eval_set")
    if status in ("eval", "live") and isinstance(es, dict) and "gold_sha256" not in es:
        p.append("eval_set.gold_sha256: an eval or live question names its frozen gold set's hash")
    if status == "live" and "measured" not in doc:
        p.append("measured: a live question records the gold run that passed (ADR-0055 decision 3)")
    if "measured" in doc:
        _check_measured(doc["measured"], doc, p)
    audit_pct = doc.get("sample_audit_pct", SAMPLE_AUDIT_PCT)
    if not _num(audit_pct) or not 0.0 <= audit_pct <= 100.0:
        p.append("sample_audit_pct: a number in [0, 100]")
    elif not audit_pct > 0 and status in ("live", "live-unvalidated"):
        p.append(
            "sample_audit_pct: must be above 0 while a caller uses the question; a question "
            "nobody samples is never audited"
        )
    sources = _check_sources(doc.get("training_sources"), p)
    if doc.get("status") in ("live", "eval") and not sources:
        p.append("training_sources: an eval or live question records where its data came from")
    if p:
        raise QuestionError(where, p)
    q = Question(
        id=qid,
        version=doc["version"],
        status=doc["status"],
        summary=doc["summary"],
        serving=serving,
        adapter=adapter,
        model_role=doc["model_role"],
        fallback_role=doc["fallback_role"],
        answer_type=doc["answer_type"],
        instructions=doc["instructions"],
        labels=labels,
        input=dict(doc["input"]),
        fail_direction=doc["fail_direction"],
        headline=dict(doc["headline"]),
        min_confidence=float(mc),
        eval_set=dict(doc["eval_set"]),
        pass_bar=dict(doc["pass_bar"]),
        training_sources=sources,
        notes=str(doc.get("notes") or ""),
        measured=dict(doc["measured"]) if isinstance(doc.get("measured"), dict) else None,
        fallback_timeout_ms=wait,
        sample_audit_pct=float(audit_pct),
    )
    if q.measured is not None and q.measured["wording"] != wording_hash(q):
        raise QuestionError(
            where,
            [
                "measured.wording: this run had another wording; remove `measured` and set status "
                "`eval` until this wording has its own gold run"
            ],
        )
    return q


def load_question(path: str | Path) -> Question:
    from homelabnext._yaml import safe_load

    path = Path(path)
    q = parse_question(safe_load(path.read_text(encoding="utf-8")), str(path))
    if path.stem != q.id:
        raise QuestionError(str(path), [f"file name must be <id>.yml ({q.id}.yml)"])
    return Question(**{**q.__dict__, "path": path})


def load_registry(directory: str | Path = QUESTIONS_DIR) -> dict[str, Question]:
    out: dict[str, Question] = {}
    for f in sorted(Path(directory).glob("*.yml")):
        q = load_question(f)
        if q.id in out:
            raise QuestionError(str(f), [f"duplicate id {q.id}"])
        out[q.id] = q
    return out
