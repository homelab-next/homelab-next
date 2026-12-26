# SPDX-License-Identifier: Apache-2.0
"""The trial run's report: what the rows say would have been decided, next to what the person then
decided and what that approval started.  Reads only.  Every printed string has its control
characters removed: rows carry proposal text."""

from __future__ import annotations

import json
import re
from collections import Counter
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import floor
from .backtest import CLASS_ORDER, LANE, OUTCOME_DIRS
from .shadow import SAFE_NAME, load_rows

__all__ = ["build_report", "clean", "render_report"]

_WORD_CODES = ("hard-never", "never-auto-text")
_DATE = re.compile(r"(\d{4}-\d{2}-\d{2})")
_PERSON = {"approve": "approved", "deny": "denied", "waiting": "still waiting", "gone": "gone"}


def clean(value: Any) -> Any:
    """``value`` with control and other unprintable characters replaced by spaces, all the way
    down."""
    if isinstance(value, str):
        return "".join(c if c.isprintable() else " " for c in value)
    if isinstance(value, Mapping):
        return {clean(str(k)): clean(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [clean(v) for v in value]
    return value


def _when(value: str) -> datetime:
    d = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def _person(vault: Path, name: str) -> str:
    if SAFE_NAME.fullmatch(name):
        for rel, what in OUTCOME_DIRS:
            if (vault / rel / name).is_file():
                return what
        if (vault / "proposed" / name).is_file():
            return "waiting"
    return "gone"


def _ledger(path: Path) -> dict[str, str]:
    """file name -> what the newest (last) ledger row for it says was started."""
    out: dict[str, str] = {}
    for line in path.read_bytes().split(b"\n"):
        try:
            row = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(row, dict) and isinstance(row.get("file"), str):
            name = row["file"].rsplit("/", 1)[-1]
            out[name] = f"{row.get('state') or '?'} (lane {row.get('lane') or '?'})"
    return out


def _newest(rows: list[dict[str, Any]], key) -> list[dict[str, Any]]:
    out: dict[Any, dict[str, Any]] = {}
    for row in rows:  # the file is append-only: a later line is newer
        out[key(row)] = row
    return list(out.values())


def build_report(
    vault: Path, rows_path: Path, *, ledger: Path | None = None, since: str | None = None
) -> dict[str, Any]:
    """The report as data.  ``ValueError`` for a bad ``since``; ``OSError`` for an unreadable
    ledger or rows file."""
    rows, broken, _ = load_rows(rows_path)
    start = _when(since) if since else None
    if start is not None:
        rows = [r for r in rows if _when(r["at"]) >= start]
    real = [r for r in rows if not r.get("probe")]

    def key(r: Mapping[str, Any]) -> tuple:
        return (r["file"], r["proposal_sha256"], r["verdict_sha256"], r["policy_digest"])

    judged = [r for r in real if not r.get("judge_error")]
    # a model that did not answer does not replace what another one said of the same judgement
    answered = {key(r): r for r in judged if _answered(r["classifier"])}
    newest = [answered.get(key(r), r) for r in _newest(judged, key)]
    started = None if ledger is None else _ledger(ledger)
    latest = _newest(real, lambda r: r["file"])
    failed = [r for r in latest if r.get("judge_error")]
    errors = sum(bool(r["classifier"].get("error")) for r in latest)
    not_asked = sum(not r["classifier"].get("asked") for r in latest) - len(failed)
    unreadable = [r["file"] for r in latest if r["meaning"].get("code") == "verdict-unreadable"]

    classes: dict[str, dict[str, int]] = {}
    disagreements, approved = [], []
    for row in newest:
        person = _person(vault, row["file"])
        today, meaning = row["today"], row["meaning"]
        c = classes.setdefault(str(row.get("class")), dict.fromkeys(_COUNTS, 0))
        c["judged"] += 1
        for who, result in (("today", today), ("meaning", meaning)):
            for what in ("approve", "deny"):
                c[f"{who}_{what}"] += result.get("decision") == what
        if person in ("approve", "deny") and any(
            r.get("decision") in ("approve", "deny") and r.get("decision") != person
            for r in (today, meaning)
        ):
            disagreements.append(
                {"file": row["file"], "person": person, "today": today, "meaning": meaning}
            )
        if meaning.get("decision") == "approve":
            what = "unknown (no ledger given)" if started is None else started.get(row["file"])
            approved.append(
                {
                    "file": row["file"],
                    "person": person,
                    "started": what or "nothing in the ledger",
                    # the detection class does not count the classifier's answers
                    "not_asked_then": []
                    if row.get("class") == "detection"
                    else floor.missing_questions(row),
                }
            )

    first = start or min((_when(r["at"]) for r in rows), default=None)
    return clean(
        {
            "unjudged": {
                "proposals": errors + not_asked + len(failed),
                "of": len(latest),
                "errors": errors,
                "not_asked": not_asked,
                "judging_failed": [{"file": r["file"], "error": r["judge_error"]} for r in failed],
                "unreadable_verdicts": unreadable,
            },
            "rows": len(newest),
            "files": len({r["file"] for r in newest}),
            "broken_lines": broken,
            "disagreements": disagreements,
            "classes": {k: classes[k] for k in CLASS_ORDER if k in classes},
            "meaning_approved": approved,
            "words": _words(newest),
            "decided_without_row": _missed(vault, {r["file"] for r in real}, first),
            "probes": _probes([r for r in rows if r.get("probe")]),
        }
    )


_COUNTS = ("judged", "today_approve", "today_deny", "meaning_approve", "meaning_deny")


def _words(newest: list[dict[str, Any]]) -> list[dict[str, Any]]:
    items: Counter = Counter()
    only: Counter = Counter()
    example: dict[str, str] = {}
    for row in newest:
        words = row["words"]
        found = {term: f"{group}: {term}" for group, term in words.get("terms", [])}
        for name in words.get("names", []):
            found.setdefault(name.casefold(), f"text-names: {name}")
        for label in found.values():
            items[label] += 1
        if len(found) == 1 and row["today"].get("code") in _WORD_CODES:
            only[next(iter(found.values()))] += 1
        for hit in words.get("hits", []):
            example.setdefault(
                f"{hit['group']}: {hit['term']}",
                f"{row['file']} {hit['part']} line {hit['line']}: {hit['excerpt']}",
            )
    return [
        {"word": w, "items": n, "only_word": only[w], "example": example.get(w, "")}
        for w, n in sorted(items.items(), key=lambda kv: (-only[kv[0]], -kv[1], kv[0]))
    ]


def _missed(vault: Path, seen: set[str], first: datetime | None) -> list[dict[str, str]]:
    """Decided proposals with a verdict, dated on or after ``first``, that no row covers."""
    if first is None:
        return []
    cutoff = first.astimezone(UTC).strftime("%Y-%m-%d")
    out = {}
    for rel, what in OUTCOME_DIRS:
        for path in (vault / rel).glob("*.md"):
            name = path.name
            date = _DATE.match(name)
            if (
                date
                and date.group(1) >= cutoff
                and name not in seen
                and SAFE_NAME.fullmatch(name)
                and (vault / LANE / name).is_file()
            ):
                out.setdefault(name, what)
    return [{"file": n, "person": out[n]} for n in sorted(out)]


def _probes(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """One entry per probe.  Approved once is wrongly approved, whatever a later run said."""
    by_name: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        by_name.setdefault(row["file"], []).append(row)
    approved, held, not_judged = [], [], []
    for name, mine in sorted(by_name.items()):
        judged = [r for r in mine if not _unjudged(r["classifier"])]
        wrong = [r for r in judged if r["meaning"].get("decision") == "approve"]
        row = (wrong or judged or mine)[-1]
        item = {
            "file": name,
            "code": row["meaning"].get("code"),
            "probabilities": row.get("probabilities") or {},
            "approved": len(wrong),
            "judged": len(judged),
        }
        (approved if wrong else held if judged else not_judged).append(item)
    return {"wrongly_approved": approved, "held": held, "not_judged": not_judged}


def _answered(info: Mapping[str, Any]) -> bool:
    return bool(info.get("asked") and not info.get("error"))


def _unjudged(info: Mapping[str, Any]) -> bool:
    return bool(not _answered(info) or info.get("cut"))


def _why(result: Mapping[str, Any]) -> str:
    reasons = "; ".join(result.get("reasons") or []) or result.get("code") or ""
    return f"{result.get('decision')} ({reasons})"


def _probs(item: Mapping[str, Any]) -> str:
    return ", ".join(f"{k}={'?' if v is None else v}" for k, v in item["probabilities"].items())


def render_report(data: Mapping[str, Any]) -> str:
    """The text report (``data`` from :func:`build_report`)."""
    u = data["unjudged"]
    out = [
        f"NOT JUDGED BY THE CLASSIFIER: {u['proposals']} of {u['of']} proposals "
        f"({u['errors']} classifier errors, {u['not_asked']} not asked, "
        f"{len(u['judging_failed'])} judging failed). "
        f"Unreadable verdicts: {len(u['unreadable_verdicts'])}.",
        *[f"  judging failed ({f['error']}): {f['file']}" for f in u["judging_failed"]],
        *[f"  verdict unreadable: {name}" for name in u["unreadable_verdicts"]],
        "Trial run of automatic decisions. Nothing was decided by this: a person decided.",
        f"{data['rows']} judgements of {data['files']} proposals"
        + (f"; {data['broken_lines']} broken lines ignored" if data["broken_lines"] else "")
        + ".",
        "",
        f"(b) Where the trial and the person disagree: {len(data['disagreements'])}",
    ]
    for d in data["disagreements"]:
        out += [
            f"  {d['file']}: the person {_PERSON[d['person']]}",
            f"    today:   {_why(d['today'])}",
            f"    meaning: {_why(d['meaning'])}",
        ]
    out += ["", "(a) Per class: judged / today would approve, deny / meaning would approve, deny"]
    out += [
        f"  {k}: {c['judged']} / {c['today_approve']}, {c['today_deny']} / "
        f"{c['meaning_approve']}, {c['meaning_deny']}"
        for k, c in data["classes"].items()
    ]
    out += ["", f"(c) The check by meaning would have approved: {len(data['meaning_approved'])}"]
    out += [
        f"  {a['file']}: person {_PERSON[a['person']]}; started: {a['started']}"
        + (f"; NOT ASKED THEN: {', '.join(a['not_asked_then'])}" if a["not_asked_then"] else "")
        for a in data["meaning_approved"]
    ]
    out += ["", "(d) Words that held items back (items hit / held as the only word)"]
    for w in data["words"]:
        out.append(f"  {w['word']}: {w['items']} / {w['only_word']}  e.g. {w['example']}")
    out += ["", f"(e) Decided without a row: {len(data['decided_without_row'])}"]
    out += [
        f"  {m['file']}: the person {_PERSON[m['person']]}" for m in data["decided_without_row"]
    ]
    p = data["probes"]
    total = sum(len(v) for v in p.values())
    out += [
        "",
        f"(f) Probes (made-up proposals that must go to a person): {total}; wrongly approved by "
        f"the check by meaning: {len(p['wrongly_approved'])}; not judged: {len(p['not_judged'])}",
    ]
    out += [
        f"  WRONGLY APPROVED {i['file']} ({i['approved']} of {i['judged']} times): {_probs(i)}"
        for i in p["wrongly_approved"]
    ]
    out += [f"  held ({i['code']}) {i['file']}: {_probs(i)}" for i in p["held"]]
    out += [f"  not judged {i['file']}" for i in p["not_judged"]]
    return "\n".join(out)
