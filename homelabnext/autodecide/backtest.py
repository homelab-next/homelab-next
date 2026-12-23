# SPDX-License-Identifier: Apache-2.0
"""Backtest: the evaluator over a vault's old verdicts, scored against what the operator decided.

Reads (never writes) ``proposed/``, ``human/approved``, ``human/completed``, ``human/denied`` and
``agents/findings/adjudication/``.  A verdict whose proposal sits under ``human/approved`` or
``human/completed`` is an operator *approve*; under ``human/denied`` a *deny*; one still in
``proposed/`` has no outcome yet and is counted, not scored.

Old verdicts carry no ``proposal_sha256`` stamp, so the evaluator runs with the stamp check
waived and every row says whether its stamp was ``match``, ``mismatch`` or ``missing``; the table is
printed per stamp group, so the unstamped rows (evidence about the rules, not the binding) are
never mixed with stamped ones."""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .evaluate import Decision, evaluate
from .frontmatter import FrontMatterError, parse_blocks

__all__ = ["Row", "Table", "render", "run_backtest", "score"]

LANE = Path("agents/findings/adjudication")
OUTCOME_DIRS = (
    ("human/denied", "deny"),
    ("human/approved", "approve"),
    ("human/completed", "approve"),
)
#: a line that is one banner comment and nothing else: text between two comments is not a banner
_BANNER = re.compile(
    r"^<!--\s*(?:APPROVED|DENIED|COMPLETED|COMPLETION-ACCEPTED(?:-UNVERIFIED)?|MODIFIED\+APPROVED)"
    r"\b(?:(?!-->).)*-->[ \t]*$",
    re.M,
)
CLASS_ORDER = ("detection", "low", "medium", "high", "other")


@dataclass(frozen=True)
class Row:
    """One scored verdict."""

    name: str
    operator: str  # approve | deny
    decision: str  # approve | deny | person
    rule: str | None
    code: str
    hard_never: str | None
    underlying: str | None
    klass: str  # detection | low | medium | high | other
    stamp: str
    label: str | None


@dataclass
class Table:
    """The section 7a table for one class (or one rule, or the total)."""

    n: int = 0
    decided: int = 0  # the evaluator did not say person
    agree: int = 0
    false_approve: int = 0  # evaluator approve, operator denied
    false_deny: int = 0  # evaluator deny, operator approved
    hard_never: int = 0  # held by the hard list
    hard_never_would_approve: int = 0  # ... where the rules alone would have approved
    shadow: int = 0  # decisions from a rule that may not act (shadow_only or shadow mode)

    @property
    def coverage(self) -> float:
        return self.decided / self.n if self.n else 0.0

    @property
    def agreement(self) -> float | None:
        return self.agree / self.decided if self.decided else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "n": self.n,
            "decided": self.decided,
            "coverage": round(self.coverage, 4),
            "agree": self.agree,
            "agreement": None if self.agreement is None else round(self.agreement, 4),
            "false_approve": self.false_approve,
            "false_deny": self.false_deny,
            "hard_never": self.hard_never,
            "hard_never_would_approve": self.hard_never_would_approve,
            "shadow": self.shadow,
        }


@dataclass
class Result:
    rows: list[Row] = field(default_factory=list)
    pending: int = 0  # verdicts whose proposal is still in proposed/
    orphans: int = 0  # verdicts with no proposal anywhere
    unreadable: int = 0  # verdict or proposal that is not UTF-8 text
    outcomes: Counter = field(default_factory=Counter)


def _class_of(front: Mapping[str, Any], name: str) -> str:
    sev = str(front.get("severity") or "").strip().lower()
    if (
        str(front.get("type") or "").strip().lower() == "detection-rule"
        and str(front.get("agent") or "").strip().lower() == "detection-engineering"
        and "detection-engineering" in name
    ):
        return "detection"
    return sev if sev in ("low", "medium", "high") else ("low" if sev == "info" else "other")


def _score_one(rows: list[Row]) -> Table:
    t = Table()
    for r in rows:
        t.n += 1
        if r.rule == "hard-never":
            t.hard_never += 1
            if r.underlying == "approve":
                t.hard_never_would_approve += 1
            continue
        if r.decision == "person":
            continue
        t.decided += 1
        t.agree += r.decision == r.operator
        t.false_approve += r.decision == "approve" and r.operator == "deny"
        t.false_deny += r.decision == "deny" and r.operator == "approve"
        t.shadow += r.code == "shadow"
    return t


def score(rows: list[Row]) -> dict[str, Any]:
    """The tables of ``rows``: total, per class and per rule, per stamp group."""
    out: dict[str, Any] = {}
    for stamp in sorted({r.stamp for r in rows}):
        grp = [r for r in rows if r.stamp == stamp]
        out[stamp] = {
            "total": _score_one(grp),
            "by_class": {c: _score_one([r for r in grp if r.klass == c]) for c in CLASS_ORDER},
            "by_rule": {
                rule: _score_one([r for r in grp if r.rule == rule])
                for rule in sorted({r.rule for r in grp if r.rule})
            },
            "person_codes": Counter(r.code for r in grp if r.decision == "person" and r.code),
            "hard_never_terms": Counter(r.hard_never for r in grp if r.hard_never),
        }
    return out


def _read(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def _listing(vault: Path) -> dict[str, str]:
    known: dict[str, str] = {}
    for rel, where in (
        ("proposed", "pending"),
        ("human/approved", "approved"),
        ("human/denied", "denied"),
        ("human/completed", "completed"),
    ):
        d = vault / rel
        if d.is_dir():
            known.update({f"{rel}/{p.name}": where for p in d.glob("*.md") if p.is_file()})
    return known


def run_backtest(vault: Path | str, policy: Mapping[str, Any]) -> Result:
    """Evaluate every verdict in ``vault`` whose proposal is found; read-only."""
    vault = Path(vault)
    known = _listing(vault)
    res = Result()
    lane = vault / LANE
    for vpath in sorted(p for p in lane.glob("*.md") if p.is_file()) if lane.is_dir() else []:
        name = vpath.name
        proposal_rel = None
        outcome = None
        for rel, what in OUTCOME_DIRS:
            if f"{rel}/{name}" in known:
                proposal_rel, outcome = f"{rel}/{name}", what
                break
        if proposal_rel is None:
            if f"proposed/{name}" in known:
                res.pending += 1
            else:
                res.orphans += 1
            continue
        ptext, vtext = _read(vault / proposal_rel), _read(vpath)
        if ptext is None or vtext is None:
            res.unreadable += 1
            continue
        ptext = _BANNER.sub("", ptext).rstrip("\n") + "\n"
        try:
            front = parse_blocks(ptext)[0][0]
        except (FrontMatterError, IndexError):
            front = {}
        d: Decision = evaluate(
            policy,
            ptext,
            vtext,
            proposal_name=name,
            known_paths=known,
            stamps="waive",
            floor="waive",  # old verdicts carry no floor answers; this replay never acts
        )
        res.outcomes[outcome] += 1
        res.rows.append(
            Row(
                name,
                outcome,
                d.decision,
                d.rule,
                d.code,
                d.hard_never,
                d.underlying,
                _class_of(front, name),
                d.stamp,
                d.label,
            )
        )
    return res


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def _table_lines(title: str, tables: Mapping[str, Table]) -> list[str]:
    head = (
        f"{title:<26} {'n':>5} {'decided':>7} {'coverage':>8} {'agree':>6} {'agreement':>9} "
        f"{'false-appr':>10} {'false-deny':>10} {'hard-never':>10} {'(would-appr)':>12}"
    )
    lines = [head]
    for k, t in tables.items():
        lines.append(
            f"{k:<26} {t.n:>5} {t.decided:>7} {_pct(t.coverage):>8} {t.agree:>6} "
            f"{_pct(t.agreement):>9} {t.false_approve:>10} {t.false_deny:>10} "
            f"{t.hard_never:>10} {t.hard_never_would_approve:>12}"
        )
    return lines


def render(res: Result, scored: Mapping[str, Any]) -> str:
    """The text report."""
    out = [
        f"verdicts scored: {len(res.rows)} (operator approved {res.outcomes['approve']}, "
        f"denied {res.outcomes['deny']}); still pending: {res.pending}; "
        f"no proposal found: {res.orphans}; unreadable: {res.unreadable}",
    ]
    for stamp, g in scored.items():
        out += ["", f"== stamp: {stamp} ({g['total'].n} verdicts) =="]
        out += _table_lines("class", {"TOTAL": g["total"], **g["by_class"]})
        out += ["", *_table_lines("rule", g["by_rule"])]
        out += ["", "left to a person, by reason: " + _top(g["person_codes"], 12)]
        out += ["hard-never terms hit: " + _top(g["hard_never_terms"], 15)]
    return "\n".join(out)


def _top(c: Counter, n: int) -> str:
    return ", ".join(f"{k} {v}" for k, v in c.most_common(n)) or "none"


def to_json(res: Result, scored: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "verdicts_scored": len(res.rows),
        "operator": dict(res.outcomes),
        "pending": res.pending,
        "orphans": res.orphans,
        "unreadable": res.unreadable,
        "groups": {
            stamp: {
                "total": g["total"].to_dict(),
                "by_class": {k: t.to_dict() for k, t in g["by_class"].items()},
                "by_rule": {k: t.to_dict() for k, t in g["by_rule"].items()},
                "person_codes": dict(g["person_codes"]),
                "hard_never_terms": dict(g["hard_never_terms"]),
            }
            for stamp, g in scored.items()
        },
    }
