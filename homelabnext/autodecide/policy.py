# SPDX-License-Identifier: Apache-2.0
"""The auto-decide policy file: read, validated against ``schemas/broker/auto_decide``, and held to
the rules the schema cannot say.

The result is the validated mapping itself (the evaluator takes a plain dict), with defaults
filled in.  A document that tries to shorten the hard never-automatic list, sets a cap, or has a
rule that approves anything but a VALIDATED label is refused naming the problem."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

from homelabnext._yaml import load_unique
from homelabnext.broker.validation import named_errors

__all__ = [
    "APPROVE_LABELS",
    "DEFAULT_NOTE_MAX",
    "DENY_LABELS",
    "PolicyError",
    "load_policy",
    "parse_policy",
]

#: The only verdict labels an approve rule may name (the control of LL-342).
APPROVE_LABELS = frozenset({"VALIDATED", "VALIDATED-WITH-CAVEATS"})
#: The only labels a deny rule may name.
DENY_LABELS = frozenset({"STALE", "SUPERSEDED", "DUPLICATE"})
DEFAULT_NOTE_MAX = 2000
_CAP_KEYS = ("limits", "caps", "rate", "rate_limit", "max_per_day", "approvals_per_day")


class PolicyError(ValueError):
    """The policy file is unreadable or wrong; ``problems`` lists every reason."""

    def __init__(self, problems: list[str] | str):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


def _hard_never_problems(doc: dict[str, Any]) -> list[str]:
    hn = doc.get("hard_never")
    if hn is None or hn == "built-in":
        return []
    if not isinstance(hn, dict):
        return ["hard_never: only `built-in` or {add: [...]} is allowed"]
    return [
        f"hard_never.{k}: the base list lives in code and a policy can only add terms (add)"
        for k in hn
        if k != "add"
    ]


def parse_policy(doc: Any) -> dict[str, Any]:
    """``doc`` validated; raises :class:`PolicyError` listing every problem."""
    if not isinstance(doc, dict):
        raise PolicyError("the policy must be a mapping")
    problems = _hard_never_problems(doc)
    problems += [
        f"{k}: there are no caps or rate limits in this policy (operator ruling 2026-12-20)"
        for k in _CAP_KEYS
        if k in doc
    ]
    problems += named_errors("broker/auto_decide", doc)
    if problems:
        raise PolicyError(problems)
    problems += _rule_problems(doc)
    if problems:
        raise PolicyError(problems)
    out = copy.deepcopy(doc)
    out.setdefault("enforce", {})
    out.setdefault("classes", {})
    out.setdefault("never_auto", {})
    out.setdefault("verdict", {})
    out.setdefault("hard_never", "built-in")
    out.setdefault("note_max_chars", DEFAULT_NOTE_MAX)
    return out


def _rule_problems(doc: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    seen: set[str] = set()
    classes = doc.get("classes", {})
    for rule in doc["rules"]:
        rid = rule["id"]
        if rid in seen:
            problems.append(f"rules: {rid} is listed twice")
        seen.add(rid)
        labels = set(rule["verdicts"])
        allowed = APPROVE_LABELS if rule["decision"] == "approve" else DENY_LABELS
        if labels - allowed:
            problems.append(
                f"rules.{rid}: a {rule['decision']} rule may only name {sorted(allowed)}, "
                f"not {sorted(labels - allowed)}"
            )
        if rule.get("class") and rule["class"] not in classes:
            problems.append(f"rules.{rid}: class {rule['class']} is not defined")
        if rule["decision"] == "approve" and not rule.get("class"):
            problems.append(f"rules.{rid}: an approve rule must name a class")
        if rule.get("require") and rule["decision"] != "deny":
            problems.append(f"rules.{rid}: `require` belongs to deny rules")
        if not rule.get("shadow_only") and not rule.get("group"):
            problems.append(f"rules.{rid}: a rule that may act names its enforce `group`")
    return problems


def load_policy(path: Path | str) -> dict[str, Any]:
    """The policy at ``path``, validated."""
    return parse_policy(load_unique(Path(path), PolicyError))
