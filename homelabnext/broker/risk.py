# SPDX-License-Identifier: Apache-2.0
"""The risk gate's engine (ADR-0054): how risky one action is, and what that means.

An action declares four attributes, each 0 to 3 (:data:`ATTRIBUTES`).  A site's policy file
(``schemas/broker/risk_policy``) turns them into a **score** (the weighted sum) and a **tier**:

====================  ===================  =====================
policy band           decision tier        default score
====================  ===================  =====================
``auto``              ``auto``             0-2
``notify``            ``auto_notify``      3-5
``approve``           ``needs_approval``   6-8
``operator``          ``operator_only``    9 and more
====================  ===================  =====================

This tier is the gate's; a broker grant's ``tier`` (read, write, execute, privileged) is another
thing and still bounds what the grant allows.

The order of judgement, in :func:`evaluate`:

1. no declaration, or one that does not read: ``operator_only`` (unknown is the highest risk);
2. on the hard-deny list: ``operator_only``;
3. the score gives the tier;
4. a per-action override may replace it, except that it never softens a computed
   ``operator_only`` and never lets a score of :data:`APPROVAL_SCORE` or more run unapproved;
5. floors, which only raise: attribute, target, rate limit, emergency switch (not the exempt
   actions, though an ``execute`` or ``privileged`` one is never exempt), and the manifest's own (``privileged``, or ``requires_approval`` without
   ``relaxable``).

In a ``shadow`` policy the decision is the same, flagged ``shadow``, and it never blocks.

:func:`evaluate` is pure: no clock, no files.  The caller supplies the count of recent unapproved
runs and the state of the emergency switch.  No broker calls it yet.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any

from homelabnext._yaml import load_unique
from homelabnext.grants import TIER_RANK

from .validation import named_errors

#: each attribute and what its values 0 to 3 mean
ATTRIBUTES: Mapping[str, tuple[str, str, str, str]] = MappingProxyType(
    {
        "reversibility": (
            "read only",
            "easily undone (restart, re-run, remove a rule)",
            "undone with effort (restore from backup)",
            "irreversible (delete, rotate, spend)",
        ),
        "blast_radius": (
            "one container",
            "one guest",
            "several guests",
            "the fleet or a hypervisor",
        ),
        "sensitivity": (
            "logs only",
            "app config",
            "accounts, firewall, secrets",
            "the lake, backups, GPU cards",
        ),
        "reach": (
            "the lab only",
            "a service the operator uses",
            "the operator's phone or alerts",
            "outside the lab (cloud, money)",
        ),
    }
)
#: from the least to the most restrictive
TIERS = ("auto", "auto_notify", "needs_approval", "operator_only")
_AUTO, _NOTIFY, _APPROVE, _OPERATOR = range(4)
#: the policy file's band names, in the same order
_BANDS = {"auto": _AUTO, "notify": _NOTIFY, "approve": _APPROVE, "operator": _OPERATOR}
#: a score this high needs the operator's approval whatever an override says
APPROVAL_SCORE = 6


class PolicyError(ValueError):
    """A policy or declarations file that cannot be used; ``problems`` lists why."""

    def __init__(self, problems: str | list[str]) -> None:
        self.problems = [problems] if isinstance(problems, str) else problems
        super().__init__("; ".join(self.problems))


@dataclass(frozen=True)
class Policy:
    """A validated policy; build one with :func:`parse_policy` or :func:`load_policy`."""

    policy_id: str
    shadow: bool
    applies_to: frozenset[str]
    weights: Mapping[str, int]
    auto_max: int
    notify_max: int
    approve_max: int
    #: (attribute, at_least, band index)
    attribute_floors: tuple[tuple[str, int, int], ...]
    #: action -> (band index, why)
    overrides: Mapping[str, tuple[int, str]]
    #: target -> (band index, why)
    target_floors: Mapping[str, tuple[int, str]]
    #: action -> why
    hard_deny: Mapping[str, str]
    rate_default: int
    rate_actions: Mapping[str, int]
    lockdown_exempt: frozenset[str]


@dataclass(frozen=True)
class RiskDecision:
    """What the gate says about one request for one action."""

    action: str
    #: None for an undeclared action: there is nothing to add up
    score: int | None
    #: the tier the score alone gives
    computed_tier: str
    tier: str
    reasons: tuple[str, ...]
    applied_floors: tuple[str, ...] = ()
    overrides: tuple[str, ...] = ()
    rate_limit_hit: bool = False
    shadow: bool = False

    @property
    def blocks(self) -> bool:
        """True when the action must not run on its own; never in shadow."""
        return not self.shadow and TIERS.index(self.tier) >= _APPROVE

    def to_dict(self) -> dict[str, Any]:
        out = asdict(self)
        for key in ("reasons", "applied_floors", "overrides"):
            out[key] = list(out[key])
        out["blocks"] = self.blocks
        return out


def _twice(section: str, key: str, entries: list[dict[str, Any]]) -> list[str]:
    seen: set[str] = set()
    problems = []
    for entry in entries:
        if entry[key] in seen:
            problems.append(f"{section}: {entry[key]} is listed twice")
        seen.add(entry[key])
    return problems


def parse_policy(doc: Any) -> Policy:
    """``doc`` as a :class:`Policy`; raises :class:`PolicyError` listing every problem."""
    problems = named_errors("broker/risk_policy", doc)
    if problems:
        raise PolicyError(problems)
    bands = doc["bands"]
    if not bands["auto_max"] < bands["notify_max"] < bands["approve_max"]:
        problems.append("bands: auto_max, notify_max and approve_max must increase")
    problems += _twice("overrides", "action", doc["overrides"])
    problems += _twice("hard_deny", "action", doc["hard_deny"])
    problems += _twice("target_floors", "target", doc["target_floors"])
    denied = {d["action"]: d["why"] for d in doc["hard_deny"]}
    problems += [
        f"overrides: {o['action']} is also on the hard-deny list"
        for o in doc["overrides"]
        if o["action"] in denied
    ]
    if problems:
        raise PolicyError(problems)
    return Policy(
        policy_id=doc["policy_id"],
        shadow=doc["mode"] == "shadow",
        applies_to=frozenset(doc["applies_to"]),
        weights=MappingProxyType(dict(doc["weights"])),
        auto_max=bands["auto_max"],
        notify_max=bands["notify_max"],
        approve_max=bands["approve_max"],
        attribute_floors=tuple(
            (f["attribute"], f["at_least"], _BANDS[f["band"]]) for f in doc["attribute_floors"]
        ),
        overrides=MappingProxyType(
            {o["action"]: (_BANDS[o["band"]], o["why"]) for o in doc["overrides"]}
        ),
        target_floors=MappingProxyType(
            {t["target"]: (_BANDS[t["band"]], t["why"]) for t in doc["target_floors"]}
        ),
        hard_deny=MappingProxyType(denied),
        rate_default=doc["rate"]["max_unapproved_per_action_per_hour"],
        rate_actions=MappingProxyType(dict(doc["rate"]["actions"])),
        lockdown_exempt=frozenset(doc["lockdown_exempt"]),
    )


def _read(path: Path) -> Any:
    try:
        return load_unique(path, PolicyError)
    except UnicodeDecodeError:
        raise PolicyError(f"cannot read {path}: not UTF-8") from None


def load_policy(path: Path) -> Policy:
    return parse_policy(_read(Path(path)))


def load_declarations(path: Path) -> dict[str, dict[str, Any]]:
    """``{action: {tier, requires_approval, risk}}`` from an illustrative declarations file
    (``examples/broker/risk/declarations.yml``); the attributes are judged by :func:`evaluate`."""
    doc = _read(Path(path))
    entries = doc.get("declarations") if isinstance(doc, dict) else None
    if not isinstance(entries, list) or not all(
        isinstance(e, dict) and isinstance(e.get("action"), str) for e in entries
    ):
        raise PolicyError(f"{path}: declarations must be a list of entries naming an action")
    if problems := _twice("declarations", "action", entries):
        raise PolicyError(problems)
    return {
        e["action"]: {
            "tier": e.get("tier"),
            "requires_approval": e.get("requires_approval", False) is not False,
            "risk": e.get("risk"),
        }
        for e in entries
    }


def _declaration_problem(declared: Any) -> str | None:
    """Why ``declared`` is not a usable risk declaration, else None."""
    if declared is None:
        return "the action declares no risk"
    if not isinstance(declared, Mapping):
        return "the declaration is not a mapping"
    if unknown := sorted(set(declared) - set(ATTRIBUTES) - {"relaxable"}):
        return f"unknown field {unknown[0]}"
    for name in ATTRIBUTES:
        value = declared.get(name)
        if type(value) is not int or not 0 <= value <= 3:
            return f"{name} must be a whole number from 0 to 3"
    if type(declared.get("relaxable", False)) is not bool:
        return "relaxable must be true or false"
    return None


def evaluate(
    policy: Policy,
    action: str,
    declared: Mapping[str, Any] | None,
    *,
    recent_unapproved: int,
    lockdown: bool | None,
    target: str | None = None,
    lane_write: bool = False,
    broker_tier: str | None = None,
    requires_approval: bool = False,
) -> RiskDecision:
    """The gate's decision for ``action``.

    ``declared`` is its four attributes (and optionally ``relaxable``), or None when it declares
    none.  ``recent_unapproved`` counts this action's unapproved runs in the last hour.
    ``lockdown`` is the emergency switch: anything but False, including None for a state that
    cannot be read, counts as on.  ``lane_write`` marks a built-in lane write, which changes no
    live system.  ``broker_tier`` and ``requires_approval`` are the manifest's own.
    """
    if type(recent_unapproved) is not int or recent_unapproved < 0:
        raise ValueError("recent_unapproved must be a count of 0 or more")
    if broker_tier is not None and broker_tier not in TIER_RANK:
        raise ValueError(f"broker_tier must be one of {sorted(TIER_RANK)}")

    denied = policy.hard_deny.get(action)
    if problem := _declaration_problem(declared):
        reasons = [f"risk-undeclared: {problem}"]
        if denied is not None:
            reasons.append(f"hard-deny: {denied}")
        return RiskDecision(
            action=action,
            score=None,
            computed_tier=TIERS[_OPERATOR],
            tier=TIERS[_OPERATOR],
            reasons=tuple(reasons),
            shadow=policy.shadow,
        )

    score = sum(policy.weights[name] * declared[name] for name in ATTRIBUTES)
    if score <= policy.auto_max:
        computed = _AUTO
    elif score <= policy.notify_max:
        computed = _NOTIFY
    elif score <= policy.approve_max:
        computed = _APPROVE
    else:
        computed = _OPERATOR
    reasons = [
        f"{name}={declared[name]}: {words[declared[name]]}"
        for name, words in ATTRIBUTES.items()
        if declared[name]
    ]
    reasons.append(f"score {score}: {TIERS[computed]}")

    level = computed
    overrides: list[str] = []
    if denied is not None:
        level = _OPERATOR
        reasons.append(f"hard-deny: {denied}")
    elif action in policy.overrides:
        band, why = policy.overrides[action]
        if computed == _OPERATOR and band < _OPERATOR:
            reasons.append("override ignored: a computed operator_only is final")
        elif score >= APPROVAL_SCORE and band < _APPROVE:
            reasons.append(
                f"override ignored: a score of {APPROVAL_SCORE} or more needs the operator"
            )
        else:
            level = band
            overrides.append(f"override to {TIERS[band]}: {why}")
            reasons += overrides

    floors: list[tuple[int, str]] = []
    for name, at_least, band in policy.attribute_floors:
        if declared[name] >= at_least:
            floors.append((band, f"attribute: {name} at least {at_least} is {TIERS[band]}"))
    if target in policy.target_floors:
        band, why = policy.target_floors[target]
        floors.append((band, f"target: {target} is {TIERS[band]}"))
        reasons.append(f"target floor {target}: {why}")
    limit = policy.rate_actions.get(action, policy.rate_default)
    rate_hit = recent_unapproved >= limit
    if rate_hit:
        floors.append((_APPROVE, f"rate: {limit} unapproved runs an hour is needs_approval"))
        reasons.append(
            f"rate limit: {recent_unapproved} unapproved runs in the last hour (limit {limit})"
        )
    # reversibility 0 is read only: the switch holds what changes something
    if lockdown is not False and declared["reversibility"] and not lane_write:
        if action in policy.lockdown_exempt and broker_tier not in ("execute", "privileged"):
            reasons.append("lockdown: exempt, not raised")
        else:
            floors.append((_APPROVE, "lockdown is needs_approval"))
            reasons.append(
                "emergency switch: lockdown is on"
                if lockdown is True
                else "emergency switch: its state cannot be read, treated as locked"
            )
    if broker_tier == "privileged":
        floors.append((_APPROVE, "manifest: privileged is needs_approval"))
    if requires_approval and not declared.get("relaxable", False):
        floors.append((_APPROVE, "manifest: requires_approval is needs_approval"))
    applied = tuple(text for _, text in floors)

    return RiskDecision(
        action=action,
        score=score,
        computed_tier=TIERS[computed],
        tier=TIERS[max([level, *(band for band, _ in floors)])],
        reasons=(*reasons, *(f"floor {text}" for text in applied)),
        applied_floors=applied,
        overrides=tuple(overrides),
        rate_limit_hit=rate_hit,
        shadow=policy.shadow,
    )
