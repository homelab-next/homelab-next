# SPDX-License-Identifier: Apache-2.0
"""One day's refusals against the grants, as findings (pure: no file is read or written).

Four refusal reasons of the broker are judged (:data:`JUDGED`); every other one is counted by its
reason.  Refusals with the same caller and action are one finding with a count.

What a finding never holds: a request's arguments, a person's account, and an action name that is not
in the manifest.  Such a name is a text the caller chose, and an agent may read the findings: it would
be a way to talk to that agent.  All of a caller's are one finding under :data:`UNKNOWN_ACTION`.
"""

from __future__ import annotations

import hashlib
import pwd
import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from homelabnext._yaml import load_unique
from homelabnext.grants import grant_for, tier_exceeds
from homelabnext.schema_registry import validator

from .audit import Damaged, when
from .settings import WatchSettings

__all__ = ["JUDGED", "Grants", "GrantsError", "judge"]

UNKNOWN_CALLER = "unknown-caller"
#: the broker's refusals that say "this is outside what you were given", in plain words
JUDGED = {
    "default-deny": "the broker knows no such action",
    "not-granted": "it has no grant for this action",
    "tier-exceeds-grant": "the action is above the tier of its grant",
    UNKNOWN_CALLER: "this user is not a caller of the broker",
}
#: a person's decision on a request that was filed: its refusal says nothing about an agent
DECISIONS = ("approve", "deny")
#: the broker's record that it stopped recording a peer's refusals for a while
RATE_LIMITED = "rate-limited"
MAX_ALLOWS = 20
MAX_DAMAGED = 20
UNKNOWN_ACTION = "(unknown action)"
HIDDEN_CALLER = "(not an agent)"

_AGENT = re.compile(r"(profile|svc):[a-z][a-z0-9-]{0,119}|uid:[0-9]{1,10}")


class GrantsError(Exception):
    """The manifest cannot be used; the message holds none of its content."""


@dataclass(frozen=True)
class Grants:
    """What the broker's manifest allows, and which bytes said so."""

    manifest: Mapping[str, Any]
    sha256: str

    @classmethod
    def load(cls, path: Path) -> Grants:
        try:
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError as exc:
            raise GrantsError(f"the grants cannot be read: {exc.strerror}") from None
        try:
            doc = load_unique(path, GrantsError)
        except (GrantsError, RecursionError, UnicodeDecodeError):  # their text quotes the file
            raise GrantsError("the grants are not readable YAML") from None
        broken = next(iter(validator("broker", "manifest.schema.json").iter_errors(doc)), None)
        if broken is not None:
            raise GrantsError(f"the grants are not a broker manifest ({broken.json_path})")
        return cls(doc, digest)

    @property
    def tiers(self) -> dict[str, str]:
        return {a["action"]: a["tier"] for a in self.manifest["actions"]}

    def of(self, caller: str) -> list[Mapping[str, Any]]:
        return [g for g in self.manifest["grants"] if g["profile"] == caller and g["actions"]]

    def allows(self, caller: str, action: str) -> bool:
        """Whether the grants allow it now (the refusal may be older than a change)."""
        grant, tier = grant_for(self.manifest, caller, action), self.tiers.get(action)
        return bool(grant and tier) and not tier_exceeds(tier, grant["max_tier"])

    def words(self, caller: str) -> str:
        out = []
        for grant in self.of(caller):
            names = sorted(grant["actions"])
            more = f" and {len(names) - MAX_ALLOWS} more" if len(names) > MAX_ALLOWS else ""
            out.append(f"{', '.join(names[:MAX_ALLOWS])}{more} (up to {grant['max_tier']})")
        return "; ".join(out)


def _fold(name: str) -> str:
    """Letters and digits only, case-folded: ``Pat.Example`` and ``pat-example`` are one account."""
    return "".join(c for c in name.casefold() if c.isalnum())


class _Excluded:
    """The accounts nothing is written about: a record of one is dropped before any count."""

    def __init__(self, accounts: Sequence[str]) -> None:
        self.names = {_fold(a) for a in accounts}
        self.uids = set()
        for account in accounts:
            try:
                self.uids.add(f"uid:{pwd.getpwnam(account).pw_uid}")
            except (KeyError, ValueError):
                continue  # no such user on this host

    def drops(self, caller: Any) -> bool:
        if not self.names or not isinstance(caller, str):
            return False
        subject = caller.split(":", 1)[-1]
        forms = {_fold(x) for x in (caller, subject, subject.split("@", 1)[0])}
        return caller in self.uids or not forms.isdisjoint(self.names)


@dataclass
class _Group:
    reasons: set[str] = field(default_factory=set)
    times: list[datetime] = field(default_factory=list)


def _stamp(at: datetime) -> str:
    return at.strftime("%Y-%m-%dT%H:%M:%SZ")


def _times(n: int, at_least: bool) -> str:
    return ("at least " if at_least else "") + ("once" if n == 1 else f"{n} times")


def _text(f: Mapping[str, Any]) -> str:
    times = _times(f["count"], f["count_is_minimum"])
    if f["check"] == UNKNOWN_CALLER:
        return f"An unknown user ({f['caller']}) asked the broker {times} and was refused."
    reasons = " and ".join(JUDGED[r] for r in f["reasons"])
    grant = f"Its grant: {f['grant']}." if f["grant"] else "It has no grant at all."
    now = " The grants allow it now." if f["allowed_now"] else ""
    what = "an unknown action" if f["action"] == UNKNOWN_ACTION else f["action"]
    return f"{f['caller']} asked {times} for {what} and was refused: {reasons}. {grant}{now}"


def judge(
    day: str,
    records: Sequence[Mapping[str, Any]],
    damaged: Sequence[Damaged],
    grants: Grants,
    settings: WatchSettings,
    *,
    since: Mapping[tuple[str, str], str],
    complete: bool,
    generated_at: datetime,
) -> dict[str, Any]:
    """The document of ``day``.  ``records`` are usable ones, oldest first; ``since`` is when each
    (caller, action) was first refused as far as earlier documents say; ``complete`` is false for a
    day that has not ended."""
    excluded = _Excluded(settings.exclude_accounts)
    on_purpose = {(e.caller, e.action): e.name for e in settings.expected}
    groups: dict[tuple[str, str], _Group] = {}
    expected: Counter[str] = Counter()
    other: Counter[str] = Counter()
    limited: set[str] = set()
    total = refused = 0

    for rec in records:
        if excluded.drops(rec.get("caller")):
            continue
        total += 1
        if rec["outcome"] != "denied":
            continue
        refused += 1
        reason = rec["reason"]
        if rec.get("operation") in DECISIONS:
            other[f"{rec['operation']}:{reason}"] += 1
            continue
        caller = rec["caller"] if _AGENT.fullmatch(rec["caller"]) else HIDDEN_CALLER
        if reason not in JUDGED:
            other[reason] += 1
            if reason == RATE_LIMITED:
                limited.add(caller)
            continue
        purpose = on_purpose.get((rec["caller"], rec["action"]))
        if purpose:
            expected[purpose] += 1
            continue
        action = rec["action"]
        if action and action not in grants.tiers:
            action = UNKNOWN_ACTION
        group = groups.setdefault((caller, action), _Group())
        group.reasons.add(reason)
        group.times.append(when(rec["at"]))

    findings = []
    for (caller, action), group in groups.items():
        unknown = UNKNOWN_CALLER in group.reasons
        first = _stamp(min(group.times))
        found = {
            "id": "aw-" + hashlib.sha256(f"{day}\n{caller}\n{action}".encode()).hexdigest()[:16],
            "check": UNKNOWN_CALLER if unknown else "outside-grant",
            "severity": "medium" if unknown or not grants.of(caller) else "low",
            "caller": caller,
            "action": action,
            "reasons": sorted(group.reasons),
            "count": len(group.times),
            "count_is_minimum": caller in limited,
            "first_at": first,
            "last_at": _stamp(max(group.times)),
            "since": min(first, since.get((caller, action), first)),
            "grant": grants.words(caller),
            "allowed_now": grants.allows(caller, action),
        }
        findings.append({**found, "text": _text(found)})
    findings.sort(key=lambda f: (f["severity"] != "medium", f["caller"], f["action"]))
    return {
        "day": day,
        "complete": complete,
        "generated_at": _stamp(generated_at),
        "status": "damaged" if damaged else "ok" if total else "empty",
        "manifest": {"id": grants.manifest["manifest_id"], "sha256": grants.sha256},
        "records": total,
        "refused": refused,
        "expected": dict(sorted(expected.items())),
        "other_refusals": dict(sorted(other.items())),
        "damaged": {
            "count": len(damaged),
            "records": [{"record": d.record, "why": d.why} for d in damaged[:MAX_DAMAGED]],
        },
        "findings": findings,
    }
