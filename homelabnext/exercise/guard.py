# SPDX-License-Identifier: Apache-2.0
"""The target guard: may these guests be attacked?  Fail closed, no override.

:func:`assert_targets` raises :class:`TargetRefused` or returns.  It is plain code: no parameter,
flag, environment variable or settings key weakens it, and this module reads no environment
variable.  The protected tags are a constant; a site can only add to them
(:func:`protected_tags`).  A run is refused whole when any of these is true (the rule numbers are
the design's, ``detection-loop`` section 3):

1. the target set is empty;
2. a target is not a guest record of the inventory;
3. a target does not carry the lab tag (:data:`LAB_TAG`);
4. a target carries a protected tag (:data:`PROTECTED_TAGS` plus the site's);
5. a target is not ``status: live``, or its zone is not :data:`REQUIRED_ZONE`;
6. a target's address is inside the site's ``scope.exclude.offensive``;
7. a Caldera agent maps to no target, or to more than one (host name and address both count);
8. any agent at all sits on a guest with a protected tag (this refuses every run);
9. the inventory is missing, unreadable or older than :data:`INVENTORY_MAX_AGE`.

A mixed set is refused, not filtered.  To attack another guest, change that guest's record in the
overlay (tags, zone) by reviewed pull request; that is the only way.
"""

from __future__ import annotations

import ipaddress
import time
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from homelabnext import sops
from homelabnext._yaml import UniqueKeyStrDateLoader
from homelabnext.compute.loader import guest_files, load_guests
from homelabnext.compute.model import Guest
from homelabnext.modules import scope as _scope

__all__ = [
    "INVENTORY_MAX_AGE",
    "LAB_TAG",
    "PROTECTED_TAGS",
    "REQUIRED_ZONE",
    "Agent",
    "Inventory",
    "Reason",
    "TargetRefused",
    "agent_findings",
    "assert_targets",
    "evaluate",
    "load_inventory",
    "protected_tags",
    "read_exclusions",
    "same_host",
]

#: the tag a guest must carry to be a target
LAB_TAG = "range-target"
#: tags that make a guest untouchable, whatever else it carries; a site may add, never remove
PROTECTED_TAGS = frozenset(
    {
        "prod",
        "protected",
        "hypervisor",
        "storage",
        "siem",
        "lake",
        "threat-intel",
        "idp",
        "backup",
        "dns",
        "core",
        "edge",
    }
)
#: the only zone a target may sit in
REQUIRED_ZONE = "isolated"
#: how old (seconds) the newest guest file may be before the inventory counts as stale
INVENTORY_MAX_AGE = 7 * 24 * 3600

_SCOPE_READER = {"id": "exercise-guard", "requires": {"scope": [{"part": "exclude.offensive"}]}}


@dataclass(frozen=True)
class Reason:
    """One reason a target (or the whole run) is refused."""

    rule: int
    target: str  # a guest id, an agent's host name, or "" for the run as a whole
    detail: str

    def __str__(self) -> str:
        who = f"{self.target}: " if self.target else ""
        return f"rule {self.rule}: {who}{self.detail}"


class TargetRefused(Exception):
    """The run is refused.  ``reasons`` holds every offender; there is no partial result."""

    def __init__(self, reasons: Iterable[Reason]):
        self.reasons: tuple[Reason, ...] = tuple(reasons)
        super().__init__("; ".join(str(r) for r in self.reasons) or "refused")


@dataclass(frozen=True)
class Agent:
    """A Caldera agent as the guard sees it: the host name and address it reports."""

    host: str
    address: str


@dataclass(frozen=True)
class Inventory:
    """The guest records, with what the guard also needs from the site.  Built by
    :func:`load_inventory`; ``exclusions`` is None when no site file was read, which the
    guard treats as a refusal (it cannot know what is excluded)."""

    guests: tuple[Guest, ...]
    exclusions: tuple[_scope.Network, ...] | None = None
    extra_protected: frozenset[str] = field(default_factory=frozenset)


def protected_tags(extra: Iterable[str] = ()) -> frozenset[str]:
    """The constant set plus a site's additions.  Nothing here can remove a tag."""
    return PROTECTED_TAGS | {str(t).strip().lower() for t in extra if str(t).strip()}


def read_exclusions(site: Mapping[str, Any]) -> tuple[_scope.Network, ...]:
    """``scope.exclude.offensive`` of a site selection, through the scope module's reader.
    Raises :class:`TargetRefused` when the part is absent or malformed."""
    try:
        return tuple(_scope.scope_networks(dict(site), _SCOPE_READER, "exclude.offensive"))
    except _scope.ScopeMissing as exc:
        raise TargetRefused([Reason(6, "", f"site scope unreadable: {exc}")]) from exc


def load_inventory(
    directory: str | Path,
    site_file: str | Path | None = None,
    *,
    extra_protected: Iterable[str] = (),
    now: float | None = None,
) -> Inventory:
    """Read the guest records (schema-checked) and, when given, the site's offensive exclusions.

    Refused (rule 9) when the directory is missing, holds no guest, any guest file is invalid, or
    the newest guest file is older than :data:`INVENTORY_MAX_AGE`.  ``now`` exists for tests."""
    d = Path(directory)
    if not d.is_dir():
        raise TargetRefused([Reason(9, "", "inventory missing: not a directory")])
    try:
        files = guest_files(d)
        guests, problems = load_guests(d)
        newest = max((p.stat().st_mtime for p in files), default=None)
    except (OSError, ValueError) as exc:
        raise TargetRefused([Reason(9, "", f"inventory unreadable: {exc}")]) from exc
    if problems:
        raise TargetRefused(
            [Reason(9, "", f"inventory unreadable: {p.where}: {p.message}") for p in problems]
        )
    if not files or not guests:
        raise TargetRefused([Reason(9, "", "inventory missing: no guest record")])
    assert newest is not None
    if (time.time() if now is None else now) - newest > INVENTORY_MAX_AGE:
        raise TargetRefused([Reason(9, "", "inventory stale: older than its freshness bound")])
    exclusions = None
    if site_file is not None:
        try:
            doc = yaml.load(sops.read_text(Path(site_file)), Loader=UniqueKeyStrDateLoader)
        except (OSError, UnicodeDecodeError, yaml.YAMLError, sops.SopsError) as exc:
            raise TargetRefused([Reason(6, "", f"site file unreadable: {exc}")]) from exc
        if not isinstance(doc, dict):
            raise TargetRefused([Reason(6, "", "site file unreadable: not a mapping")])
        exclusions = read_exclusions(doc)
    return Inventory(tuple(guests), exclusions, protected_tags(extra_protected) - PROTECTED_TAGS)


def _guest_reasons(guest: Guest, inv: Inventory, protected: frozenset[str]) -> list[Reason]:
    out: list[Reason] = []
    tags = {t.lower() for t in guest.tags}
    if LAB_TAG not in tags:
        out.append(Reason(3, guest.id, f"does not carry the {LAB_TAG} tag"))
    for tag in sorted(tags & protected):
        out.append(Reason(4, guest.id, f"carries the protected tag {tag}"))
    status = guest.raw.get("status", "live")
    if status != "live":
        out.append(Reason(5, guest.id, f"status is {status}, not live"))
    if guest.zone != REQUIRED_ZONE:
        out.append(Reason(5, guest.id, f"zone is {guest.zone}, not {REQUIRED_ZONE}"))
    if inv.exclusions is None:
        out.append(Reason(6, guest.id, "no site read: scope.exclude.offensive unknown"))
    else:
        for text in guest.addresses:
            try:
                addr = ipaddress.ip_address(text)
            except ValueError:
                out.append(Reason(6, guest.id, f"address {text!r} is not an address"))
                continue
            if any(addr.version == n.version and addr in n for n in inv.exclusions):
                out.append(Reason(6, guest.id, f"address {text} is inside scope.exclude.offensive"))
    return out


def same_host(agent_host: str, guest: Guest) -> bool:
    """Whether an agent's reported host name names ``guest`` (full or short name, case folded)."""
    h = agent_host.strip().lower()
    return h == guest.name.lower() or h.split(".", 1)[0] == guest.name.lower()


def _on_guest(agent: Agent, guest: Guest) -> bool:
    return same_host(agent.host, guest) and agent.address in guest.addresses


def _agent_reasons(
    agents: Sequence[Agent], targets: Sequence[Guest], inv: Inventory, protected: frozenset[str]
) -> list[Reason]:
    out: list[Reason] = []
    guarded = [g for g in inv.guests if {t.lower() for t in g.tags} & protected]
    for a in agents:
        for g in guarded:
            if same_host(a.host, g) or a.address in g.addresses:
                out.append(Reason(8, a.host, f"an agent is enrolled on protected guest {g.id}"))
        hits = [g for g in targets if _on_guest(a, g)]
        if len(hits) != 1:
            out.append(
                Reason(7, a.host, f"agent maps to {len(hits)} targets (host name and address)")
            )
    return out


def agent_findings(agents: Sequence[Agent], guests: Inventory) -> list[Reason]:
    """Rule 8 alone: agents enrolled on a protected guest.  Refuses every run, and is a finding."""
    protected = protected_tags(guests.extra_protected)
    return [r for r in _agent_reasons(agents, [], guests, protected) if r.rule == 8]


def _check_types(guests: object, agents: object) -> list[Reason]:
    out: list[Reason] = []
    if not isinstance(guests, Inventory):
        out.append(Reason(9, "", "inventory missing: not an Inventory"))
    if not isinstance(agents, (list, tuple)) or not all(isinstance(a, Agent) for a in agents):
        out.append(Reason(7, "", "agents are not a sequence of Agent"))
    return out


def evaluate(
    targets: Sequence[str], guests: Inventory, agents: Sequence[Agent] = ()
) -> list[Reason]:
    """Every reason the set would be refused (empty: it would pass).  Same rules as
    :func:`assert_targets`, which calls it."""
    bad = _check_types(guests, agents)
    if bad:
        return bad
    if isinstance(targets, str) or not isinstance(targets, (list, tuple)) or not targets:
        return [Reason(1, "", "the target set is empty")]
    protected = protected_tags(guests.extra_protected)
    by_id = {g.id: g for g in guests.guests}
    reasons: list[Reason] = []
    chosen: list[Guest] = []
    for t in targets:
        if not isinstance(t, str) or not t.strip():
            reasons.append(Reason(2, str(t), "not a guest id"))
            continue
        gid = t if t.startswith("guest:") else f"guest:{t}"
        guest = by_id.get(gid)
        if guest is None:
            reasons.append(Reason(2, gid, "not a guest record of the inventory"))
            continue
        chosen.append(guest)
        reasons += _guest_reasons(guest, guests, protected)
    reasons += _agent_reasons(agents, chosen, guests, protected)
    return reasons


def assert_targets(targets: Sequence[str], guests: Inventory, agents: Sequence[Agent] = ()) -> None:
    """Return when the whole set may be attacked; raise :class:`TargetRefused` otherwise."""
    reasons = evaluate(targets, guests, agents)
    if reasons:
        raise TargetRefused(reasons)
