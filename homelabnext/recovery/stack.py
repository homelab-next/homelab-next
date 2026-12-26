# SPDX-License-Identifier: Apache-2.0
"""Start tiers for a compose stack, from the recovery graph (ADR-0042 decisions 7 and 8).

A compose service is the registry row of its ``<capability>.svc.example.internal`` alias. It
starts after every service whose row its row waits for, however indirectly, and after what its
own ``depends_on`` names (which covers the services that have no row: one-shots, test drivers).
A service that has no such alias, waits for nothing and is waited for by nothing has no place
in the order, and that is a problem, not a default tier. Pure: no file, clock or randomness.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from homelabnext.registry.model import Registry

from . import graph

#: network aliases whose row is not named by their capability
ALIASES = {"postgres": "records-db"}
_SUFFIX = ".svc."


def depends_on(service: Mapping[str, Any]) -> dict[str, str]:
    """``{dependency: condition}``, for the list and the mapping form."""
    deps = service.get("depends_on") or {}
    if isinstance(deps, list):
        return dict.fromkeys(deps, "service_started")
    return {name: (d or {}).get("condition", "service_started") for name, d in deps.items()}


def aliases(service: Mapping[str, Any]) -> list[str]:
    """The first label of each ``.svc.`` alias of the service."""
    nets = service.get("networks")
    if not isinstance(nets, Mapping):
        return []
    return [
        alias.split(".")[0]
        for net in nets.values()
        for alias in (net or {}).get("aliases", [])
        if _SUFFIX in alias
    ]


def row_of(reg: Registry, service: Mapping[str, Any]) -> str | None:
    """The name of the registry row the service stands for, or None."""
    names = {s.name for s in reg.rows("primary")}
    for label in aliases(service):
        label = ALIASES.get(label, label)
        if label in names:
            return label
        row = reg.by_capability(label)
        if row is not None:
            return row.name
    return None


def tiers(
    services: Mapping[str, Mapping[str, Any]], active: Iterable[str], reg: Registry
) -> tuple[list[list[str]], list[str]]:
    """``(tiers of compose service names, problems)`` for the ``active`` services; any problem
    means there is no order."""
    active = sorted(set(active))
    problems = [f"{n}: the compose file does not define it" for n in active if n not in services]
    if problems or not active:
        return [], problems or ["no service to start"]
    g = graph.build(reg)
    after: dict[str, set[str]] = {}
    for e in g.edges:
        after.setdefault(e.src, set()).add(e.dst)

    def reached(node: str) -> set[str]:
        seen: set[str] = set()
        todo = [node]
        while todo:
            for nxt in after.get(todo.pop(), set()) - seen:
                seen.add(nxt)
                todo.append(nxt)
        return seen

    rows = {n: row_of(reg, services[n]) for n in active}
    edges = set()
    for name in active:
        for dep in depends_on(services[name]):
            if dep in rows:
                edges.add((name, dep))
            else:
                problems.append(f"{name}: it depends_on {dep}, which is not started")
        if rows[name]:
            behind = reached(f"svc:{rows[name]}")
            edges |= {
                (name, other)
                for other in active
                if rows[other] and rows[other] != rows[name] and f"svc:{rows[other]}" in behind
            }
    waited_for = {d for n in active for d in depends_on(services[n])}
    problems += [
        f"{n}: in no tier: no .svc. alias, no depends_on and nothing depends on it"
        for n in active
        if not (aliases(services[n]) or depends_on(services[n]) or n in waited_for)
    ]
    if problems:
        return [], problems
    found, cycles = graph.order(
        graph.Graph(
            dict.fromkeys(active),
            [graph.Edge(a, b, "waits") for a, b in sorted(edges)],
            [],
            [],
            [],
        )
    )
    return found, [f"cycle: {' -> '.join(c['path'])}" for c in cycles]
