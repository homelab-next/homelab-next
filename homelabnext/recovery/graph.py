# SPDX-License-Identifier: Apache-2.0
"""The start order after the whole lab was off (ADR-0042 decision 7), from what is declared.

Nodes are machines (``host:<name>``: a registry host, a guest, a hypervisor, a router or switch)
and registry rows (``svc:<name>``). An edge ``src -> dst`` says ``src`` starts after ``dst``:

* a row after its host, a guest after its hypervisor, every other machine after the substrate
  (the site's router and switches, and every non-virtual host with a substrate role);
* a row after the primary of each of its ``upstreams``, of ``dns`` (every row), of ``secrets``
  (a ``secret:`` reference in the row; not in ``status_sources``, whose credential is the status
  hub's), of ``idp`` and ``auth-proxy`` (``auth: idp``) and of each capability a module serving
  the row ``requires``. A retired guest is no node, and what is placed on one is refused.

A ``start_without`` removes the row's edge to that capability. A cycle that remains is named and
no order comes out.  Pure: no file, clock or randomness; the same input gives the same output in
any order.
"""

from __future__ import annotations

import dataclasses
from collections import deque
from collections.abc import Iterable, Mapping
from typing import Any

from homelabnext.registry.model import _UNDIGESTED_SERVICE_KEYS, STANDINGS, Registry

#: registry host roles that are substrate, unless the host is a virtual guest
SUBSTRATE_ROLES = frozenset({"router", "switch", "storage"})


class GraphError(ValueError):
    """A declared placement that cannot start: said out loud, never ordered around."""


@dataclasses.dataclass(frozen=True, order=True)
class Edge:
    src: str
    dst: str
    why: str
    #: the capability the edge is to; None for placement and substrate edges
    capability: str | None = None


@dataclasses.dataclass
class Graph:
    #: node -> the health check that admits it (None: nothing declares one)
    nodes: dict[str, dict | None]
    edges: list[Edge]
    skipped: list[dict[str, str]]  # edges a start_without removed
    unresolved: list[dict[str, str]]  # a needed capability with no primary row
    notes: list[str]


def _secret_ref(value: Any) -> bool:
    if isinstance(value, str):
        return value.startswith("secret:")
    if isinstance(value, Mapping):
        return any(_secret_ref(v) for v in value.values())
    if isinstance(value, list | tuple):
        return any(_secret_ref(v) for v in value)
    return False


def module_requires(
    reg: Registry, selection: Mapping[str, Any], mods: Mapping[str, Mapping[str, Any]]
) -> tuple[list[tuple[str, str, str]], list[str], list[str]]:
    """``([(row, capability, module)], modules with no row, notes)`` for the modules of ``mods``
    (the selected ones) that require something.  A module's rows are the primaries of the slots it
    provides (by product name when the slot has several providers) and every other row whose
    ``impl`` is its product, ``legacy`` rows excepted (the module does not deploy them).  A row
    of its slot or product that no module is tied to is named in a note."""
    providers: dict[str, set[str]] = {}
    for slot, lines in (selection.get("slots") or {}).items():
        if isinstance(lines, list):
            providers[slot] = {line["provider"] for line in lines}
    every = sorted(reg.rows(*STANDINGS), key=lambda s: s.name)
    requires: set[tuple[str, str, str]] = set()
    unordered = []
    untied: dict[str, set[str]] = {}  # row -> modules that could be meant for it
    tied: set[str] = set()
    for mid, m in sorted(mods.items()):
        caps = [
            r["cap"].removeprefix("cap:") for r in m.get("requires", {}).get("capabilities", [])
        ]
        if not caps:
            continue
        product = m.get("product", {})
        names = {product.get("name"), *product.get("aliases", [])} - {None}
        slots = {slot for slot, who in providers.items() if mid in who}
        rows = set()
        for slot in slots:
            row = reg.by_capability(slot)
            if row is not None and (row.impl in names or len(providers[slot]) == 1):
                rows.add(row.name)
        rows |= {s.name for s in every if s.impl in names and s.standing != "legacy"}
        for s in every:
            if s.impl in names or (s.replica_of or s.capability) in slots:
                untied.setdefault(s.name, set()).add(mid)
        if not rows:
            unordered.append(mid)
        tied |= rows
        requires |= {(row, cap, mid) for row in rows for cap in caps}
    notes = [
        f"svc:{row}: the requirements of module(s) {', '.join(sorted(who))} are not applied to it"
        for row, who in sorted(untied.items())
        if row not in tied
    ]
    return sorted(requires), unordered, notes


def build(
    reg: Registry,
    *,
    guests: Iterable[Any] = (),
    devices: Iterable[str] = (),
    requires: Iterable[tuple[str, str, str]] = (),
    nodes: Iterable[str] = (),
) -> Graph:
    """``guests``: the guest records (name, kind, node, raw); ``devices``: the site's router and
    switch ids; ``requires``: :func:`module_requires`; ``nodes``: the hypervisors the guests'
    ``_nodes.yml`` declares.  Raises :class:`GraphError` for a placement that cannot start."""
    guests = sorted(guests, key=lambda g: g.name)
    devices = set(devices)
    retired = {g.name for g in guests if g.raw.get("status") == "retired"}
    live = [g for g in guests if g.name not in retired]
    virtual = {g.name for g in guests if g.kind != "host"}
    rows = sorted(reg.rows(*STANDINGS), key=lambda s: s.name)
    declared = set(reg.hosts) | {g.name for g in guests} | devices | set(nodes)

    problems = [
        f"service {s.name}: its host {s.host!r} is a retired guest"
        for s in rows
        if s.host in retired
    ]
    for g in live:
        if g.node != g.name and g.node in retired:
            problems.append(f"guest:{g.name}: placement.node {g.node!r} is retired")
        elif g.node not in declared:
            problems.append(f"guest:{g.name}: placement.node {g.node!r} is declared nowhere")
    if problems:
        raise GraphError("; ".join(problems))

    machines = devices | set(reg.hosts) | {s.host for s in rows}
    machines |= {g.name for g in live} | {g.node for g in live}
    machines -= retired
    substrate = devices | {h.name for h in reg.hosts.values() if h.role in SUBSTRATE_ROLES}
    substrate = (substrate & machines) - virtual

    found: dict[str, dict | None] = {f"host:{m}": None for m in machines}
    edges: set[Edge] = set()
    for g in live:
        if g.node != g.name:
            edges.add(Edge(f"host:{g.name}", f"host:{g.node}", "hypervisor"))
    for m in machines - substrate:
        edges |= {Edge(f"host:{m}", f"host:{s}", "substrate") for s in substrate}

    by_row: dict[str, list[tuple[str, str]]] = {}
    for row, cap, mid in requires:
        by_row.setdefault(row, []).append((cap, f"requires: {mid}"))

    skipped, unresolved, notes = [], [], []
    for s in rows:
        src = f"svc:{s.name}"
        found[src] = dict(s.health)
        edges.add(Edge(src, f"host:{s.host}", "host"))
        needs = [(u, "upstream") for u in s.upstreams] + by_row.get(s.name, [])
        needs.append(("dns", "every row"))
        own = dataclasses.asdict(s)
        if _secret_ref({k: v for k, v in own.items() if k not in _UNDIGESTED_SERVICE_KEYS}):
            needs.append(("secrets", "secret reference"))
        if s.auth == "idp":
            needs += [("idp", "auth: idp"), ("auth-proxy", "auth: idp")]
        without = {e["capability"]: e for e in s.start_without}
        used = set()
        missing: dict[str, str] = {}
        for cap, why in sorted(needs):
            row = reg.by_capability(cap)
            if row is not None and row.name == s.name:
                continue
            if cap in without:
                used.add(cap)
                continue
            if row is None:
                missing.setdefault(cap, why)
            else:
                edges.add(Edge(src, f"svc:{row.name}", why, cap))
        unresolved += [{"from": src, "capability": c, "why": w} for c, w in sorted(missing.items())]
        for cap, decl in sorted(without.items()):
            if cap in used:
                skipped.append({"from": src, **decl})
            else:
                notes.append(f"{src}: start_without {cap} removes no edge")
    return Graph(found, sorted(edges, key=_edge_key), skipped, unresolved, notes)


def _edge_key(e: Edge) -> tuple[str, str, str]:
    return e.src, e.dst, e.why


def _components(adj: Mapping[str, list[str]]) -> list[list[str]]:
    """Strongly connected components (Tarjan, without recursion), each one after every component
    it points at."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on_stack: set[str] = set()
    out: list[list[str]] = []
    for start in sorted(adj):
        if start in index:
            continue
        work = [(start, iter(adj[start]))]
        index[start] = low[start] = len(index)
        stack.append(start)
        on_stack.add(start)
        while work:
            node, rest = work[-1]
            child = next(rest, None)
            if child is None:
                work.pop()
                if work:
                    parent = work[-1][0]
                    low[parent] = min(low[parent], low[node])
                if low[node] == index[node]:
                    part = []
                    while not part or part[-1] != node:
                        part.append(stack.pop())
                        on_stack.discard(part[-1])
                    out.append(sorted(part))
            elif child not in index:
                index[child] = low[child] = len(index)
                stack.append(child)
                on_stack.add(child)
                work.append((child, iter(adj[child])))
            elif child in on_stack:
                low[node] = min(low[node], index[child])
    return out


def _shortest_cycle(adj: Mapping[str, list[str]], members: list[str]) -> list[str]:
    """The shortest way from the first member back to itself inside the component."""
    start, inside = members[0], set(members)
    came: dict[str, str] = {}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        for child in adj[node]:
            if child == start:
                path = [node]
                while path[-1] != start:
                    path.append(came[path[-1]])
                return [*reversed(path), start]
            if child in inside and child not in came:
                came[child] = node
                queue.append(child)
    raise AssertionError(f"{start} is on no cycle")  # a component of two or more has one


def order(g: Graph) -> tuple[list[list[str]], list[dict[str, Any]]]:
    """``(tiers, cycles)``: tiers by longest path, or no tiers and every cycle by name."""
    adj: dict[str, list[str]] = {n: [] for n in sorted(g.nodes)}
    edges = sorted(g.edges, key=_edge_key)
    for e in edges:
        if e.dst not in adj[e.src]:
            adj[e.src].append(e.dst)
    parts = _components(adj)
    cycles = []
    for members in sorted(p for p in parts if len(p) > 1):
        path = _shortest_cycle(adj, members)
        inside = [e for e in edges if e.src in members and e.dst in members]
        cycles.append(
            {
                "members": members,
                "path": path,
                "edges": [{"from": e.src, "to": e.dst, "why": e.why} for e in inside],
            }
        )
    if cycles:
        return [], cycles
    tier: dict[str, int] = {}
    for (node,) in parts:
        tier[node] = 1 + max((tier[d] for d in adj[node]), default=-1)
    tiers: list[list[str]] = [[] for _ in range(max(tier.values(), default=-1) + 1)]
    for node in sorted(tier):
        tiers[tier[node]].append(node)
    return tiers, []


def machine_tiers(g: Graph, tiers: list[list[str]]) -> dict[str, int]:
    """Machine -> the earliest tier (as ``boot-order.json`` counts, from 1) of the rows placed on
    it: the machine has to be up before the first of them.  A machine with no row is not named."""
    at = {node: i for i, members in enumerate(tiers, 1) for node in members}
    out: dict[str, int] = {}
    for e in g.edges:
        if e.why == "host":
            name = e.dst.removeprefix("host:")
            out[name] = min(at[e.src], out.get(name, at[e.src]))
    return out


def needed_machines(g: Graph, sources: Iterable[str], among: Iterable[str]) -> set[str]:
    """The machines of ``among`` that a row on a machine of ``sources`` waits for, however
    indirectly; a machine's wait for itself is none."""
    after: dict[str, list[str]] = {}
    placed: dict[str, str] = {}
    for e in g.edges:
        after.setdefault(e.src, []).append(e.dst)
        if e.why == "host":
            placed[e.src] = e.dst
    wanted, sources = {f"host:{m}": m for m in among}, {f"host:{m}" for m in sources}
    found: set[str] = set()
    for row, host in placed.items():
        if host not in sources:
            continue
        seen, todo = {row}, [row]
        while todo:
            for node in after.get(todo.pop(), []):
                if node not in seen:
                    seen.add(node)
                    todo.append(node)
        found |= {wanted[n] for n in seen if n in wanted and n != host}
    return found


def _gates(reg: Registry, tiers: list[list[str]]) -> list[dict[str, Any]]:
    """What a person does by hand: the unseal (decision 6), after the secret store has started."""
    store = reg.by_capability("secrets")
    if store is None:
        return []
    at = next(i for i, t in enumerate(tiers, 1) if f"svc:{store.name}" in t)
    return [
        {
            "after_tier": at,
            "for": f"svc:{store.name}",
            "who": "the operator, with the holders of the unseal shares",
            "where": f"a console on {store.host}",
            "what": "unseal the secret store (docs/recovery.md, procedure 1)",
        }
    ]


def document(
    reg: Registry, g: Graph, tiers: list[list[str]], left_out: Iterable[str] = ()
) -> dict[str, Any]:
    """The ``boot-order.json`` body.  ``left_out``: what the run did not read or could not tie."""
    edges: dict[tuple[str, str], list[str]] = {}
    for e in g.edges:
        edges.setdefault((e.src, e.dst), []).append(e.why)
    return {
        "_generated": (
            f"generated by hnx (homelabnext) from services.yml sha256:{reg.digest[:16]}; do not edit"
        ),
        "tiers": [
            {"tier": i, "members": [{"id": n, "health": g.nodes[n]} for n in members]}
            for i, members in enumerate(tiers, 1)
        ],
        "gates": _gates(reg, tiers),
        "edges": [{"from": s, "to": d, "why": w} for (s, d), w in edges.items()],
        "start_without": g.skipped,
        "unresolved": g.unresolved,
        "notes": [*g.notes, *left_out],
    }
