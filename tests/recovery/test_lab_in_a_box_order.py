# SPDX-License-Identifier: Apache-2.0
"""Lab-in-a-box's hand-written ``depends_on`` against the start graph (ADR-0042 plan step 8).

The stack has no registry of its own, so the graph is that of ``examples/services.yml``.  A compose
service is the row of its ``<capability>.svc.example.internal`` alias; a one-shot service without
one stands for what it waits for.  Every wait of one row on another must be a path in the graph, or
be listed below with its reason.  The graph may hold more edges than the stack declares.
"""

from __future__ import annotations

import copy
from pathlib import Path

import yaml

from homelabnext.recovery import graph
from homelabnext.registry.model import load

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ROOT / "compose" / "lab-in-a-box" / "docker-compose.yml"
#: aliases whose row has another name than their capability
ROWS = {"postgres": "records-db", "orchestration": "orchestrator"}
#: (service, waits for) pairs the example registry does not declare
ONLY_IN_THE_STACK = {
    ("llm-gateway", "records-db"): "the stack's gateway keeps its keys in the shared postgres",
    ("status-hub", "broker"): "the broker has no row in the example registry",
}


def waits(compose: dict, rows: set[str]) -> set[tuple[str, str]]:
    services = compose["services"]

    def name(service: str) -> str | None:
        aliases = (services[service].get("networks") or {}) if services[service] else {}
        if isinstance(aliases, dict):
            for alias in (aliases.get("lab") or {}).get("aliases", []):
                label = alias.split(".")[0]
                label = ROWS.get(label, label)
                if label in rows:
                    return label
        return None

    def behind(service: str) -> set[str]:
        found = set()
        for dep in services[service].get("depends_on", {}):
            found |= {name(dep)} if name(dep) else behind(dep) or {dep}
        return found

    # a service with no row that nothing names (the broker's test driver) orders nothing
    out = {(name(s), d) for s in services if name(s) for d in behind(s)}
    return {(a, b) for a, b in out if a != b}


def disagreements(compose: dict) -> list[str]:
    reg = load(ROOT / "examples" / "services.yml")
    g = graph.build(reg)
    after: dict[str, set[str]] = {}
    for e in g.edges:
        after.setdefault(e.src, set()).add(e.dst)

    def reaches(src: str, dst: str) -> bool:
        seen, todo = set(), [src]
        while todo:
            node = todo.pop()
            if node == dst:
                return True
            todo += after.get(node, set()) - seen
            seen |= after.get(node, set())
        return False

    rows = {n.removeprefix("svc:") for n in g.nodes if n.startswith("svc:")}
    found = waits(compose, rows)
    bad = [
        f"{a} depends_on {b}, which the graph does not say"
        for a, b in sorted(found)
        if (a, b) not in ONLY_IN_THE_STACK and not reaches(f"svc:{a}", f"svc:{b}")
    ]
    bad += [f"listed and no longer in the stack: {p}" for p in set(ONLY_IN_THE_STACK) - found]
    return bad


def stack() -> dict:
    return yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))


def test_the_stacks_depends_on_agrees_with_the_graph():
    assert disagreements(stack()) == []


def test_the_stack_is_really_compared():
    reg = load(ROOT / "examples" / "services.yml")
    rows = {s.name for s in reg.rows("primary")}
    assert {("lake-query", "lake-catalog"), ("lake-query", "object-store")} <= waits(stack(), rows)


def drifted(service: str, on: str) -> dict:
    compose = copy.deepcopy(stack())
    deps = compose["services"][service].setdefault("depends_on", {})
    deps[on] = {"condition": "service_healthy"}
    return compose


def test_a_hand_made_wait_the_graph_does_not_say_fails():
    assert disagreements(drifted("events", "inference")) == [
        "events depends_on inference, which the graph does not say"
    ]


def test_a_wait_turned_the_wrong_way_fails_through_a_one_shot():
    # postgres waits for the migration, which waits for postgres's user, the catalog
    assert any(
        "records-db depends_on lake-catalog" in d
        for d in disagreements(drifted("postgres", "lake-catalog"))
    )
