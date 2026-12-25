# SPDX-License-Identifier: Apache-2.0
"""Properties of the cold start's order (ADR-0048 decision 1, ADR-0042 decision 7): whatever the
declared edges are, everything starts after what it needs, or every circle is named and no order
comes out.  ``reference`` finds the circles by walking from each node, the slow plain way."""

from __future__ import annotations

from itertools import pairwise

import pytest
from hypothesis import example, given
from hypothesis import strategies as st

from homelabnext.recovery.graph import Edge, Graph, order
from tests.hypothesis_profiles import PROFILE

NAMES = [f"svc:{c}" for c in "abcdefg"]


@st.composite
def graphs(draw) -> Graph:
    nodes = draw(st.lists(st.sampled_from(NAMES), unique=True))
    if len(nodes) < 2:
        return _graph(nodes, [])
    # build() makes no edge from a node to itself
    pairs = st.tuples(st.sampled_from(nodes), st.sampled_from(nodes)).filter(lambda p: p[0] != p[1])
    return _graph(nodes, draw(st.lists(pairs, max_size=14)))


def _graph(nodes: list[str], pairs: list[tuple[str, str]]) -> Graph:
    edges = [Edge(src, dst, f"why {i}") for i, (src, dst) in enumerate(pairs)]
    return Graph(dict.fromkeys(nodes), edges, [], [], [])


def reference(g: Graph) -> set[str]:
    """The nodes that need themselves in the end."""
    out = set()
    for start in g.nodes:
        seen: set[str] = set()
        todo = [e.dst for e in g.edges if e.src == start]
        while todo:
            node = todo.pop()
            if node not in seen:
                seen.add(node)
                todo += [e.dst for e in g.edges if e.src == node]
        if start in seen:
            out.add(start)
    return out


def check(g: Graph, circular=reference) -> None:
    tiers, cycles = order(g)
    needed = {(e.src, e.dst) for e in g.edges}
    assert {n for c in cycles for n in c["members"]} == circular(g)
    if cycles:
        assert tiers == []
        for c in cycles:
            path = c["path"]
            assert path[0] == path[-1] and len(path) == len(set(path)) + 1
            assert set(pairwise(path)) <= needed
        return
    at = {node: i for i, members in enumerate(tiers) for node in members}
    assert sorted(node for members in tiers for node in members) == sorted(g.nodes)
    assert all(at[dst] < at[src] for src, dst in needed)
    # and no later than it has to
    assert all(i == 0 or any(at[d] == i - 1 for s, d in needed if s == n) for n, i in at.items())


@PROFILE
@given(g=graphs())
@example(g=_graph([], []))
@example(g=_graph(NAMES[:3], [(NAMES[0], NAMES[1]), (NAMES[1], NAMES[0]), (NAMES[2], NAMES[0])]))
def test_everything_starts_after_what_it_needs_or_every_circle_is_named(g):
    check(g)


@PROFILE
@given(g=graphs(), seed=st.randoms(use_true_random=False))
def test_the_order_does_not_depend_on_the_order_of_the_input(g, seed):
    nodes, edges = list(g.nodes), list(g.edges)
    seed.shuffle(nodes)
    seed.shuffle(edges)
    tiers, cycles = order(Graph(dict.fromkeys(nodes), edges, [], [], []))
    first_tiers, first_cycles = order(g)
    assert tiers == first_tiers
    assert [(c["members"], c["path"]) for c in cycles] == [
        (c["members"], c["path"]) for c in first_cycles
    ]


def test_the_property_can_fail():
    """Against a reference that sees only two that need each other, a circle of three fails."""

    def pairs_only(g: Graph) -> set[str]:
        needed = {(e.src, e.dst) for e in g.edges}
        return {a for a, b in needed if (b, a) in needed}

    a, b, c = NAMES[:3]
    circle = _graph([a, b, c], [(a, b), (b, c), (c, a)])
    check(circle)
    with pytest.raises(AssertionError):
        check(circle, pairs_only)
