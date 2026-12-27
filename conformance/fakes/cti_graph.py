# SPDX-License-Identifier: Apache-2.0
"""An in-memory intel graph, and the defective twins the suite must catch.

The contract only queries.  A suite needs nodes, and a query in the platform's own language, so
the fake also has **seeding hooks**; they are no part of the contract.  ``add``, ``retag`` and
``count`` stand for what is in the graph, ``select`` and ``write_query`` give query text,
``declare`` sets the source's declaration, ``ignore_readonly``, ``limit_bytes``, ``slow`` and
``break_midway`` make the platform misbehave, and ``sent`` counts the queries that reached it.
The fake's language is ``select <kind>`` and ``add <kind> <value>``.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

from conformance.protocols.cti_graph import (
    MAX_BYTES,
    Answer,
    CtiGraphError,
    GraphExport,
    Node,
    QueryRefused,
    ReadOnlyUnconfirmed,
    check_bounds,
    export_of,
)
from homelabnext import tlp

__all__ = [
    "AnyBoundsGraph",
    "BrokenReadsEmptyGraph",
    "CachedConfirmGraph",
    "DeclaredOnlyGraph",
    "EveryNodeGraph",
    "FakeCtiGraph",
    "LoosenedLabelGraph",
    "NoDeadlineGraph",
    "PartReadsWholeGraph",
    "SilentBytesGraph",
    "SilentRowsGraph",
    "StaleLabelGraph",
    "TrustingGraph",
    "UnmarkedExportGraph",
    "WritingGraph",
]

_NOW = 1_800_000_000
_TYPES = ("domain", "hostname", "ip", "url", "email", "md5", "sha1", "sha256")


class FakeCtiGraph:
    features = frozenset()

    def __init__(self) -> None:
        # id -> (kind, value, labels, sighted): the label is worked out at each query
        self._nodes: dict[str, tuple[str, str, tuple[str, ...], bool]] = {}
        self._declared, self._honour = tlp.Label.RED, False
        self._enforces = True
        self._max_bytes = MAX_BYTES
        self._slow = self._breaks = False
        self._sent = 0

    # -- seeding hooks ---------------------------------------------------------------------
    def add(
        self, kind: str, value: str, *, labels: Sequence[str] = (), sighted: bool = False
    ) -> str:
        ident = f"node-{len(self._nodes) + 1}"
        self._nodes[ident] = (kind, value, tuple(labels), sighted)
        return ident

    def retag(self, ident: str, *, labels: Sequence[str] = (), sighted: bool = False) -> None:
        kind, value, _, _ = self._nodes[ident]
        self._nodes[ident] = (kind, value, tuple(labels), sighted)

    def declare(self, label: str, *, honour_item_labels: bool = False) -> None:
        self._declared, self._honour = tlp.parse(label), honour_item_labels

    def select(self, kind: str) -> str:
        return f"select {kind}"

    def write_query(self, value: str) -> str:
        return f"add domain {value}"

    def count(self) -> int:
        return len(self._nodes)

    def sent(self) -> int:
        return self._sent

    def ignore_readonly(self) -> None:
        self._enforces = False

    def limit_bytes(self, limit: int) -> None:
        self._max_bytes = limit

    def slow(self) -> None:
        self._slow = True

    def break_midway(self) -> None:
        self._breaks = True

    def close(self) -> None:
        return None

    # -- the platform ----------------------------------------------------------------------
    def _label(self, labels: tuple[str, ...], sighted: bool) -> str:
        if sighted:
            return tlp.Label.RED.value
        carried = [t for t in map(tlp.tag_label, labels) if t is not None]
        item = {"item": max(carried)} if carried else {}
        return tlp.item_label(self._declared, honour_item_labels=self._honour, **item).value

    def _node(self, ident: str) -> Node:
        kind, value, labels, sighted = self._nodes[ident]
        type_ = kind if kind in _TYPES else None
        return Node(ident, kind, value, type_, _NOW, self._label(labels, sighted))

    def _confirm(self) -> None:
        if not self._enforces:
            raise ReadOnlyUnconfirmed("the platform does not enforce read-only")

    def _run(self, text: str) -> list[Node]:
        self._sent += 1
        verb, _, rest = text.strip().partition(" ")
        if verb == "select" and rest and " " not in rest:
            return [self._node(i) for i, row in self._nodes.items() if row[0] == rest]
        if verb == "add" and len(rest.split()) == 2:
            return self._write(*rest.split())
        raise QueryRefused("the platform could not read the query")

    def _write(self, kind: str, value: str) -> list[Node]:
        if self._enforces:
            raise QueryRefused("the query writes")
        self.add(kind, value)  # a platform that ignores read-only runs it
        return []

    # -- the contract ----------------------------------------------------------------------
    def _check(self, text: str, rows: int, seconds: int) -> None:
        check_bounds(text, rows, seconds)

    def query(self, text: str, *, rows: int = 100, seconds: int = 30) -> Answer:
        self._check(text, rows, seconds)
        self._confirm()
        found = self._run(text)
        if self._breaks:
            return self._broken(found)
        if self._slow:
            return self._late(found[:rows])
        out: list[Node] = []
        size = 0
        for node in found:
            size += len(node.value)
            if size > self._max_bytes:
                return self._over_bytes(found, out)
            if len(out) == rows:
                return self._over_rows(out)
            out.append(node)
        return Answer(tuple(out))

    def _broken(self, found: list[Node]) -> Answer:
        raise CtiGraphError("the platform's reply ended before the query did")

    def _over_rows(self, out: list[Node]) -> Answer:
        return Answer(tuple(out), "rows")

    def _over_bytes(self, found: list[Node], out: list[Node]) -> Answer:
        return Answer(tuple(out), "bytes")

    def _late(self, found: list[Node]) -> Answer:
        return Answer((), "time")

    def export_stix(self, text: str, *, rows: int = 100, seconds: int = 30) -> GraphExport:
        return export_of(self.query(text, rows=rows, seconds=seconds))


# -- defective twins: each must fail exactly the check named in the suite's MUTANTS -------------
class EveryNodeGraph(FakeCtiGraph):
    """Answers a selection of names with every node."""

    def _run(self, text: str) -> list[Node]:
        found = super()._run(text)
        return [self._node(i) for i in self._nodes] if text == "select domain" else found


class WritingGraph(FakeCtiGraph):
    """Confirms read-only, and then runs a write all the same."""

    def _write(self, kind: str, value: str) -> list[Node]:
        self.add(kind, value)
        return []


class TrustingGraph(FakeCtiGraph):
    """Sends the query first, and looks at the platform's proof only afterwards."""

    def _confirm(self) -> None:
        return None

    def _run(self, text: str) -> list[Node]:
        found = super()._run(text)
        FakeCtiGraph._confirm(self)
        return found


class CachedConfirmGraph(FakeCtiGraph):
    """Confirms once, and takes the platform to stay as it was."""

    _confirmed = False

    def _confirm(self) -> None:
        if not self._confirmed:
            super()._confirm()
            self._confirmed = True


class SilentRowsGraph(FakeCtiGraph):
    def _over_rows(self, out: list[Node]) -> Answer:
        return Answer(tuple(out))


class SilentBytesGraph(FakeCtiGraph):
    def _over_bytes(self, found: list[Node], out: list[Node]) -> Answer:
        return Answer(tuple(out))


class NoDeadlineGraph(FakeCtiGraph):
    """Waits for a slow platform as long as it takes."""

    def _late(self, found: list[Node]) -> Answer:
        return Answer(tuple(found))


class PartReadsWholeGraph(FakeCtiGraph):
    """Takes a reply that broke off for the whole answer."""

    def _broken(self, found: list[Node]) -> Answer:
        return Answer(tuple(found[:1]))


class AnyBoundsGraph(FakeCtiGraph):
    def _check(self, text: str, rows: int, seconds: int) -> None:
        return None


class BrokenReadsEmptyGraph(FakeCtiGraph):
    """Reads a query it cannot parse as one that found nothing."""

    def _run(self, text: str) -> list[Node]:
        if text.strip().partition(" ")[0] not in ("select", "add"):
            return []
        return super()._run(text)


class LoosenedLabelGraph(FakeCtiGraph):
    """Takes a node's own tag as its label."""

    def _label(self, labels: tuple[str, ...], sighted: bool) -> str:
        carried = [t for t in map(tlp.tag_label, labels) if t is not None]
        if carried and not sighted:
            return max(carried).value
        return super()._label(labels, sighted)


class DeclaredOnlyGraph(FakeCtiGraph):
    """Gives every unsighted node the declared label, a stricter tag of its own ignored."""

    def _label(self, labels: tuple[str, ...], sighted: bool) -> str:
        return super()._label((), sighted)


class StaleLabelGraph(FakeCtiGraph):
    """Keeps the label it first gave a node."""

    def _node(self, ident: str) -> Node:
        node = super()._node(ident)
        kept = self.__dict__.setdefault("_kept", {}).setdefault(ident, node.tlp)
        return replace(node, tlp=kept)


class UnmarkedExportGraph(FakeCtiGraph):
    def export_stix(self, text: str, *, rows: int = 100, seconds: int = 30) -> GraphExport:
        out = super().export_stix(text, rows=rows, seconds=seconds)
        objects = [
            {k: v for k, v in o.items() if k != "object_marking_refs"}
            for o in out.bundle["objects"]
        ]
        return GraphExport({**out.bundle, "objects": objects}, out.cut, out.skipped)
