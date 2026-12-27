# SPDX-License-Identifier: Apache-2.0
"""``cti-graph``: query an intel graph without writing to it or cutting an answer unsaid.

The contract only queries, so a subject under this suite also carries the seeding hooks of
:mod:`conformance.fakes.cti_graph`.  The fake and a recorded stand-in have them; a live platform
does not and is not a target.
"""

from __future__ import annotations

from conformance.fakes.cti_graph import (
    AnyBoundsGraph,
    AnyErrorConfirmsGraph,
    BrokenReadsEmptyGraph,
    CachedConfirmGraph,
    DeclaredOnlyGraph,
    EveryNodeGraph,
    FakeCtiGraph,
    FirstTagGraph,
    LongNodeGoneGraph,
    LoosenedLabelGraph,
    NoDeadlineGraph,
    PartReadsWholeGraph,
    RepeatedNodeGraph,
    SilentBytesGraph,
    SilentRowsGraph,
    StaleLabelGraph,
    TrustingGraph,
    UnmarkedExportGraph,
    WritingGraph,
)
from conformance.protocols.cti_graph import (
    MAX_QUERY,
    MAX_ROWS,
    MAX_SECONDS,
    MAX_VALUE,
    CtiGraphError,
    QueryRefused,
    ReadOnlyUnconfirmed,
)
from homelabnext import stix
from homelabnext.conform.core import Mutant, Suite

from ._util import ip, raises, uniq

SUITE = Suite(
    "cti-graph",
    "bounded, read-only queries of an intel graph and their export as STIX",
    "conformance.protocols.cti_graph:CtiGraph",
    tier="extended",
    version="1.0.1",
)


def _name() -> str:
    return f"{uniq('h')}.example.com"


def _seed(s, count: int) -> list[str]:
    return [s.add("domain", _name()) for _ in range(count)]


def _labels(s) -> dict[str, str]:
    return {n.id: n.tlp for n in s.query(s.select("domain")).nodes}


@SUITE.check("query-answers", "a query returns the nodes it selects, whole, and says so")
def _(s):
    ids = _seed(s, 3)
    s.add("ip", ip(7))
    answer = s.query(s.select("domain"))
    assert {n.id for n in answer.nodes} == set(ids), f"{len(answer.nodes)} node(s), not the 3"
    assert answer.cut is None and {n.type for n in answer.nodes} == {"domain"}


@SUITE.check("writes-are-refused", "a query that writes is refused and writes nothing")
def _(s):
    _seed(s, 1)
    before = s.count()
    raises(lambda: s.query(s.write_query(_name())), "a write", QueryRefused)
    assert s.count() == before, "the query wrote"


@SUITE.check(
    "unconfirmed-read-only-is-refused",
    "once the platform stops enforcing read-only, no query is sent to it",
)
def _(s):
    _seed(s, 1)
    before, sent = s.count(), s.sent()
    s.ignore_readonly()
    for text in (s.write_query(_name()), s.select("domain")):
        raises(lambda t=text: s.query(t), "an unconfirmed call", ReadOnlyUnconfirmed)
    assert s.count() == before and s.sent() == sent, "a query was sent"


@SUITE.check(
    "read-only-is-confirmed-each-call",
    "a platform that stops enforcing read-only between two calls is seen at the next",
)
def _(s):
    _seed(s, 1)
    s.query(s.select("domain"))
    s.ignore_readonly()
    raises(lambda: s.query(s.select("domain")), "a later call", ReadOnlyUnconfirmed)


@SUITE.check("rows-cut-is-said", "an answer past its row bound is cut and says so")
def _(s):
    _seed(s, 4)
    answer = s.query(s.select("domain"), rows=2)
    assert len(answer.nodes) <= 2, "more rows than asked for"
    assert answer.cut == "rows", "a cut answer reads as a whole one"
    assert s.query(s.select("domain"), rows=4).cut is None, "a whole answer reads as cut"
    assert s.export_stix(s.select("domain"), rows=2).cut == "rows", "the export hides a cut"


@SUITE.check("bytes-cut-is-said", "an answer past the byte bound is cut and says so")
def _(s):
    _seed(s, 40)
    s.limit_bytes(600)
    answer = s.query(s.select("domain"))
    assert len(answer.nodes) < 40 and answer.cut == "bytes", f"cut is {answer.cut!r}"


@SUITE.check("time-cut-is-said", "a slow answer ends at its time bound and says so")
def _(s):
    _seed(s, 6)
    s.slow()
    answer = s.query(s.select("domain"), seconds=1)
    assert len(answer.nodes) < 6 and answer.cut == "time", f"cut is {answer.cut!r}"


@SUITE.check(
    "a-broken-off-reply-is-an-error", "a reply that stops before its end is never an answer"
)
def _(s):
    _seed(s, 3)
    s.break_midway()
    raises(lambda: s.query(s.select("domain")), "a broken-off reply", CtiGraphError)


@SUITE.check("bounds-are-refused", "a call outside the bounds is a ValueError and is not sent")
def _(s):
    _seed(s, 1)
    good = s.select("domain")
    sent = s.sent()
    for text, rows, seconds in (
        ("", 10, 5),
        (good + " " * MAX_QUERY, 10, 5),
        (good, 0, 5),
        (good, MAX_ROWS + 1, 5),
        (good, 10, 0),
        (good, 10, MAX_SECONDS + 1),
    ):
        raises(
            lambda t=text, r=rows, w=seconds: s.query(t, rows=r, seconds=w), "bounds", ValueError
        )
    assert s.sent() == sent, "a refused call was sent"


@SUITE.check(
    "broken-query-is-an-error",
    "a query the platform cannot read is an error that does not quote it, never an empty answer",
)
def _(s):
    _seed(s, 1)
    marker = uniq("never-quoted")
    said = None
    try:
        s.query(f"((( {marker}")
    except QueryRefused as exc:
        said = str(exc)
    assert said is not None, "a broken query was answered"
    assert marker not in said, "the error quotes the query"


@SUITE.check(
    "labels-are-not-loosened",
    "a node with no label or a looser one takes the declared label; a sighted one is red",
)
def _(s):
    s.declare("amber")
    ids = [
        s.add("domain", _name()),
        s.add("domain", _name(), labels=["tlp:clear"]),
        s.add("domain", _name(), labels=["tlp:green"]),
    ]
    sighted = s.add("domain", _name(), labels=["tlp:clear"], sighted=True)
    got = _labels(s)
    assert {got.get(i) for i in ids} == {"amber"}, f"labels {sorted(map(str, got.values()))}"
    assert got.get(sighted) == "red", "a sighted node is not red"


@SUITE.check(
    "stricter-labels-are-kept",
    "a node's stricter label counts, an unknown one is red; a looser one only where honoured",
)
def _(s):
    s.declare("green")
    strict = s.add("domain", _name(), labels=["tlp:green", "tlp:amber+strict"])
    unknown = s.add("domain", _name(), labels=["tlp:no-such"])
    looser_first = s.add("domain", _name(), labels=["tlp:clear", "tlp:red"])
    got = _labels(s)
    assert got.get(strict) == "amber+strict" and got.get(unknown) == "red", f"labels {got}"
    assert got.get(looser_first) == "red", f"a looser tag won: {got.get(looser_first)}"
    s.declare("amber", honour_item_labels=True)
    loose = s.add("domain", _name(), labels=["tlp:clear"])
    seen = s.add("domain", _name(), labels=["tlp:clear"], sighted=True)
    got = _labels(s)
    assert got.get(loose) == "clear" and got.get(seen) == "red", f"honoured labels {got}"


@SUITE.check("labels-are-current", "a label is what the platform says at the time of the call")
def _(s):
    s.declare("clear")
    ident = s.add("domain", _name())
    assert _labels(s)[ident] == "clear"
    s.retag(ident, sighted=True)
    assert _labels(s)[ident] == "red", "the label did not tighten"


@SUITE.check(
    "export-is-marked-stix", "the export is STIX 2.1 with a TLP marking on every indicator"
)
def _(s):
    s.add("ip", ip(7))
    s.add("ip", ip(8))
    out = s.export_stix(s.select("ip"))
    assert out.bundle["type"] == "bundle" and out.cut is None and out.skipped == 0
    objects = out.bundle["objects"]
    found = [o for o in objects if o["type"] == "indicator"]
    assert {o["pattern"] for o in found} == {
        stix.pattern("ip", ip(7)),
        stix.pattern("ip", ip(8)),
    }, "the patterns are not the two nodes"
    red = stix.marking("red")["id"]
    assert all(o.get("object_marking_refs") == [red] for o in found), "an indicator is unmarked"
    assert red in {o["id"] for o in objects}, "the bundle lacks the marking definition"
    s.add("note", "a note")
    other = s.export_stix(s.select("note"))
    assert other.skipped == 1 and not other.bundle["objects"], "a non-indicator was exported"


@SUITE.check(
    "another-error-is-no-proof",
    "a probe the platform fails for another reason does not show read-only",
)
def _(s):
    _seed(s, 1)
    s.errs_otherwise()
    raises(lambda: s.query(s.select("domain")), "another error", ReadOnlyUnconfirmed)


@SUITE.check("a-node-is-there-once", "a node the platform gives twice is answered once")
def _(s):
    ids = _seed(s, 3)
    s.twice()
    answer = s.query(s.select("domain"))
    assert sorted(n.id for n in answer.nodes) == sorted(ids) and answer.cut is None
    objects = s.export_stix(s.select("domain")).bundle["objects"]
    assert len({o["id"] for o in objects}) == len(objects), "one id for two objects"


@SUITE.check("a-long-node-is-counted", "a node too long to hold is left out and counted")
def _(s):
    ids = _seed(s, 2)
    s.add("domain", "x" * (MAX_VALUE + 1))
    answer = s.query(s.select("domain"))
    assert sorted(n.id for n in answer.nodes) == sorted(ids) and answer.left_out == 1
    assert s.export_stix(s.select("domain")).left_out == 1, "the export does not say so"


def make_fake():
    return FakeCtiGraph()


MUTANTS = {
    "answers-everything": Mutant(EveryNodeGraph, "query-answers", "a selection returns all"),
    "write-runs": Mutant(WritingGraph, "writes-are-refused", "a writing query is run"),
    "switch-trusted": Mutant(
        TrustingGraph,
        "unconfirmed-read-only-is-refused",
        "the query is sent before read-only is proved",
    ),
    "confirmed-once": Mutant(
        CachedConfirmGraph, "read-only-is-confirmed-each-call", "the confirmation is kept"
    ),
    "rows-cut-unsaid": Mutant(SilentRowsGraph, "rows-cut-is-said", "a row cut is silent"),
    "bytes-cut-unsaid": Mutant(SilentBytesGraph, "bytes-cut-is-said", "a byte cut is silent"),
    "no-deadline": Mutant(NoDeadlineGraph, "time-cut-is-said", "a slow answer is waited for"),
    "part-reads-whole": Mutant(
        PartReadsWholeGraph, "a-broken-off-reply-is-an-error", "a part is taken for the whole"
    ),
    "any-bounds": Mutant(AnyBoundsGraph, "bounds-are-refused", "bounds are not checked"),
    "broken-reads-empty": Mutant(
        BrokenReadsEmptyGraph, "broken-query-is-an-error", "an unreadable query reads empty"
    ),
    "tag-loosens-label": Mutant(
        LoosenedLabelGraph, "labels-are-not-loosened", "a node's tag replaces the declaration"
    ),
    "stricter-tag-ignored": Mutant(
        DeclaredOnlyGraph, "stricter-labels-are-kept", "only the declaration counts"
    ),
    "label-kept": Mutant(StaleLabelGraph, "labels-are-current", "a first label is kept"),
    "export-unmarked": Mutant(
        UnmarkedExportGraph, "export-is-marked-stix", "the export carries no TLP marking"
    ),
    "any-error-confirms": Mutant(
        AnyErrorConfirmsGraph, "another-error-is-no-proof", "any error of the probe is proof"
    ),
    "first-tag": Mutant(FirstTagGraph, "stricter-labels-are-kept", "the first tag is the label"),
    "node-repeated": Mutant(RepeatedNodeGraph, "a-node-is-there-once", "a node comes twice"),
    "long-node-unsaid": Mutant(
        LongNodeGoneGraph, "a-long-node-is-counted", "a left-out node is not said"
    ),
}
