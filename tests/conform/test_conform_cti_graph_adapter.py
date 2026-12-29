# SPDX-License-Identifier: Apache-2.0
"""The ``cti-graph`` adapter on its stand-in: what it sends, the read-only proof, the
labels read from tags and what it refuses.  Synthetic values only."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from conformance.fakes.cti_graph_api import PASSWORD, USER, RecordedGraph
from conformance.protocols.cti_graph import CtiGraphError, QueryRefused, ReadOnlyUnconfirmed
from conformance.suites._util import ip
from homelabnext import tlp
from homelabnext.conform.adapters.cti_graph import PROBE, PlatformGraph, make
from tests.conform.dripping import drip
from tests.modules.graph_store_module import MID


@pytest.fixture
def graph():
    made = []

    def build(**settings):
        made.append(RecordedGraph(**settings))
        return made[-1]

    yield build
    for s in made:
        s.close()


def test_every_query_is_read_only_and_follows_the_proof(graph):
    g = graph()
    g.api.put("inet:fqdn", "a.example.com")
    g.query("inet:fqdn", rows=5)
    g.query("inet:fqdn", rows=7)
    sent = [(b["query"], b["opts"], b["stream"]) for b in g.api.bodies]
    probe = (PROBE, {"readonly": True}, "jsonlines")
    assert sent == [
        probe,
        ("inet:fqdn", {"readonly": True, "limit": 6, "repr": True}, "jsonlines"),
        probe,
        ("inet:fqdn", {"readonly": True, "limit": 8, "repr": True}, "jsonlines"),
    ]


def test_a_product_that_ignores_readonly_is_refused_and_the_probe_deletes_nothing(graph):
    g = graph()
    g.api.put("inet:fqdn", "a.example.com")
    g.api.put("syn:tag", "hnx.other")
    g.api.enforces = False
    with pytest.raises(ReadOnlyUnconfirmed):
        g.query("inet:fqdn | delnode")
    assert g.count() == 2 and [b["query"] for b in g.api.bodies] == [PROBE]


@pytest.mark.parametrize("query", ["inet:fqdn | delnode", "[inet:fqdn=b.example.com]"])
def test_a_writing_query_is_refused_by_the_product(graph, query):
    g = graph()
    g.api.put("inet:fqdn", "a.example.com")
    with pytest.raises(QueryRefused, match="writes"):
        g.query(query)
    assert g.count() == 1


def test_an_address_is_read_as_text_and_the_export_round_trips(graph):
    g = graph()
    g.api.put("inet:ipv4", ip(7))
    g.api.put("inet:fqdn", "a.example.com")
    (node,) = g.query("inet:ipv4").nodes
    assert (node.value, node.type, node.changed) == (ip(7), "ip", 1_800_000_000)
    out = g.export_stix("inet:ipv4")
    patterns = [o["pattern"] for o in out.bundle["objects"] if o["type"] == "indicator"]
    assert patterns == [f"[ipv4-addr:value = '{ip(7)}']"]
    marks = [o for o in out.bundle["objects"] if o["type"] == "marking-definition"]
    assert [tlp.stix_marking_label(m["id"]).value for m in marks] == ["red"]


@pytest.mark.parametrize(
    ("tags", "want"),
    [
        ((), "clear"),
        (("tlp.amber",), "amber"),
        (("tlp.amber.strict",), "amber+strict"),
        (("rep.tlp.green",), "green"),
        (("tlp.green", "rep.tlp.red"), "red"),
        (("tlp",), "red"),
        (("tlp.purple",), "red"),
        (("lab.sighting",), "red"),
        (("tlp_red",), "red"),
        (("rep.vendor.tlp_amber",), "amber"),
        (("tlpred",), "red"),
        (("tlp2.red",), "red"),
        (("tlp.amber_strict",), "amber+strict"),
        (("TLP.RED",), "red"),
        (("tlp.clear", "tlp.red"), "red"),
    ],
)
def test_labels_are_read_from_the_nodes_tags(graph, tags, want):
    g = graph(declared_tlp="clear")
    g.api.put("inet:fqdn", "a.example.com", tags=tags)
    assert [n.tlp for n in g.query("inet:fqdn").nodes] == [want]


@pytest.mark.parametrize("broken", [{"iden": "x"}, {"tags": None}, {"props": {".created": "soon"}}])
def test_a_node_of_an_unknown_shape_is_refused_without_quoting_it(graph, broken):
    g = graph()
    g.api.put("inet:fqdn", "secretvalue.example.com")
    g.api.nodes[0][2].update(broken)
    with pytest.raises(CtiGraphError) as err:
        g.query("inet:fqdn")
    assert "secretvalue" not in str(err.value) and PASSWORD not in str(err.value)


@pytest.mark.parametrize(
    "message", [["err", ["StormRuntimeError", {"mesg": "secretvalue"}]], {"status": "err"}]
)
def test_an_error_after_nodes_is_never_an_answer(graph, message):
    g = graph()
    g.api.put("inet:fqdn", "a.example.com")
    run = g.api.run

    def failing(text, opts):
        for item in run(text, opts):
            if item[0] == "fini" and text != PROBE:
                yield message
            else:
                yield item

    g.api.run = failing
    with pytest.raises(CtiGraphError) as err:
        g.query("inet:fqdn")
    assert "secretvalue" not in str(err.value)


def test_a_domain_is_the_stored_one_not_its_unicode_display(graph):
    g = graph()
    g.api.put("inet:fqdn", "xn--fa-hia.example.test")  # shown as a sharp s, which encodes to "ss"
    (node,) = g.query("inet:fqdn").nodes
    assert (node.value, node.type) == ("xn--fa-hia.example.test", "domain")


@pytest.mark.parametrize(
    ("held", "want"),
    [
        ({"tagprops": {"rep.vendor": {"tlp": "red"}}}, "red"),
        ({"props": {"_tlp": "amber"}}, "amber"),
        ({"props": {"_tlp": "amber_strict"}}, "amber+strict"),
        ({"props": {"_tlp": 3}}, "red"),
        ({"tagprops": {"rep.vendor": {"risk": 5}}}, "clear"),
    ],
)
def test_a_label_held_in_a_property_counts(graph, held, want):
    g = graph(declared_tlp="clear", honour_item_labels=True)
    g.api.put("inet:fqdn", "a.example.com", **held)
    assert [n.tlp for n in g.query("inet:fqdn").nodes] == [want]


def test_an_account_that_may_not_read_is_an_error_not_an_empty_answer(graph):
    g = graph()
    g.api.put("inet:fqdn", "a.example.com")
    g.api.may_read = False
    with pytest.raises(CtiGraphError, match="HTTP 403"):
        g.query("inet:fqdn")


def test_a_repeated_node_up_to_the_limit_does_not_read_as_whole(graph):
    g = graph()
    for name in "abcd":
        g.api.put("inet:fqdn", f"{name}.example.com")
    g.api.doubles = True
    answer = g.query("inet:fqdn", rows=3)
    assert len(answer.nodes) == 2 and answer.cut == "rows"


@pytest.mark.parametrize("probe", [True, False])
def test_a_reply_that_drips_its_headers_ends_with_the_time(probe):
    with drip() as url:
        other = PlatformGraph(url, user=USER, password=lambda: PASSWORD)
        if not probe:
            other._confirm = lambda until: None
        start = time.monotonic()
        if probe:
            with pytest.raises(ReadOnlyUnconfirmed):
                other.query("inet:fqdn", seconds=1)
        else:
            assert other.query("inet:fqdn", seconds=1).cut == "time"
    assert time.monotonic() - start < 3


def test_a_wrong_password_and_missing_settings_are_refused(monkeypatch):
    g = RecordedGraph()
    try:
        other = PlatformGraph(g.api.url, user=USER, password=lambda: "wrong")
        with pytest.raises(CtiGraphError, match="HTTP 401") as err:
            other.query("inet:fqdn")
        assert "wrong" not in str(err.value)
    finally:
        g.close()
    monkeypatch.delenv("HNX_ENDPOINT_GRAPH_STORE", raising=False)
    with pytest.raises(LookupError):
        make()
    with pytest.raises(ValueError, match="plaintext"):
        PlatformGraph("http://graph.example.com", user=USER, password=lambda: PASSWORD)
    with pytest.raises(ValueError, match="unknown setting"):
        make(base_url="https://graph.example.com", colour="red")


def test_the_modules_target_passes_the_suite_with_nothing_skipped():
    from homelabnext.conform import run_capability

    target = str(Path(__file__).parents[2] / "modules" / MID / "conformance" / "target.yml")
    run = run_capability("cti-graph", target)
    assert run.results and all(r.status == "pass" for r in run.results), [
        r.to_dict() for r in run.results if r.status != "pass"
    ]
