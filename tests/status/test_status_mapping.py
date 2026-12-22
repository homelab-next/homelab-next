# SPDX-License-Identifier: Apache-2.0
"""The mapping engine: selectors, state tables (unmapped is never ok) and the built-in mappers
against the repository's own example data."""

from __future__ import annotations

import ast
import json

import pytest
from status_helpers import ROOT, T0, spec

from homelabnext.lake.census import FAILING
from homelabnext.status import CollectContext, MappingError, apply_mapping, select_pairs
from homelabnext.status.collectors import COLLECTORS, CollectError
from homelabnext.status.hud_words import broken_words
from homelabnext.status.mapping import (
    _AT_FAULT,
    MAX_SUMMARY,
    _holds,
    deciding_line,
    named_parts,
)
from homelabnext.status.model import parse_iso

ALERTS = {
    "data": {
        "alerts": [
            {"labels": {"alertname": "DiskFull"}, "state": "firing", "annotations": {"summary": "/ at 97%"}},
            {"labels": {"alertname": "Slow"}, "state": "pending", "annotations": {"summary": "p95 2s"}},
            {"labels": {"alertname": "Quiet"}, "state": "inactive"},
        ]
    }
}  # fmt: skip
ALERT_MAP = {
    "items": "$.data.alerts[*]",
    "item": "labels.alertname",
    "state": "state",
    "states": {"firing": "fail", "pending": "warn", "inactive": "ok"},
    "summary": "annotations.summary",
}


def _map(payload, mapping):
    return apply_mapping(payload, mapping, now=T0, fallback_item="src")


def test_selectors():
    doc = {"a": [{"b": 1}, {"b": 2}], "m": {"x": {"v": 1}, "y": {"v": 2}}}
    assert [v for _, v in select_pairs(doc, "$.a[*].b")] == [1, 2]
    assert [v for _, v in select_pairs(doc, "a[1].b")] == [2]
    assert select_pairs(doc, "m.*.v") == [("v", 1), ("v", 2)]
    assert select_pairs(doc, "a[5]") == [] and select_pairs(doc, "nope.x") == []
    with pytest.raises(MappingError):
        select_pairs(doc, "a..[")


def test_declarative_list_mapping():
    drafts = _map(ALERTS, ALERT_MAP)
    assert [(d.item, d.state, d.summary) for d in drafts] == [
        ("DiskFull", "fail", "/ at 97%"),
        ("Slow", "warn", "p95 2s"),
        ("Quiet", "ok", "inactive"),  # no summary -> the raw state
    ]


def test_mapping_keyed_items_and_at_key():
    payload = {"queues": {"ingest": {"h": "healthy"}, "enrich": {"h": "stalled"}}}
    m = {
        "items": "queues",
        "item": "@key",
        "state": "h",
        "states": {"healthy": "ok", "stalled": "fail"},
    }
    assert [(d.item, d.state) for d in _map(payload, m)] == [("ingest", "ok"), ("enrich", "fail")]


def test_single_item_payload_named_after_the_source_and_booleans():
    m = {"state": "healthy", "states": {"true": "ok", "false": "fail"}}
    assert [(d.item, d.state) for d in _map({"healthy": True}, m)] == [("src", "ok")]
    assert _map({"healthy": False}, m)[0].state == "fail"


@pytest.mark.parametrize(
    "raw, want", [("weird", "unknown"), (None, "unknown"), ("WARN", "warn"), ("ok", "ok")]
)
def test_unmapped_raw_state_is_never_ok(raw, want):
    assert _map({"s": raw}, {"state": "s", "states": {"up": "ok"}})[0].state == want


def test_items_selector_that_matches_nothing_is_a_defect_but_an_empty_wildcard_is_not():
    with pytest.raises(MappingError, match="matched nothing"):
        _map({"x": 1}, {"items": "data.alerts", "state": "s"})
    assert _map({"data": {"alerts": []}}, ALERT_MAP) == []


def test_unsafe_item_and_summary_text_is_cleaned():
    d = _map(
        [{"n": "a b\n<c>", "s": "ok", "t": "line1\nline2\x00"}],
        {"items": "$", "item": "n", "state": "s", "summary": "t"},
    )[0]
    assert d.item == "a-b-c" and d.summary == "line1 line2"


@pytest.mark.static
def test_invariants_results_builtin_on_the_example_register():
    doc = json.loads((ROOT / "examples/registers/invariants.results.json").read_text())
    doc["results"]["X-99"] = {"status": "fail", "evidence": "[exit 1] broken\nmore"}
    doc["results"]["X-98"] = {"status": "error", "evidence": "could not measure"}
    drafts = {d.item: d for d in _map(doc, {"builtin": "invariants-results"})}
    assert drafts["X-99"].state == "fail" and drafts["X-99"].summary == "fail: [exit 1] broken"
    assert drafts["X-98"].state == "unknown" and drafts["X-99"].link == "inv:X-99"
    assert all(d.state == "ok" for k, d in drafts.items() if not k.startswith("X-9"))
    with pytest.raises(MappingError):
        _map({"results": {}}, {"builtin": "invariants-results"})


@pytest.mark.static
@pytest.mark.parametrize(
    "status, evidence, said",
    [
        # two measurements: the first holds, the second is why the check failed
        ("fail", "[exit 1] count(up) = 23030 (want min 1)\ncount(down) = 1 (want eq 0)",
         "count(down) = 1 (want eq 0)"),
        ("fail", "[exit 1] a = 5 (want max 4)\nb = 1 (want eq 0)", "[exit 1] a = 5 (want max 4)"),
        ("fail", "[exit 1] a = 1e+3 (want eq 1000)\nb = 2 (want min 3)", "b = 2 (want min 3)"),
        ("fail", "[exit 1] https://node-a.example/x: HTTP 200\nnode-a.example:22: connected\njob: never ran",
         "job: never ran"),
        ("fail", "[exit 1] https://node-a.example/x: HTTP 500, wanted [200]\nmore",
         "[exit 1] https://node-a.example/x: HTTP 500, wanted [200]"),
        ("fail", "[exit 1] last post succeeded 3 s ago\nstorm self-test failed", "storm self-test failed"),
        ("fail", "[exit 1] node-a.example: www.example.com A -> node-b\njob: last run failure (exit 1)",
         "job: last run failure (exit 1)"),
        # every line reads as fine: the last one is the nearest to the failure
        ("fail", "[exit 1] a = 1 (want min 1)\nb = 0 (want eq 0)", "b = 0 (want eq 0)"),
        # nothing more in it than one line
        ("fail", "[exit 1] a = 1 (want min 1)", "[exit 1] a = 1 (want min 1)"),
        ("fail", "[exit 1] a = 1.2.3 (want eq 0)\nmore", "[exit 1] a = 1.2.3 (want eq 0)"),
        ("fail", "", ""),
        # a check that holds is told by its first line
        ("pass", "a = 1 (want min 1)\nb = 0 (want eq 0)", "a = 1 (want min 1)"),
        ("error", "a = 1 (want min 1)\nno answer", "a = 1 (want min 1)"),
    ],
)  # fmt: skip
def test_a_failed_check_is_explained_by_the_line_that_does_not_hold(status, evidence, said):
    assert deciding_line(evidence, status) == said


@pytest.mark.static
def test_a_failed_check_names_the_parts_its_evidence_lists():
    """ "3 flagged" without the names sends the reader to another machine to ask which."""
    evidence = (
        "[exit 1] FAIL  census/flowing  8/10 sources, 2 flagged\n  [MISSING] feed-a: never seen\n"
        "  [STALE] /var/log/web.log / web: silent 9h\n  [ACKNOWLEDGED] feed-c: until 2026-12-31\n"
        "  [OK] feed-d\n  [SKIP] feed-e: off\nsome other line"
    )
    assert _AT_FAULT == FAILING  # the marks the census writes for what it flags
    assert named_parts(evidence, 300) == ": feed-a, /var/log/web.log / web"
    assert named_parts(evidence, 20) == ": feed-a and 1 more"
    assert named_parts(evidence, 9) == named_parts("[exit 1] broken\nmore", 300) == ""

    def summary(status, text):
        doc = {"schema": "homelabnext.invariants.results/1",
               "results": {"census/flowing": {"status": status, "evidence": text}}}  # fmt: skip
        (draft,) = _map(doc, {"builtin": "invariants-results"})
        return draft.summary

    assert summary("fail", evidence).endswith("2 flagged: feed-a, /var/log/web.log / web")
    assert "feed-a" not in summary("pass", evidence)
    many = "[exit 1] 90 flagged\n" + "\n".join(f"  [MISSING] feed-{n:03}: gone" for n in range(90))
    assert len(summary("fail", many)) <= MAX_SUMMARY and summary("fail", many).endswith(" more")
    # a long query is cut before its result: the number found is what the line is read for
    query = f"count({' and '.join(f'part_{n}' for n in range(60))}) = 3 (want eq 0)"
    cut = summary("fail", query)
    assert len(cut) == MAX_SUMMARY and cut.endswith("... = 3 (want eq 0)")
    assert broken_words("{n} door(s) open", cut) == "3 doors open"


@pytest.mark.static
def test_every_way_the_lab_probe_says_fine_or_failed_is_told_apart():
    """The sentences of ``hnx-lab-probe``, read from its source: a new one must be known here."""
    probe = ROOT / "modules/lab-checks/roles/lab_checks/files/hnx-lab-probe"
    source = probe.read_text(encoding="utf-8")
    #: what stands for each placeholder: a value of the kind the probe puts there
    values = {"status": "200", "e.code": "403", "r.status": "500", "url": "https://node-a.example/x",
              "qtype": "AAAA", "age": "-2"}  # fmt: skip
    said = {"PASS": [], "FAIL": [], "CANT": []}
    other = []
    for call in ast.walk(ast.parse(source)):
        if not (isinstance(call, ast.Call) and getattr(call.func, "id", "") == "_out"):
            continue
        verdict = ast.unparse(call.args[0])
        text = call.args[1]
        parts = text.values if isinstance(text, ast.JoinedStr) else [text]
        line = "".join(
            str(p.value)
            if isinstance(p, ast.Constant)
            else values.get(ast.unparse(getattr(p, "value", p)), "7")
            for p in parts
        )
        said[verdict].append(line) if verdict in said else other.append(verdict)
    # the one call that decides by the value is the measurement, whose sentence is judged itself
    assert other == ["PASS if ok else FAIL"]
    assert len(said["PASS"]) >= 9 and len(said["FAIL"]) >= 9
    assert "notify refused the canary: HTTP 403" in said["FAIL"]
    assert [line for line in said["PASS"] if not _holds(f"[exit 1] {line}")] == []
    assert [line for line in said["FAIL"] + said["CANT"] if _holds(line)] == []


@pytest.mark.static
def test_records_lanes_builtin_reads_the_example_lanes():
    s = spec("proposals", kind="poll-file", file="examples/status/records", path=None,
             mapping={"builtin": "records-lanes", "warn_after_s": 7 * 86400})  # fmt: skip
    now = parse_iso("2026-10-20T09:00:00Z")
    ctx = CollectContext(clock=lambda: now, root=ROOT)
    got = {d.item: d for d in COLLECTORS["poll-file"].collect(s, ctx)}
    assert got["inbox"].value == 1 and got["inbox"].state == "ok" and got["inbox"].work
    late = got["approved-not-completed"]
    assert late.value == 1 and late.state == "warn" and "oldest 8d 0h" in late.summary


@pytest.mark.static
def test_broker_pending_from_a_file_and_from_a_store():
    s = spec("approvals", kind="poll-file", file="examples/status/broker-pending.json", path=None,
             mapping={"builtin": "broker-pending", "warn_after_s": 3600})  # fmt: skip
    now = parse_iso("2026-10-19T23:00:00Z")
    (d,) = COLLECTORS["poll-file"].collect(s, CollectContext(clock=lambda: now, root=ROOT))
    assert (d.item, d.state, d.value) == ("pending-approvals", "ok", 1)

    class Store:
        def pending(self):
            return [{"request_id": "r1", "created": "2026-10-19T20:00:00Z"}]

    ctx = CollectContext(clock=lambda: now, root=ROOT, broker=Store())
    (d,) = COLLECTORS["poll-file"].collect(s, ctx)
    assert d.state == "warn" and "3h 0m" in d.summary
    assert _map({"requests": []}, {"builtin": "broker-pending"})[0].state == "ok"


def test_poll_file_stays_inside_its_root(tmp_path):
    (tmp_path / "root").mkdir()
    (tmp_path / "secret.json").write_text("{}")
    s = spec(kind="poll-file", file="link.json", path=None)
    (tmp_path / "root" / "link.json").symlink_to(tmp_path / "secret.json")
    with pytest.raises(CollectError, match="outside the status root"):
        COLLECTORS["poll-file"].collect(s, CollectContext(root=tmp_path / "root"))


def test_poll_http_json_maps_and_refuses_non_2xx(http):
    from status_helpers import endpoint

    s = spec(path="/api/v1/alerts", mapping=ALERT_MAP)
    http.routes["http://svc-a.status.invalid/api/v1/alerts"] = (200, ALERTS)
    ctx = CollectContext(clock=lambda: T0, http=http, endpoint=endpoint)
    assert len(COLLECTORS["poll-http-json"].collect(s, ctx)) == 3
    http.routes["http://svc-a.status.invalid/api/v1/alerts"] = (503, {})
    with pytest.raises(CollectError, match="HTTP 503"):
        COLLECTORS["poll-http-json"].collect(s, ctx)
