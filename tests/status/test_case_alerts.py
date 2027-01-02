# SPDX-License-Identifier: Apache-2.0
"""The record of the case store's open alerts and the source that reads it (ADR-0072 part 2):
made from invented alerts; only reads."""

from __future__ import annotations

import json

import pytest
from status_helpers import ROOT

from homelabnext import case_alerts, cases_mcp
from homelabnext.status import mapping

NOW = 1_800_000_000.0


def alert(ident, status="New", severity="High", cases=(), history=None, **over):
    return {
        "alert_id": ident,
        "alert_title": f"invented alert {ident}",
        "alert_customer_id": 1,
        "customer": {"customer_name": "example"},
        "severity": {"severity_name": severity},
        "status": {"status_name": status},
        "alert_source_event_time": "2027-01-15T08:00:00.000000",
        "modification_history": history or {},
        "cases": list(cases),
        **over,
    }


def store(docs, hidden=()):
    """The product's reads: a filter in pages, the ids alone, one alert."""
    asked = []

    def get(path, params=None):
        asked.append(path)
        if path.startswith("/alerts/filter"):
            if params.get("fields") == "alert_id":
                return {"alerts": [{"alert_id": d["alert_id"]} for d in docs]}
            shown = [d for d in docs if d["alert_id"] not in hidden]
            page = params["page"]
            return {
                "alerts": shown[(page - 1) * 2 : page * 2],
                "next_page": page + 1 if page * 2 < len(shown) else None,
            }
        ident = int(path.rsplit("/", 1)[1])
        return next(d for d in docs if d["alert_id"] == ident)

    get.asked = asked
    return get


def record(docs, account="", **kw):
    return case_alerts.build(store(docs, **kw), account, NOW)


def test_the_record_lists_the_open_alerts_and_follows_its_schema():
    mine = {str(NOW - 60): {"user": "closer", "action": "updated"}}
    old = {str(NOW - 90 * 86400): {"user": "closer", "action": "updated"}}
    docs = [
        alert(5, history=mine),
        alert(4, "Closed", history=old),
        alert(3, "In progress", "Low", cases=[{"case_id": 2}]),
        alert(2, "Merged"),
        alert(1, "Assigned", "Medium"),
    ]
    out = record(docs, "closer", hidden={1})  # alert 1 is on no page
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads((ROOT / "schemas/status/case_alerts.schema.json").read_text("utf-8"))
    jsonschema.Draft202012Validator(schema).validate(out)
    assert [a["id"] for a in out["alerts"]] == ["5", "3", "1"] and out["open"] == 3
    assert [a["in_case"] for a in out["alerts"]] == [False, True, False]
    assert out["alerts"][0]["changes"] == 1
    assert out["changes"] == [{"alert": "5", "at": NOW - 60}]  # not the one before the window


@pytest.mark.parametrize(
    "over",
    [
        {"alert_title": "another"},
        {"status": {"status_name": "Pending"}},
        {"severity": {"severity_name": "Low"}},
        {"modification_history": {"1.0": {"user": "a"}}},
    ],
)
def test_the_digest_follows_what_a_person_sees(over):
    before = case_alerts.digest(case_alerts.facts(alert(1)))
    assert case_alerts.digest(case_alerts.facts(alert(1, **over))) != before
    same = alert(1, alert_note="a note", cases=[{"case_id": 1}])
    assert case_alerts.digest(case_alerts.facts(same)) == before


def test_an_alert_without_a_case_list_is_not_read_as_outside_a_case():
    doc = alert(1)
    del doc["cases"]
    with pytest.raises(ValueError):
        case_alerts.facts(doc)


def drafts(payload, now=NOW):
    return mapping.BUILTINS["case-alerts"](payload, {"module": "alerts"}, now)


def test_one_item_for_each_alert_with_its_id_and_digest():
    out = record([alert(8, severity="Critical"), alert(7, severity="Low", cases=[{}])])
    a, b = drafts(out)
    assert (a.item, a.state, b.state) == ("8", "fail", "ok")
    assert a.details["title"] == "invented alert 8"
    assert a.details["digest"] == out["alerts"][0]["digest"]
    assert a.details["in_case"] is False and b.details["in_case"] is True
    assert a.summary == f"Alert {a.item}: New, customer example, 0 changes, not in a case"


@pytest.mark.parametrize("change", [{"schema": "x"}, {"alerts": [{}]}, {"valid_until": "soon"}])
def test_a_record_that_is_old_or_another_thing_is_an_error(change):
    out = record([alert(1)])
    with pytest.raises(mapping.MappingError):
        drafts({**out, **change})
    with pytest.raises(mapping.MappingError):
        drafts(out, NOW + case_alerts.VALID_S)


SEEN = {"host": "test-box-1", "rule": 900031, "note": "  ", "raw": {"a": 1}, "odd": True}


def told(context, names, **over):
    docs = [alert(8, alert_context=context, **over)]
    return case_alerts.build(store(docs), "", NOW, names)


def test_the_record_carries_the_named_values_of_the_context_and_no_others():
    jsonschema = pytest.importorskip("jsonschema")
    out = told(
        {**SEEN, "secret": "x", "long": "y" * 999},
        ("host", "rule", "note", "raw", "odd", "gone", "long"),
    )
    assert out["alerts"][0]["context"] == {
        "host": "test-box-1",
        "rule": "900031",
        "long": "y" * 300,
    }
    schema = json.loads((ROOT / "schemas/status/case_alerts.schema.json").read_text("utf-8"))
    jsonschema.Draft202012Validator(schema).validate(out)


@pytest.mark.parametrize("context", [None, [], "text", {}, {"other": "x"}])
def test_an_alert_without_them_has_no_context(context):
    assert "context" not in told(context, ("host",))["alerts"][0]


def test_the_context_is_not_part_of_what_a_person_decides_on():
    plain = told(SEEN, ())["alerts"][0]
    assert plain["digest"] == told(SEEN, ("host",))["alerts"][0]["digest"]
    assert "context" not in plain


def test_the_page_names_the_machine_and_the_rule_and_keeps_what_the_closing_goes_by():
    out = told(
        {**SEEN, "fake": "ffff", "seen": "2027-01-14T07:00:00Z"}, ("host", "rule", "fake", "seen")
    )
    wanted = {
        "host": "context.host",
        "rule": "context.rule",
        "id": "context.fake",
        "first": ["context.seen"],
    }
    (got,) = mapping.BUILTINS["case-alerts"](out, {"module": "alerts", "details": wanted}, NOW)
    assert (got.details["host"], got.details["rule"]) == ("test-box-1", "900031")
    assert got.details["first"] == "2027-01-14T07:00:00Z"
    assert (got.item, got.details["id"]) == ("8", "8")
    assert got.details["digest"] == out["alerts"][0]["digest"]


@pytest.mark.parametrize("names", ["", ",", "a b", "a.b", "--out", "a," * 20 + "a"])
def test_a_list_of_names_that_is_none_is_refused(names, tmp_path, capsys):
    if names:
        assert cases_mcp.record("no-such-file", str(tmp_path / "out.json"), "closer", names) == 2
        assert "--context takes at most" in capsys.readouterr().err
    with pytest.raises(ValueError, match="names"):
        case_alerts.context_names(names)


def test_write_replaces_the_file_and_only_the_group_may_read_it(tmp_path):
    out = tmp_path / "alerts.json"
    case_alerts.write(out, {"open": 0})
    case_alerts.write(out, {"open": 1})
    assert json.loads(out.read_text("utf-8")) == {"open": 1}
    assert out.stat().st_mode & 0o777 == 0o640 and [p.name for p in tmp_path.iterdir()] == [
        "alerts.json"
    ]


def test_the_help_names_both_forms_of_the_pull(capsys):
    """A site's play looks for the command in the help before it installs the timer."""
    assert cases_mcp.main(["alerts-record", "--help"]) == 0
    text = " ".join(capsys.readouterr().out.split())
    assert "hnx cases alerts-record --config FILE --out FILE [--account LOGIN]" in text
