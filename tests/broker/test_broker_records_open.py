# SPDX-License-Identifier: Apache-2.0
"""What is held and what is called, for an approval relay (ADR-0044 decisions 6 and 9)."""

from __future__ import annotations

import pytest

from tests.broker.test_broker_preconditions import ACT, AGENT, approved, file, hold, submit, tree
from tests.broker.test_broker_recall_gates import THIRD, call, manifest, raised, send, service
from tests.broker.test_broker_records_relay import PERSON, audited, do, no


def lab(tmp_path):
    doc = manifest()
    extra = [a["action"] for a in doc["actions"] if a["action"] == "hold.place"]
    assert extra, "the example manifest files holds"
    for grant in doc["grants"]:
        if grant["profile"] == AGENT:
            grant["actions"] += ["proposal.file", "hold.place", ACT]
            grant["max_tier"] = "execute"
    return service(tmp_path, doc)


def open_(svc, ceiling="red", who=PERSON):
    return do(svc, "records-open", who, ceiling=ceiling)


def test_holds_say_what_they_name(tmp_path):
    svc = lab(tmp_path)
    record = approved(svc)
    rid = submit(svc, record)
    do(svc, "hold-place", target=ACT, title="No restarts", reason="backup runs",
       until="2027-01-15T12:00:00Z")  # fmt: skip
    do(svc, "hold-place", target=rid, title="Not this", reason="look first")
    hold(svc, record)
    got = open_(svc)
    by = {h["target"]["kind"]: h for h in got["holds"]}
    assert by["action"]["target"]["value"] == ACT and by["action"]["reason"] == "backup runs"
    assert by["action"]["who"] == PERSON and by["action"]["until"].startswith("2027-01-15T12:00")
    assert by["action"]["since"] and by["action"]["name"].endswith(".md")
    assert by["request"]["target"] == {
        "kind": "request", "value": rid, "action": ACT, "on": "svc:demo-app"
    }  # fmt: skip
    assert by["record"]["who"] == AGENT
    assert by["record"]["target"]["title"] == "Restart it"
    assert got["holdable"]["approved"] == [{"name": record, "title": "Restart it"}]
    assert ACT in got["holdable"]["actions"]
    assert not {"fleet.stop", "incident.recall", "recall.ack", "finding.file"} & set(
        got["holdable"]["actions"]
    )
    do(svc, "hold-release", name=by["action"]["name"])
    assert {h["target"]["kind"] for h in open_(svc)["holds"]} == {"request", "record"}


def test_a_recall_says_who_has_answered(tmp_path):
    svc = lab(tmp_path)
    assert open_(svc)["addressed"] == [AGENT, THIRD] and open_(svc)["recalls"] == []
    name = raised(svc, drill=True, title="Practice")
    (one,) = open_(svc)["recalls"]
    assert (one["name"], one["title"], one["drill"]) == (name, "Practice", True)
    assert one["parts"] == [
        {"role": "triage", "part": "stop and report"},
        {"role": "all", "part": "wait"},
    ]
    assert one["acked"] == [] and one["waiting"] == [AGENT, THIRD] and one["who"] == PERSON
    assert call(svc, AGENT, "recall.ack", {"recall": name})["ok"]
    (one,) = open_(svc)["recalls"]
    assert one["acked"] == [AGENT] and one["waiting"] == [THIRD]
    do(svc, "recall-resolve", name=name)
    assert open_(svc)["recalls"] == []


def test_above_the_ceiling_nothing_is_said_of_what_or_why(tmp_path):
    svc = lab(tmp_path)
    record = approved(svc, slug="secret-host")
    do(svc, "hold-place", target=record, title="secret-title", reason="secret-reason")
    raised(svc, title="secret-call", parts={"all": "secret-part"})
    got = open_(svc, ceiling="amber")
    assert "secret" not in str(got) and "Restart it" not in str(got)
    (held,), (called,) = got["holds"], got["recalls"]
    assert held["hidden"] and held["who"] == PERSON and held["since"] and held["tlp"] == "red"
    assert called["hidden"] and called["waiting"] == [AGENT, THIRD]
    assert got["holdable"]["approved"] == []


def test_a_file_that_cannot_be_read_is_listed_as_holding(tmp_path):
    svc = lab(tmp_path)
    (tree(svc) / "holds").mkdir(exist_ok=True)
    (tree(svc) / "holds" / "2026-01-15-triage-broken.md").write_text("no front matter")
    (bad,) = open_(svc)["holds"]
    assert "holds everything" in bad["problem"] and bad["path"].endswith("broken.md")
    assert "broken" not in str(open_(svc, ceiling="green"))


def test_only_a_listed_person_reads_it_and_never_an_agent(tmp_path):
    svc = lab(tmp_path)
    no("approval-approver-not-allowed", open_, svc, who="sso:nobody")
    no("records-agent-decider", open_, svc, who="sso:triage")
    kept = audited(svc)  # filed as a read of the records, which the audit schema knows
    assert [(r["operation"], r["args"]["read"]) for r in kept] == [
        ("records-pending", "records-open")
    ] * 2
    open_(svc)  # an answered read leaves no record
    assert len(audited(svc)) == 2
    got = send(svc, AGENT, "records-open", ceiling="red")
    assert not got["ok"]


@pytest.mark.parametrize("target", ["fleet.stop", "incident.recall"])
def test_nobody_can_hold_the_stop_or_the_call(tmp_path, target):
    svc = lab(tmp_path)
    no("records-hold-exempt", do, svc, "hold-place", target=target, title="t", reason="r")
    got = call(svc, AGENT, "hold.place", {"note": {"type": "hold", "title": "t", "reason": "r",
                                                  "target": target}, "slug": "x"})  # fmt: skip
    assert not got["ok"]
    assert open_(svc)["holds"] == []


def test_the_requests_come_with_the_number_of_notes(tmp_path):
    svc = lab(tmp_path)
    assert svc.notes_waiting() == 0
    file(svc, "proposal")
    assert svc.notes_waiting() == 1
