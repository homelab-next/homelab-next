# SPDX-License-Identifier: Apache-2.0
"""``on_hold: drop`` offline: the validator and the fixture runner take a step that never files a
request for what it is: no approval can make it run.  The live side is the engine runtime's test."""

from __future__ import annotations

from wf_support import manifest, pack, problems, rules, step

from homelabnext.workflows import run_fixture


def dropping():
    """The phishing pack with its risky step on ``drop`` and no approval anywhere."""
    doc = pack("phishing-report")
    step(doc, "block")["on_hold"] = "drop"
    doc["fixtures"] = [f for f in doc["fixtures"] if not f.get("approvals")]
    for fx in doc["fixtures"]:
        for call in fx["expect"]["calls"]:
            if call["result"] == "held":
                call["result"] = "dropped"
    return doc


def test_a_dropping_step_needs_no_approved_fixture():
    doc = dropping()
    assert problems(doc) == []
    step(doc, "block")["on_hold"] = "submit"
    assert rules(doc) == {"round-trip", "risky-untested"}


def test_offline_a_dropping_step_ignores_an_approval():
    doc = dropping()
    approved = pack("phishing-report")["fixtures"][0]
    assert approved["approvals"]
    res = run_fixture(doc, approved, manifest=manifest())
    [call] = [c for c in res.calls if c.step == "block"]
    assert (call.result, call.reason) == ("dropped", "approval-required")
    assert any("approval for request" in p for p in res.problems)
