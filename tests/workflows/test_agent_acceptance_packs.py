# SPDX-License-Identifier: Apache-2.0
"""N02 (agent-accepted-page) and N04 (agent-rejected-escalate): the packs that react to the
controller's acceptance events.  Fixtures, the triggers against the event schemas' own examples, and
the closed vocabulary of what a page carries."""

from __future__ import annotations

import copy
import json

import pytest
from jsonschema import Draft202012Validator
from wf_support import PACKS, ROOT, manifest, pack, problems

from homelabnext.workflows import load_doc, run_fixture, triggered

EVENTS = ROOT / "schemas" / "events" / "examples"
N02, N04 = "agent-accepted-page", "agent-rejected-escalate"


def _example(name: str) -> dict:
    return json.loads((EVENTS / f"{name}.json").read_text())


@pytest.mark.parametrize("name", [N02, N04])
def test_every_fixture_passes(name):
    doc = load_doc(PACKS / f"{name}.yml")
    assert len(doc["fixtures"]) >= 3
    for fx in doc["fixtures"]:
        res = run_fixture(doc, fx, manifest=manifest())
        assert not res.problems, (fx["name"], res.problems)
        assert res.triggered == ("triggered" not in fx["expect"] or fx["expect"]["triggered"])


@pytest.mark.parametrize("name", [N02, N04])
def test_the_pack_validates(name):
    assert problems(pack(name)) == []


def test_n02_fires_only_on_the_page_verdict():
    doc = pack(N02)
    page = _example("agent.job.accepted.page")
    assert page["data"]["verdict"] == "page" and triggered(doc, page)
    for verdict in ("no-page", "could-not-measure", "none"):
        e = copy.deepcopy(page)
        e["data"]["verdict"] = verdict
        assert not triggered(doc, e), verdict
    assert not triggered(doc, _example("agent.job.accepted.valid"))  # verdict no-page


def test_n04_fires_only_on_real_lane_enforce_rejects():
    doc = pack(N04)
    ev = _example("agent.job.rejected.enforce")
    ev["data"]["shadow"] = False
    assert triggered(doc, ev)
    lane = copy.deepcopy(ev)
    lane["data"]["shadow"] = True
    assert not triggered(doc, lane)
    observed = copy.deepcopy(ev)
    observed["data"]["mode"] = "shadow"
    assert not triggered(doc, observed)
    assert not triggered(doc, _example("agent.job.accepted.valid"))


def test_n02_never_fires_for_a_shadow_lane_run_but_does_for_a_shadow_mode_contract():
    doc = pack(N02)
    ev = _example("agent.job.accepted.page")
    ev["data"].update(shadow=False, mode="shadow")
    assert triggered(doc, ev)
    ev["data"]["shadow"] = True
    assert not triggered(doc, ev)


@pytest.mark.parametrize("name", [N02, N04])
def test_only_the_controller_is_believed(name):
    doc = pack(name)
    ev = _example("agent.job.accepted.page" if name == N02 else "agent.job.rejected.enforce")
    ev["data"]["shadow"] = False
    assert triggered(doc, ev)
    ev["source"] = "svc:status-hub"
    assert not triggered(doc, ev)


def test_the_n04_page_names_the_agent_and_the_failed_check_ids_and_nothing_else():
    doc = pack(N04)
    ev = _example("agent.job.rejected.valid")
    ev["data"]["mode"] = "enforce"
    res = run_fixture(doc, {"event": ev}, manifest=manifest())
    (call,) = res.calls
    assert call.params["agent"] == "demo-monitor"
    assert call.params["checks_failed"] == ["finding-written", "verdict-line"]
    assert set(call.params) == {"rota", "alert_id", "title", "agent", "run_id", "checks_failed"}


def test_the_page_handler_takes_check_ids_and_refuses_sentences():
    """checks_failed takes ids, not sentences: a check's message can never ride into a page."""
    schema = json.loads((ROOT / "workflows" / "handlers" / "notify-page.handler.json").read_text())[
        "params_schema"
    ]
    ok = {
        "rota": "lab-watch",
        "alert_id": "run-1",
        "title": "agent output rejected",
        "checks_failed": ["a-check"],
    }
    Draft202012Validator(schema).validate(ok)
    for bad in (
        ["the finding is missing"],
        ["A_Check"],
        ["a-check", "a-check"],
        ["a"] * 33,
        "a-check",
    ):
        errs = list(Draft202012Validator(schema).iter_errors({**ok, "checks_failed": bad}))
        assert errs, bad


def test_neither_pack_dispatches_agent_work():
    """So the renderer's coalesce rule (a rule whose pack submits agent work) does not apply; the
    sites coalesce on the agent key anyway (docs/stackstorm.md)."""
    for name in (N02, N04):
        assert {s["action"] for s in pack(name)["steps"]} == {"notify.page"}
