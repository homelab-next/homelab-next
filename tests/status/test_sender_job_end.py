# SPDX-License-Identifier: Apache-2.0
"""Coming back (ADR-0065 decision 6): how a sent job stands, from the agent reports."""

from __future__ import annotations

from pathlib import Path

import pytest

from homelabnext.registry.model import load
from homelabnext.status.dispatch import NO_REPORT_S, job_end, lists_only
from homelabnext.status.model import iso, parse_iso, sources_from_registry

ROOT = Path(__file__).resolve().parents[2]
NOW = parse_iso("2026-03-01T12:00:00Z")
SENT = iso(NOW - 600)


def _end(state="fail", **kw):
    return job_end(
        "r1", agent="host-health", sent_at=SENT, reading_state=state, **{"now": NOW, **kw}
    )


def _job(outcome, run="r1", **kw):
    return {"run_id": run, "outcome": outcome, "retry_of_run_id": None, **kw}


def _session(state, run="r1"):
    return {"session_id": run, "state": state}


def _ask(actor="profile:host-health", created=SENT):
    return {"actor": actor, "created": created}


@pytest.mark.parametrize(
    ("kw", "end"),
    [
        ({}, "working"),
        ({"sessions": [_session("working")]}, "working"),
        ({"sessions": [_session("stuck")]}, "working"),
        ({"sessions": [_session("waiting")]}, "working"),
        ({"sessions": [_session("done")]}, "needs-hands"),
        ({"sessions": [_session("errored")]}, "failed"),
        ({"sessions": [_session("done", run="other")]}, "working"),
        ({"jobs": [_job("completed")]}, "needs-hands"),
        ({"jobs": [_job("failed")]}, "failed"),
        ({"jobs": [_job("timeout")]}, "failed"),
        ({"jobs": [_job("cancelled")]}, "failed"),
        ({"jobs": [_job("completed", run="other")]}, "working"),
        ({"jobs": [_job("failed", auto_retry_scheduled=True)]}, "working"),
        ({"jobs": [_job("failed"), _job("completed", "r2", retry_of_run_id="r1")]}, "needs-hands"),
        ({"jobs": [_job("completed")], "requests": [_ask()]}, "asks-approval"),
        ({"requests": [_ask()]}, "asks-approval"),
        ({"requests": [_ask("profile:other")]}, "working"),
        ({"requests": [_ask(created=iso(NOW - 605))]}, "asks-approval"),
        ({"requests": [_ask(created=iso(NOW - 606))]}, "working"),
        ({"now": parse_iso(SENT) + NO_REPORT_S}, "failed"),
    ],
)
def test_the_four_ends(kw, end):
    assert _end(**kw) == end


@pytest.mark.parametrize("state", ["warn", "fail", "unknown", "stale"])
def test_a_job_that_ends_well_over_a_reading_that_is_not_ok_is_never_solved(state):
    assert _end(state, jobs=[_job("completed")], sessions=[_session("done")]) == "needs-hands"


@pytest.mark.parametrize("kw", [{}, {"jobs": [_job("failed")]}, {"requests": [_ask()]}])
def test_solved_comes_from_the_reading(kw):
    assert _end("ok", **kw) == "solved"


def test_an_item_a_list_only_source_dropped_is_solved():
    assert _end("gone", list_only=True, jobs=[_job("completed")]) == "solved"
    assert _end("gone", list_only=True) == "solved"
    # elsewhere a missing reading proves nothing
    assert _end("gone", jobs=[_job("completed")]) == "needs-hands"
    assert _end("fail", list_only=True, jobs=[_job("completed")]) == "needs-hands"


def test_which_sources_list_only_what_is_wrong():
    specs = {s.id: s for s in sources_from_registry(load(ROOT / "examples/services.yml"))}
    assert lists_only(specs["metrics-alerts"])
    assert not lists_only(specs["metrics-targets"])


def test_a_request_that_names_its_run_matches_over_the_whole_retry_chain():
    chain_jobs = [
        _job("failed", "r1", finished_at=iso(NOW - 500)),
        _job("failed", "r2", retry_of_run_id="r1", finished_at=iso(NOW - 400)),
        _job("completed", "r3", retry_of_run_id="r2", finished_at=iso(NOW - 300)),
    ]
    for rid in ("r1", "r2", "r3"):
        req = {**_ask("profile:other", created=iso(NOW - 900)), "run_id": rid}
        assert _end(jobs=chain_jobs, requests=[req]) == "asks-approval"
    foreign = {**_ask(created=SENT), "run_id": "other-run"}
    assert _end(jobs=chain_jobs, requests=[foreign]) == "needs-hands"
    # without run_id: open while auto_retry_scheduled holds, closed once the last retry ends
    retrying = [
        _job("failed", "r1", finished_at=iso(NOW - 500)),
        _job(
            "failed",
            "r2",
            retry_of_run_id="r1",
            auto_retry_scheduled=True,
            finished_at=iso(NOW - 400),
        ),
    ]
    late_unnamed = _ask(created=iso(NOW - 200))
    assert _end(jobs=retrying, requests=[late_unnamed]) == "asks-approval"
    assert _end(jobs=chain_jobs, requests=[late_unnamed]) == "needs-hands"


def test_a_request_up_to_five_seconds_before_the_send_or_in_the_last_second_counts():
    assert _end(requests=[_ask(created=iso(parse_iso(SENT) - 5))]) == "asks-approval"
    assert _end(requests=[_ask(created=iso(parse_iso(SENT) - 6))]) == "working"
    done = [_job("completed", finished_at="2026-03-01T11:55:00Z")]
    subsecond = _ask(created="2026-03-01T11:55:00.750Z")
    assert _end(jobs=done, requests=[subsecond]) == "asks-approval"


def test_no_sign_of_life_for_six_hours_ends_working_for_retries_and_sessions():
    late = parse_iso(SENT) + NO_REPORT_S
    stalled_retry = [_job("failed", auto_retry_scheduled=True, finished_at=SENT)]
    assert _end(now=late, jobs=stalled_retry) == "failed"
    recent_retry = [_job("failed", auto_retry_scheduled=True, finished_at=iso(late - 60))]
    assert _end(now=late, jobs=recent_retry) == "working"
    for state in ("working", "stuck", "waiting"):
        assert _end(now=late, sessions=[_session(state)]) == "failed"
        alive = [{**_session(state), "last_seen": iso(late - 60)}]
        assert _end(now=late, sessions=alive) == "working"
