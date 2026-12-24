# SPDX-License-Identifier: Apache-2.0
"""Coming back (ADR-0065 decision 6): how a sent job stands, from the agent reports."""

from __future__ import annotations

import pytest

from homelabnext.status.dispatch import NO_REPORT_S, job_end
from homelabnext.status.model import iso, parse_iso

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
        ({"requests": [_ask(created=iso(NOW - 601))]}, "working"),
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
