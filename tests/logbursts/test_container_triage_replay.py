# SPDX-License-Identifier: Apache-2.0
"""Replay regression for the container crash triage (PRJ-067 step 5).

Every recorded incident of the lab in ``incidents.json`` is fed to the triage and must come out as
its label says.  The first is the incident the project started from: the query engine's
Metaspace crash loop must yield "raise MaxMetaspaceSize".  The agent of step 4 is checked against
the same file through ``replay(diagnose)``: any callable that takes (inspect, log tail) and
returns the triage's dict is a candidate.
"""

import json
from collections.abc import Callable
from pathlib import Path

import pytest

from homelabnext.container_triage import diagnose_container

FIXTURES = Path(__file__).parents[1] / "fixtures" / "container-triage"
INCIDENTS = json.loads((FIXTURES / "incidents.json").read_text())
CASES = INCIDENTS["cases"]


def inspect_of(case: dict) -> object:
    if "inspect_file" in case:
        return json.loads((FIXTURES / case["inspect_file"]).read_text())
    return case["inspect"]


def replay(diagnose: Callable[[object, str], dict], case: dict) -> list[str]:
    """What differs between ``diagnose``'s answer for the case and the case's label (empty: none)."""
    want, got = case["expect"], diagnose(inspect_of(case), case["log_tail"])
    problems = []
    for key in ("class", "confidence", "needs_human"):
        if got.get(key) != want[key]:
            problems.append(f"{key}: {got.get(key)!r} != {want[key]!r}")
    mention = want["suggested_change_mentions"]
    change = (got.get("suggested_change") or "") + " " + (got.get("suggested_check") or "")
    if mention and mention.lower() not in change.lower():
        problems.append(f"suggested change does not mention {mention!r}")
    return problems


def test_the_file_is_what_the_replay_expects():
    assert INCIDENTS["schema"] == "homelabnext.container-triage.incidents/1"
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids)) >= 5
    assert {c["provenance"] for c in CASES} <= {"recorded", "reconstructed"}
    for case in CASES:
        assert {"id", "date", "provenance", "summary", "log_tail", "expect", "pulse"} <= set(case)
        assert ("inspect" in case) != ("inspect_file" in case), case["id"]


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["id"])
def test_every_recorded_incident_is_diagnosed_as_labelled(case):
    assert replay(diagnose_container, case) == []


def test_the_metaspace_incident_yields_raise_maxmetaspacesize():
    case = next(c for c in CASES if c["id"] == "query-engine-metaspace-loop")
    got = diagnose_container(inspect_of(case), case["log_tail"])
    assert got["class"] == "jvm_oom_metaspace"
    assert got["suggested_change"].startswith("Raise the JVM `-XX:MaxMetaspaceSize`")
    assert got["facts"]["restart_count"] == 10 and got["facts"]["exit_code"] == 0
    assert got["facts"]["oom_killed"] is False  # why Docker alone never showed it


def test_a_wrong_answer_is_reported_by_the_replay():
    case = next(c for c in CASES if c["id"] == "query-engine-metaspace-loop")

    def no_idea(_inspect, _log):
        return {"class": "unknown", "confidence": "low", "needs_human": True}

    problems = replay(no_idea, case)
    assert any(p.startswith("class:") for p in problems)
    assert any("MaxMetaspaceSize" in p for p in problems)
