# SPDX-License-Identifier: Apache-2.0
"""``hnx decide audit``: silent gates from the usage log, sample agreement from counts."""

from __future__ import annotations

import json
import random
from datetime import UTC, datetime, timedelta

import pytest

from homelabnext.decide.audit import agreement, sample_agreement, silent_gates
from homelabnext.decide.cli import main

NOW = datetime(2030, 1, 10, 12, tzinfo=UTC)


def rec(hours_ago, key="gate-a", status=200, call_type="decision", now=NOW):
    ts = (now - timedelta(hours=hours_ago)).isoformat().replace("+00:00", "Z")
    return json.dumps({"ts": ts, "key": key, "status": status, "call_type": call_type})


def test_a_gate_with_no_answered_decision_in_its_window_is_silent():
    log = [
        rec(100),  # the log reaches back past every window
        rec(1),
        rec(1, "gate-b", status=502),  # asked, never answered
        rec(1, "gate-c", call_type="chat"),
        rec(30, "gate-d"),
        "not json",
        json.dumps({"ts": "no time"}),
    ]
    gates = {"gate-a": 24, "gate-b": 24, "gate-c": 24, "gate-d": 24}
    answered, silent, unknown = silent_gates(log, gates, NOW)
    assert answered == {"gate-a": 1, "gate-b": 0, "gate-c": 0, "gate-d": 0}
    assert silent == ["gate-b", "gate-c", "gate-d"] and unknown == []
    assert silent_gates(log, {"gate-d": 72}, NOW)[1:] == ([], [])  # its own window


@pytest.mark.parametrize("log", [[], [rec(2, "other")]])
def test_a_log_that_does_not_cover_the_window_says_nothing_about_silence(log):
    assert silent_gates(log, {"gate-a": 24}, NOW)[1:] == ([], ["gate-a"])


def test_the_sample_is_bounded_and_keeps_counts_only():
    asked_states = []

    def ask(state):
        asked_states.append(state)
        if state == "boom":
            raise RuntimeError("down")
        return None if state == "mute" else "yes"

    answered = [("yes", "s1"), ("no", "s2"), ("yes", "boom"), ("yes", "mute")]
    got = sample_agreement("gate-a", answered, ask, limit=10, now=NOW, rng=random.Random(1))
    assert got == {"at": NOW.isoformat(), "gate": "gate-a", "asked": 2, "agreed": 1, "errors": 2}
    assert not any(s in json.dumps(got) for s in ("s1", "s2", "boom"))
    asked_states.clear()
    sample_agreement("gate-a", answered, ask, limit=2, now=NOW)
    assert len(asked_states) == 2
    assert sample_agreement("gate-a", [], ask, limit=5, now=NOW)["asked"] == 0


def report(days_ago, gate="gate-a", asked=5, agreed=5):
    at = (NOW - timedelta(days=days_ago)).isoformat()
    return json.dumps({"at": at, "gate": gate, "asked": asked, "agreed": agreed, "errors": 0})


def test_agreement_sums_one_gates_records_inside_the_days():
    lines = [report(1), report(2, agreed=3), report(1, "gate-b"), report(30), report(1, agreed=9)]
    assert agreement(lines, "gate-a", 7, NOW) == (10, 8)


@pytest.mark.parametrize(
    ("records", "code", "says"),
    [
        ([(1, 10, 9)], 0, "ok"),
        ([(1, 10, 7)], 1, "below the level"),
        ([(1, 9, 9)], 100, "not measured"),
    ],
)
def test_the_agreement_command_judges_the_level(tmp_path, capsys, records, code, says):
    now = datetime.now(UTC)
    path = tmp_path / "report.jsonl"
    path.write_text(
        "".join(
            json.dumps(
                {
                    "at": (now - timedelta(days=d)).isoformat(),
                    "gate": "gate-a",
                    "asked": a,
                    "agreed": g,
                }
            )
            + "\n"
            for d, a, g in records
        )
    )
    assert main(["audit", "agreement", "--report", str(path), "--gate", "gate-a"]) == code
    assert says in capsys.readouterr().out


def test_the_silent_command_and_its_exit_codes(tmp_path, capsys):
    now = datetime.now(UTC)
    log = tmp_path / "usage.jsonl"
    log.write_text("\n".join([rec(200, now=now), rec(1, now=now), rec(50, "gate-b", now=now)]))
    base = ["audit", "silent", "--usage", str(log), "--gate", "gate-a"]
    assert main(base) == 0
    assert main([*base, "--gate", "gate-b:72"]) == 0
    assert main([*base, "--gate", "gate-b"]) == 1
    assert "silent: gate-b answered nothing in 24 h" in capsys.readouterr().out
    assert main([*base, "--gate", "gate-b:900"]) == 0  # answered inside the long window
    assert main([*base, "--gate", "gate-c:900"]) == 100
    assert main(["audit", "silent", "--usage", str(tmp_path / "no"), "--gate", "g"]) == 100
    assert main(["audit", "silent", "--gate", "g"]) == 2
    assert main([*base, "--gate", "g:soon"]) == 2
