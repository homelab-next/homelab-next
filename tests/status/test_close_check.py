# SPDX-License-Identifier: Apache-2.0
"""The daily check of the closing account: a change with its run is quiet, a change no run explains
is red, and what cannot be read is never green.  Every alert here is invented."""

from __future__ import annotations

import json

import pytest

from homelabnext.case_alerts import SCHEMA
from homelabnext.state import StateStore
from homelabnext.status import cli, close_check
from homelabnext.status.model import iso

NOW = 1_700_000_000.0


def files(tmp_path, changes, runs=(), made=NOW - 60, **over):
    """``runs``: ``(alert, at)`` or ``(alert, at, how it ended)``; "ok" where it is not said."""
    record = tmp_path / "alerts.json"
    doc = {
        "schema": SCHEMA,
        "generated_at": iso(made),
        "valid_until": iso(NOW + 600),
        "account": "closer",
        "changes": [{"alert": a, "at": at} for a, at in changes],
        "changes_since": iso(NOW - 30 * 86400),
        **over,
    }
    record.write_text(json.dumps(doc), encoding="utf-8")
    audit = tmp_path / "audit"
    audit.mkdir(exist_ok=True)
    rows = [("notify.post", "started", 1, NOW, "req-other")]
    for n, one_run in enumerate(runs):
        alert, at, ended = (*one_run, "ok")[:3]
        if ended != "denied":  # refused before it ran: no started record
            rows.append(("alert.close", "started", alert, at, f"req-{n}"))
        if ended:
            rows.append(("alert.close", ended, alert, at + 1, f"req-{n}"))
    for n, (action, outcome, alert, at, request) in enumerate(rows):
        one = {"action": action, "outcome": outcome, "at": iso(at), "request_id": request}
        one["args"] = {"alert_id": alert}
        (audit / f"{n:04d}.json").write_text(json.dumps(one), encoding="utf-8")
    return ["--record", str(record), "--audit", str(audit)]


def run(args):
    return close_check.main(args, clock=lambda: NOW)


def test_a_change_with_its_run_is_quiet(tmp_path, capsys):
    assert run(files(tmp_path, [(7, NOW - 100)], [(7, NOW - 103)])) == 0
    assert "every one has its run" in capsys.readouterr().out


@pytest.mark.parametrize(
    "changes,runs",
    [
        ([(7, NOW - 100)], []),
        ([(7, NOW - 100)], [(8, NOW - 100)]),  # a run of another alert
        ([(7, NOW - 1000)], [(7, NOW - 100)]),  # not at that time
        ([(7, NOW - 100), (7, NOW - 90)], [(7, NOW - 101)]),  # a run makes one change
    ],
)
def test_a_change_no_run_explains_is_red(tmp_path, capsys, changes, runs):
    assert run(files(tmp_path, changes, runs)) == 1
    assert "alert 7 at " in capsys.readouterr().out


def test_an_old_change_is_left_alone(tmp_path, capsys):
    assert run(files(tmp_path, [(7, NOW - 9 * 86400)])) == 0
    assert "nothing was closed in 7 days" in capsys.readouterr().out


@pytest.mark.parametrize("ended", ["denied", "error", ""])
def test_a_run_that_was_refused_or_failed_explains_no_change(tmp_path, capsys, ended):
    assert run(files(tmp_path, [(7, NOW - 100)], [(7, NOW - 101, ended)])) == 1
    assert "alert 7 at " in capsys.readouterr().out


@pytest.mark.parametrize("ended", ["denied", "error", ""])
def test_a_run_that_did_not_end_well_needs_no_change(tmp_path, ended):
    assert run(files(tmp_path, [], [(7, NOW - 101, ended)])) == 0


@pytest.mark.parametrize(
    "changes,runs,code",
    [
        ([], [(9, NOW - 3600)], 1),  # the watched account is not the closing one, or nothing closed
        ([(7, NOW - 100)], [(7, NOW - 101), (9, NOW - 3600)], 0),  # the handler refused one press
        ([(8, NOW - 100)], [(9, NOW - 3600)], 1),  # a change of nobody's does not answer for it
    ],
)
def test_a_run_without_its_change_is_named_and_red_when_no_run_has_one(
    tmp_path, capsys, changes, runs, code
):
    assert run(files(tmp_path, changes, runs)) == code
    out = capsys.readouterr().out
    assert "alert 9 at " in out and "alert 7 at " not in out


def test_a_run_the_record_is_too_old_to_show_is_left_for_the_next_day(tmp_path):
    assert run(files(tmp_path, [], [(9, NOW - 100)], made=NOW - 300)) == 0


@pytest.mark.parametrize("audit", ["none", "empty", "alerts.json"])
def test_the_audit_is_read_even_where_there_is_no_change(tmp_path, audit):
    args = files(tmp_path, [])
    (tmp_path / "empty").mkdir()
    assert run([*args[:2], "--audit", str(tmp_path / audit)]) == 100


@pytest.mark.parametrize(
    "over",
    [
        {"schema": "other"},
        {"valid_until": iso(NOW - 1)},
        {"account": ""},
        {"changes_since": iso(NOW - 3600)},
        {"changes": None},
    ],
)
def test_what_cannot_be_measured_is_not_green(tmp_path, over):
    args = files(tmp_path, [(7, NOW - 100)], [(7, NOW - 100)])
    doc = json.loads((tmp_path / "alerts.json").read_text(encoding="utf-8"))
    (tmp_path / "alerts.json").write_text(json.dumps({**doc, **over}), encoding="utf-8")
    assert run(args) == 100


def test_no_audit_is_not_green_and_the_command_is_wired(tmp_path, capsys):
    args = files(tmp_path, [(7, NOW - 100)])
    assert cli.main(["close-check", *args[:2], "--audit", str(tmp_path / "none")],
                    clock=lambda: NOW) == 100  # fmt: skip
    assert run([*args, "--days", "40"]) == 2


def test_with_a_ledger_a_refused_run_explains_no_change_and_unreadable_is_not_green(tmp_path):
    args = files(tmp_path, [(7, NOW - 100)], [(7, NOW - 103)])
    ledger = tmp_path / "closed.json"
    # missing while the audit already has a run is CannotMeasure, never green
    assert run([*args, "--ledger", str(ledger)]) == 100
    # an empty ledger (the handler refused the press) cannot explain away somebody else's change
    StateStore(ledger).put("other", {"alert_id": "8", "at": NOW - 103, "outcome": "closed"})
    assert run([*args, "--ledger", str(ledger)]) == 1
    # out-of-window row for the same alert does not explain the run either
    StateStore(ledger).put("old", {"alert_id": "7", "at": NOW - 3600, "outcome": "closed"})
    assert run([*args, "--ledger", str(ledger)]) == 1
    for outcome in ("closed", "unsure", "asking"):
        StateStore(ledger).put("hit", {"alert_id": "7", "at": NOW - 104, "outcome": outcome})
        assert run([*args, "--ledger", str(ledger)]) == 0
    # corrupt or non-file ledger is CannotMeasure
    assert run([*args, "--ledger", str(tmp_path)]) == 100
    ledger.write_text("{half", encoding="utf-8")
    assert run([*args, "--ledger", str(ledger)]) == 100
    # a ledger that does not exist yet while the audit has no alert.close run at all is fine
    for sub, changes, expected in (("quiet", [], 0), ("bad", [(7, NOW - 100)], 1)):
        (tmp_path / sub).mkdir()
        no_runs = files(tmp_path / sub, changes)
        assert run([*no_runs, "--ledger", str(tmp_path / "not-yet.json")]) == expected


def test_the_window_counts_back_from_when_the_record_was_made(tmp_path):
    # made 10 minutes before now: a change 24h + 5m before now is inside 1 day before generated_at
    args = files(tmp_path, [(7, NOW - 86400 - 300)], made=NOW - 600)
    assert run([*args, "--days", "1"]) == 1
