# SPDX-License-Identifier: Apache-2.0
"""``homelabnext.agent_ops.runs_file``: the document, its limits, the atomic write, and what one
``collect`` does with it."""

import json
import os
import stat
from datetime import UTC, datetime, timedelta

import pytest

from homelabnext.agent_ops import cli, runs_file, settings, sources
from homelabnext.conform.adapters import nats_jetstream
from homelabnext.lake.fake import FakeLake
from homelabnext.lake.tables import load_schemas
from tests.agent_ops.test_agent_ops import (
    BUDGETS,
    PROFILES,
    SCHEMAS,
    TRACE,
    Bus,
    Delivery,
    Sources,
    call,
    document,
    event,
    run,
)

NOW = datetime(2026, 1, 2, 12, tzinfo=UTC)


def row(kind="run", span="a", trace=TRACE, at=NOW - timedelta(hours=4), **over):
    base = {
        "trace_id": trace,
        "span_id": span,
        "kind": kind,
        "component": "svc:vault",
        "profile": "profile:triage",
        "run_id": "run-0007",
        "name": None,
        "started_at": at,
        "duration_ms": 400,
        "status": "ok",
        "code": None,
        "input_tokens": None,
        "output_tokens": None,
    }
    return base | over


def made(rows, jobs=(), profiles=PROFILES, days=3):
    return runs_file.build(rows, list(jobs), profiles, now=NOW, days=days)


def test_a_run_and_its_steps():
    later = row("tool-call", "c", at=NOW - timedelta(hours=3), name="read_vault_file")
    first = row("model-call", "b", input_tokens=10, output_tokens=2, duration_ms=None)
    got = made([later, first, row(input_tokens=10)], [run()])
    assert got == {
        "schema": "homelabnext.agent_ops.runs/1",
        "written_at": "2026-01-02T12:00:00Z",
        "days": 3,
        "left_out": 0,
        "runs": [
            {
                "run_id": "run-0007",
                "agent": "triage",
                "started_at": "2026-01-02T08:00:00.000Z",
                "duration_ms": 400,
                "status": "ok",
                "code": None,
                "input_tokens": 10,
                "output_tokens": None,
                "token_budget": BUDGETS["max_input_tokens"] + BUDGETS["max_output_tokens"],
                "cloud_fallback": False,
                "steps_left_out": 0,
                "steps": [
                    {
                        "kind": "model-call",
                        "component": "svc:vault",
                        "name": None,
                        "started_at": "2026-01-02T08:00:00.000Z",
                        "duration_ms": None,
                        "status": "ok",
                        "code": None,
                        "input_tokens": 10,
                        "output_tokens": 2,
                    },
                    {
                        "kind": "tool-call",
                        "component": "svc:vault",
                        "name": "read_vault_file",
                        "started_at": "2026-01-02T09:00:00.000Z",
                        "duration_ms": 400,
                        "status": "ok",
                        "code": None,
                        "input_tokens": None,
                        "output_tokens": None,
                    },
                ],
            }
        ],
    }


def test_a_row_read_twice_counts_once():
    step = row("tool-call", "b")
    (one,) = made([row(), row(), step, dict(step)])["runs"]
    assert len(one["steps"]) == 1


def test_a_step_of_no_finished_run_in_the_window_is_left_out():
    old = row(trace="old", at=NOW - timedelta(days=3, seconds=1))
    rows = [
        row(),
        old,
        row("model-call", "b", trace="old"),  # its run began before the window
        row("model-call", "c", trace="going"),  # its run has not finished
        row("attempt", "d"),
    ]
    got = made(rows)
    assert got["left_out"] == 0 and [r["steps"] for r in got["runs"]] == [[]]


@pytest.mark.parametrize(
    ("jobs", "profiles"),
    [
        ([], PROFILES),
        ([run()], {}),
        ([run(profile_file_revision="other")], PROFILES),
        ([run()], {"profile:triage": {"revision": "r1"}}),
    ],
)
def test_what_is_not_known_is_null(jobs, profiles):
    (one,) = made([row()], jobs, profiles)["runs"]
    assert one["token_budget"] is None
    (none,) = made([row()], [run(cloud_fallback_used=None)])["runs"]
    assert none["cloud_fallback"] is None and made([row()])["runs"][0]["cloud_fallback"] is None


def test_the_newest_runs_and_the_oldest_steps_are_kept(monkeypatch):
    monkeypatch.setattr(runs_file, "MAX_RUNS", 2)
    monkeypatch.setattr(runs_file, "MAX_STEPS", 2)
    at = [NOW - timedelta(hours=h) for h in (5, 4, 3)]
    rows = [row(trace=f"t{i}", run_id=f"run-{i}", at=a) for i, a in enumerate(at)]
    rows += [
        row("tool-call", f"s{i}", trace="t2", at=NOW - timedelta(hours=3 - i)) for i in (2, 0, 1)
    ]
    got = made(rows)
    assert got["left_out"] == 1 and [r["run_id"] for r in got["runs"]] == ["run-2", "run-1"]
    assert got["runs"][0]["steps_left_out"] == 1
    assert [s["started_at"][11:13] for s in got["runs"][0]["steps"]] == ["09", "10"]


def test_the_file_is_replaced_whole_and_group_readable(tmp_path, monkeypatch):
    path = tmp_path / "runs.json"
    runs_file.write(path, {"n": 1})
    assert json.loads(path.read_text()) == {"n": 1}
    assert stat.S_IMODE(path.stat().st_mode) == 0o640

    def broken(*_):
        raise OSError("full")

    monkeypatch.setattr(os, "replace", broken)
    with pytest.raises(OSError, match="full"):
        runs_file.write(path, {"n": 2})
    assert json.loads(path.read_text()) == {"n": 1} and os.listdir(tmp_path) == ["runs.json"]


def test_an_error_while_writing_leaves_the_old_file(tmp_path, monkeypatch):
    path = tmp_path / "runs.json"
    path.write_text("old")

    def broken(_fd):
        raise OSError("disk")

    monkeypatch.setattr(os, "fsync", broken)
    with pytest.raises(OSError, match="disk"):
        runs_file.write(path, {"n": 2})
    assert path.read_text() == "old" and os.listdir(tmp_path) == ["runs.json"]


@pytest.mark.parametrize(
    "bad",
    [{}, {"path": "runs.json"}, {"path": "/r", "days": 0}, {"path": "/r", "days": 15},
     {"path": "/r", "days": True}, {"path": "/r", "more": 1}, "/r"],
)  # fmt: skip
def test_the_setting_is_strict(tmp_path, bad):
    with pytest.raises(settings.SettingsError):
        settings.settings_from(document(tmp_path) | {"runs_file": bad})


def test_the_setting_is_off_by_default_and_three_days(tmp_path):
    assert settings.settings_from(document(tmp_path)).runs_file is None
    got = settings.settings_from(document(tmp_path) | {"runs_file": {"path": "/r"}})
    assert got.runs_file["days"] == 3


class Lake(FakeLake):
    """Counts the queries; ``broken`` fails the runs file's one."""

    broken = False

    def __init__(self):
        super().__init__(load_schemas(SCHEMAS))
        self.asked = []

    def query(self, sql, params=None):
        self.asked.append(sql)
        if self.broken and "output_tokens" in sql:
            raise OSError("down")
        return super().query(sql, params)


class Job(Sources):
    """The sources of one pass, with the table read of the live ones."""

    run_rows = staticmethod(sources.Sources.run_rows)

    def profiles(self):
        return PROFILES


def passed(tmp_path, monkeypatch, lake, live, **more):
    """One ``hnx agent-ops collect`` over fakes, with one finished run on the bus."""
    bus = Bus([Delivery(json.dumps(event()).encode())])
    bus.close = lambda: None
    monkeypatch.setattr(nats_jetstream, "make", lambda **_: bus)
    monkeypatch.setattr(sources, "Sources", lambda _cfg: live)
    monkeypatch.setattr(sources, "open_lake", lambda _cfg: lake)
    config = tmp_path / "c.json"
    config.write_text(json.dumps(document(tmp_path) | more))
    started = datetime.fromisoformat(event()["data"]["started_at"].replace("Z", "+00:00"))
    return cli.main(
        ["collect", "--config", str(config)], clock=lambda: started + timedelta(hours=1)
    )


def test_off_reads_and_writes_nothing_more(tmp_path, monkeypatch):
    off, on = Lake(), Lake()
    assert passed(tmp_path, monkeypatch, off, Job([])) == 0
    path = tmp_path / "out" / "runs.json"
    path.parent.mkdir()
    assert passed(tmp_path, monkeypatch, on, Job([]), runs_file={"path": str(path)}) == 0
    assert len(on.asked) == len(off.asked) + 1 and path.is_file()
    assert not any("output_tokens" in q for q in off.asked)


def test_the_pass_writes_the_file_after_the_spans(tmp_path, monkeypatch):
    path = tmp_path / "runs.json"
    assert passed(tmp_path, monkeypatch, Lake(), Job([call()]), runs_file={"path": str(path)}) == 0
    (one,) = json.loads(path.read_text())["runs"]
    assert one["run_id"] == "run-0007" and [s["kind"] for s in one["steps"]] == ["model-call"]


@pytest.mark.parametrize("part", ["read", "write"])
def test_a_failing_file_keeps_the_spans_and_the_old_file(tmp_path, monkeypatch, capsys, part):
    path = tmp_path / "runs.json"
    path.write_text("old")
    lake = Lake()
    if part == "read":
        lake.broken = True
    else:

        def broken(*_):
            raise OSError("full")

        monkeypatch.setattr(os, "replace", broken)
    got = passed(tmp_path, monkeypatch, lake, Job([call()]), runs_file={"path": str(path)})
    assert got == 100 and path.read_text() == "old"
    assert "the runs file failed: OSError" in capsys.readouterr().err
    lake.broken = False
    assert {r["kind"] for r in lake.query("SELECT kind FROM spans")} == {"run", "model-call"}


def test_without_jobs_or_profiles_the_file_is_written_with_nulls(tmp_path, monkeypatch, capsys):
    class Blind(Job):
        asked = 0

        def jobs(self, since):
            self.asked += 1
            if self.asked > 1:  # the pass's own read answers
                raise OSError("down")
            return super().jobs(since)

        def profiles(self):
            raise sources.NotMeasured("no profile files")

    path = tmp_path / "runs.json"
    assert passed(tmp_path, monkeypatch, Lake(), Blind([]), runs_file={"path": str(path)}) == 0
    (one,) = json.loads(path.read_text())["runs"]
    assert one["token_budget"] is None and one["cloud_fallback"] is None
    out = capsys.readouterr().out
    assert "the controller's jobs not read" in out and "the profile files not read" in out
