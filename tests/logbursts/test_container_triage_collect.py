# SPDX-License-Identifier: Apache-2.0
"""Tests for the read-only crash-loop collector, with a fake docker."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from homelabnext.container_triage_collect import (
    LOG_BYTES,
    CollectError,
    main,
    read_log_tail,
    record_verdicts,
    triage_host,
)

FIXTURE = Path(__file__).parents[1] / "fixtures" / "container-triage" / "query-engine-inspect.json"
LOG = "boot\nTerminating due to java.lang.OutOfMemoryError: Metaspace\n"
NOW = lambda: datetime(2026, 1, 1, tzinfo=UTC)  # noqa: E731


def obj(name, restarts=0, **state):
    return {"Name": f"/{name}", "RestartCount": restarts, "State": {"ExitCode": 1, **state}}


class FakeDocker:
    def __init__(self, objects, logs=None):
        self.objects = objects
        self.logs = logs or {}
        self.calls = []

    def __call__(self, argv, timeout_s):
        self.calls.append(list(argv))
        assert argv[0] == "docker"
        sub = argv[1]
        if sub == "ps":
            return 0, "\n".join(o["Name"].lstrip("/") for o in self.objects).encode()
        if sub == "inspect":
            wanted = set(argv[2:])
            return 0, json.dumps(
                [o for o in self.objects if o["Name"].lstrip("/") in wanted]
            ).encode()
        if sub == "logs":
            assert argv[2] == "--tail"
            return 0, self.logs.get(argv[4], "").encode()
        raise AssertionError(argv)


def test_only_crash_looping_containers_are_triaged_and_only_read_commands_run():
    inspect = json.loads(FIXTURE.read_text())
    inspect = inspect[0] if isinstance(inspect, list) else inspect
    looping = {**inspect, "Name": "/query-engine", "RestartCount": 10}
    fake = FakeDocker([looping, obj("steady", 0), obj("flappy", 1)], {"query-engine": LOG})
    recs = triage_host(runner=fake, now=NOW, host_label="host-a")
    assert [r["container"] for r in recs] == ["query-engine"]
    assert recs[0]["mode"] == "shadow"
    assert recs[0]["at"] == "2026-01-01T00:00:00Z"
    assert recs[0]["diagnosis"]["class"] == "jvm_oom_metaspace"
    assert {c[1] for c in fake.calls} <= {"ps", "inspect", "logs"}
    assert "log_tail" not in json.dumps(recs)


def test_unhealthy_and_restarting_count_as_candidates():
    fake = FakeDocker(
        [obj("a", 0, Running=True, Health={"Status": "unhealthy"}), obj("b", 0, Restarting=True)]
    )
    assert [r["container"] for r in triage_host(runner=fake, now=NOW)] == ["a", "b"]


def test_a_container_that_restarted_long_ago_and_runs_since_is_not_looping():
    def started(age):
        return (NOW() - age).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")

    fake = FakeDocker(
        [
            obj("weeks-ago", 40, Running=True, StartedAt=started(timedelta(days=20))),
            # on-failure:N gave up four hours ago: down and failed, so listed whatever the time
            obj(
                "gave-up", 5, Running=False, Status="exited", StartedAt=started(timedelta(hours=4))
            ),
            obj("ended-well", 5, Running=False, ExitCode=0, StartedAt=started(timedelta(hours=4))),
            obj("gave-up-early", 2, Running=False, StartedAt=started(timedelta(hours=4))),
            obj("just-over", 3, Running=True, StartedAt=started(timedelta(hours=3, minutes=1))),
            obj("slow-loop", 3, Running=True, StartedAt=started(timedelta(minutes=75))),
            obj("twice", 2, Running=True, StartedAt=started(timedelta(minutes=1))),
            obj("now", 9, Restarting=True, StartedAt=started(timedelta(days=20))),
            obj("no-time", 3),
            obj("bad-time", 3, StartedAt="yesterday"),
        ]
    )
    got = {r["container"] for r in triage_host(runner=fake, now=NOW)}
    assert got == {"slow-loop", "now", "no-time", "bad-time", "gave-up"}


def test_one_log_that_cannot_be_read_costs_that_log_only():
    class NoLog(FakeDocker):
        def __call__(self, argv, timeout_s):
            if argv[1] == "logs" and argv[4] == "quiet":
                return 1, b"configured logging driver does not support reading"
            return super().__call__(argv, timeout_s)

    fake = NoLog([obj("quiet", 5), obj("loud", 4)], {"loud": LOG})
    quiet, loud = triage_host(runner=fake, now=NOW)
    assert (quiet["container"], quiet["log_unreadable"]) == ("quiet", True)
    assert quiet["diagnosis"]["class"] == "unknown"
    assert quiet["diagnosis"]["evidence"] == []
    assert loud["diagnosis"]["class"] == "jvm_oom_metaspace"
    assert "log_unreadable" not in loud


def test_an_unread_log_never_counts_as_a_log_without_a_signature():
    def no_log(argv, timeout_s):
        if argv[1] == "logs":
            return 1, b""
        return FakeDocker([obj("x", 5, ExitCode=0)])(argv, timeout_s)

    (rec,) = triage_host(runner=no_log, now=NOW)
    assert rec["log_unreadable"] is True
    assert rec["diagnosis"]["class"] == "unknown"
    assert "also_matched" not in rec["diagnosis"]
    # the same container with a log that was read and is empty
    (read,) = triage_host(runner=FakeDocker([obj("x", 5, ExitCode=0)]), now=NOW)
    assert read["diagnosis"]["class"] == "clean_exit_restart_loop"


def test_one_named_container_is_classified_even_when_stable():
    fake = FakeDocker([obj("steady", 0)], {"steady": "all good"})
    recs = triage_host(runner=fake, only="steady", now=NOW)
    assert recs[0]["container"] == "steady"
    assert recs[0]["diagnosis"]["class"] == "unknown"


def test_a_name_that_could_be_a_flag_or_shell_text_is_refused():
    for bad in ("--all", "a b", "x;rm", "$(id)", "a\nb", ""):
        with pytest.raises(CollectError):
            triage_host(runner=FakeDocker([]), only=bad, now=NOW)


def test_names_from_docker_that_do_not_fit_are_dropped():
    fake = FakeDocker([obj("ok", 5), obj("-bad", 5)])
    assert [r["container"] for r in triage_host(runner=fake, now=NOW)] == ["ok"]


def test_cap_on_containers_read_worst_first():
    fake = FakeDocker([obj(f"c{i}", 3 + i) for i in range(5)])
    recs = triage_host(runner=fake, max_containers=2, now=NOW)
    assert [r["container"] for r in recs] == ["c4", "c3"]


def test_a_failing_docker_is_an_error_not_an_empty_answer():
    with pytest.raises(CollectError):
        triage_host(runner=lambda argv, t: (1, b""), now=NOW)


def test_ledger_is_json_lines_0600(tmp_path):
    ledger = tmp_path / "d" / "verdicts.jsonl"
    recs = triage_host(runner=FakeDocker([obj("x", 4)]), now=NOW)
    record_verdicts(ledger, recs)
    record_verdicts(ledger, recs)
    lines = ledger.read_text().splitlines()
    assert len(lines) == 2 and json.loads(lines[0])["container"] == "x"
    assert ledger.stat().st_mode & 0o777 == 0o600


def test_main_prints_verdicts_and_records(monkeypatch, capsys, tmp_path):
    fake = FakeDocker([obj("x", 4)])
    monkeypatch.setattr("homelabnext.container_triage_collect.run_command", fake)
    ledger = tmp_path / "v.jsonl"
    assert main(["--record", str(ledger), "--host-label", "host-a"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["verdicts"][0]["container"] == "x"
    assert json.loads(ledger.read_text())["host_label"] == "host-a"


def test_main_exits_1_when_docker_fails(monkeypatch, capsys):
    monkeypatch.setattr("homelabnext.container_triage_collect.run_command", lambda a, t: (1, b""))
    assert main([]) == 1
    assert "container-triage-collect" in capsys.readouterr().err


def test_a_line_the_byte_cut_lands_in_is_left_out_whole():
    last = "permission denied\n"
    # the cut falls just before the value: what is left of the line would have no key
    cut = "password=" + "v" * (LOG_BYTES - len(last) - 1) + "\n"
    tail = read_log_tail(FakeDocker([], {"x": cut + last}), "x")
    assert tail == last
    # a cut that falls on a line's start loses nothing
    whole = "y" * (LOG_BYTES - len(last) - 1) + "\n"
    assert read_log_tail(FakeDocker([], {"x": "older\n" + whole + last}), "x") == whole + last
    assert read_log_tail(FakeDocker([], {"x": last}), "x") == last


def stamp(age):
    return (NOW() - age).strftime("%Y-%m-%dT%H:%M:%S.123456789Z")


def stopped(name, finished_at, restarts=0, running=False):
    """A container Docker still marks unhealthy, which is what makes it a candidate."""
    health = {"Status": "unhealthy"}
    return obj(name, restarts, Running=running, FinishedAt=finished_at, Health=health)


def test_a_container_stopped_long_ago_that_never_restarted_is_left_out_and_counted():
    old = stamp(timedelta(days=30))
    fake = FakeDocker(
        [
            stopped("old-a", old),
            stopped("old-b", stamp(timedelta(days=7, minutes=1))),
            stopped("within-the-limit", stamp(timedelta(days=6, hours=23))),
            stopped("still-running", old, running=True),
            stopped("restarted-once", old, restarts=1),
            stopped("zero-time", "0001-01-01T00:00:00Z"),
            stopped("unreadable-time", "a while ago"),
            stopped("no-zone", "2025-01-01T00:00:00"),
            stopped("no-time", None),
            obj("never-a-candidate", 0, Running=False, FinishedAt=old),
        ]
    )
    counts = {}
    got = {r["container"] for r in triage_host(runner=fake, now=NOW, counts=counts)}
    assert got == {
        "within-the-limit",
        "still-running",
        "restarted-once",
        "zero-time",
        "unreadable-time",
        "no-zone",
        "no-time",
    }
    assert counts == {"left_out_long_stopped": 2}
    assert not [c for c in fake.calls if c[1] == "logs" and c[4].startswith("old-")]


def test_a_named_container_is_diagnosed_however_long_ago_it_stopped():
    fake = FakeDocker([stopped("old", stamp(timedelta(days=300)))])
    counts = {}
    (rec,) = triage_host(runner=fake, only="old", now=NOW, counts=counts)
    assert rec["container"] == "old"
    assert counts == {"left_out_long_stopped": 0}


def test_the_printed_result_says_how_many_were_left_out(monkeypatch, capsys):
    fake = FakeDocker([stopped("old", "2000-01-01T00:00:00Z")])
    monkeypatch.setattr("homelabnext.container_triage_collect.run_command", fake)
    assert main([]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["verdicts"] == []
    assert printed["left_out_long_stopped"] == 1
