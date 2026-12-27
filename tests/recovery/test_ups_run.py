# SPDX-License-Identifier: Apache-2.0
"""The plan runner (ADR-0042 decision 9), replaying recorded upsd transcripts.  Nothing here can
stop a machine: the commands are a recorder, and starting any process fails the test."""

from __future__ import annotations

import json
import subprocess

import pytest
from upslab import DERIVED, STOP, Recorder, Rig, lab, make_plan, recorded, variables

from homelabnext.recovery import ups_plan, ups_run


@pytest.fixture(autouse=True)
def no_process(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError(f"a process was started: {a}")

    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)


@pytest.fixture(scope="module")
def plan(tmp_path_factory):
    return make_plan(
        lab(tmp_path_factory.mktemp("ups")),
        *("--monitor", "ups-a=main-1", "--monitor", "ups-b=sensor-1"),
        *("--stop-point", f"main-1={STOP}", "--stop-point", f"detonation-1={STOP}"),
    )


def entry(plan, host):
    return ups_plan.find(plan, host)[1]


def on_battery():
    return recorded("on-battery")


def online():
    return recorded("online")


def low():
    return recorded("online", "ups-b")  # recorded "OB DISCHRG LB"


def fixed(status="OB DISCHRG", runtime="180", charge="87"):
    var = variables(DERIVED / "on-battery-fixed-runtime.txt", "ups-a")
    var.update({"ups.status": status, "battery.runtime": runtime, "battery.charge": charge})
    return ups_run.reading(var)


ALL = [f"stop-file {STOP}", "guests", "halt"]


def test_on_battery_past_the_time_stops_the_fleet_then_the_guests_then_the_host(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "main-1"), [online(), on_battery()], commands=rec, on_battery_s=60)
    assert rig.polls(16) == "done"
    assert rec.calls == ALL


def test_the_low_battery_ups_of_the_online_transcript_triggers_in_order(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "detonation-1"), [low()], commands=rec)
    assert rig.polls(2) == "done"
    assert rec.calls == ALL
    assert rig.now <= rig.runner.s.poll_s  # a low battery does not wait


def test_the_healthy_ups_of_the_online_transcript_never_triggers(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "main-1"), [online()], commands=rec, on_battery_s=0)
    assert rig.polls(500) is None
    assert rec.calls == []


def test_one_poll_is_not_a_trigger(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "detonation-1"), [low(), online(), low(), online()], commands=rec)
    assert rig.polls(20) is None
    assert rec.calls == []


def test_an_unreadable_poll_neither_triggers_nor_resets(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "detonation-1"), [None], commands=rec)
    assert rig.polls(100) is None
    assert any("could not be read" in line for line in rig.log)
    rig = Rig(entry(plan, "detonation-1"), [low(), None], commands=rec)
    assert rig.polls(100) is None and rec.calls == []
    rig = Rig(entry(plan, "detonation-1"), [low(), None, None, low()], commands=rec)
    assert rig.polls(3) is None
    assert rig.polls(1) == "done"


@pytest.mark.parametrize("var", [{}, {"ups.status": "OFF"}, {"ups.status": ""}])
def test_a_status_that_says_nothing_about_the_line_is_not_a_reading(var):
    assert ups_run.reading(var) is None


def test_a_return_of_line_power_stops_it_and_says_what_was_done(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "main-1"), [low(), low(), online()], commands=rec)
    assert rig.polls(2) == "aborted"
    assert rec.calls == [f"stop-file {STOP}"]
    said = rig.log[-1]
    assert f"Already done: create {STOP}" in said
    assert "Not done: wait-secondaries, wait, guests, self" in said
    assert "until a person removes them" in said and "power it on" in said


def test_power_back_after_the_guests_leaves_the_host_up(plan):
    rec = Recorder()
    # trigger, then one look before each of wait-secondaries, wait, guests; then line power
    rig = Rig(entry(plan, "main-1"), [low(), low(), low(), low(), low(), online()], commands=rec)
    assert rig.polls(2) == "aborted"
    assert rec.calls == [f"stop-file {STOP}", "guests"]


def test_an_abort_counts_from_the_start_again(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "main-1"), [low(), low(), online(), low(), online()], commands=rec)
    assert rig.polls(2) == "aborted"
    rec.calls.clear()
    assert rig.polls(20) is None and rec.calls == []


def test_the_dry_run_is_the_default_and_touches_nothing(plan):
    rig = Rig(entry(plan, "main-1"), [low()])
    assert rig.polls(2) == "done"
    assert [line for line in rig.log if line.startswith("would ")] == [
        f"would create {STOP}",
        "would stop the guests",
        "would shut down this host",
    ]
    base = {"host": "x", "plan": "p", "upsd": "u", "user": "n", "password_file": "f"}
    assert ups_run.commands_for(base) is None
    for almost in ("true", 1, False):
        assert ups_run.commands_for({**base, "act": almost}) is None
    assert isinstance(ups_run.commands_for({**base, "act": True}), ups_run.SystemCommands)


def test_a_command_that_fails_is_said_and_the_rest_still_happens(plan):
    rec = Recorder(fail=f"stop-file {STOP}")
    rig = Rig(entry(plan, "main-1"), [low()], commands=rec)
    assert rig.polls(2) == "done"
    assert rec.calls == ALL
    assert any(line.startswith(f"FAILED to create {STOP}") for line in rig.log)
    rig = Rig(entry(plan, "main-1"), [low()], commands=Recorder(fail="halt"))
    assert rig.polls(2) == "failed"


def test_the_monitor_waits_for_the_others_even_on_a_low_battery_but_not_for_ever(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "main-1"), [low()], commands=rec, others=lambda: 1, monitor_wait_s=60)
    assert rig.polls(2) == "done"
    assert 60 <= rig.now <= 75 and rec.calls == ALL
    left = iter([1, 1, 0])
    rig = Rig(entry(plan, "main-1"), [low()], commands=Recorder(), others=lambda: next(left, 0))
    assert rig.polls(2) == "done" and rig.now <= 20


def test_a_later_wave_waits_its_turn(plan):
    rec = Recorder()
    step = next(s for s in entry(plan, "sensor-1")["steps"] if s["do"] == "wait")
    rig = Rig(entry(plan, "sensor-1"), [on_battery()], commands=rec, on_battery_s=10)
    assert rig.polls(10) == "done"
    assert step["wave"] == 1 and rig.now >= 10 + 5 + rig.runner.s.wave_wait_s


def test_a_stop_only_member_creates_its_file_and_nothing_else(tmp_path):
    p = make_plan(
        lab(tmp_path),
        *("--monitor", "ups-a=main-1", "--monitor", "ups-b=sensor-1"),
        *("--stop-point", f"bus-1={STOP}"),
    )
    rec = Recorder()
    rig = Rig(entry(p, "bus-1"), [low()], commands=rec)
    assert rig.polls(2) == "done"
    assert rec.calls == [f"stop-file {STOP}"]


# ---------------------------------------------------------------- the runtime that says nothing
def test_a_fixed_nominal_runtime_does_not_stop_a_host_during_a_short_outage(plan):
    rec = Recorder()
    before = fixed("OL")
    rig = Rig(entry(plan, "main-1"), [before, fixed()], commands=rec)
    assert rig.polls(100) is None  # 8 minutes on battery, "runtime 180" all along
    assert rec.calls == []
    assert [line for line in rig.log if "not evidence" in line] == [
        "battery.runtime 180 has not counted down on battery: not evidence; waiting on the "
        "time on battery and the low-battery flag"
    ]


def test_it_still_stops_on_time_and_on_the_low_battery_flag(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "main-1"), [fixed("OL"), fixed()], commands=rec)
    assert rig.polls(130) == "done"
    assert rig.log[1].startswith("battery.runtime 180") and "on battery too long" in rig.log[2]
    rig = Rig(
        entry(plan, "main-1"),
        [fixed("OL"), fixed("OB DISCHRG LB", charge="14")],
        commands=Recorder(),
    )
    assert rig.polls(3) == "done"


def test_a_number_that_differs_on_battery_but_never_moves_is_not_evidence(plan):
    rig = Rig(entry(plan, "main-1"), [fixed("OL", "200"), fixed()], commands=Recorder())
    assert rig.polls(100) is None


def test_a_runtime_that_counts_down_is_evidence(plan):
    readings = [online(), *[on_battery()] * 1] + [fixed(runtime=str(v)) for v in (400, 290, 280)]
    rig = Rig(entry(plan, "main-1"), readings, commands=Recorder())
    assert rig.polls(5) == "done"
    assert any("runtime below the threshold" in line for line in rig.log)


def test_a_runtime_that_stops_moving_is_no_longer_evidence(plan):
    readings = [fixed(runtime="900"), fixed(runtime="899"), fixed(runtime="250")]
    rig = Rig(entry(plan, "main-1"), readings, commands=Recorder(), stale_polls=1)
    assert rig.polls(50) is None


def test_on_line_no_runtime_and_no_flag_counts(plan):
    readings = [fixed("OL LB FSD", str(v)) for v in range(200, 100, -5)]
    rig = Rig(entry(plan, "main-1"), readings, commands=Recorder(), on_battery_s=0)
    assert rig.polls(40) is None


def test_a_missing_runtime_is_unknown_not_zero(plan):
    var = variables(DERIVED / "on-battery-fixed-runtime.txt", "ups-a")
    del var["battery.runtime"]
    assert ups_run.reading(var).runtime is None
    rig = Rig(entry(plan, "main-1"), [ups_run.reading(var)], commands=Recorder())
    assert rig.polls(100) is None


# ---------------------------------------------------------------- the command and upsd
def test_the_settings_refuse_what_they_do_not_know(tmp_path):
    base = {"host": "x", "plan": "p", "upsd": "u", "user": "n", "password_file": "f"}
    path = tmp_path / "c.json"
    for bad in ({"acting": True}, {"act": "yes"}, {"poll_s": 0}, {"halt_command": "off"}):
        path.write_text(json.dumps({**base, **bad}))
        with pytest.raises(ups_plan.PlanError):
            ups_run.load_config(str(path))
    path.write_text(json.dumps(base))
    assert ups_run.load_config(str(path))[1] == ups_run.Settings()


class Session:
    """In place of a upsd session: what the link asked, on which host."""

    def __init__(self, host, port, timeout, log):
        self.log = log
        log.append(f"connect {host}:{port}")

    def starttls(self, context):
        assert context.check_hostname and context.verify_mode
        self.log.append("starttls")

    def login(self, user, password):
        self.log.append(f"user {user}")

    def command(self, *words):
        self.log.append(" ".join(words))
        if words[:2] == ("LIST", "CLIENT"):
            return ["CLIENT ups-a localhost", "CLIENT ups-a host-b.example.com", "CLIENT ups-a ::1"]
        return ["OK"]

    def list_var(self, ups):
        return {"ups.status": "OL"}

    def renew(self, timeout):
        pass

    def close(self):
        self.log.append("close")


@pytest.mark.parametrize(("server", "tls"), [("ups.example.com", True), ("localhost", False)])
def test_upsd_is_reached_over_tls_unless_it_is_this_host(monkeypatch, server, tls):
    said: list[str] = []
    monkeypatch.setattr(ups_run.nut, "NutSession", lambda h, p, t: Session(h, p, t, said))
    link = ups_run.UpsdLink(server, "ups-a", "host-a", "pw", login=True)
    assert link.read() == ups_run.Reading(False, frozenset({"OL"}), None)
    assert link.others() == 1
    assert ("starttls" in said) is tls
    assert said.count("LOGIN ups-a") == 1


def test_a_server_that_fails_is_unreadable_not_an_answer(monkeypatch):
    def refuse(*a):
        raise ConnectionRefusedError

    monkeypatch.setattr(ups_run.nut, "NutSession", refuse)
    link = ups_run.UpsdLink("ups.example.com", "ups-a", "u", "pw", login=False)
    assert link.read() is None and link.others() is None


def test_without_a_guests_command_the_log_does_not_claim_the_guests_were_stopped(plan):
    class NoGuests(Recorder):
        def guests(self):
            return ups_run.SystemCommands([], []).guests()

    rig = Rig(entry(plan, "main-1"), [low()], commands=NoGuests())
    assert rig.polls(2) == "done"
    assert "left the guests to the host's own shutdown" in rig.log
    assert "stop the guests" not in rig.log


# ---------------------------------------------------------------- what is and is not evidence
def test_lb_from_a_fixed_runtime_with_a_full_battery_does_not_stop_the_host(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "main-1"), [fixed("OL"), fixed("OB DISCHRG LB")], commands=rec)
    assert rig.polls(100) is None and rec.calls == []
    assert len([line for line in rig.log if line.startswith("LB with battery.charge 87")]) == 1


@pytest.mark.parametrize(
    ("var", "believed"),
    [
        ({"battery.charge": "31"}, False),
        ({"battery.charge": "30"}, True),
        ({"battery.charge": "25", "battery.charge.low": "20"}, False),
        ({"battery.charge": "20", "battery.charge.low": "20"}, True),
        ({}, True),
    ],
)
def test_lb_counts_unless_the_charge_contradicts_it(var, believed):
    assert ups_run.reading({"ups.status": "OB LB", **var}).low_battery is believed


@pytest.mark.parametrize("flag", ["CAL", "TEST"])
def test_during_a_self_test_only_the_forced_shutdown_counts(plan, flag):
    test = fixed(f"OB {flag} LB", charge="5")
    rig = Rig(entry(plan, "main-1"), [test], commands=Recorder(), on_battery_s=0)
    assert rig.polls(200) is None
    down = [fixed(f"OB {flag}", str(v)) for v in (900, 200, 150, 100)]
    assert Rig(entry(plan, "main-1"), down, commands=Recorder()).polls(50) is None
    forced = fixed(f"OB {flag} FSD")
    assert Rig(entry(plan, "main-1"), [forced], commands=Recorder()).polls(2) == "done"


def test_a_runtime_that_lags_the_status_is_not_a_count_down(plan):
    readings = [fixed("OL", "1500"), fixed(runtime="1500"), fixed()]
    assert Rig(entry(plan, "main-1"), readings, commands=Recorder()).polls(100) is None


def test_a_runtime_that_reads_as_on_line_is_not_evidence(plan):
    readings = [fixed("OL", "200"), *(fixed(runtime=v) for v in ("260", "230", "200"))]
    assert Rig(entry(plan, "main-1"), readings, commands=Recorder()).polls(20) is None


def test_on_battery_wins_nothing_over_on_line():
    assert ups_run.reading({"ups.status": "OL OB LB"}).on_battery is False


def test_the_time_on_battery_goes_on_while_upsd_is_lost(plan):
    rec = Recorder()
    readings = [on_battery(), on_battery(), None]
    rig = Rig(entry(plan, "main-1"), readings, commands=rec, on_battery_s=60)
    assert rig.polls(16) == "done" and rec.calls == ALL
    rig = Rig(entry(plan, "main-1"), [on_battery(), None], commands=Recorder(), on_battery_s=60)
    assert rig.polls(100) is None  # read once only: nothing to go on
    readings = [on_battery(), on_battery(), None, online(), None]
    rig = Rig(entry(plan, "main-1"), readings, commands=Recorder(), on_battery_s=60)
    assert rig.polls(100) is None  # line power read again clears it


def test_a_lost_upsd_during_a_shutdown_is_not_line_power(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "main-1"), [low(), low(), None], commands=rec)
    assert rig.polls(2) == "done" and rec.calls == ALL


def test_others_that_cannot_be_counted_are_not_counted_as_gone(plan):
    rig = Rig(
        entry(plan, "main-1"),
        [low()],
        commands=Recorder(),
        others=lambda: None,
        monitor_wait_s=60,
    )
    assert rig.polls(2) == "done" and rig.now >= 60


def test_the_end_of_an_outage_says_what_a_person_has_to_do(plan):
    rig = Rig(entry(plan, "main-1"), [low(), online()], commands=Recorder())
    assert rig.polls(2) is None
    assert "power it on" in rig.log[-1] and "until a person removes them" in rig.log[-1]


class Killed(Exception):
    pass


def _kill_after(rig, polls):
    def sleep(seconds):
        rig.now += seconds
        if rig.now > polls * 5:
            raise Killed

    rig.runner.sleep = sleep


def test_a_halting_host_stays_logged_in_until_it_is_killed(plan):
    rec = Recorder()
    rig = Rig(entry(plan, "detonation-1"), [low()], commands=rec)
    _kill_after(rig, 50)
    with pytest.raises(Killed):
        rig.runner.run()
    assert rec.calls == ALL


def test_a_stop_only_runner_goes_on_watching(tmp_path):
    p = make_plan(
        lab(tmp_path),
        *("--monitor", "ups-a=main-1", "--monitor", "ups-b=sensor-1"),
        *("--stop-point", f"bus-1={STOP}"),
    )
    rec = Recorder()
    rig = Rig(entry(p, "bus-1"), [low(), low(), online(), low(), low(), online()], commands=rec)
    _kill_after(rig, 30)
    with pytest.raises(Killed):
        rig.runner.run()
    assert rec.calls == [f"stop-file {STOP}"] * 2


class Refusing(Session):
    refuse_from = 1

    def command(self, *words):
        if words[0] == "LOGIN":
            self.log.append("LOGIN")
            if self.log.count("LOGIN") >= self.refuse_from:
                return ["NO"]
        return super().command(*words)


def test_a_refused_login_is_loud_and_not_an_unreadable_ups(monkeypatch, tmp_path, capsys):
    said: list[str] = []
    monkeypatch.setattr(ups_run.nut, "NutSession", lambda h, p, t: Refusing(h, p, t, said))
    link = ups_run.UpsdLink("localhost", "ups-a", "host-a", "pw", login=True)
    with pytest.raises(ups_run.LoginRefused, match="refuses the login"):
        link.read()


def test_the_check_logs_in_as_the_runner_does(monkeypatch, plan, tmp_path, capsys):
    said: list[str] = []
    monkeypatch.setattr(ups_run.nut, "NutSession", lambda h, p, t: Refusing(h, p, t, said))
    (tmp_path / "plan.json").write_text(json.dumps(plan))
    pw = tmp_path / "pw"
    pw.write_text("fake-password-0123456789")
    pw.chmod(0o600)
    config = tmp_path / "c.json"
    base = {"host": "detonation-1", "plan": str(tmp_path / "plan.json"), "upsd": "localhost"}
    config.write_text(json.dumps({**base, "user": "u", "password_file": str(pw)}))
    assert ups_run.main(["--config", str(config), "--check"]) == 1
    assert "refuses the login" in capsys.readouterr().err
    assert ups_run.main(["--config", str(config)]) == 2


def test_a_login_refused_in_the_middle_of_an_outage_does_not_end_the_runner(monkeypatch):
    said: list[str] = []

    class Later(Refusing):
        refuse_from = 2

    monkeypatch.setattr(ups_run.nut, "NutSession", lambda h, p, t: Later(h, p, t, said))
    link = ups_run.UpsdLink("localhost", "ups-a", "host-a", "pw", login=True)
    assert link.read() is not None
    link.close()
    assert link.read() is None


@pytest.mark.parametrize("key", ["on_battery_s", "monitor_wait_s", "runtime_below_s"])
def test_a_negative_setting_is_refused(tmp_path, key):
    base = {"host": "x", "plan": "p", "upsd": "u", "user": "n", "password_file": "f"}
    path = tmp_path / "c.json"
    path.write_text(json.dumps({**base, key: -1}))
    with pytest.raises(ups_plan.PlanError):
        ups_run.load_config(str(path))


def test_the_stop_file_is_never_written_through_a_link_or_over_a_file(tmp_path):
    commands = ups_run.SystemCommands([], [])
    link = tmp_path / "stop"
    link.symlink_to(tmp_path / "elsewhere")
    commands.stop_file(str(link))
    assert not (tmp_path / "elsewhere").exists()
    held = tmp_path / "held"
    held.write_text("x")
    held.chmod(0o400)
    commands.stop_file(str(held))
    assert held.read_text() == "x"
    commands.stop_file(str(tmp_path / "dir" / "stop"))
    assert (tmp_path / "dir" / "stop").is_file()


@pytest.mark.parametrize(
    ("line", "battery"),
    [
        ("2460", ("1500", "180")),  # one step down on battery is not counting down
        ("1500", ("1500", "900", "180")),  # the step off the on-line value is not one of the two
    ],
)
def test_it_takes_two_steps_down_on_battery(plan, line, battery):
    readings = [fixed("OL", line), *(fixed(runtime=v) for v in battery)]
    assert Rig(entry(plan, "main-1"), readings, commands=Recorder()).polls(20) is None
