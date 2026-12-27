# SPDX-License-Identifier: Apache-2.0
"""The parts of the fleet stop drill (tools/fleet_stop_drill.py) that need no process: CI's
``fleet-stop-drill`` job runs the drill itself."""

import os
import re
import signal
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import fleet_stop_drill as drill

NOW = datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)


def _results(**other):
    return dict.fromkeys(drill.CHECKS, (drill.PASS, "")) | {
        n.replace("_", "-"): (status, "why") for n, status in other.items()
    }


def test_every_check_is_a_method_of_the_drill():
    for name in drill.CHECKS:
        assert callable(getattr(drill.Drill, name.replace("-", "_"))), name


def test_a_check_that_could_not_be_measured_is_never_a_pass():
    results = _results(runs_cancelled=drill.UNMEASURED)
    assert drill.exit_code(results) == 3
    out = drill.record(results, 12.4, NOW)
    assert out["verified"] is False
    assert "last_verified" not in out and "last_failure" not in out
    assert out["checks"]["runs-cancelled"] == drill.UNMEASURED


def test_the_record_of_a_pass_and_of_a_failure():
    assert drill.exit_code(_results()) == 0
    out = drill.record(_results(), 12.4, NOW)
    assert (out["verified"], out["last_verified"], out["duration"]) == (
        True,
        "2030-01-02T03:04:05Z",
        12,
    )
    failed = _results(submits_refused=drill.FAIL, runs_cancelled=drill.UNMEASURED)
    assert drill.exit_code(failed) == 1
    out = drill.record(failed, 1, NOW)
    assert out["last_failure"] == "2030-01-02T03:04:05Z" and out["verified"] is False
    assert out["failure"] == "submits-refused: why"


def test_a_late_refusal_fails_unless_the_machine_was_slow_before_the_stop():
    d = drill.Drill.__new__(drill.Drill)
    d.seconds, d.left, d.control_s = {"submits-refused": 20.0}, {}, 0.2
    for name, error in (("submits-refused", AssertionError), ("runs-cancelled", AssertionError)):
        try:
            d.within(name)
        except error:
            continue
        raise AssertionError(f"{name} passed")
    d.control_s = drill.SLOW_CONTROL_S + 1
    try:
        d.within("submits-refused")
    except drill.Unmeasured:
        return
    raise AssertionError("a slow machine's late answer was judged")


def test_the_drill_tries_every_route_the_gateway_serves_a_caller_s_key_on():
    source = "".join(
        (ROOT / "orchestrator/internal/gateway" / name).read_text(encoding="utf-8")
        for name in ("server.go", "messages.go")
    )
    served = set(re.findall(r'"((?:GET|POST) /(?:v1/[a-z_/]+|metrics))"', source))
    tried = {f"{method} {path.partition('?')[0]}" for method, path, _, _ in drill.AGENT_ROUTES}
    assert "POST /v1/messages" in served and served == tried


@pytest.fixture
def work():
    """A work directory short enough for --work, which holds a Unix socket (tmp_path is not)."""
    with tempfile.TemporaryDirectory(prefix="fsd-", dir="/tmp") as top:
        yield Path(top) / "w"


def _sleeper(work: Path) -> subprocess.Popen:
    """A fake runtime as the controller starts it: a process group of its own."""
    pids = work / "controller" / "pids"
    pids.mkdir(parents=True, exist_ok=True)
    script = work / "controller" / "sleeper.py"
    script.write_text(drill.SLEEPER)
    proc = subprocess.Popen(
        [sys.executable, "-I", str(script), str(pids)],
        stdin=subprocess.DEVNULL,
        start_new_session=True,
    )
    end = time.monotonic() + 30
    while not (pids / str(proc.pid)).exists():
        assert time.monotonic() < end, "the sleeper did not come up"
        time.sleep(0.05)
    return proc


@pytest.mark.parametrize(("status", "code"), [(drill.PASS, 0), (drill.FAIL, 1)])
def test_nothing_of_the_drill_is_left_after_a_green_or_a_red_run(
    work, monkeypatch, capsys, status, code
):
    started = []
    bystander = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])

    def run_checks(self):
        started.extend(_sleeper(self.work) for _ in range(3))
        # a pid on file that is no longer a sleeper of this run is another's process now
        (self.work / "controller" / "pids" / str(bystander.pid)).write_text("")
        return dict.fromkeys(drill.CHECKS, (status, ""))

    monkeypatch.setattr(drill.Drill, "run_checks", run_checks)
    argv = ["run", "--controller", "c", "--gateway", "g", "--work", str(work)]
    try:
        assert drill.main(argv) == code
        for proc in started:
            assert proc.wait(timeout=10) == -signal.SIGKILL
        assert bystander.poll() is None, "a process that is no sleeper was ended"
    finally:
        for proc in [*started, bystander]:
            if proc.poll() is None:
                os.kill(proc.pid, signal.SIGKILL)
                proc.wait()
    out = capsys.readouterr().out
    for name in drill.CHECKS:
        assert re.search(rf"^{status}\s+{name}$", out, re.M), name


def test_a_drill_that_is_ended_from_outside_ends_what_it_started(work, monkeypatch):
    started = []

    def run_checks(self):
        self.work.mkdir(parents=True)
        self.spawn("gateway", [sys.executable, "-c", "import time; time.sleep(60)"])
        started.append(self.procs["gateway"])
        os.kill(os.getpid(), signal.SIGTERM)
        time.sleep(5)

    monkeypatch.setattr(drill.Drill, "run_checks", run_checks)
    before = signal.getsignal(signal.SIGTERM)
    with pytest.raises(SystemExit) as end:
        drill.main(["run", "--controller", "c", "--gateway", "g", "--work", str(work)])
    assert end.value.code == 143 and started[0].returncode == -signal.SIGKILL
    assert signal.getsignal(signal.SIGTERM) is before


def test_a_process_left_behind_turns_the_run_red(work, monkeypatch):
    monkeypatch.setattr(
        drill.Drill, "run_checks", lambda self: dict.fromkeys(drill.CHECKS, (drill.PASS, ""))
    )
    monkeypatch.setattr(drill.Drill, "left_behind", lambda self: [1])
    assert drill.main(["run", "--controller", "c", "--gateway", "g", "--work", str(work)]) == 1


def test_the_records_file_is_left_readable_by_the_user_it_is_for(tmp_path, monkeypatch):
    owned = []
    monkeypatch.setattr(drill.os, "geteuid", lambda: 0)
    monkeypatch.setattr(
        drill.os, "chown", lambda path, uid, gid: owned.append((path.name, uid, gid))
    )
    out = tmp_path / "rec.json"
    drill.keep_records(out, drill.record(_results(), 1, NOW), 4001, 4002)
    assert ("rec.json", 4001, 4002) in owned
    owned.clear()
    mine = out.stat()  # a lab's own file stays its owner's
    drill.keep_records(out, drill.record(_results(), 1, NOW), 4001, 4002)
    assert ("rec.json", mine.st_uid, mine.st_gid) in owned
