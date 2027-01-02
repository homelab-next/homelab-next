# SPDX-License-Identifier: Apache-2.0
"""The session dispatcher (modules/orchestration/roles/orchestration/files/hnx-session-dispatch)
and the job side of its run file (``hnx-dispatch-read``), run as the controller's exec runner runs
the dispatcher (the session's HNX_* variables, the task on stdin, its own process group) against a
stand-in systemctl that plays a oneshot job unit whose first step is the real reader:

* an agent's session starts exactly its declared unit ``hnx-<set>@<job>-<lane>.service`` with
  ``start --wait``, after writing the run file the job reads itself, answers the unit's result and
  the part of the unit's log this run appended, and removes the run file when the run ends;
* a failed unit is exit 1 with its status and a ``reset-failed``; a unit already running is exit
  75 and is never started a second time; a cancel (SIGTERM to the group, twice) queues the stop
  with ``--no-block`` and still resets the failed state; a systemctl that hangs is a JSON answer;
* two sessions of the same instance run one after the other, never merged into one run; a set
  declared ``overlap: skip`` instead answers the second ``skipped`` (exit 0) at once, never waiting;
* an unknown agent, a lane or run id that could not be a unit's or a file's name, a task over the
  bound and a table that its reader could rewrite are refused before anything is started;
* the reader refuses a link, a directory, a FIFO, a hard link, a file of another owner, an oversized
  or foreign run file (each content check on its own) and a dispatch id consumed before, reads
  nothing of what it refuses, and prunes consumed markers past the keep window; a run's retries
  share its run id and each runs (the replay key is the dispatch id).
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import signal
import stat
import subprocess
import sys
import time
import types
from pathlib import Path
from unittest import mock

import pytest

#: a unit instance's name ("<template>@<instance>"), built so no literal reads as an address
U = "{}@{}".format
ROOT = Path(__file__).resolve().parents[2]
FILES = ROOT / "modules/orchestration/roles/orchestration/files"
DISPATCH = FILES / "hnx-session-dispatch"
READER = FILES / "hnx-dispatch-read"

# A oneshot unit, played by files under STATE: "active" is what is-active says (else the unit's
# state); a start runs the job's first step, the real reader, as the job would (its own process,
# its own checks), appends what it read to the unit's log, waits while "block" exists (until
# "release" or a stop), and ends with the status in "rc" (or the reader's refusal).
FAKE = r"""
import json, os, subprocess, sys, time
STATE = {state!r}
args = [a for a in sys.argv[1:] if a != "--no-ask-password"]
open(os.path.join(STATE, "calls.log"), "a").write(" ".join(args) + "\n")
def read(name, default=""):
    try:
        return open(os.path.join(STATE, name)).read().strip()
    except OSError:
        return default
def write(name, text):
    open(os.path.join(STATE, name), "w").write(text)
verb, unit = args[0], args[-1]
if verb == "show" and os.path.exists(os.path.join(STATE, "hang")):
    time.sleep(30)
if verb == "is-active":
    state = read("active") or read("state", "inactive")
    print(state)
    sys.exit(0 if state == "active" else 3)
if verb == "start":
    inst = unit.split("@", 1)[1].rsplit(".", 1)[0]
    s = unit.split("@")[0][4:]
    log = os.path.join({logs!r}, s, inst + ".log")
    r = subprocess.run([sys.executable, "-I", {reader!r}, "--dir", os.path.join({runs!r}, s),
                        "--instance", inst, "--owner-uid", str(os.getuid()),
                        "--consumed-dir", os.path.join(STATE, "consumed")],
                       capture_output=True, text=True)
    if r.returncode:
        open(log, "a").write(r.stderr)
        write("status", "1"); write("state", "failed")
        sys.exit(1)
    run = json.loads(r.stdout)
    with open(log, "a") as f:
        f.write("job " + run["job"] + " lane " + run["lane"] + " run " + run["run_id"] + "\n")
        f.write(read("says") + "\n" if read("says") else "")
    deadline = time.time() + 20
    while os.path.exists(os.path.join(STATE, "block")) and time.time() < deadline:
        if os.path.exists(os.path.join(STATE, "release")) or os.path.exists(os.path.join(STATE, "stopped")):
            break
        time.sleep(0.02)
    rc = 1 if os.path.exists(os.path.join(STATE, "stopped")) else int(read("rc", "0"))
    write("status", str(rc))
    write("state", "failed" if rc else "inactive")
    sys.exit(rc)
if verb == "show":
    rc = int(read("status", "0"))
    print("ActiveState=" + read("state", "inactive"))
    print("Result=" + ("success" if rc == 0 else "exit-code"))
    print("ExecMainStatus=" + str(rc))
    print("ExecMainCode=1")
    sys.exit(0)
if verb == "stop":  # a oneshot stopped mid-run ends failed (its process was signalled)
    write("stopped", "")
    write("state", "failed")
    write("status", "143")
    sys.exit(0)
if verb == "reset-failed":
    write("state", "inactive")
    sys.exit(0)
sys.exit(1)
"""


class Rig:
    """A dispatch table, its directories, a stand-in systemctl and the dispatcher's invocation."""

    def __init__(self, tmp: Path):
        self.tmp = tmp
        self.state = tmp / "state"
        self.dispatch = tmp / "var" / "dispatch"
        self.runs = tmp / "var" / "hnx-dispatch"
        self.logs = tmp / "log" / "hnx-jobs"
        for d in (self.state / "consumed", self.dispatch / "cti", self.logs / "cti"):
            d.mkdir(parents=True)
        (self.runs / "cti").mkdir(parents=True)
        (self.runs / "cti").chmod(0o2750)
        self.systemctl = tmp / "systemctl"
        self.systemctl.write_text(
            f"#!{sys.executable}\n"
            + FAKE.format(
                state=str(self.state), runs=str(self.runs), logs=str(self.logs), reader=str(READER)
            )
        )
        self.systemctl.chmod(0o755)
        self.table = tmp / "dispatch.json"
        self.write_table()

    def write_table(self, **over):
        doc = {
            "version": 2,
            "dispatch_dir": str(self.dispatch),
            "run_root": str(self.runs),
            "systemctl": str(self.systemctl),
            "units": {
                "cti": {
                    "jobs": {
                        "cti-hourly": "fresh",
                        "cti-publish": "publish",
                        "cti-podcast": "podcast",
                    },
                    "lanes": ["real", "shadow"],
                    "log_dir": str(self.logs / "cti"),
                },
                "voice": {
                    "jobs": {"voice-check": "check"},
                    "lanes": ["shadow"],
                    "log_dir": str(self.logs / "voice"),
                },
            },
        }
        doc.update(over)
        self.table.write_text(json.dumps(doc))
        self.table.chmod(0o640)

    def env(self, agent="cti-hourly", lane="real", run_id="run-0001"):
        env = {"PATH": "/usr/bin:/bin"}
        for k, v in (("HNX_AGENT_KEY", agent), ("HNX_LANE", lane), ("HNX_RUN_ID", run_id)):
            if v is not None:
                env[k] = v
        return env

    def argv(self, owner=None, timeout=None):
        a = [sys.executable, "-I", str(DISPATCH), "--table", str(self.table),
             "--table-owner", str(os.getuid() if owner is None else owner)]  # fmt: skip
        return a + (["--systemctl-timeout", str(timeout)] if timeout else [])

    def run(self, task="the task", owner=None, timeout=None, **env):
        return subprocess.run(
            self.argv(owner, timeout), input=task, capture_output=True, text=True,
            env=self.env(**env), timeout=60, check=False,
        )  # fmt: skip

    def start(self, task="", **env):
        """The dispatcher in its own process group, as the exec runner starts a session, with the
        task written to its stdin and closed (stdin is then None: communicate() never touches it)."""
        p = subprocess.Popen(
            self.argv(), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, env=self.env(**env), start_new_session=True,
        )  # fmt: skip
        p.stdin.write(task)
        p.stdin.close()
        p.stdin = None
        return p

    def calls(self) -> list[str]:
        p = self.state / "calls.log"
        return p.read_text().splitlines() if p.exists() else []

    def set(self, name, text=""):
        (self.state / name).write_text(text)

    def wait_for(self, pred, what, timeout=15.0):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if pred():
                return
            time.sleep(0.02)
        raise AssertionError(f"timed out waiting for {what}: calls {self.calls()}")


SHOW = "show --property=ActiveState,Result,ExecMainStatus,ExecMainCode"


@pytest.fixture
def rig(tmp_path) -> Rig:
    return Rig(tmp_path)


def test_a_session_starts_its_unit_which_reads_its_own_run_file_then_the_file_is_gone(rig):
    unit = U("hnx-cti", "fresh-real.service")
    (rig.logs / "cti" / "fresh-real.log").write_text("an older run's line\n")
    r = rig.run(task="refresh the feeds\n" + "x" * (60 << 10))
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["outcome"] == "done" and out["unit"] == unit and out["result"] == "success"
    assert out["exec_main_status"] == "0" and out["start_status"] == 0
    assert out["run_id"] == "run-0001" and out["lane"] == "real" and out["job"] == "fresh"
    # the job read its run file itself; only what this run appended is the answer
    assert out["log_tail"] == "job fresh lane real run run-0001\n"
    assert rig.calls() == [f"is-active {unit}", f"start --wait {unit}", f"{SHOW} {unit}"]
    # the run file is gone once the run ended: nothing is left to replay
    assert out["run_file_removed"] is True
    assert list((rig.runs / "cti").iterdir()) == []
    assert [m.name for m in (rig.state / "consumed").iterdir()] == [out["dispatch_id"]]
    assert re.fullmatch(r"[0-9a-f]{32}", out["dispatch_id"])
    assert r.stderr == ""


def test_the_run_file_is_group_readable_in_the_setgid_directory_while_the_unit_runs(rig):
    rig.set("block")
    p = rig.start(task="t")
    run = rig.runs / "cti" / "fresh-real.json"
    rig.wait_for(run.exists, "the run file")
    st = run.stat()
    assert stat.S_IMODE(st.st_mode) == 0o640 and st.st_nlink == 1
    assert st.st_gid == (rig.runs / "cti").stat().st_gid  # the set's group, by the setgid directory
    assert json.loads(run.read_text())["task"] == "t"
    rig.set("release")
    p.communicate(timeout=30)
    assert p.returncode == 0 and not run.exists()


def test_the_lane_is_the_instance_s_last_part(rig):
    r = rig.run(agent="cti-publish", lane="shadow", run_id="b7e1:shadow.2")
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["unit"] == U("hnx-cti", "publish-shadow.service")
    assert f"start --wait {U('hnx-cti', 'publish-shadow.service')}" in rig.calls()


def test_a_failed_unit_is_exit_1_with_its_status_and_its_failed_state_is_reset(rig):
    unit = U("hnx-cti", "fresh-real.service")
    rig.set("rc", "3")
    r = rig.run()
    assert r.returncode == 1 and r.stdout == ""
    out = json.loads(r.stderr)
    assert out["outcome"] == "failed" and out["result"] == "exit-code"
    assert out["exec_main_status"] == "3" and out["reset_failed"] is True
    assert (
        out["log_tail"] == "job fresh lane real run run-0001\n" and out["run_file_removed"] is True
    )
    assert rig.calls()[-1] == f"reset-failed {unit}"
    # a unit left failed starts again: the next run is a new start, not a refusal
    rig.set("rc", "0")
    assert rig.run(run_id="run-0002").returncode == 0


@pytest.mark.parametrize(
    "log, why",
    [
        ("", ""),
        ("step 1 started\n\n", "step 1 started"),
        (
            "INFO x: 200 OK\nERROR main: five questions  in a row failed\nINFO done\n"
            "run: step 1 failed with exit status 1\nengine stopped\n",
            "ERROR main: five questions in a row failed | run: step 1 failed with exit status 1",
        ),
        ("a terror of a day\nlast line\n", "last line"),
        ("ValueError: " + "x" * 600 + "\n", "ValueError: " + "x" * 202 + "..."),
    ],
)
def test_a_failure_s_last_field_is_the_job_s_own_reason(rig, log, why):
    rig.set("rc", "1")
    rig.set("says", log)
    r = rig.run()
    out = json.loads(r.stderr)
    assert out["why"] == (why or "job fresh lane real run run-0001")
    assert len(out["why"]) <= 220
    # the controller keeps the answer's end: the field stands last, whole
    assert r.stderr.endswith(f'"why": {json.dumps(out["why"])}}}\n') and len(out["why"]) + 12 < 300


def _load_dispatch():
    # compiled here, not imported from its path: an import leaves a __pycache__ in the role's files
    mod = types.ModuleType("hnx_session_dispatch")
    mod.__file__ = str(DISPATCH)
    exec(compile(DISPATCH.read_text(), str(DISPATCH), "exec"), mod.__dict__)
    return mod


def test_a_failure_finds_its_cause_before_a_long_ordinary_tail(rig):
    cause = "cve: ERROR -- 1 read(s) lost a part, so this run is incomplete"
    closing = (
        "hnx-cti-run: cve-real: step 1 failed with exit status 1; the steps after it did not run"
    )
    filler = "INFO GET https://example.test/item 200 OK\n" * 600  # > 16 KiB tail_bytes
    rig.set("rc", "1")
    rig.set("says", f"{cause}\n{filler}{closing}\n")
    r = rig.run()
    assert r.returncode == 1
    out = json.loads(r.stderr)
    assert cause not in out["log_tail"]
    assert out["why"] == f"{cause} | {closing}"
    assert len(out["why"]) <= 220


def test_a_failure_keeps_two_causes_ahead_of_a_closing_sentence(rig):
    first = "cve: ERROR -- feed timeout on part 1"
    second = "cve: ERROR -- 1 read(s) lost a part, so this run is incomplete"
    closing = (
        "hnx-cti-run: cve-real: step 1 failed with exit status 1; the steps after it did not run"
    )
    rig.set("rc", "1")
    rig.set("says", f"{first}\nINFO continuing\n{second}\n{closing}\n")
    r = rig.run()
    out = json.loads(r.stderr)
    assert out["why"] == f"{first} | {second}"


def test_a_failure_with_only_a_closing_sentence_keeps_it(rig):
    closing = (
        "hnx-cti-run: cve-real: step 1 failed with exit status 1; the steps after it did not run"
    )
    rig.set("rc", "1")
    rig.set("says", f"INFO starting\n{closing}\n")
    r = rig.run()
    out = json.loads(r.stderr)
    assert out["why"] == closing


def test_a_failure_ignores_errors_from_an_earlier_run_before_the_offset(rig):
    (rig.logs / "cti" / "fresh-real.log").write_text("ERROR from an earlier run\n")
    rig.set("rc", "1")
    rig.set("says", "INFO this run wrote no error\n")
    r = rig.run()
    out = json.loads(r.stderr)
    assert out["why"] == "INFO this run wrote no error"
    assert "earlier run" not in out["why"]


def test_a_failure_scan_is_bounded_from_the_end_of_the_log(tmp_path):
    mod = _load_dispatch()
    log = tmp_path / "job.log"
    filler = "INFO ordinary request line 200 OK\n" * 100
    log.write_text("ERROR outside the scan bound\n" + filler)
    with mock.patch.object(mod, "MAX_WHY_SCAN_BYTES", 1024):
        assert mod.why_failed_from_log(str(log), 0) == "INFO ordinary request line 200 OK"
        log.write_text(
            "ERROR outside the scan bound\n"
            + filler
            + "ERROR inside the scan bound\n"
            + "INFO trailing line\n" * 10
        )
        assert mod.why_failed_from_log(str(log), 0) == "ERROR inside the scan bound"


def test_a_failure_scan_cuts_an_endless_line_while_reading(tmp_path):
    mod = _load_dispatch()
    log = tmp_path / "endless.log"
    log.write_bytes(b"ERROR before endless\n" + b"x" * (200 << 10))
    assert mod.why_failed_from_log(str(log), 0) == "ERROR before endless"
    log.write_bytes(b"ValueError: " + b"x" * (200 << 10))
    assert mod.why_failed_from_log(str(log), 0) == "ValueError: " + "x" * 202 + "..."
    log.write_bytes(b"a" * (mod.MAX_WHY_LINE_BYTES + 100) + b" ERROR past cut\nlast line\n")
    assert mod.why_failed_from_log(str(log), 0) == "last line"


def test_a_failure_falls_back_to_the_tail_when_the_log_cannot_be_scanned(tmp_path):
    mod = _load_dispatch()
    tail = "ERROR from tail\n"
    missing = tmp_path / "missing.log"
    assert mod.why_failed_from_log(str(missing), 0, tail) == "ERROR from tail"
    log = tmp_path / "short.log"
    log.write_text("ERROR in truncated file\n")
    assert mod.why_failed_from_log(str(log), 1000, tail) == "ERROR from tail"
    offset, ident = mod.log_mark(str(log))
    rotated = tmp_path / "rotated.log"
    rotated.write_text("ERROR in new file after rotation\n" + "INFO ok\n" * 10)
    os.replace(rotated, log)
    assert mod.why_failed_from_log(str(log), offset, tail, ident) == "ERROR from tail"


def test_a_run_s_retries_share_its_run_id_and_each_runs(rig):
    # the controller keeps the run id across a run's attempts and failovers: never a replay
    first, second = rig.run(), rig.run()
    assert first.returncode == 0 and second.returncode == 0, second.stderr
    ids = {json.loads(first.stdout)["dispatch_id"], json.loads(second.stdout)["dispatch_id"]}
    assert len(ids) == 2
    assert sorted(m.name for m in (rig.state / "consumed").iterdir()) == sorted(ids)


def test_a_start_with_no_dispatcher_finds_nothing_and_a_re_presented_run_file_is_refused(rig):
    unit = U("hnx-cti", "fresh-real.service")
    run = rig.runs / "cti" / "fresh-real.json"
    rig.set("block")
    p = rig.start(task="t")
    rig.wait_for(run.exists, "the run file")
    rig.wait_for(lambda: f"start --wait {unit}" in rig.calls(), "the start")
    kept = run.read_bytes()  # a copy of the run file, as a replay would present it
    rig.set("release")
    p.communicate(timeout=30)
    assert p.returncode == 0 and not run.exists()
    (rig.state / "block").unlink()
    fake = [str(rig.systemctl), "start", "--wait", unit]
    log = rig.logs / "cti" / "fresh-real.log"
    # a start by hand after the run: the run file is gone, the job refuses
    assert subprocess.run(fake, check=False).returncode == 1
    assert "cannot be opened" in log.read_text()
    # the same run file presented again (same dispatch id): refused as consumed
    run.write_bytes(kept)
    run.chmod(0o640)
    assert subprocess.run(fake, check=False).returncode == 1
    assert "was consumed before" in log.read_text()


def test_a_unit_already_running_is_a_wait_and_is_never_started_twice(rig):
    rig.set("active", "active")
    r = rig.run()
    assert r.returncode == 75
    out = json.loads(r.stderr)
    assert out["outcome"] == "busy" and out["active_state"] == "active"
    assert rig.calls() == [f"is-active {U('hnx-cti', 'fresh-real.service')}"]
    assert list((rig.runs / "cti").iterdir()) == []


def test_a_cancel_queues_the_stop_resets_the_failed_state_and_survives_a_second_signal(rig):
    unit = U("hnx-cti", "podcast-real.service")
    rig.set("block")
    p = rig.start(task="t", agent="cti-podcast")
    rig.wait_for(lambda: f"start --wait {unit}" in rig.calls(), "the start")
    os.killpg(p.pid, signal.SIGTERM)  # the runner's cancel: SIGTERM to the session's group
    os.killpg(p.pid, signal.SIGTERM)  # and a second one while the cancel is handled
    _, err = p.communicate(timeout=30)
    assert p.returncode == 143, err
    out = json.loads(err)
    assert out["outcome"] == "cancelled" and out["started"] is True and out["stop_status"] == 0
    assert out["reset_failed"] is True and out["run_file_removed"] is True
    calls = rig.calls()
    assert f"stop --no-block {unit}" in calls and calls[-1] == f"reset-failed {unit}"
    assert list((rig.runs / "cti").iterdir()) == []


def test_a_cancel_before_the_start_starts_nothing(rig):
    lock = rig.dispatch / "cti" / "fresh-real.lock"
    with open(lock, "w") as held:
        fcntl.flock(held, fcntl.LOCK_EX)  # another session of this instance holds it
        p = rig.start()
        time.sleep(0.3)
        os.killpg(p.pid, signal.SIGTERM)
        _, err = p.communicate(timeout=30)
    assert p.returncode == 143
    assert json.loads(err)["started"] is False
    assert rig.calls() == [] and list((rig.runs / "cti").iterdir()) == []


def test_a_systemctl_that_hangs_is_still_one_json_answer(rig):
    rig.set("hang")
    r = rig.run(timeout=1)
    assert r.returncode == 0, r.stderr  # start --wait succeeded; show timed out
    out = json.loads(r.stdout)
    assert out["outcome"] == "done" and out["result"] == ""


def test_two_sessions_of_one_instance_run_one_after_the_other(rig):
    unit = U("hnx-cti", "fresh-real.service")
    rig.set("block")
    first = rig.start(run_id="run-a")
    rig.wait_for(lambda: f"start --wait {unit}" in rig.calls(), "the first start")
    second = rig.start(run_id="run-b")
    time.sleep(0.5)
    assert second.poll() is None
    assert rig.calls().count(f"start --wait {unit}") == 1  # the second waits, never merges
    (rig.state / "block").unlink()
    rig.set("release")
    out_a, _ = first.communicate(timeout=30)
    out_b, _ = second.communicate(timeout=30)
    assert first.returncode == 0 and second.returncode == 0
    assert rig.calls() == [f"is-active {unit}", f"start --wait {unit}", f"{SHOW} {unit}"] * 2
    assert json.loads(out_a)["log_tail"] == "job fresh lane real run run-a\n"
    assert json.loads(out_b)["log_tail"] == "job fresh lane real run run-b\n"


def test_a_set_that_skips_overlaps_coalesces_a_second_session_and_never_waits(rig):
    """overlap: skip (a scheduled job): a session that finds its instance's run in progress answers
    "skipped" at once with exit 0, never waiting behind it (a wait holds a controller slot and its
    attempt ceiling runs while it waits) and never starting or stopping the unit."""
    unit = U("hnx-cti", "fresh-real.service")
    rig.write_table(units={"cti": {"jobs": {"cti-hourly": "fresh"}, "lanes": ["real"],
                                   "log_dir": str(rig.logs / "cti"), "overlap": "skip"}})  # fmt: skip
    rig.set("block")
    first = rig.start(run_id="run-a")
    rig.wait_for(lambda: f"start --wait {unit}" in rig.calls(), "the first start")
    second = rig.run(run_id="run-b")
    assert second.returncode == 0, second.stderr
    out = json.loads(second.stdout)
    assert out["outcome"] == "skipped" and out["unit"] == unit and out["run_id"] == "run-b"
    assert rig.calls() == [f"is-active {unit}", f"start --wait {unit}"]  # nothing of the second's
    run = json.loads((rig.runs / "cti" / "fresh-real.json").read_text())
    assert run["run_id"] == "run-a"  # the run in progress keeps its run file
    (rig.state / "block").unlink()
    rig.set("release")
    out_a, _ = first.communicate(timeout=30)
    assert first.returncode == 0 and json.loads(out_a)["outcome"] == "done"


def test_a_set_that_skips_overlaps_still_runs_when_nothing_is_in_progress(rig):
    unit = U("hnx-cti", "fresh-real.service")
    rig.write_table(units={"cti": {"jobs": {"cti-hourly": "fresh"}, "lanes": ["real"],
                                   "log_dir": str(rig.logs / "cti"), "overlap": "skip"}})  # fmt: skip
    r = rig.run()
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["outcome"] == "done"
    assert rig.calls() == [f"is-active {unit}", f"start --wait {unit}", f"{SHOW} {unit}"]


def test_an_unknown_overlap_is_refused_before_anything_starts(rig):
    rig.write_table(units={"cti": {"jobs": {"cti-hourly": "fresh"}, "lanes": ["real"],
                                   "log_dir": str(rig.logs / "cti"), "overlap": "restart"}})  # fmt: skip
    r = rig.run()
    assert r.returncode == 2
    assert json.loads(r.stderr)["outcome"] == "refused" and "overlap" in r.stderr
    assert rig.calls() == []


def test_a_missing_log_is_said_and_the_result_still_answered(rig):
    rig.write_table(units={"cti": {"jobs": {"cti-hourly": "fresh"}, "lanes": ["real"],
                                   "log_dir": str(rig.tmp / "nowhere")}})  # fmt: skip
    r = rig.run()
    assert r.returncode == 0, r.stderr
    out = json.loads(r.stdout)
    assert out["log_tail"] == "" and "cannot be read" in out["log_note"]


REFUSED = [
    ("unknown agent", {"agent": "cti-nothing"}, None),
    ("no agent", {"agent": None}, None),
    ("lane", {"lane": "prod"}, None),
    ("lane the set does not run", {"agent": "voice-check", "lane": "real"}, None),
    ("run id with a newline", {"run_id": "run\nHNX_X=1"}, None),
    ("run id with a path", {"run_id": "../../etc/x"}, None),
    ("task over the bound", {}, "task"),
    ("table of another owner", {}, "owner"),
    ("group-writable table", {}, "mode"),
    ("table a link", {}, "link"),
    ("table of another version", {}, "version"),
]


@pytest.mark.parametrize("case,env,table", REFUSED, ids=[c for c, _, _ in REFUSED])
def test_a_refusal_starts_nothing(rig, case, env, table):
    owner, task = None, "the task"
    if table == "owner":
        owner = os.getuid() + 1
    elif table == "mode":
        rig.table.chmod(0o660)
    elif table == "link":
        real = rig.tmp / "real.json"
        rig.table.rename(real)
        rig.table.symlink_to(real)
    elif table == "version":
        rig.write_table(version=1)
    elif table == "task":
        task = "x" * ((64 << 10) + 1)  # refused whole, never cut short
    r = rig.run(task=task, owner=owner, **env)
    assert r.returncode == 2, r.stdout + r.stderr
    assert json.loads(r.stderr)["outcome"] == "refused"
    assert rig.calls() == [] and r.stdout == ""
    assert list((rig.runs / "cti").iterdir()) == []


# ----------------------------------------------------------------------------- the job's reader


#: the reader's clock in these tests (injected with --now): 2027-01-15T08:00:00Z
NOW = 1_800_000_000


def stamp(offset_seconds: float = 0) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(NOW + offset_seconds))


DISPATCH_ID = "0123456789abcdef" * 2


def run_doc(**over) -> dict:
    doc = {"version": 2, "dispatch_id": DISPATCH_ID, "run_id": "r-1", "lane": "real",
           "agent_key": "cti-hourly", "job": "fresh", "unit": U("hnx-cti", "fresh-real.service"),
           "task": "t", "dispatched_at": stamp()}  # fmt: skip
    doc.update(over)
    return doc


def read_run(tmp: Path, owner_uid=None):
    (tmp / "consumed").mkdir(exist_ok=True)
    return subprocess.run(
        [sys.executable, "-I", str(READER), "--dir", str(tmp / "cti"), "--instance", "fresh-real",
         "--owner-uid", str(os.getuid() if owner_uid is None else owner_uid),
         "--consumed-dir", str(tmp / "consumed"), "--now", str(NOW)],
        capture_output=True, text=True, timeout=30, check=False,
    )  # fmt: skip


@pytest.fixture
def runs(tmp_path) -> Path:
    (tmp_path / "cti").mkdir()
    return tmp_path


def test_the_reader_returns_a_good_run_file_once(runs):
    (runs / "cti" / "fresh-real.json").write_text(json.dumps(run_doc()))
    (runs / "cti" / "fresh-real.json").chmod(0o640)
    r = read_run(runs)
    assert r.returncode == 0, r.stderr
    assert json.loads(r.stdout)["dispatch_id"] == DISPATCH_ID
    assert [m.name for m in (runs / "consumed").iterdir()] == [DISPATCH_ID]
    again = read_run(runs)
    assert again.returncode == 1 and "consumed before" in again.stderr and again.stdout == ""


SECRET = "the-secret-content-of-a-file-only-the-job-user-reads"


def plant(runs: Path, kind: str) -> None:
    path = runs / "cti" / "fresh-real.json"
    target = runs / "elsewhere.json"
    target.write_text(json.dumps(run_doc(task=SECRET)))
    target.chmod(0o640)
    content = {
        "job only": {"job": "publish"},
        "lane only": {"lane": "shadow"},
        "unit only": {"unit": U("hnx-tts", "fresh-real.service")},
        "bad run id": {"run_id": "../x"},
        "bad dispatch id": {"dispatch_id": "ABC"},
        "dispatched too long ago": {"dispatched_at": stamp(-40 * 86400)},
        "dispatched in the future": {"dispatched_at": stamp(2 * 86400)},
        "version 1": {"version": 1},
    }
    if kind in content:
        path.write_text(json.dumps(run_doc(task=SECRET, **content[kind])))
    elif kind == "symlink":
        path.symlink_to(target)
    elif kind == "directory":
        path.mkdir()
        (path / "x").write_text(SECRET)
    elif kind == "fifo":
        os.mkfifo(path)
    elif kind == "hardlink":
        os.link(target, path)
    elif kind == "socket":
        import socket

        s = socket.socket(socket.AF_UNIX)
        with contextlib.chdir(path.parent):  # a relative name: sun_path is limited
            s.bind(path.name)
    elif kind == "writable":
        path.write_text(json.dumps(run_doc(task=SECRET)))
        path.chmod(0o662)
    elif kind == "oversized":
        path.write_text(json.dumps(run_doc(task="x" * (300 << 10))))
    elif kind == "not json":
        path.write_text("{" + SECRET)
    elif kind == "nested too deep":
        path.write_text("[" * 200000)
    # every file the case wrote is otherwise sound (the umask may leave group write on)
    if kind not in ("writable", "symlink", "directory", "fifo", "socket", "hardlink"):
        path.chmod(0o640)


# each case with the reason its own check gives, so every check is load-bearing on its own
PLANTED = {
    "symlink": "cannot be opened",
    "socket": "cannot be opened",
    "directory": "is not a regular file",
    "fifo": "is not a regular file",
    "hardlink": "has 2 links",
    "writable": "writable by group or others",
    "oversized": "is larger than",
    "job only": "names another job",
    "lane only": "names another lane",
    "unit only": "names another unit",
    "bad run id": "has no run id",
    "bad dispatch id": "has no dispatch id",
    "dispatched too long ago": "outside the keep window",
    "dispatched in the future": "outside the keep window",
    "version 1": "is not version 2",
    "not json": "is not JSON",
    "nested too deep": "is not JSON",
}


@pytest.mark.parametrize("kind", sorted(PLANTED))
def test_the_reader_refuses_what_was_planted_and_reads_nothing_of_it(runs, kind):
    plant(runs, kind)
    r = read_run(runs)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "refused" in r.stderr and PLANTED[kind] in r.stderr, r.stderr
    assert r.stdout == "" and SECRET not in r.stderr and "Traceback" not in r.stderr
    assert list((runs / "consumed").iterdir()) == []


def test_the_reader_prunes_consumed_markers_past_the_keep_window_and_nothing_else(runs):
    consumed = runs / "consumed"
    consumed.mkdir()
    old, fresh = "a" * 32, "b" * 32
    for name in (old, fresh, "not-a-dispatch-id"):
        (consumed / name).write_text("")
    os.utime(consumed / old, (NOW - 31 * 86400,) * 2)
    os.utime(consumed / fresh, (NOW - 86400,) * 2)
    os.utime(consumed / "not-a-dispatch-id", (NOW - 31 * 86400,) * 2)
    elsewhere = runs / "keep-me"
    elsewhere.write_text("x")
    os.utime(elsewhere, (NOW - 31 * 86400,) * 2)
    (consumed / ("c" * 32)).symlink_to(elsewhere)  # a link named like a marker: never followed
    (runs / "cti" / "fresh-real.json").write_text(json.dumps(run_doc()))
    (runs / "cti" / "fresh-real.json").chmod(0o640)
    r = read_run(runs)
    assert r.returncode == 0, r.stderr
    assert sorted(p.name for p in consumed.iterdir()) == sorted(
        [DISPATCH_ID, fresh, "c" * 32, "not-a-dispatch-id"]
    )
    assert elsewhere.exists()


def test_the_reader_refuses_a_run_file_of_another_owner(runs):
    (runs / "cti" / "fresh-real.json").write_text(json.dumps(run_doc()))
    (runs / "cti" / "fresh-real.json").chmod(0o640)
    r = read_run(runs, owner_uid=os.getuid() + 1)
    assert r.returncode == 1 and "not the controller's" in r.stderr and r.stdout == ""
