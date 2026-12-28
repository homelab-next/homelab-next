# SPDX-License-Identifier: Apache-2.0
"""The orchestration suite's fault injection against this repository's controller (ADR-0026 stage
2, PR 2.8): the two MUST checks that need it run and pass on the real binary, and the pieces they
rest on (the runner body's pid file, the adapter's process faults) hold on their own."""

from __future__ import annotations

import fcntl
import hashlib
import http.server
import json
import os
import re
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from conformance.fakes import orchestration_session_body as body
from homelabnext.conform.adapters import orchestrator as adapter
from homelabnext.conform.adapters._env import AdapterConfigError
from tests.conform.controller_rig import build_controller

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import orchestration_conformance as harness

RUN = "0123456789abcdef0123456789abcdef"
FAULT_CHECKS = harness.FAULT_CHECKS


def test_the_fault_injection_checks_pass_strict_on_the_real_controller(tmp_path):
    binary = build_controller(tmp_path)  # CI's prebuilt one (HNX_CONTROLLER_BIN), or a build
    out = tmp_path / "result.json"
    args = [
        "run",
        "--controller",
        str(binary),
        "--work",
        str(tmp_path / "work"),
        "--strict",
        "--out",
        str(out),
    ]
    for c in FAULT_CHECKS:
        args += ["--check", c]
    work = tmp_path / "work"
    rc = harness.main(args)
    assert rc == 0, f"harness exit {rc}\n{_diagnose(work, out)}"
    (run,) = json.loads(out.read_text())["runs"]
    results = {r["check"]: r["status"] for r in run["results"]}
    assert results == dict.fromkeys(FAULT_CHECKS, "pass"), f"{results}\n{_diagnose(work, out)}"
    assert harness.main(["verdict", str(out)]) == 0  # the report CI's verdict step reads
    # a session that ended removed its pid file; one that was killed left it, and is not running
    for p in (tmp_path / "work" / "pids").glob("*.pid"):
        assert not harness.is_session(int(p.read_text()), p.name.removesuffix(".pid")), p
    # the restart check's executing run was reconciled by the restarted controller: failed with
    # the reconciliation's reason, and never retried (a session killed while the controller ran
    # would have been a recorded failure, with an automatic retry of the work)
    db = sqlite3.connect(tmp_path / "work" / "state" / "controller.db")
    try:
        reconciled = [
            r
            for (r,) in db.execute(
                "SELECT run_id FROM jobs WHERE local_failed_reason LIKE ?",
                ("%controller-restart-reconciliation%",),
            )
        ]
        assert len(reconciled) == 1, f"reconciled runs {reconciled}\n{_diagnose(work, out)}"
        retries = db.execute(
            "SELECT COUNT(*) FROM jobs WHERE retry_of_run_id = ?", (reconciled[0],)
        ).fetchone()[0]
        assert retries == 0, (
            f"the reconciled run {reconciled[0]} was retried\n{_diagnose(work, out)}"
        )
    finally:
        db.close()


def _diagnose(work: Path, out: Path) -> str:
    """What a failed strict run leaves to read: every job row, each failing check's evidence, the
    controller log's tail."""
    lines = []
    try:
        db = sqlite3.connect(work / "state" / "controller.db")
        try:
            for row in db.execute(
                "SELECT run_id, agent_key, state, attempts, retry_of_run_id, local_failed_reason FROM jobs ORDER BY seq"
            ):
                lines.append("job " + " | ".join(str(c)[:160] for c in row))
        finally:
            db.close()
    except sqlite3.Error as exc:
        lines.append(f"(no job rows: {exc})")
    try:
        for r in json.loads(out.read_text())["runs"][0]["results"]:
            if r["status"] != "pass":
                lines.append(f"check {r['check']}: {r['status']}: {str(r.get('evidence'))[:400]}")
    except (OSError, ValueError, KeyError, IndexError):
        lines.append("(no suite result)")
    try:
        tail = (work / "controller.log").read_text(errors="replace").splitlines()[-40:]
        lines += ["controller log:", *tail]
    except OSError:
        lines.append("(no controller log)")
    return "\n".join(lines)


def test_the_runner_body_records_its_session_pid(tmp_path):
    path = body.write_pid_file({body.PID_DIR_ENV: str(tmp_path)}, RUN, 4242)
    assert path == tmp_path / f"{RUN}.pid" and path.read_text() == "4242\n"
    assert not list(tmp_path.glob("*.tmp"))
    assert body.write_pid_file({}, RUN, 1) is None
    assert body.write_pid_file({body.PID_DIR_ENV: str(tmp_path)}, "../x", 1) is None


def test_the_runner_body_refuses_a_prompt_with_no_job_line():
    code, out, err, session = body.answer("no job line here")
    assert (code, out, session) == (1, "", "") and "no hnx-conform-job: line" in err


def test_the_runner_body_keeps_the_process_contract(tmp_path):
    """Run as the launcher runs it: the spec and the prompt from $CREDENTIALS_DIRECTORY, the
    stream and the answer into $HNX_RUN_DIR, and a spec or grants file it must refuse is exit 70
    (unmapped: Internal), with no stream and no answer."""
    import hashlib

    creds, out = tmp_path / "in", tmp_path / RUN / "out"
    creds.mkdir()
    out.mkdir(parents=True)
    gw = f"http://{harness.LOOPBACK}:9"
    spec = {"run_id": RUN, "prompt": {"credential": "prompt"}, "servers": []}
    spec["target"] = {"gateway_url": gw}
    (creds / "spec").write_text(json.dumps(spec))
    (creds / "prompt").write_text("no job line here")
    grants = tmp_path / "grants.json"
    grants.write_bytes(b'{"servers": {}}')
    pin = "sha256:" + hashlib.sha256(grants.read_bytes()).hexdigest()
    env = {
        "PATH": os.environ["PATH"],
        "CREDENTIALS_DIRECTORY": str(creds),
        "HNX_RUN_DIR": str(out),
        "HNX_GRANTS_FILE": str(grants),
        "HNX_GRANTS_SHA256": pin,
        "HNX_GATEWAY_URL": gw,
        body.PID_DIR_ENV: str(tmp_path),
    }
    argv = [sys.executable, "-I", str(harness.RUNNER_BODY)]
    done = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=60)
    assert done.returncode == 1 and "no hnx-conform-job: line" in done.stderr
    assert json.loads((out / "usage.jsonl").read_text()) == {"type": "end", "turns": 1}
    assert not (out / "answer").exists() and not list(tmp_path.glob("*.pid"))
    (out / "usage.jsonl").unlink()
    for name, value in (
        ("HNX_GATEWAY_URL", f"http://{harness.LOOPBACK}:10"),
        ("HNX_GRANTS_SHA256", "sha256:" + "0" * 64),
    ):
        done = subprocess.run(
            argv, env={**env, name: value}, capture_output=True, text=True, timeout=60
        )
        assert done.returncode == body.EXIT_REFUSED, (name, done.stderr)
        assert not (out / "usage.jsonl").exists()


def _wait_until(condition, *, timeout=60.0, what="condition"):
    """Poll ``condition`` until true, within a bounded wait that has nothing to do with the
    lifetime of the processes under test (a failure names what never became true)."""
    deadline = time.monotonic() + timeout
    while not condition():
        assert time.monotonic() < deadline, f"{what} not met within {timeout}s"
        time.sleep(0.02)


def test_process_faults_kill_the_recorded_session(tmp_path, caplog):
    # the targets live far longer than any wait here, so a wait that times out means the kill did
    # not happen, never that the target ran out first; teardown kills both whatever happens
    proc = subprocess.Popen(["sleep", "600"], env=dict(os.environ, HNX_RUN_ID=RUN))
    other = subprocess.Popen(["sleep", "600"])  # a reused pid: not the run's session
    try:
        # ready: the target is the exec'd session whose environment carries the run id (what
        # kill() checks), not a half-started child still showing its parent's environment
        _wait_until(lambda: harness.is_session(proc.pid, RUN), what="the session's environment")
        faults = adapter.ProcessFaults(tmp_path, ["true"], lambda: True)
        other_run = "c" * 32
        (tmp_path / f"{other_run}.pid").write_text(f"{other.pid}\n")
        faults.kill(other_run)
        (tmp_path / f"{'b' * 32}.pid").write_text("1\n")
        faults.kill("b" * 32)  # never pid 1
        assert other.poll() is None, "a process that is not the run's session was killed"
        said = caplog.text
        assert "no longer that run's session" in said and "refused pid 1" in said, said
        (tmp_path / f"{RUN}.pid").write_text(f"{proc.pid}\n")
        faults.kill(RUN)
        _wait_until(lambda: proc.poll() is not None, what="the recorded session's exit")
        assert proc.returncode == -signal.SIGKILL, f"{proc.returncode}\n{caplog.text}"
        assert other.poll() is None, "a process that is not the run's session was killed"
        with pytest.raises(ValueError):
            faults.kill("../../etc")
    finally:
        for p in (proc, other):
            p.kill()
            p.wait()


def test_process_faults_restart_runs_the_command_and_waits_for_health(tmp_path):
    marker = tmp_path / "restarted"
    calls = []

    def healthy():
        calls.append(1)
        return len(calls) > 2

    faults = adapter.ProcessFaults(tmp_path, ["touch", str(marker)], healthy, sleep=lambda s: None)
    faults.restart()
    assert marker.exists() and len(calls) == 3
    failing = adapter.ProcessFaults(tmp_path, ["false"], lambda: True)
    with pytest.raises(Exception, match="restart command failed"):
        failing.restart()
    clock = iter(range(0, 1000, 10))
    never = adapter.ProcessFaults(
        tmp_path, ["true"], lambda: False, wait_s=5, clock=lambda: next(clock), sleep=lambda s: None
    )
    with pytest.raises(Exception, match="did not answer"):
        never.restart()


def test_a_session_without_a_pid_file_is_not_measured(tmp_path):
    clock = iter(range(0, 1000, 10))
    faults = adapter.ProcessFaults(
        tmp_path, ["true"], lambda: True, wait_s=5, clock=lambda: next(clock), sleep=lambda s: None
    )
    with pytest.raises(Exception, match="no session pid"):
        faults.kill(RUN)


def test_fault_injection_needs_both_settings(monkeypatch, tmp_path):
    monkeypatch.setenv("HNX_ENDPOINT_ORCHESTRATION", f"http://{harness.LOOPBACK}:9")
    monkeypatch.setenv(adapter.PROFILES_ENV, str(tmp_path))
    monkeypatch.delenv(adapter.PID_DIR_ENV, raising=False)
    monkeypatch.delenv(adapter.RESTART_ENV, raising=False)
    with pytest.raises(AdapterConfigError, match=adapter.PID_DIR_ENV):
        adapter.make(fault_injection=True)
    monkeypatch.setenv(adapter.PID_DIR_ENV, str(tmp_path))
    monkeypatch.setenv(adapter.RESTART_ENV, "not json")
    with pytest.raises(AdapterConfigError, match="JSON"):
        adapter.make(fault_injection=True)
    monkeypatch.setenv(adapter.RESTART_ENV, json.dumps(["restart"]))
    subject = adapter.make(fault_injection=True)
    assert isinstance(subject._faults, adapter.ProcessFaults)
    assert adapter.make()._faults is None  # a target without fault_injection declares none


def test_the_harness_refuses_a_used_work_directory(tmp_path):
    (tmp_path / "x").write_text("")
    assert harness.main(["run", "--controller", "/bin/true", "--work", str(tmp_path)]) == 2
    assert harness.main(["run", "--controller", "/bin/true", "--work", "relative"]) == 2


def test_the_harness_config_gives_sessions_only_the_pid_directory(tmp_path):
    import yaml

    cfg = yaml.safe_load(harness.write_config(tmp_path, 18000).read_text())
    assert cfg["runner"]["env_allowlist"] == ["HNX_CONFORM_PID_DIR"]
    assert cfg["http_addr"].startswith(harness.LOOPBACK + ":")
    # the API's authentication is on; the controller gets the digest, and no session the token
    assert cfg["api_auth"] == {"enabled": True, "tokens_file": str(tmp_path / "api-tokens.yaml")}
    token = harness.caller_token(tmp_path)
    caller, reader, namer = yaml.safe_load((tmp_path / "api-tokens.yaml").read_text())["tokens"]
    # the two `auth` callers hold their own tokens: only the second may name an actor
    assert [reader["scopes"], namer["scopes"]] == [["read"], ["jobs"]]
    assert namer["names_actors"] is True and "names_actors" not in caller | reader
    assert len({caller["sha256"], reader["sha256"], namer["sha256"]}) == 3
    assert caller["sha256"] == hashlib.sha256(token.encode()).hexdigest() and len(token) == 64
    assert harness.TOKEN_ENV not in cfg["runner"]["env_allowlist"]
    assert (tmp_path / "api.token").stat().st_mode & 0o077 == 0
    agent = cfg["runner"]["agent"]
    # the agent runner's development launcher, declared unisolated; the body's exit 1 is
    # turn-failed (an integer key, as the controller reads it), and the prompt is a credential
    assert cfg["runner"]["kind"] == "agent" and agent["launcher"] == "development"
    assert agent["unisolated"] is True and agent["exit_classes"] == {
        1: "turn-failed",
        75: "concurrency-limited",
    }
    assert agent["body"] == [sys.executable, "-I", str(harness.RUNNER_BODY)]
    assert (tmp_path / "gateway.key").stat().st_mode & 0o077 == 0


def _spawn(argv, **env):
    return subprocess.Popen(argv, env=dict(os.environ, **env), start_new_session=True)


def _fake_controller(work: Path) -> subprocess.Popen:
    """A process whose command line is exactly what start() gives the controller of ``work``."""
    (work / "serve").write_text("while :; do sleep 1; done\n")  # sh runs it in place: argv stays
    binary = str(work / "controller")
    (work / "controller.bin").write_text(binary + "\n")
    proc = subprocess.Popen(
        [
            "bash",
            "-c",
            'exec -a "$0" sh "$@"',
            binary,
            "serve",
            "--config",
            str(work / "controller.yaml"),
        ],
        cwd=work,
        start_new_session=True,
    )
    # bash execs into the stand-in: wait until the command line is the controller's
    deadline = time.monotonic() + 30
    while not harness.is_controller(proc.pid, work):
        assert time.monotonic() < deadline, "the stand-in controller never started"
        time.sleep(0.01)
    return proc


def _gone_or_zombie(pid):
    """True once `pid` has exited: no /proc entry, or a zombie awaiting its parent's wait()."""
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except FileNotFoundError:
        return True
    return stat.rsplit(")", 1)[1].split()[0] == "Z"


def test_a_restart_kills_the_controller_before_its_sessions(tmp_path, monkeypatch):
    """A session killed while its controller still runs is a failure that controller records
    (and retries), not a crash it reconciles: the controller goes first, and is waited for."""
    work = tmp_path
    (work / "pids").mkdir()
    controller = _fake_controller(work)
    session = _spawn(["sleep", "30"], HNX_RUN_DIR=f"/runs/{RUN}/out")
    stale = _spawn(["sleep", "30"], HNX_RUN_DIR=f"/runs/{'f' * 32}/out")  # another run's pid
    impostor = _spawn(["sleep", "30"])  # serve --config elsewhere is not this controller
    try:
        (work / "controller.pid").write_text(f"{controller.pid}\n")
        (work / "pids" / f"{RUN}.pid").write_text(f"{session.pid}\n")
        (work / "pids" / f"{'e' * 32}.pid").write_text(f"{stale.pid}\n")
        (work / "pids" / f"{'d' * 32}.pid").write_text("1\n")
        assert not harness.is_controller(impostor.pid, work)
        order = []
        real_kill = harness._kill

        def kill(pid, still):
            if real_kill(pid, still):
                order.append(pid)
            return pid in order

        monkeypatch.setattr(harness, "_kill", kill)
        harness.stop(work)
        assert order == [controller.pid, session.pid], order
        # The fake controller is THIS process's child, so once the harness has killed and
        # waited for it, it can linger as a zombie until we reap it: /proc/<pid> then still
        # exists with state Z. Exited-but-unreaped is "waited for"; only a live one is not.
        assert _gone_or_zombie(controller.pid), "the controller was not waited for"
        assert session.wait(timeout=30) == -signal.SIGKILL
        assert stale.poll() is None, "a pid that was no longer the run's session was killed"
        assert not list((work / "pids").glob("*.pid"))
    finally:
        for p in (controller, session, stale, impostor):
            p.kill()
            p.wait()


#: a process that takes a lock, starts a second thread and ends its first one: a zombie by its
#: state, as a killed controller is while its last threads end, and still the lock's holder
HALF_GONE = """
import ctypes, fcntl, sys, threading
held = open(sys.argv[1], "w")
fcntl.flock(held, fcntl.LOCK_EX)
threading.Thread(target=threading.Event().wait).start()
print("ready", flush=True)
ctypes.CDLL(None).pthread_exit(None)
"""


def test_a_process_is_gone_only_when_its_last_thread_is(tmp_path):
    lock = tmp_path / "lock"
    with subprocess.Popen(
        [sys.executable, "-c", HALF_GONE, str(lock)], stdout=subprocess.PIPE, text=True
    ) as proc:
        try:
            assert proc.stdout.readline() == "ready\n"
            state, deadline = "", time.monotonic() + 10
            while state != "Z" and time.monotonic() < deadline:
                time.sleep(0.01)
                state = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
            assert state == "Z"
            with open(lock) as f, pytest.raises(BlockingIOError):
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            assert harness._gone(proc.pid, wait_s=0.1) is False
        finally:
            proc.kill()
        assert harness._gone(proc.pid) is True
        with open(lock) as f:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)


def test_a_restart_fails_loudly_when_the_controller_outlives_its_kill(tmp_path, monkeypatch):
    """A controller still running after the wait is a failed restart, never a silent one: its
    sessions are left alone (killed under it they would be retried, not reconciled)."""
    work = tmp_path
    (work / "pids").mkdir()
    controller = _fake_controller(work)
    session = _spawn(["sleep", "30"], HNX_RUN_DIR=f"/runs/{RUN}/out")
    try:
        (work / "controller.pid").write_text(f"{controller.pid}\n")
        (work / "pids" / f"{RUN}.pid").write_text(f"{session.pid}\n")
        # a controller that survives its SIGKILL (stuck in the kernel, say): the kill is "sent"
        # and the wait runs out
        monkeypatch.setattr(harness, "_kill", lambda pid, still=None: still is None or still(pid))
        monkeypatch.setattr(harness, "_gone", lambda pid, wait_s=None: False)
        with pytest.raises(RuntimeError, match="still runs"):
            harness.stop(work)
        assert session.poll() is None, "a session was killed under a live controller"
        assert harness.cmd_restart(work) == 1
    finally:
        for p in (controller, session):
            p.kill()
            p.wait()


def _ci() -> dict:
    import yaml

    return yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text())


def test_the_ci_job_runs_the_check_and_the_strict_suite_on_loopback():
    job = _ci()["jobs"]["orchestration-conformance"]
    # the docs-only lane (tools/docs_lane.py) may skip the whole job, never a step of it
    assert (
        job.get("if") in (None, "needs.lane.outputs.docs_only != 'true'")
        and "continue-on-error" not in job
    )
    assert not any("continue-on-error" in step or "if" in step for step in job["steps"])
    runs = [s.get("run", "") for s in job["steps"]]
    assert any("make controller-check" in r for r in runs)
    last, verdict = runs[-2:]
    assert "tools/orchestration_conformance.py run" in last and "--strict" in last
    # the run writes its report, and the job fails unless both fault checks in it passed
    assert '--out "$OUT"' in last and '"OUT=$RUNNER_TEMP/orchestration.json"' in last
    assert "tools/orchestration_conformance.py verdict" in verdict
    assert '"$RUNNER_TEMP/orchestration.json"' in verdict
    # loopback only, as the runner user under no_new_privs
    assert "unshare --net" in last and "setpriv --no-new-privs --reuid=" in last
    assert job["env"] == {"GOFLAGS": "-mod=readonly", "GOTOOLCHAIN": "local", "GOWORK": "off"}
    for step in job["steps"]:
        if "uses" in step:
            assert re.fullmatch(r"[\w-]+/[\w-]+@[0-9a-f]{40}", step["uses"]), step["uses"]


def test_go_ok_requires_the_orchestration_job():
    ok = _ci()["jobs"]["go-ok"]
    assert (
        "orchestration-conformance" in ok["needs"]
        and ok["if"] == "always() && needs.lane.outputs.proven != 'true'"
    )
    (step,) = ok["steps"]
    assert step["env"]["ORCHESTRATION"] == "${{ needs.orchestration-conformance.result }}"
    assert '[ "$ORCHESTRATION" = success ]' in step["run"]


def test_a_kill_without_pidfds_does_not_claim_the_session_ended(tmp_path, monkeypatch, caplog):
    """ENOSYS from pidfd_open says nothing about the session, so the skip must not say it ended."""
    import errno

    def no_pidfds(pid):
        raise OSError(errno.ENOSYS, "Function not implemented")

    monkeypatch.setattr(adapter.os, "pidfd_open", no_pidfds)
    (tmp_path / f"{RUN}.pid").write_text("4242\n")
    adapter.ProcessFaults(tmp_path, ["true"], lambda: True).kill(RUN)
    assert "not signalled" in caplog.text and "already ended" not in caplog.text, caplog.text


def test_the_harness_says_it_is_linux_only(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(harness.sys, "platform", "darwin")
    work = tmp_path / "work"
    assert harness.main(["run", "--controller", "/bin/true", "--work", str(work)]) == 2
    assert harness.main(["restart", "--work", str(work)]) == 2
    err = capsys.readouterr().err
    assert err.count("Linux only") == 2 and not work.exists(), err


def test_a_run_whose_stop_fails_says_so_in_one_line(tmp_path, monkeypatch, capsys):
    """cmd_run's stop() raising in its finally is a one-line failure, as in cmd_restart, not a
    traceback that hides the suite's verdict."""
    monkeypatch.setattr(harness, "write_config", lambda work, port: None)
    monkeypatch.setattr(harness, "free_port", lambda: 0)
    monkeypatch.setattr(harness, "start", lambda work: (work / "endpoint").write_text("http://x\n"))
    monkeypatch.setattr(harness, "caller_token", lambda work: "a-token")
    monkeypatch.setattr(harness, "open_api", lambda url: None)

    def stuck(work):
        raise RuntimeError("the controller (pid 7) still runs")

    monkeypatch.setattr(harness, "stop", stuck)
    monkeypatch.setattr(
        harness.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(a, 0)
    )
    rc = harness.main(["run", "--controller", "/bin/true", "--work", str(tmp_path / "w")])
    err = capsys.readouterr().err
    assert (
        rc == 1 and err == "orchestration-conformance: run: the controller (pid 7) still runs\n"
    ), err


def _report(tmp_path, ok=True, **status) -> Path:
    results = [{"check": c, "status": status.get(c, "pass")} for c in FAULT_CHECKS]
    path = tmp_path / "report.json"
    path.write_text(json.dumps({"runs": [{"ok": ok, "results": results}]}))
    return path


def test_the_verdict_needs_both_fault_checks_passed(tmp_path, capsys):
    """A strict run whose target lost fault_injection: true can pass with the fault checks
    skipped; the verdict CI runs after it cannot."""
    assert harness.main(["verdict", str(_report(tmp_path))]) == 0
    skipped = {FAULT_CHECKS[1]: "skip"}
    assert harness.main(["verdict", str(_report(tmp_path, **skipped))]) == 1
    assert f"{FAULT_CHECKS[1]}: skip" in capsys.readouterr().err
    assert harness.main(["verdict", str(_report(tmp_path, ok=False))]) == 1
    absent = tmp_path / "absent.json"
    absent.write_text(json.dumps({"runs": [{"ok": True, "results": []}]}))
    assert harness.main(["verdict", str(absent)]) == 1
    assert "not run" in capsys.readouterr().err
    (tmp_path / "junk.json").write_text("{")
    assert harness.main(["verdict", str(tmp_path / "junk.json")]) == 1
    # two claimed versions: a pass in the second does not hide a skip in the first
    two = json.loads(_report(tmp_path).read_text())
    first = json.loads(_report(tmp_path, **skipped).read_text())["runs"]
    (tmp_path / "two.json").write_text(json.dumps({"runs": first + two["runs"]}))
    assert harness.main(["verdict", str(tmp_path / "two.json")]) == 1


def test_a_prebuilt_controller_is_used_and_never_silently_rebuilt(tmp_path, monkeypatch):
    """CI's Go leg builds the controller once before the network namespace; the tests take it
    from HNX_CONTROLLER_BIN, and a bad value fails rather than falling back to a build."""
    import tests.conform.controller_rig as rig

    prebuilt = tmp_path / "controller"
    prebuilt.write_text("#!/bin/sh\n")
    prebuilt.chmod(0o755)
    monkeypatch.setattr(rig.subprocess, "run", lambda *a, **k: pytest.fail(f"built: {a}"))
    monkeypatch.setenv(rig.PREBUILT_ENV, str(prebuilt))
    assert build_controller(tmp_path / "unused") == prebuilt
    for bad in ("controller", str(tmp_path / "absent")):
        monkeypatch.setenv(rig.PREBUILT_ENV, bad)
        with pytest.raises(pytest.fail.Exception, match="HNX_CONTROLLER_BIN"):
            build_controller(tmp_path / "unused")


def test_the_go_test_leg_builds_the_controller_once_for_its_shards():
    job = _ci()["jobs"]["test"]
    (build,) = [s for s in job["steps"] if "go build" in s.get("run", "")]
    assert build["if"] == "matrix.python.go && matrix.shard <= fromJSON(needs.lane.outputs.shards)"
    assert build["working-directory"] == "orchestrator"
    assert (
        build["run"] == 'go mod download && go build -o "$RUNNER_TEMP/controller" ./cmd/controller'
    )
    (suite,) = [s for s in job["steps"] if "pytest" in s.get("run", "")]
    assert suite["env"]["HNX_CONTROLLER_BIN"] == (
        "${{ matrix.python.go && format('{0}/controller', runner.temp) || '' }}"
    )


def test_a_prebuilt_controller_is_named_in_the_log(tmp_path, monkeypatch, caplog):
    """Which binary a run used is part of its result: the prebuilt path is logged."""
    import logging

    import tests.conform.controller_rig as rig

    prebuilt = tmp_path / "controller"
    prebuilt.write_text("#!/bin/sh\n")
    prebuilt.chmod(0o755)
    monkeypatch.setenv(rig.PREBUILT_ENV, str(prebuilt))
    with caplog.at_level(logging.INFO, logger=rig.__name__):
        assert build_controller(tmp_path / "unused") == prebuilt
    assert f"the controller: {prebuilt} (from HNX_CONTROLLER_BIN" in caplog.text, caplog.text


# ------------------------------------------------- the runner kinds (ADR-0051 decision 18)
def test_the_harness_configures_each_runner_kind(tmp_path):
    """``--runner``: the agent runner alone (the default, above), the exec runner alone, and
    both in one controller with the runner chosen per profile."""
    import yaml

    for kind in harness.RUNNERS:
        (tmp_path / kind).mkdir()
    execd = yaml.safe_load(harness.write_config(tmp_path / "exec", 18000, "exec").read_text())
    body_argv = [sys.executable, "-I", str(harness.RUNNER_BODY)]
    assert execd["runner"]["kind"] == "exec" and "agent" not in execd["runner"]
    assert execd["runner"]["exec"] == {
        "argv": [*body_argv, "--exec"],
        "exit_classes": {1: "turn-failed", 75: "concurrency-limited"},
    }
    assert execd["runner"]["env_allowlist"] == ["HNX_CONFORM_PID_DIR"]
    assert not list((tmp_path / "exec" / "profiles").iterdir())
    for default in ("agent", "exec"):
        work = tmp_path / "profile"
        mixed = yaml.safe_load(harness.write_config(work, 18000, "profile", default).read_text())
        runner = mixed["runner"]
        assert runner["kind"] == "profile" and runner["exec"] == execd["runner"]["exec"]
        assert runner["agent"]["body"] == body_argv and runner["agent"]["unisolated"] is True
        # one profile on each runner by name; the suite's own, named per run, on the default
        assert runner["profiles"] == {
            "exec": ["hnxconf-mixed-exec"],
            "agent": ["hnxconf-mixed-agent"],
            "default": default,
        }
        # the backend's home is the exec runner's; the agent runner's role is named apart
        assert mixed["backends"]["local"]["home"].startswith("/")
        assert runner["agent"]["model_roles"] == {"engine-a": "conformance"}
        assert mixed["concurrency"] == 1  # what the mixed probe's "never at once" rests on
        assert sorted(p.name for p in (work / "profiles").iterdir()) == [
            "hnxconf-mixed-agent.yaml",
            "hnxconf-mixed-exec.yaml",
        ]


def test_the_body_runs_under_the_exec_runner_too(tmp_path):
    """``--exec``: the prompt on stdin, the run id in HNX_RUN_ID, a failure on stderr with exit
    1, and the pid file gone when the session ends."""
    argv = [sys.executable, "-I", str(harness.RUNNER_BODY), "--exec"]
    env = {"PATH": os.environ["PATH"], "HNX_RUN_ID": RUN, body.PID_DIR_ENV: str(tmp_path)}
    done = subprocess.run(
        argv, env=env, input="no job line here", capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 1 and done.stdout == ""
    assert "no hnx-conform-job: line" in done.stderr and not list(tmp_path.glob("*.pid"))
    done = subprocess.run(
        argv, env=env, input="hnx-conform-probe:0\n", capture_output=True, text=True, timeout=60
    )
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout) == {"hnx_result": {"runner": "exec", "overlap": False}}
    assert not (tmp_path / "probe.lock").exists()


def test_a_probe_session_reports_another_running_at_the_same_time(tmp_path):
    env = {body.PID_DIR_ENV: str(tmp_path)}
    assert body.probe("a job\nwith no probe line", "agent", env) is None
    code, out, err = body.probe("hnx-conform-probe:0", "agent", env)
    assert (code, err) == (0, "")
    assert json.loads(out) == {"hnx_result": {"runner": "agent", "overlap": False}}
    assert not (tmp_path / "probe.lock").exists()  # released when the session ends
    (tmp_path / "probe.lock").write_text("")  # another probe session holds it
    code, out, err = body.probe("  hnx-conform-probe:0  ", "exec", env)
    assert json.loads(out) == {"hnx_result": {"runner": "exec", "overlap": True}}
    assert (tmp_path / "probe.lock").exists()  # never released by the one that did not take it
    for bad in ("hnx-conform-probe:soon", "hnx-conform-probe:11", "hnx-conform-probe:-1"):
        code, out, err = body.probe(bad, "exec", env)
        assert (code, out) == (1, "") and err
    assert body.probe("hnx-conform-probe:0", "exec", {})[0] == 1  # no directory to lock in


def test_the_harness_knows_an_exec_session_by_its_run_id():
    proc = subprocess.Popen(["sleep", "30"], env={"HNX_RUN_ID": RUN, "PATH": os.environ["PATH"]})
    try:
        deadline = time.monotonic() + 10
        while not harness.is_session(proc.pid, RUN) and time.monotonic() < deadline:
            time.sleep(0.05)  # the environment is the child's once it has exec'd
        assert harness.is_session(proc.pid, RUN)
        assert not harness.is_session(proc.pid, "f" * 32)
    finally:
        proc.kill()
        proc.wait()


def _probe_api(answers):
    """A stand-in for the harness's API calls: each submit gets a run id, each read the answer
    ``answers`` has for that profile's runner."""
    runs = {}

    def api(url, method, path, body=None, token=""):
        assert token == "a-token"
        if method == "POST":
            kind = next(k for k, v in harness.MIXED_PROFILES.items() if v == body["agent_key"])
            assert body["task_description"].startswith("hnx-conform-probe:")
            runs[f"run-{kind}"] = kind
            return {"run_id": f"run-{kind}"}
        state, result = answers[runs[path.rsplit("/", 1)[1]]]
        doc = {"state": state, "local_failed_reason": "the session failed"}
        if result is not None:
            doc["response_body"] = json.dumps({"hnx_result": result})
        return doc

    return api


def test_the_mixed_probe_fails_on_the_wrong_runner_an_overlap_or_a_failed_job(monkeypatch):
    good = {
        "exec": ("done", {"runner": "exec", "overlap": False}),
        "agent": ("done", {"runner": "agent", "overlap": False}),
    }
    monkeypatch.setattr(harness, "_api", _probe_api(good))
    assert harness.mixed_probe("http://controller.invalid", 0, 5, "a-token") == []
    for name, change, said in (
        ("the wrong runner", {"exec": ("done", {"runner": "agent", "overlap": False})}, "run by"),
        ("both at once", {"agent": ("done", {"runner": "agent", "overlap": True})}, "while"),
        ("a failed job", {"exec": ("failed", None)}, "ended 'failed': the session failed"),
        ("no answer", {"agent": ("done", None)}, "run by None"),
    ):
        monkeypatch.setattr(harness, "_api", _probe_api({**good, **change}))
        problems = harness.mixed_probe("http://controller.invalid", 0, 5, "a-token")
        assert len(problems) == 1 and said in problems[0], (name, problems)


def test_the_mixed_run_passes_on_the_real_controller(tmp_path, capfd):
    """One controller with both runners: a check of the suite passes on it, and the mixed probe
    finds an exec profile and an agent profile, queued together, each run by its own runner and
    never at the same time."""
    binary = build_controller(tmp_path)
    work = tmp_path / "work"
    args = ["run", "--controller", str(binary), "--work", str(work), "--strict"]
    args += ["--runner", "profile", "--check", "runs-job-and-returns-result"]
    rc = harness.main(args)
    said = capfd.readouterr()
    assert rc == 0, f"harness exit {rc}\n{said.out}{said.err}\n{_diagnose(work, tmp_path / 'x')}"
    assert "mixed probe: an exec profile and an agent profile" in said.out
    assert "each ran on its own runner and never at the same time" in said.out


def test_the_ci_job_runs_the_suite_on_the_exec_runner_and_on_the_per_profile_selection():
    job = _ci()["jobs"]["orchestration-conformance"]
    (kinds,) = [s["run"] for s in job["steps"] if "--runner" in s.get("run", "")]
    # the exec runner alone, and both runners with the suite's profiles once on each
    for call in ("run_kind exec exec agent", "run_kind profile-agent profile agent"):
        assert call in kinds
    assert "run_kind profile-exec profile exec" in kinds
    assert "--strict" in kinds and '--runner "$KIND" --profile-default "$DEFAULT"' in kinds
    assert "unshare --net" in kinds and "setpriv --no-new-privs --reuid=" in kinds
    # each run's report must show both fault checks passed
    assert "orchestration_conformance.py verdict" in kinds
    assert '"$RUNNER_TEMP/orchestration-$1.json"' in kinds
    assert kinds.lstrip().startswith("set -euo pipefail")


@pytest.mark.parametrize(
    ("status", "wrong"), [(401, None), (403, "not 401"), (200, "was answered")]
)
def test_a_controller_that_answers_without_a_token_ends_the_run(status, wrong):
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.headers.get("Authorization"))
            self.send_response(status)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    with http.server.HTTPServer((harness.LOOPBACK, 0), Handler) as server:
        t = threading.Thread(target=server.handle_request)
        t.start()
        said = harness.open_api(f"http://{harness.LOOPBACK}:{server.server_address[1]}")
        t.join(timeout=10)
    assert seen == [None]
    assert said is None if wrong is None else wrong in said
