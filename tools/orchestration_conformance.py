#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: orchestration-conformance
#   kind: tool
#   purpose: Run the orchestration conformance suite against the repository's own controller binary on loopback, with process-level fault injection.
#   owner: maintainers
#   trigger: [make:orchestration-conformance, make:orchestration-conformance-kinds, ci:ci/orchestration-conformance, script:ci-local]
#   inputs: a built orchestrator/cmd/controller; an absolute, empty or missing work directory
#   outputs: the work directory (controller.yaml, controller.log, the state, the session pids); the suite's verdict
#   exit:
#     "0": the suite passed
#     "1": a check did not pass (for verdict, a fault check did not), or the controller did not come up
#     "2": usage error
"""The ``orchestration`` suite against this repository's controller (ADR-0026 stage 2, PR 2.8).

``run`` writes a controller configuration into ``--work`` (the API on loopback behind a token made
for this run, the
agent runner (``runner.kind: agent``, ADR-0051) with its development launcher, declared
unisolated, running ``conformance/fakes/orchestration_session_body.py`` as each session's runner
body, a profiles directory the adapter writes into), starts ``--controller`` and runs ``hnx
conform run orchestration --target conformance/targets/orchestration-orchestrator.yml``, with the
adapter's fault injection wired to real processes:

``--runner`` chooses the configuration's runner: ``agent`` (the default, above), ``exec`` (the
exec runner alone, the same body with ``--exec``) or ``profile`` (ADR-0051 decision 18: both
runners in one controller, the runner chosen per profile). Under ``profile`` the suite's own
profiles, whose names are made per run, run on ``--profile-default`` (``agent`` or ``exec``), and
after the suite the harness's mixed probe runs: one profile the selection names under ``exec``
and one it names under ``agent`` are queued together, each must be run by its own runner, and
with the configuration's concurrency of 1 the two must never have run at the same time (one
queue, one admission count).

* ``kill(run_id)`` sends SIGKILL to the session: the runner body records its pid in
  ``<work>/pids/<run id>.pid`` (``HNX_CONFORM_PID_DIR``, the one variable the sessions inherit);
* ``restart()`` runs ``restart --work DIR`` (this script): SIGKILL to every recorded session and
  to the controller, as a crash ends them, then the controller started again on the same
  database, which reconciles what the crash left.

It needs no network beyond loopback.  ``--check`` (repeatable) runs single checks, ``--strict``
fails a run on a failing SHOULD check; a check left ``untested`` fails a strict run too.
``verdict REPORT`` reads a run's ``--out`` report and fails unless both fault checks passed.

    go build -o build/controller ./orchestrator/cmd/controller   # (from orchestrator/: ./cmd/controller)
    python3 tools/orchestration_conformance.py run --controller build/controller --work /tmp/oc --strict
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
# the one loopback address, from the runner body this harness runs
from conformance.fakes.orchestration_session_body import (  # noqa: E402
    EXIT_CLASSES,
    LOOPBACK,
)

TARGET = REPO / "conformance" / "targets" / "orchestration-orchestrator.yml"
RUNNER_BODY = REPO / "conformance" / "fakes" / "orchestration_session_body.py"
START_S = 30.0
#: the gateway the sessions are pinned to: a loopback discard port, since the conformance body
#: makes no model call (the agent runner needs a pinned gateway all the same)
GATEWAY_PORT = 9
#: where the suite finds the run's API token; the controller and its sessions never get it
TOKEN_ENV = "HNX_ORCHESTRATION_TOKEN"


#: the adapter's read and naming jobs callers: scopes and the extra tokens-file keys
AUTH_CALLERS = {"reader": (["read"], {}), "namer": (["jobs"], {"names_actors": True})}
AUTH_ENVS = {"reader": "HNX_ORCHESTRATION_READ_TOKEN", "namer": "HNX_ORCHESTRATION_JOBS_TOKEN"}


def derived_token(work: Path, name: str) -> str:
    return hmac.new(caller_token(work).encode(), name.encode(), hashlib.sha256).hexdigest()


def _caller(name: str, token: str, scopes: list[str]) -> dict:
    digest = hashlib.sha256(token.encode()).hexdigest()
    return {"caller": name, "sha256": digest, "scopes": scopes}


def free_port() -> int:
    with socket.socket() as s:
        s.bind((LOOPBACK, 0))
        return s.getsockname()[1]


#: the configurations ``--runner`` chooses between
RUNNERS = ("agent", "exec", "profile")
#: the mixed probe's two profiles (``--runner profile``): the selection names one under each runner
MIXED_PROFILES = {"exec": "hnxconf-mixed-exec", "agent": "hnxconf-mixed-agent"}
MIXED_HOLD_S = 1.5
MIXED_WAIT_S = 60.0


def write_config(work: Path, port: int, runner_kind: str = "agent", default: str = "agent") -> Path:
    """The controller's configuration for a conformance run, in ``work``: ``runner_kind`` is
    ``agent``, ``exec`` or ``profile`` (both runners, the suite's profiles on ``default``)."""
    for sub in ("profiles", "pids", "state", "runs"):
        (work / sub).mkdir(mode=0o700, exist_ok=True)
    key = work / "gateway.key"
    key.write_text("key-conformance\n", encoding="ascii")
    key.chmod(0o600)
    token = work / "api.token"
    token.write_text(secrets.token_hex(32) + "\n", encoding="ascii")
    token.chmod(0o600)
    callers = [_caller("conformance", caller_token(work), ["jobs", "admin"])]
    for name, (scopes, extra) in AUTH_CALLERS.items():
        # the two callers the `auth` checks need, their tokens derived from the run's own
        callers.append(_caller(name, derived_token(work, name), scopes) | extra)
    tokens = work / "api-tokens.yaml"
    tokens.write_text(json.dumps({"tokens": callers}) + "\n", encoding="ascii")
    tokens.chmod(0o600)
    agent = {
        "launcher": "development",
        "unisolated": True,
        "body": [sys.executable, "-I", str(RUNNER_BODY)],
        "exit_classes": EXIT_CLASSES,
        "gateway_url": f"http://{LOOPBACK}:{GATEWAY_PORT}",
        "gateway_key_file": str(key),
    }
    # the same body under the exec runner: the prompt on stdin, the answer on stdout
    execr = {
        "argv": [sys.executable, "-I", str(RUNNER_BODY), "--exec"],
        "exit_classes": EXIT_CLASSES,
    }
    runner: dict = {
        "kind": runner_kind,
        "timeout_seconds": 120,
        "run_dir_base": str(work / "runs"),
        "env_allowlist": ["HNX_CONFORM_PID_DIR"],
    }
    # under the agent runner alone a home is the model role a session asks the gateway for; the
    # exec runner's is its own reference, and under both the role is runner.agent.model_roles'
    home = "conformance"
    if runner_kind in ("agent", "profile"):
        runner["agent"] = agent
    if runner_kind in ("exec", "profile"):
        runner["exec"] = execr
        home = str(work / "home")
    if runner_kind == "profile":
        agent["model_roles"] = {"engine-a": "conformance"}
        runner["profiles"] = {
            "exec": [MIXED_PROFILES["exec"]],
            "agent": [MIXED_PROFILES["agent"]],
            "default": default,
        }
        for key_ in MIXED_PROFILES.values():
            profile = {
                "id": f"{key_}-v1",
                "agent_key": key_,
                "toolsets": {"real": "hnx-conform", "shadow": "hnx-conform"},
                "local_only": True,
                "default_task_description": "hnx orchestration conformance mixed probe",
            }
            (work / "profiles" / f"{key_}.yaml").write_text(
                json.dumps(profile, indent=2) + "\n", encoding="utf-8"
            )
    # the controller's usage reader (run_usage) reads the adapter, which plays the gateway's
    # usage records: the address is chosen here and the suite's adapter binds it
    usage_key = work / "usage.key"
    usage_key.write_text("key-conformance-usage\n", encoding="ascii")
    usage_key.chmod(0o600)
    usage_addr = f"{LOOPBACK}:{free_port()}"
    (work / "usage.addr").write_text(usage_addr + "\n", encoding="ascii")
    cfg = {
        "db_path": str(work / "state" / "controller.db"),
        "run_usage": {"gateway_url": f"http://{usage_addr}", "key": {"file": str(usage_key)}},
        "http_addr": f"{LOOPBACK}:{port}",
        "concurrency": 1,
        "runner": runner,
        "backends": {"local": {"name": "engine-a", "home": home, "needs_interlock": False}},
        "profiles_dir": str(work / "profiles"),
        "lessons_disabled": True,
        "prompt_contracts": [],
        "api_auth": {"enabled": True, "tokens_file": str(tokens)},
        "scope": {
            "denied_roots": ["owner"],
            "findings_root": "",
            "shared_write": [],
            "reserved_names": [],
        },
    }
    path = work / "controller.yaml"
    text = json.dumps(cfg, indent=2)  # JSON is YAML, but for one thing:
    for code, cls in EXIT_CLASSES.items():
        # exit_classes is keyed by an integer, which a JSON key (a string) is not; YAML's is
        text = text.replace(f'"{code}": "{cls}"', f'{code}: "{cls}"')
    path.write_text(text + "\n", encoding="utf-8")
    (work / "endpoint").write_text(f"http://{LOOPBACK}:{port}\n", encoding="ascii")
    return path


def usage_listen(work: Path) -> str:
    """Where the configuration of ``work`` reads usage records from, ``""`` when it names none."""
    try:
        return (work / "usage.addr").read_text(encoding="ascii").strip()
    except FileNotFoundError:
        return ""


def traced_session(runner_kind: str, default: str) -> bool:
    """Whether the suite's own jobs run under the agent runner."""
    return runner_kind == "agent" or (runner_kind == "profile" and default == "agent")


def caller_token(work: Path) -> str:
    return (work / "api.token").read_text(encoding="ascii").strip()


def healthy(url: str) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(f"{url}/healthz", timeout=2) as resp:
            return resp.status == 200
    except OSError:
        return False


def start(work: Path) -> int:
    """Start the controller of ``work`` in its own session and wait until it answers."""
    binary = (work / "controller.bin").read_text(encoding="utf-8").strip()
    env = dict(os.environ, HNX_CONFORM_PID_DIR=str(work / "pids"))
    for name in (TOKEN_ENV, *AUTH_ENVS.values()):
        env.pop(name, None)  # a restart is a child of the suite, which has them
    with open(work / "controller.log", "ab") as log:
        proc = subprocess.Popen(
            [binary, "serve", "--config", str(work / "controller.yaml")],
            stdout=log,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            env=env,
            start_new_session=True,
        )
    (work / "controller.pid").write_text(f"{proc.pid}\n", encoding="ascii")
    url = (work / "endpoint").read_text(encoding="ascii").strip()
    deadline = time.monotonic() + START_S
    while not healthy(url):
        if proc.poll() is not None or time.monotonic() > deadline:
            raise SystemExit(
                f"orchestration-conformance: the controller did not come up (see {work}/controller.log)"
            )
        time.sleep(0.1)
    return proc.pid


#: how long a killed controller has to be gone before a restart gives up, loudly
GONE_WAIT_S = 10.0


def _kill(pid: int, still: Callable[[int], bool]) -> bool:
    """SIGKILL ``pid`` if ``still(pid)`` says it is still the process meant, checked and signalled
    through one pidfd, so the number cannot be reused by another process in between. False when
    it was not (gone, or another process now)."""
    try:
        fd = os.pidfd_open(pid)
    except (ProcessLookupError, PermissionError, OSError):
        return False
    try:
        if not still(pid):
            return False
        with contextlib.suppress(ProcessLookupError):
            signal.pidfd_send_signal(fd, signal.SIGKILL)
        return True
    finally:
        os.close(fd)


def _gone(pid: int, wait_s: float | None = None) -> bool:
    """Wait until ``pid`` no longer runs (a zombie of ours is reaped); False when it still runs
    after ``wait_s`` (GONE_WAIT_S).  A process whose first thread is dead is a zombie by its
    state while its other threads still end, and until the last has ended it holds its files, a
    lock among them: a zombie counts as gone once it has that one thread left."""
    deadline = time.monotonic() + (GONE_WAIT_S if wait_s is None else wait_s)
    while True:
        with contextlib.suppress(ChildProcessError):
            if os.waitpid(pid, os.WNOHANG)[0] == pid:
                return True
        try:
            with open(f"/proc/{pid}/stat", encoding="ascii") as f:
                dead = f.read().rsplit(")", 1)[1].split()[0] in ("Z", "X")
            if dead and len(os.listdir(f"/proc/{pid}/task")) <= 1:
                return True
        except (OSError, IndexError):
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.02)


def _proc_file(pid: int, name: str) -> bytes:
    try:
        with open(f"/proc/{pid}/{name}", "rb") as f:
            return f.read()
    except OSError:
        return b""


def is_session(pid: int, run_id: str) -> bool:
    """Whether ``pid`` is still the session of ``run_id``: its environment's ``HNX_RUN_DIR`` is
    the run's own (``<run dir base>/<run id>/out``, ADR-0051's process contract), or, for a
    session of the exec runner, its ``HNX_RUN_ID`` is the run's. A pid file can outlive its
    process, and the number can be reused by another."""
    if pid <= 1:
        return False
    env = _proc_file(pid, "environ").split(b"\0")
    for var in env:
        if var.startswith(b"HNX_RUN_DIR="):
            return var.endswith(f"/{run_id}/out".encode())
    return f"HNX_RUN_ID={run_id}".encode() in env


def is_controller(pid: int, work: Path) -> bool:
    """Whether ``pid`` is still the controller of ``work``: its command line is exactly the one
    start() gave it (the work directory's binary, ``serve --config`` its configuration)."""
    try:
        binary = (work / "controller.bin").read_text(encoding="utf-8").strip()
    except OSError:
        return False
    want = [binary, "serve", "--config", str(work / "controller.yaml")]
    return pid > 1 and _proc_file(pid, "cmdline") == b"\0".join(a.encode() for a in want) + b"\0"


def stop(work: Path) -> None:
    """SIGKILL the controller, then every recorded session, as a crash ends them. The controller
    goes first and is waited for: a session killed while it still runs would be a failure it
    records (KilledExternally, and an automatic retry), not a crash it reconciles at its next
    start. Only a pid that is still that process is signalled."""
    try:
        pid = int((work / "controller.pid").read_text(encoding="ascii"))
    except (OSError, ValueError):
        pid = 0
    if pid and _kill(pid, lambda p: is_controller(p, work)) and not _gone(pid):
        # its sessions are left alone: killed under a live controller they would be failures it
        # records and retries, which is not the crash a restart stands for
        raise RuntimeError(
            f"the controller (pid {pid}) still runs {GONE_WAIT_S}s after SIGKILL; its sessions are left alone"
        )
    for p in (work / "pids").glob("*.pid"):
        run_id = p.name.removesuffix(".pid")
        with contextlib.suppress(OSError, ValueError):
            _kill(int(p.read_text(encoding="ascii")), lambda q, r=run_id: is_session(q, r))
        p.unlink(missing_ok=True)


def work_problem(work: Path) -> str | None:
    """Why an existing ``work`` cannot be trusted, or None.  The harness executes the binary and the
    configuration it reads back from here, so the directory must be this user's own, a real
    directory (not a link) and writable by no one else."""
    try:
        st = os.lstat(work)
    except FileNotFoundError:
        return None
    if not stat.S_ISDIR(st.st_mode):
        return f"{work} is not a directory"
    if st.st_uid != os.geteuid():
        return f"{work} is owned by uid {st.st_uid}, not by this user"
    if st.st_mode & 0o022:
        return f"{work} is writable by its group or by everyone (mode {st.st_mode & 0o777:03o})"
    return None


def cmd_restart(work: Path) -> int:
    if (why := work_problem(work)) is not None:
        print(f"orchestration-conformance: restart: refusing --work: {why}", file=sys.stderr)
        return 2
    try:
        stop(work)
    except RuntimeError as exc:
        print(f"orchestration-conformance: restart: {exc}", file=sys.stderr)
        return 1
    start(work)
    return 0


def linux_only() -> str | None:
    """Why this harness cannot run here, or None: it kills through pidfds and reads /proc."""
    if sys.platform.startswith("linux") and hasattr(os, "pidfd_open"):
        return None
    return f"orchestration-conformance: Linux only (pidfd and /proc), not {sys.platform}"


def _api(url: str, method: str, path: str, body: dict | None = None, token: str = "") -> dict:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    data = None if body is None else json.dumps(body).encode()
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(f"{url}{path}", data=data, method=method, headers=headers)
    with opener.open(req, timeout=10) as resp:
        doc = json.loads(resp.read())
    if not isinstance(doc, dict):
        raise ValueError(f"{method} {path} answered something other than an object")
    return doc


def open_api(url: str) -> str | None:
    """What is wrong when the controller answers a caller without a token, or None: a suite that
    passes on an open API says nothing about the one every site runs."""
    try:
        _api(url, "GET", "/admin/queue-summary")
    except urllib.error.HTTPError as exc:
        exc.close()
        return None if exc.code == 401 else f"a call without a token got HTTP {exc.code}, not 401"
    except (OSError, ValueError) as exc:
        return f"a call without a token: {type(exc).__name__}: {exc}"
    return "a call without a token was answered"


def mixed_probe(
    url: str, hold_s: float = MIXED_HOLD_S, wait_s: float = MIXED_WAIT_S, token: str = ""
) -> list[str]:
    """The mixed run's own check (``--runner profile``), as a list of problems (empty: passed).

    One job for the profile the selection names under ``exec`` and one for the profile it names
    under ``agent`` are submitted together. Each session holds ``hold_s`` and answers which runner
    ran it and whether the other was running meanwhile (the body's probe). Passed: both done,
    each run by its own runner, and never at the same time: the configuration's concurrency is 1,
    so two runners that each counted their own admissions would have overlapped."""
    nonce = os.urandom(4).hex()
    runs = {}
    for kind, key in MIXED_PROFILES.items():
        doc = _api(
            url,
            "POST",
            "/jobs",
            {
                "agent_key": key,
                "priority": 50,
                "idempotency_key": f"hnxconf-mixed-{nonce}-{kind}",
                "task_description": f"hnx-conform-probe:{hold_s}",
            },
            token,
        )
        runs[kind] = doc.get("run_id")
    problems = []
    deadline = time.monotonic() + wait_s
    for kind, run_id in runs.items():
        doc: dict = {}
        while time.monotonic() < deadline:
            doc = _api(url, "GET", f"/jobs/{run_id}", token=token)
            if doc.get("state") in ("done", "failed", "cancelled", "budget_killed"):
                break
            time.sleep(0.2)
        try:
            result = json.loads(doc.get("response_body") or "")["hnx_result"]
        except (ValueError, TypeError, KeyError):
            result = {}
        if doc.get("state") != "done":
            why = doc.get("local_failed_reason")
            problems.append(f"the {kind} profile's job ended {doc.get('state')!r}: {why}")
        elif result.get("runner") != kind:
            problems.append(f"the {kind} profile's job was run by {result.get('runner')!r}")
        elif result.get("overlap") is not False:
            problems.append(f"the {kind} profile's job ran while the other was running")
    return problems


def cmd_run(
    binary: Path,
    work: Path,
    checks: list[str],
    strict: bool,
    out: Path | None,
    runner_kind: str = "agent",
    default: str = "agent",
) -> int:
    if (why := linux_only()) is not None:
        print(why, file=sys.stderr)
        return 2
    if not work.is_absolute():
        print("orchestration-conformance: --work must be absolute", file=sys.stderr)
        return 2
    if (why := work_problem(work)) is not None:
        print(f"orchestration-conformance: refusing --work: {why}", file=sys.stderr)
        return 2
    if work.exists() and any(work.iterdir()):
        print("orchestration-conformance: --work must be empty or missing", file=sys.stderr)
        return 2
    if not (binary.is_file() and os.access(binary, os.X_OK)):
        print(
            f"orchestration-conformance: --controller {binary} is not an executable file",
            file=sys.stderr,
        )
        return 2
    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    if runner_kind == "agent":
        write_config(work, free_port())
    else:
        write_config(work, free_port(), runner_kind, default)
    (work / "controller.bin").write_text(f"{binary.resolve()}\n", encoding="utf-8")
    rc = 1
    try:
        start(work)
        url = (work / "endpoint").read_text(encoding="ascii").strip()
        token = caller_token(work)
        if (why := open_api(url)) is not None:
            print(f"orchestration-conformance: {why}", file=sys.stderr)
            return 1
        env = dict(
            os.environ,
            HNX_ENDPOINT_ORCHESTRATION=url,
            **{TOKEN_ENV: token},
            **{env: derived_token(work, name) for name, env in AUTH_ENVS.items()},
            HNX_ORCHESTRATION_PROFILES_DIR=str(work / "profiles"),
            HNX_ORCHESTRATION_PID_DIR=str(work / "pids"),
            HNX_ORCHESTRATION_RESTART=json.dumps(
                [sys.executable, str(Path(__file__).resolve()), "restart", "--work", str(work)]
            ),
            HNX_ORCHESTRATION_USAGE_LISTEN=usage_listen(work),
            # only the agent runner's session is told its trace (its spec carries it)
            HNX_ORCHESTRATION_SESSION_TRACE="1" if traced_session(runner_kind, default) else "",
            NO_PROXY=LOOPBACK,
            no_proxy=LOOPBACK,
        )
        argv = [
            sys.executable,
            "-m",
            "homelabnext.cli",
            "conform",
            "run",
            "orchestration",
            "--target",
            str(TARGET),
            "--claimed",
        ]
        argv += ["--strict"] if strict else []
        for c in checks:
            argv += ["--check", c]
        if out is not None:
            argv += ["--out", str(out)]
        rc = subprocess.run(argv, cwd=REPO, env=env, check=False).returncode
        if runner_kind == "profile":
            try:
                problems = mixed_probe(url, token=token)
            except (OSError, ValueError) as exc:
                problems = [f"the controller did not answer: {type(exc).__name__}: {exc}"]
            for p in problems:
                print(f"orchestration-conformance: mixed probe: {p}", file=sys.stderr)
            if problems:
                rc = rc or 1
            else:
                print(
                    "orchestration-conformance: mixed probe: an exec profile and an agent profile, "
                    "queued together, each ran on its own runner and never at the same time"
                )
    finally:
        try:
            stop(work)
        except RuntimeError as exc:
            print(f"orchestration-conformance: run: {exc}", file=sys.stderr)
            rc = 1
    return rc


#: the checks that need the fault-injection hook: a strict CI run must have passed both, so a
#: target that stopped declaring the hook (a skip is not a failure) cannot pass without them
FAULT_CHECKS = (
    "killed-worker-fails-run-and-frees-capacity",
    "restart-reconciles-runs-and-capacity",
)


def cmd_verdict(path: Path) -> int:
    """0 when ``path`` (a ``run --out`` report) passed and both fault checks in it passed."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        runs = doc["runs"]
        per_run = [{r["check"]: r["status"] for r in run["results"]} for run in runs]
        ok = bool(runs) and all(run["ok"] is True for run in runs)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(
            f"orchestration-conformance: verdict: {path} is not a report ({exc})", file=sys.stderr
        )
        return 1
    # a pass in every run: a later run's pass does not hide an earlier run's skip
    status = {
        c: got.get(c, "not run")
        for c in FAULT_CHECKS
        for got in per_run or [{}]
        if got.get(c) != "pass"
    }
    missing = [c for c in FAULT_CHECKS if c in status]
    if not ok or missing:
        said = ", ".join(f"{c}: {status[c]}" for c in missing) or "the run failed"
        print(f"orchestration-conformance: verdict: {said}", file=sys.stderr)
        return 1
    print(f"orchestration-conformance: verdict: {' and '.join(FAULT_CHECKS)} passed")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="start the controller and run the suite")
    r.add_argument("--controller", type=Path, required=True)
    r.add_argument("--work", type=Path, required=True)
    r.add_argument("--check", action="append", default=[])
    r.add_argument("--strict", action="store_true")
    r.add_argument("--out", type=Path)
    r.add_argument(
        "--runner",
        choices=RUNNERS,
        default="agent",
        help="the configuration's runner.kind (profile: both runners, and the mixed probe)",
    )
    r.add_argument(
        "--profile-default",
        choices=("agent", "exec"),
        default="agent",
        help="with --runner profile: the runner of the suite's own profiles",
    )
    s = sub.add_parser(
        "restart",
        help="the adapter's restart: kill the controller and its sessions, start it again",
    )
    s.add_argument("--work", type=Path, required=True)
    v = sub.add_parser("verdict", help="whether a run's --out report passed both fault checks")
    v.add_argument("report", type=Path)
    a = ap.parse_args(argv)
    if a.cmd == "verdict":
        return cmd_verdict(a.report)
    if a.cmd == "restart":
        if (why := linux_only()) is not None:
            print(why, file=sys.stderr)
            return 2
        return cmd_restart(a.work)
    return cmd_run(a.controller, a.work, a.check, a.strict, a.out, a.runner, a.profile_default)


if __name__ == "__main__":
    sys.exit(main())
