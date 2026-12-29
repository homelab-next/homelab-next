# SPDX-License-Identifier: Apache-2.0
"""The memory passes' service (ADR-0050 decision 2) on a real service manager: the unit and its
files as the role ``orchestration`` renders them, running the real command as the memory user
against a stub controller and a stub notify service on loopback.

The same host as the run helpers' units beside it (CI's unit-launcher job: root, systemd 257,
conformance/agent-runner/unit-host.yml), with the repository outside /home and /tmp. Anywhere else
it skips.

One thing only the test needs: the command is a small wrapper that imports this checkout."""

from __future__ import annotations

import http.server
import json
import os
import pwd
import shutil
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from tests.suite_policy import require_throwaway_systemd

pytestmark = [pytest.mark.requires_tool("systemctl"), pytest.mark.requires_tool("ansible-playbook")]

ROOT = Path(__file__).resolve().parents[2]
ROLE = ROOT / "modules" / "orchestration" / "roles" / "orchestration"
MEMORY, UNIT = "hnx-memory", "hnx-memory-consolidate"
SERVICE = f"{UNIT}.service"
UNIT_FILE = Path("/etc/systemd/system") / SERVICE
TIMER_FILE = UNIT_FILE.with_suffix(".timer")
#: outside /home and /tmp, which the unit hides
WORLD = Path("/var/lib/hnx-memory-timer")
STATE = WORLD / "state"
CONFIG = Path("/etc/hnx-memory-timer-probe")
SOURCES = Path("/etc/hnx-run-pack/sources.json")
RECORD = Path("/var/lib/homelabnext/last-run/timer%3Aorchestration%2Fmemory-consolidate.json")
NOTIFIED = Path("/var/lib") / UNIT
# built from parts: the values only have to have a token's form
TOKEN = "M" * 12 + "m" * 28
NOTIFY = "-".join(["tk", "n" * 20])
LOOP = ".".join(["127", "0", "0", "1"])

WRAPPER = """\
import sys
sys.path.insert(0, {root!r})
from homelabnext.cli import main
sys.exit(main(sys.argv[1:]))
"""

#: a compiled profile with memory_consolidation, its policy and lock, made as tests/agent makes them
BUILD = """
import json, sys
from pathlib import Path
from agent_support import write_policy_lock
from test_agent_memory_consolidation import profile
site, made = Path(sys.argv[1]), profile()
(site / "profile.json").write_text(json.dumps(dict(made)))
policy, lock = write_policy_lock(site, made)
print(json.dumps({"profile": str(site / "profile.json"), "policy": str(policy),
    "lock": str(lock), "owner": made["id"]}))
"""


def sh(*argv: str, check: bool = True, env=None) -> subprocess.CompletedProcess:
    done = subprocess.run(argv, capture_output=True, text=True, check=False, timeout=120, env=env)
    if check:
        assert done.returncode == 0, f"{argv}: {done.returncode}\n{done.stdout}{done.stderr}"
    return done


class Stub(http.server.ThreadingHTTPServer):
    """The controller's job API and the notify service: passes that failed before they had a
    pack, as many as ``failed``, and what was posted to either."""

    def __init__(self) -> None:
        outer = self
        self.failed = 0
        self.asked: list[tuple[str, str, str | None]] = []

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def answer(self, code: int, doc: object) -> None:
                body = json.dumps(doc).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def seen(self) -> None:
                outer.asked.append((self.command, self.path, self.headers.get("Authorization")))

            def do_GET(self):
                self.seen()
                jobs = [job(n) for n in range(outer.failed, 0, -1)]  # newest first
                if self.path.startswith("/jobs?"):
                    self.answer(200, {"jobs": jobs})
                else:
                    self.answer(200, job(int(self.path.rsplit("-", 1)[1])))

            def do_POST(self):
                self.seen()
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.path == "/jobs":
                    self.answer(201, {"run_id": f"run-{outer.failed + 1}"})
                else:
                    self.answer(200, {})

        super().__init__((LOOP, 0), H)
        threading.Thread(
            target=self.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True
        ).start()


def job(n: int) -> dict:
    when = f"2026-01-{n:02d}T02:00:00Z"
    return {
        "run_id": f"run-{n}",
        "purpose": "consolidate",
        "state": "failed",
        "created_at": when,
        "finished_at": when,
    }


def render(tmp: Path, site: dict, wrapper: Path, port: int) -> None:
    """What a run of the role writes for the timer, without arming it (orchestration_start)."""
    sys.path.insert(0, str(ROOT / "tests" / "roles"))
    from rolerun import run_role

    deny = WORLD / "deny" / "memory-deny.json"
    command = [sys.executable, "-I", str(wrapper), "agent", "run", "pack"]
    for name, value in (
        ("--state", STATE / "memory.json"),
        ("--deny", deny),
        ("--profile", site["profile"]),
        ("--policy", site["policy"]),
        ("--lock", site["lock"]),
    ):
        command += [name, str(value)]
    done = run_role(
        tmp,
        str(ROLE),
        "memory_timer",
        {
            "orchestration_logical_id": "orchestrator",
            "orchestration_config_dir": str(CONFIG),
            "orchestration_bind": LOOP,
            "orchestration_port": port,
            "orchestration_start": False,
            "orchestration_allow_plain_http": True,
            "orchestration_run_pack_user": MEMORY,
            "orchestration_run_pack_command": command,
            "orchestration_memory_consolidate_ref": "secret:orchestration/memory-token",
            "orchestration_memory_consolidate_notify": {
                "topic": "example-topic",
                "token_ref": "secret:orchestration/memory-notify-token",
                "ceiling": "red",
            },
            # what memory_timer_select.yml sets
            "orchestration_memory_chosen": [{"id": site["owner"], "path": site["profile"]}],
            "orchestration_memory_notify_url": f"http://{LOOP}:{port}",
        },
        env={
            "HNX_SECRET_ORCHESTRATION_MEMORY_TOKEN": TOKEN,
            "HNX_SECRET_ORCHESTRATION_MEMORY_NOTIFY_TOKEN": NOTIFY,
        },
    )
    assert done.returncode == 0, done.stdout + done.stderr


@pytest.fixture(scope="module")
def world(tmp_path_factory):
    require_throwaway_systemd()
    stub = Stub()
    had_sources = SOURCES.read_bytes() if SOURCES.exists() else None
    try:
        for d in (WORLD, WORLD / "site", WORLD / "deny", STATE, CONFIG, SOURCES.parent):
            d.mkdir(exist_ok=True)
            d.chmod(0o755)
        built = sh(
            sys.executable,
            "-c",
            BUILD,
            str(WORLD / "site"),
            env={**os.environ, "PYTHONPATH": os.pathsep.join(
                [str(ROOT), str(ROOT / "tests"), str(ROOT / "tests" / "agent")])},
        )  # fmt: skip
        site = json.loads(built.stdout)
        for p in (WORLD / "site").iterdir():
            p.chmod(0o644)
        wrapper = WORLD / "hnx.py"
        wrapper.write_text(WRAPPER.format(root=str(ROOT)))
        wrapper.chmod(0o644)
        pw = pwd.getpwnam(MEMORY)
        os.chown(STATE, pw.pw_uid, pw.pw_gid)
        STATE.chmod(0o750)
        sh(
            sys.executable, "-I", str(wrapper), "agent", "memory", "init",
            "--state", str(STATE / "memory.json"), "--deny", str(WORLD / "deny" / "memory-deny.json"),
        )  # fmt: skip
        SOURCES.write_text(json.dumps({site["owner"]: None}))
        SOURCES.chmod(0o644)
        render(tmp_path_factory.mktemp("render"), site, wrapper, stub.server_port)
        sh("systemctl", "daemon-reload")
        yield stub, site
    finally:
        stub.shutdown()
        stub.server_close()
        sh("systemctl", "reset-failed", SERVICE, check=False)
        for p in (UNIT_FILE, TIMER_FILE, RECORD):
            p.unlink(missing_ok=True)
        if had_sources is None:
            SOURCES.unlink(missing_ok=True)
        else:
            SOURCES.write_bytes(had_sources)
        for d in (WORLD, CONFIG, NOTIFIED):
            shutil.rmtree(d, ignore_errors=True)
        sh("systemctl", "daemon-reload")


def show(prop: str) -> str:
    return sh("systemctl", "show", "--value", "-p", prop, SERVICE).stdout.strip()


def test_the_service_runs_as_the_memory_user_and_pages_a_stuck_window(world):
    from homelabnext.agent.cli import _lock, _policy
    from homelabnext.agent.compiler import load_verified_profile
    from homelabnext.agent.memory import FileBackend, MemoryStore

    stub, site = world
    for name in (
        "memory-consolidate.token",
        "memory-consolidate-notify.token",
        "memory-consolidate.yml",
    ):
        info = (CONFIG / name).stat()
        assert (info.st_uid, info.st_mode & 0o777) == (0, 0o600), name
    # one failed pass more before each look: without a mark only the newest one is counted
    for failed in (1, 2, 3):
        stub.failed = failed
        done = sh("systemctl", "start", SERVICE, check=False)
        log = sh("journalctl", "--no-pager", "-u", SERVICE).stdout
        assert done.returncode == 0 and show("Result") == "success", done.stderr + log
    pages = [(path, auth) for how, path, auth in stub.asked if how == "POST" and path != "/jobs"]
    assert pages == [("/example-topic", f"Bearer {NOTIFY}")], stub.asked
    jobs = [auth for _, path, auth in stub.asked if path.startswith("/jobs")]
    assert jobs and set(jobs) == {f"Bearer {TOKEN}"}
    profile = load_verified_profile(site["profile"], _policy(site["policy"]), _lock(site["lock"]))
    backend = FileBackend(STATE / "memory.json", deny_path=WORLD / "deny" / "memory-deny.json")
    assert MemoryStore(backend).pass_marks(profile)[0] == "run-3"
    assert (NOTIFIED / "notify.json").owner() == MEMORY
    record = json.loads(RECORD.read_text())
    assert record["result"] == "success" and record["running"] is False, record
    assert not (Path("/run") / UNIT).exists()
    seen = (
        sh("journalctl", "--no-pager", "-u", SERVICE).stdout
        + sh("systemctl", "cat", SERVICE).stdout
    )
    assert TOKEN not in seen and NOTIFY not in seen


def test_without_the_copy_into_the_run_directory_the_command_is_refused(world):
    stub, _ = world
    text = UNIT_FILE.read_text()
    kept = [x for x in text.splitlines() if not x.startswith("ExecStartPre=/usr/bin/install ")]
    assert len(kept) == len(text.splitlines()) - 1
    UNIT_FILE.write_text("\n".join(kept) + "\n")
    try:
        sh("systemctl", "daemon-reload")
        before = len(stub.asked)
        assert sh("systemctl", "start", SERVICE, check=False).returncode != 0
        assert show("Result") != "success" and len(stub.asked) == before, stub.asked[before:]
    finally:
        UNIT_FILE.write_text(text)
        sh("systemctl", "daemon-reload")
