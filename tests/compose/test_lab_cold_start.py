# SPDX-License-Identifier: Apache-2.0
"""``smoke.sh --cold-start`` and ``--power-cut`` (ADR-0042 plan step 9) with a stand-in docker.

The stand-in keeps each service's state in a folder and logs every call; a fake query engine
holds the marker row in a file that a kill can be told to lose. No container runs.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from homelabnext.recovery import stack
from homelabnext.registry.model import load

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "compose" / "lab-in-a-box"
SERVICES = yaml.safe_load((LAB / "docker-compose.yml").read_text())["services"]
ACTIVE = sorted(n for n, s in SERVICES.items() if not s.get("profiles"))
REGISTRY = load(ROOT / "examples" / "services.yml")
sys.path.insert(0, str(LAB))
import cold_start as rehearsal
import server_secrets

LOOPBACK = socket.inet_ntoa(socket.INADDR_LOOPBACK.to_bytes(4, "big"))

FAKE_DOCKER = """
import json, os, pathlib, sys
import yaml

d = pathlib.Path(os.environ["FAKE_DIR"])
services = yaml.safe_load(pathlib.Path(os.environ["FAKE_COMPOSE"]).read_text())["services"]
args = sys.argv[2:]  # after "compose"
while args and args[0] in ("--env-file", "-f", "--profile"):
    args = args[2:]
cmd, rest = args[0], args[1:]
with (d / "calls").open("a") as f:
    f.write(" ".join(args) + "\\n")
state_file = d / "state.json"
state = json.loads(state_file.read_text()) if state_file.exists() else {}
one_shots = {"catalog-migrate", "lab-init"}
if cmd == "version":
    pass
elif cmd == "config":
    if "--help" in rest:
        print("--environment")
    elif "--services" in rest:
        print("\\n".join(n for n, s in services.items() if not s.get("profiles")))
    elif "--format" in rest:
        print('{"services": {}}')
elif cmd == "up":
    for name in (a for a in rest if not a.startswith("-")):
        state[name] = "exited|0|" if name in one_shots else "running|0|healthy"
        if name == os.environ.get("FAKE_UNHEALTHY"):
            state[name] = "running|0|unhealthy"
        if name == os.environ.get("FAKE_STARTING"):
            state[name] = "running|0|starting"
        if name == os.environ.get("FAKE_EXITS"):
            state[name] = "exited|3|"
        if name == os.environ.get("FAKE_ODD"):
            state[name] = "running healthy " + "x" * 1000
elif cmd in ("stop", "kill"):
    if cmd != os.environ.get("FAKE_IGNORES"):
        state = {n: "exited|137|" for n in state}
    if cmd == os.environ.get("FAKE_LOSES_ON"):
        (d / "row").unlink(missing_ok=True)
elif cmd == "ps":
    if "--services" in rest:
        print("\\n".join(n for n, s in state.items() if s.startswith("running")))
    elif "--format" in rest:
        print(state.get(rest[-1], ""))
elif cmd == "logs":
    for i in range(50):
        print(f"{rest[-1]} line {i} password={os.environ.get('LAB_UPTIME_PASSWORD', '')} " + "x" * 500)
state_file.write_text(json.dumps(state))
"""


@pytest.fixture
def fake(tmp_path):
    """The environment of a run against the stand-ins."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(f"#!{sys.executable}\n{FAKE_DOCKER}")
    docker.chmod(0o755)
    row = tmp_path / "row"

    class Engine(BaseHTTPRequestHandler):
        def do_POST(self):
            sql = self.rfile.read(int(self.headers["Content-Length"])).decode()
            doc: dict = {}
            if sql.startswith("INSERT"):
                row.write_text(re.search(r"VALUES \('(\w+)'\)", sql)[1])
            elif sql.startswith("SELECT token"):
                if row.exists():
                    doc = {"data": [[row.read_text()]]}
                else:
                    doc = {"error": {"message": "Table does not exist"}}
            body = json.dumps(doc).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer((LOOPBACK, 0), Engine)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    path = f"{bin_dir}:{Path(sys.executable).parent}:/usr/bin:/bin"
    yield {
        "PATH": path,
        "FAKE_DIR": str(tmp_path),
        "FAKE_COMPOSE": str(LAB / "docker-compose.yml"),
        "LAB_BIND": LOOPBACK,
        "LAB_PORT_QUERY": str(server.server_address[1]),
        "LAB_UPTIME_PASSWORD": "a-value-to-mask",
    }
    server.shutdown()
    server.server_close()


def cold_start(tmp_path, env, mode="power-cut", *extra):
    """cold_start.py as smoke.sh calls it: (process, cold-start.json, the docker calls)."""
    p = subprocess.run(
        [sys.executable, str(LAB / "cold_start.py"), "--mode", mode, "--wait", "0",
         "--report-dir", str(tmp_path / "r"), *extra, "--", "docker", "compose"],
        env=env, capture_output=True, text=True, timeout=60,
    )  # fmt: skip
    report = json.loads((tmp_path / "r" / "cold-start.json").read_text())
    return p, report, (tmp_path / "calls").read_text().splitlines()


def started(calls):
    return [n for c in calls if c.startswith("up ") for n in c.split() if n in SERVICES]


# --- the order ---------------------------------------------------------------------------------


def test_every_service_of_the_stack_is_in_one_tier_in_the_graphs_order():
    tiers, problems = stack.tiers(SERVICES, ACTIVE, REGISTRY)
    assert problems == []
    assert sorted(n for t in tiers for n in t) == ACTIVE
    at = {n: i for i, t in enumerate(tiers) for n in t}
    assert at["postgres"] < at["catalog-migrate"] < at["lake-catalog"] < at["lab-init"]
    assert at["lab-init"] < at["lake-query"] < at["orchestrator"]
    # said by the graph only: the compose file has no depends_on between these
    assert "depends_on" not in SERVICES["metrics"] and at["notify"] < at["metrics"]


def test_the_optional_profile_services_are_placed_too():
    tiers, problems = stack.tiers(SERVICES, SERVICES, REGISTRY)
    assert problems == [] and sum(len(t) for t in tiers) == len(SERVICES)


def test_a_service_nothing_places_is_a_problem():
    services = {**SERVICES, "stray": {"image": "example"}}
    tiers, problems = stack.tiers(services, [*ACTIVE, "stray"], REGISTRY)
    assert tiers == [] and len(problems) == 1 and problems[0].startswith("stray: in no tier")


def test_a_cycle_is_named_and_gives_no_order():
    services = {**SERVICES, "postgres": {**SERVICES["postgres"], "depends_on": ["lake-query"]}}
    tiers, problems = stack.tiers(services, ACTIVE, REGISTRY)
    assert tiers == [] and "postgres" in problems[0] and problems[0].startswith("cycle: ")


def test_a_dependency_that_is_not_started_is_a_problem():
    tiers, problems = stack.tiers(SERVICES, [n for n in ACTIVE if n != "postgres"], REGISTRY)
    assert tiers == [] and "catalog-migrate: it depends_on postgres" in problems[0]


# --- the rehearsal -----------------------------------------------------------------------------


@pytest.mark.parametrize(("mode", "how"), [("cold-start", "stop"), ("power-cut", "kill")])
def test_tier_by_tier_then_stop_or_kill_then_the_same_again(tmp_path, fake, mode, how):
    p, report, calls = cold_start(tmp_path, fake, mode)
    assert p.returncode == 0, p.stdout + p.stderr
    tiers, _ = stack.tiers(SERVICES, ACTIVE, REGISTRY)
    ups = [c.split()[4:] for c in calls if c.startswith("up ")]
    assert ups == tiers + tiers
    assert all(c.startswith("up -d --no-deps --no-build ") for c in calls if c.startswith("up "))
    ends = [c for c in calls if c in ("stop", "kill")]
    assert ends == (["stop", "stop"] if how == "stop" else ["stop", "kill"])
    assert not any(c.startswith("down") for c in calls), "smoke.sh tears down"
    assert report["ok"] and report["failed"] is None and "read back" in report["data"]
    assert [ph["phase"] for ph in report["phases"]] == ["first start", "restart"]
    assert {t["state"] for ph in report["phases"] for t in ph["tiers"]} == {"healthy"}
    assert report["no_health_check"] == {"catalog-migrate": "exited 0", "lab-init": "exited 0"}
    assert "broker" in report["no_registry_row"] and "lake-query" not in report["no_registry_row"]


def test_no_build_skips_the_build(tmp_path, fake):
    assert "build" in cold_start(tmp_path, fake)[2]
    (tmp_path / "calls").unlink()
    assert "build" not in cold_start(tmp_path, fake, "power-cut", "--no-build")[2]


def test_data_lost_by_the_kill_fails_the_report(tmp_path, fake):
    p, report, _ = cold_start(tmp_path, {**fake, "FAKE_LOSES_ON": "kill"})
    assert p.returncode == 1 and report["ok"] is False
    assert "reading the marker after the restart" in report["failed"]["reason"]


def test_a_kill_that_leaves_containers_running_fails(tmp_path, fake):
    p, report, _ = cold_start(tmp_path, {**fake, "FAKE_IGNORES": "kill"})
    assert p.returncode == 1 and "still running after" in report["failed"]["reason"]
    assert len(report["phases"]) == 1


@pytest.mark.parametrize(
    ("knob", "service", "reason"),
    [
        ("FAKE_UNHEALTHY", "cases", "unhealthy"),
        ("FAKE_STARTING", "cases", "not healthy within 0 s (last seen: running starting)"),
        ("FAKE_EXITS", "catalog-migrate", "exited with code 3"),
    ],
)
def test_a_tier_that_fails_stops_the_tiers_after_it(tmp_path, fake, knob, service, reason):
    p, report, calls = cold_start(tmp_path, {**fake, knob: service})
    tiers, _ = stack.tiers(SERVICES, ACTIVE, REGISTRY)
    bad = next(i for i, t in enumerate(tiers, 1) if service in t)
    assert p.returncode == 1
    failed = report["failed"]
    assert (failed["phase"], failed["tier"], failed["service"]) == ("first start", bad, service)
    assert failed["reason"] == reason
    assert [t["state"] for t in report["phases"][0]["tiers"]] == (
        ["healthy"] * (bad - 1) + ["failed"] + ["not-started"] * (len(tiers) - bad)
    )
    assert set(started(calls)) == {n for t in tiers[:bad] for n in t}
    assert f"logs --no-color --tail 20 {service}" in calls
    assert len(failed["log"]) == 20 and all(len(line) <= 300 for line in failed["log"])
    assert "a-value-to-mask" not in json.dumps(report) + p.stdout + p.stderr
    assert "password=***" in failed["log"][0]
    assert "the later tiers were not started" in p.stderr


def free_ports(keys):
    socks = [socket.socket() for _ in keys]
    for s in socks:
        s.bind((LOOPBACK, 0))
    out = {k: str(s.getsockname()[1]) for k, s in zip(keys, socks, strict=True)}
    for s in socks:
        s.close()
    return out


def smoke(tmp_path, env, *args):
    return subprocess.run(
        [shutil.which("bash"), str(LAB / "smoke.sh"), "--report-dir", str(tmp_path / "r"), *args],
        env=env, capture_output=True, text=True, timeout=90,
    )  # fmt: skip


@pytest.mark.requires_tool("bash")
def test_smoke_fails_the_report_and_tears_down_after_a_tier_1_failure(tmp_path, fake):
    keys = re.findall(r"^(LAB_PORT_\w+)=", (LAB / ".env.example").read_text(), re.M)
    for _ in range(3):  # exit 5: someone took one of the ports after free_ports let go of it
        env = {**fake, **free_ports(keys), "FAKE_UNHEALTHY": "cases"}
        p = smoke(tmp_path, env, "--power-cut")
        if p.returncode != 5:
            break
    assert p.returncode == 1, p.stdout + p.stderr
    report = json.loads((tmp_path / "r" / "report.json").read_text())
    assert report["ok"] is False and report["checks"] == []
    cold = report["cold_start"]
    assert cold["mode"] == "power-cut" and cold["failed"]["service"] == "cases"
    assert cold["failed"]["tier"] == 1
    calls = (tmp_path / "calls").read_text().splitlines()
    assert calls[-1] == "down --volumes --remove-orphans"
    assert "orchestrator" not in started(calls)


@pytest.mark.requires_tool("bash")
def test_the_two_modes_are_one_or_the_other(tmp_path):
    p = smoke(tmp_path, dict(os.environ), "--cold-start", "--power-cut")
    assert p.returncode == 2 and "one of --cold-start and --power-cut" in p.stderr


@pytest.mark.static
def test_the_nightly_runs_both_in_a_job_of_its_own_and_no_pull_request_does():
    flows = ROOT / ".github" / "workflows"
    job = yaml.safe_load((flows / "nightly.yml").read_text())["jobs"]["lab-cold-start"]
    assert job["strategy"] == {"fail-fast": False, "matrix": {"mode": ["cold-start", "power-cut"]}}
    assert job["timeout-minutes"] == 40 and "if" not in job
    (step,) = [s for s in job["steps"] if "smoke.sh" in s.get("run", "")]
    assert step["env"] == {"MODE": "${{ matrix.mode }}"}  # never an expression inside run:
    assert 'smoke.sh "--$MODE" --require-conformance --server-secrets --report-dir ' in step["run"]
    (upload,) = [s for s in job["steps"] if "upload-artifact" in s.get("uses", "")]
    assert upload["if"] == "always()" and "${{ matrix.mode }}" in upload["with"]["name"]
    ci = (flows / "ci.yml").read_text()
    assert "--cold-start" not in ci and "--power-cut" not in ci


def test_an_answer_of_another_shape_is_a_named_failure(tmp_path, fake):
    p, report, _ = cold_start(tmp_path, {**fake, "FAKE_ODD": "cases"})
    failed = report["failed"]
    assert p.returncode == 1 and failed["service"] == "cases" and failed["tier"] == 1
    assert failed["reason"].startswith("docker compose ps answered 'running healthy")
    assert len(failed["reason"]) < 400


def test_an_unexpected_error_still_writes_the_report(tmp_path, fake):
    registry = tmp_path / "missing.yml"
    p, report, _ = cold_start(tmp_path, fake, "power-cut", "--registry", str(registry))
    assert p.returncode == 1 and report["ok"] is False
    assert report["failed"]["reason"].startswith("unexpected error: ")


class Gated:
    """A stand-in unseal gate: what it was called after, and how often."""

    def __init__(self, unsealed=0, fail=None):
        self.unsealed, self.fail, self.seen = unsealed, fail, []

    def __call__(self):
        if self.fail:
            raise server_secrets.GateError(self.fail)
        self.unsealed += 1
        self.seen.append(self.unsealed)


@pytest.mark.parametrize("fail", [None, "still sealed after 2 shares"])
def test_the_unseal_gate_runs_after_the_secret_stores_tier(fake, monkeypatch, fail):
    services = {"secrets": {"healthcheck": {}}, "web": {"healthcheck": {}}}
    st = rehearsal.Stack(["docker", "compose"], services, 5)
    st.must = lambda *a, **k: ""
    st.judge = lambda service: (True, "healthy")
    st.gate = gate = Gated(fail=fail)
    report = {"phases": []}
    if fail:
        with pytest.raises(rehearsal.Failed) as caught:
            rehearsal.start(st, [["secrets"], ["web"]], "restart", report)
        assert caught.value.detail["reason"] == f"unseal: {fail}"
        assert caught.value.detail["tier"] == 1
        assert [r["state"] for r in report["phases"][0]["tiers"]] == ["failed", "not-started"]
    else:
        rehearsal.start(st, [["secrets"], ["web"]], "restart", report)
        assert gate.unsealed == 1
