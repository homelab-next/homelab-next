# SPDX-License-Identifier: Apache-2.0
"""A run's signed token from the controller to the gateway and back (ADR-0047 step 7, decisions 2,
3, 5 and 7), on loopback, with this repository's real parts: the controller binary with its agent
runner (the development launcher) and ``run_tokens``, the gateway binary with ``run_token_keys``
and a ``required`` key, the reference runner body and a fake model server.

A second test adds the broker (``run_tokens.broker``): the real broker on a Unix socket, reached
by the broker's real client from a stdio server the body starts. It runs as one user, so "another
profile" is a second broker that maps this user to one; and the stdio server is a stand-in for
``hnx broker mcp`` (the same :class:`BrokerClient`), since the reference body speaks no MCP
handshake.

The development launcher stands in for the unit launcher: the body runs as this test's own user,
so no systemd unit and no other uid keeps a sibling run from the token file (ADR-0047 decision 5;
the unit launcher's own tests cover that)."""

from __future__ import annotations

import base64
import contextlib
import json
import os
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest
import yaml

from conformance.fakes import agent_runner_body as body
from conformance.fakes.openai_server import LOOPBACK, FakeOpenAIServer
from conformance.protocols.broker import ArgSpec, BrokerError
from homelabnext.broker.client import BrokerClient
from homelabnext.broker.server import BrokerServer
from homelabnext.broker.service import BrokerService, load_manifest
from homelabnext.orchestration.trace import make_traceparent, new_span_id
from tests import plain_broker_example
from tests.conform.controller_rig import OFFLINE, ROOT, build_controller, harness
from tests.suite_policy import require_tool

MODEL = "main-reasoner"
AGENT = "triage"
WAIT_S = 60.0
MAX_TOOL_CALLS = 2
#: what the fake model calls on each model call of the budget run (by the run's trace); the second
#: call fails upstream, which ends the first attempt. With a budget of two tool calls, the fourth
#: and fifth calls are wrap-up and the gateway refuses the sixth.
BUDGET_SCRIPT = {
    1: "broker__query",
    3: "broker__query",
    4: "broker__finding.file",
    5: "broker__recall.ack",
}
FAILING_CALL = 2

#: an MCP server that notes each tool it is asked to run
MCP_SERVER = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
from runner_mcp_reply import mcp_reply
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "tools/call":
        with open(sys.argv[2], "a") as f:
            f.write(req["params"]["name"] + "\\n")
    answer = mcp_reply(req)
    if answer is not None:
        print(json.dumps(answer), flush=True)
"""


#: the broker run's tool calls: one burst of broker requests, then the other server (both then
#: certainly started)
BROKER_SCRIPT = {1: "broker__burst", 2: "other__look"}
#: the run's broker client, one request per line of ``BURST``; it notes each outcome. ``other``
#: is any other server: it notes only whether it was named the run's inputs.
BROKER_FRONT = """
import json, os, sys
sys.path.insert(0, sys.argv[1])
sys.path.insert(0, sys.argv[1] + "/conformance/fakes")
from runner_mcp_reply import mcp_reply
out, socket_path = sys.argv[2], sys.argv[3]
def note(*what):
    with open(out, "a") as f:
        f.write(json.dumps(what) + "\\n")
note("env", "CREDENTIALS_DIRECTORY" in os.environ)
for line in sys.stdin:
    req = json.loads(line)
    if req.get("method") == "tools/call" and socket_path != "-":
        from conformance.protocols.broker import BrokerError
        from homelabnext.broker.client import BrokerClient
        for action in ("echo.one", "echo.one", "echo.one", "finding.file", "echo.one"):
            try:
                BrokerClient(socket_path).call(action, {"text": "x"})
                note(action, "ok")
            except BrokerError as e:
                note(action, e.reason)
    answer = mcp_reply(req)
    if answer is not None:
        print(json.dumps(answer), flush=True)
"""
BURST = [
    ["echo.one", "ok"],
    ["echo.one", "ok"],
    ["echo.one", "run-budget-exhausted"],
    ["finding.file", "ok"],
    ["echo.one", "run-budget-exhausted"],
]


class Model(FakeOpenAIServer):
    """The fake model server, which plays the budget run's script and, while a call of a run is
    in flight, reads the run's token where the launcher put it (the only copy a test can get)."""

    def __init__(self, runs: Path) -> None:
        super().__init__(models=[MODEL])
        self.runs = runs
        self.tokens: dict[str, str] = {}  # trace id -> the run's token
        self.broker_tokens: dict[str, str] = {}
        self.calls: dict[str, int] = {}
        self.sent_on: list[str] = []  # the runs whose token the gateway let through to here

    def account(self, headers: Any, path: str, req: dict) -> tuple[tuple[int, dict] | None, dict]:
        trace = (headers.get("traceparent") or "--").split("-")[1]
        if any("hnxrun1." in value for value in headers.values()):
            self.sent_on.append(trace)
        for f in self.runs.glob("*/in/run-token-gateway"):
            self.tokens[trace] = f.read_text(encoding="ascii")
        for f in self.runs.glob("*/in/run-token-broker"):
            self.broker_tokens[trace] = f.read_text(encoding="ascii")
        n = self.calls[trace] = self.calls.get(trace, 0) + 1
        first = next(m for m in req["messages"] if m["role"] == "user")
        if "hnx-broker-run" in first["content"] and n in BROKER_SCRIPT:
            first["content"] += f" [fake-calls:{BROKER_SCRIPT[n]}]"
        if "hnx-budget-run" in first["content"]:
            if n == FAILING_CALL:
                return (500, {"message": "injected", "type": "server_error"}), {}
            if n in BUDGET_SCRIPT:
                first["content"] += f" [fake-calls:{BUDGET_SCRIPT[n]}]"
        return None, {}


class Events:
    """The controller's event forwarder: keeps each envelope it is sent."""

    def __init__(self) -> None:
        kept: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args: Any) -> None:
                pass

            def do_POST(self) -> None:
                kept.append(self.rfile.read(int(self.headers["Content-Length"])).decode())
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.bodies = kept
        self._httpd = ThreadingHTTPServer((LOOPBACK, 0), Handler)
        self.url = f"http://{LOOPBACK}:{self._httpd.server_address[1]}/events"
        threading.Thread(target=self._httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


def http(url: str, token: str, doc: Any = None, headers: dict | None = None) -> tuple[int, Any]:
    req = urllib.request.Request(
        url, headers={"Authorization": f"Bearer {token}", **(headers or {})}
    )
    if doc is not None:
        req.data = json.dumps(doc).encode()
        req.add_header("Content-Type", "application/json")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


class Rig:
    """The controller, the gateway and the model server in one work directory."""

    def __init__(self, work: Path, controller: Path, gateway: Path) -> None:
        self.work, self.gateway_bin = work, gateway
        self.gateway_proc: subprocess.Popen | None = None
        self.port = harness.free_port()
        self.url = f"http://{LOOPBACK}:{self.port}"
        self.usage_file = work / "gateway-usage.jsonl"
        self.filed = work / "tools-run"
        self.model = Model(work / "runs").start()
        self.events = Events()
        # made for this run: nothing key-shaped is written in this file
        self.keys = {
            name: secrets.token_hex(32)  # hermetic: allow a key made for this run
            for name in (
                "agent",
                "telemetry",
                "admin",
                "k1",
                "k2",
            )  # hermetic: allow a key made for this run
        }
        for name, value in self.keys.items():
            (work / f"{name}.key").write_text(value + "\n", encoding="ascii")
            (work / f"{name}.key").chmod(0o600)
        self.write_controller(controller)

    def write_controller(self, controller: Path) -> None:
        path = harness.write_config(self.work, harness.free_port())
        (self.work / "controller.bin").write_text(f"{controller}\n", encoding="utf-8")
        cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
        cfg["runner"]["agent"].update(
            body=[sys.executable, "-I", str(Path(body.__file__))],
            # the body's contract names, as the controller's configuration spells them
            exit_classes={
                body.EXIT_BACKEND: "backend-fault",
                body.EXIT_CONCURRENCY: "concurrency-limited",
                body.EXIT_REPORTED: "turn-failed",
            },
            gateway_url=self.url,
            gateway_key_file=str(self.work / "agent.key"),
            gateway_usage_key_file=str(self.work / "telemetry.key"),
        )
        cfg["backends"]["local"]["home"] = MODEL
        cfg["run_tokens"] = {
            "gateway": {
                "signing_kid": "k1",
                "keys": {k: {"file": str(self.work / f"{k}.key")} for k in ("k1", "k2")},
            }
        }
        cfg["run_usage"] = {
            "gateway_url": self.url,
            "key": {"file": str(self.work / "telemetry.key")},
            "interval_seconds": 1,
        }
        cfg["events"] = {"forwarder_url": self.events.url}
        (self.work / "mcp.py").write_text(MCP_SERVER, encoding="ascii")
        fakes = str(ROOT / "conformance" / "fakes")
        kind = {
            "command": sys.executable,
            "args": ["-I", str(self.work / "mcp.py"), fakes, str(self.filed)],
        }
        (self.work / "catalog.yaml").write_text(
            json.dumps({"kinds": {"tools": kind}}), encoding="utf-8"
        )
        cfg["grants_catalog"] = str(self.work / "catalog.yaml")
        self.config = path
        self.save(cfg)
        lane = [{"name": "broker", "kind": "tools"}]
        profile = {
            "id": f"{AGENT}-v1",
            "agent_key": AGENT,
            "toolsets": {"real": "hnx-conform", "shadow": "hnx-conform"},
            "local_only": True,
            "default_task_description": "a synthetic task",
            "max_attempts": 3,
            "gateway_key_alias": AGENT,
            "grants": {"real": lane, "shadow": lane},
            "budgets": {
                "max_input_tokens": 100000,
                "max_output_tokens": 100000,
                "max_runtime_s": 600,
                "max_tool_calls": MAX_TOOL_CALLS,
            },
        }
        (self.work / "profiles" / f"{AGENT}.yaml").write_text(json.dumps(profile), encoding="utf-8")

    def save(self, cfg: dict) -> None:
        self.config.write_text(yaml.safe_dump(cfg), encoding="utf-8")

    def start_controller(self) -> None:
        try:
            harness.start(self.work)
        except SystemExit as e:
            pytest.fail(f"{e}\n{self.logs()}")

    def start_gateway(self, kids: tuple[str, ...]) -> None:
        deployment = {
            "id": f"{MODEL}-1", "backend": "svc-d1", "locality": "local", "protocol": "openai",
            "base_url": self.model.url, "model": MODEL, "api_key_env": None,
        }  # fmt: skip
        doc = {
            "version": "1.0",
            "name": "test-lab",
            "admin_key_env": "HNX_SECRET_ADMIN",
            "run_token_keys": {k: f"HNX_SECRET_RUN_{k.upper()}" for k in kids},
            "roles": {
                MODEL: {
                    "kind": "chat",
                    "max_context_tokens": 8192,
                    "tlp_ceiling": "red",
                    "leaves_lab": False,
                    "fallbacks": [],
                    "limits": None,
                    "cost_per_1k_tokens": None,
                    "deployments": [deployment],
                }
            },
            "keys": [
                {
                    "alias": AGENT,
                    "key_env": "HNX_SECRET_AGENT",
                    "owner": f"profile:{AGENT}",
                    "data_tier": "local-only",
                    "tlp_ceiling": "red",
                    "roles": [MODEL],
                    "limits": None,
                    "run_binding": "required",
                }
            ],
            "telemetry_reader": {"key_env": "HNX_SECRET_TELEMETRY"},
        }
        config = self.work / "gateway.json"
        config.write_text(json.dumps(doc), encoding="utf-8")
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HNX_SECRET_ADMIN": self.keys["admin"],
            "HNX_SECRET_AGENT": self.keys["agent"],
            "HNX_SECRET_TELEMETRY": self.keys["telemetry"],
            **{f"HNX_SECRET_RUN_{k.upper()}": self.keys[k] for k in kids},
        }
        with open(self.work / "gateway.log", "ab") as log:
            self.gateway_proc = subprocess.Popen(
                [str(self.gateway_bin), "-config", str(config), "-listen", f"{LOOPBACK}:{self.port}",
                 "-usage", str(self.usage_file)],
                stdout=log, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, env=env,
            )  # fmt: skip
        deadline = time.monotonic() + WAIT_S
        while not harness.healthy(self.url):
            assert self.gateway_proc.poll() is None and time.monotonic() < deadline, self.logs()
            time.sleep(0.05)

    def stop_gateway(self) -> None:
        if self.gateway_proc:
            self.gateway_proc.terminate()
            self.gateway_proc.wait(WAIT_S)
            self.gateway_proc = None

    def run(self, task: str) -> dict:
        """Submit a job and wait for its end."""
        api = (self.work / "endpoint").read_text(encoding="ascii").strip()
        token = harness.caller_token(self.work)
        status, sent = http(f"{api}/jobs", token, {"agent_key": AGENT, "task_description": task})
        assert status in (200, 201), (status, sent)
        deadline = time.monotonic() + WAIT_S
        while True:
            _, job = http(f"{api}/jobs/{sent['run_id']}", token)
            if job["state"] not in ("queued", "admitted", "running"):
                return job
            assert time.monotonic() < deadline, f"{job}\n{self.logs()}"
            time.sleep(0.05)

    def records(self, trace: str) -> list[dict]:
        lines = self.usage_file.read_text(encoding="utf-8").splitlines()
        return [r for r in map(json.loads, lines) if r.get("trace_id") == trace]

    def finished(self, run_id: str) -> list[dict]:
        """The run's agent.job.finished events, waiting for the first."""
        deadline = time.monotonic() + WAIT_S
        while True:
            found = [
                doc
                for doc in map(json.loads, list(self.events.bodies))
                if doc.get("type", "").endswith("agent.job.finished") and run_id in json.dumps(doc)
            ]
            if found:
                return found
            assert time.monotonic() < deadline, f"{self.events.bodies}\n{self.logs()}"
            time.sleep(0.05)

    def call(self, trace: str, token: str | None) -> tuple[int, str | None]:
        """One model call with the profile's key, as a holder of ``token`` would make it."""
        span = secrets.token_hex(8)  # hermetic: allow a span id
        headers = {"traceparent": f"00-{trace}-{span}-01"}
        if token:
            headers[body.RUN_TOKEN_HEADER] = token
        doc = {"model": MODEL, "messages": [{"role": "user", "content": "direct"}]}
        status, reply = http(f"{self.url}/v1/chat/completions", self.keys["agent"], doc, headers)
        return status, (reply.get("error") or {}).get("code")

    def logs(self) -> str:
        out = []
        for name in ("controller.log", "gateway.log"):
            with contextlib.suppress(OSError):
                out.append(f"--- {name}\n" + (self.work / name).read_text(errors="replace")[-6000:])
        return "\n".join(out)

    def close(self) -> None:
        harness.stop(self.work)
        self.stop_gateway()
        self.events.close()
        self.model.stop()


def build_gateway(dest: Path) -> Path:
    """The gateway of this checkout (standard library only: a quick build)."""
    require_tool("go")
    binary = dest / "gateway"
    subprocess.run(
        ["go", "build", "-o", str(binary), "./cmd/gateway"],
        cwd=ROOT / "orchestrator",
        check=True,
        env=OFFLINE,
    )
    return binary


@pytest.fixture
def rig(tmp_path) -> Iterator[Rig]:
    controller = build_controller(tmp_path)
    gateway = build_gateway(tmp_path)
    work = tmp_path / "work"
    work.mkdir(mode=0o700)
    r = Rig(work, controller, gateway)
    try:
        r.start_gateway(("k1", "k2"))
        r.start_controller()
        yield r
    finally:
        r.close()


def kid_of(token: str) -> str:
    claims = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(claims + "=" * (-len(claims) % 4)))["kid"]


def test_a_runs_token_reaches_the_gateway_and_its_budget_holds(rig):
    # a plain run is served, and its records carry the job row's trace, verified
    job = rig.run("hnx-plain-run")
    assert job["state"] == "done", f"{job}\n{rig.logs()}"
    plain_trace = job["trace_id"]
    served = rig.records(plain_trace)
    assert served and all(r["trace_verified"] and r["status"] == 200 for r in served), served
    first = rig.model.tokens[plain_trace]
    assert kid_of(first) == "k1"

    # the same key without the token is refused
    assert rig.call(plain_trace, None) == (401, "run_token_required")

    # past max_tool_calls: wrap-up, the finding filed, failed with class budget, once
    job = rig.run("hnx-budget-run")
    assert (job["state"], job.get("failure_class")) == ("failed", "budget"), f"{job}\n{rig.logs()}"
    assert job["attempts"] == 2, f"{job}\n{rig.logs()}"
    trace = job["trace_id"]
    records = rig.records(trace)
    assert all(r["trace_verified"] for r in records), records
    refused = [r for r in records if r["status"] == 403]
    assert [r["error_code"] for r in refused] == ["run_budget_exhausted"], records
    assert not any(r.get("wrap_up_violation") for r in records), records
    # both attempts spend one budget: two calls in the two attempts, then the two of wrap-up
    assert [r.get("tool_calls", 0) for r in records if r["status"] == 200] == [1, 1, 1, 1], records
    assert [r.get("budget_phase") for r in records if r["status"] == 200] == [
        None, None, "wrap-up", "wrap-up",
    ], records  # fmt: skip
    assert rig.filed.read_text(encoding="utf-8").split() == [
        "query", "query", "finding.file", "recall.ack",
    ]  # fmt: skip
    (finished,) = rig.finished(job["run_id"])
    assert finished["data"]["budget"] == "tool_calls", finished
    assert finished["data"]["trace_id"] == trace, finished
    with contextlib.closing(sqlite3.connect(rig.work / "state" / "controller.db")) as db:
        (retries,) = db.execute("SELECT COUNT(*) FROM jobs WHERE retry_of_run_id != ''").fetchone()
    assert retries == 0
    # no read of the gateway's records failed (what the backstop does with them: internal/queue)
    assert "cannot be read" not in (rig.work / "controller.log").read_text(encoding="utf-8")

    # a rotated signing key: the controller signs with the new one, the old token still works
    # while the gateway holds both, and not after
    harness.stop(rig.work)
    cfg = yaml.safe_load(rig.config.read_text(encoding="utf-8"))
    cfg["run_tokens"]["gateway"]["signing_kid"] = "k2"
    rig.save(cfg)
    rig.start_controller()
    job = rig.run("hnx-rotated-run")
    assert job["state"] == "done", f"{job}\n{rig.logs()}"
    assert kid_of(rig.model.tokens[job["trace_id"]]) == "k2"
    assert rig.call(plain_trace, first) == (200, None)
    rig.stop_gateway()
    rig.start_gateway(("k2",))
    assert rig.call(plain_trace, first) == (401, "run_token_invalid")

    # the token's text is nowhere after the run: no log, database, usage record, event, or file
    # under the run directory (which is gone)
    harness.stop(rig.work)
    rig.stop_gateway()
    assert list((rig.work / "runs").iterdir()) == []
    assert rig.model.sent_on == []  # the gateway keeps the token from the model server
    tokens = set(rig.model.tokens.values())
    assert len(tokens) == 3
    written = {p: p.read_bytes() for p in rig.work.rglob("*") if p.is_file()}
    assert {"controller.log", "gateway.log", "controller.db", rig.usage_file.name} <= {
        p.name for p in written
    }
    written["the events"] = "\n".join(rig.events.bodies).encode()
    written["the model server's requests"] = json.dumps(rig.model.requests).encode()
    for token in tokens:
        for part in (token, token.rsplit(".", 1)[1]):
            assert [str(p) for p, data in written.items() if part.encode() in data] == []


def broker_service(state: Path, profile: str, key: str) -> BrokerService:
    """The real broker, this user being ``profile``."""
    manifest, docs = load_manifest(plain_broker_example.directory() / "manifest.yml")
    manifest.update(
        callers=[{"uid": os.getuid(), "profile": profile}],
        run_token_keys={"b1": "RUN_TOKEN_B1"},
        quotas={"calls_per_minute": 1000, "pending_per_actor": 100},
    )
    svc = BrokerService(
        state / "state",
        manifest,
        handler_docs=docs,
        base_dir=plain_broker_example.directory(),
        data_root=state / "data",
        resolve_secret={"RUN_TOKEN_B1": key}.__getitem__,
    )
    for name in ("echo.one", "finding.file"):
        svc.register(name, lambda **kw: "ran", {"text": ArgSpec("str")})
    svc.allow(profile, ["echo.one", "finding.file"])
    return svc


def test_a_runs_broker_client_alone_presents_the_brokers_token(rig):
    key = secrets.token_hex(32)  # hermetic: allow a key made for this run
    (rig.work / "b1.key").write_text(key + "\n", encoding="ascii")
    (rig.work / "b1.key").chmod(0o600)
    notes = {name: rig.work / f"{name}-notes" for name in ("broker", "other")}
    (rig.work / "front.py").write_text(BROKER_FRONT, encoding="ascii")
    with tempfile.TemporaryDirectory(prefix="hnx-") as short:  # a socket's path is short
        sock = Path(short) / "s"
        front = ["-I", str(rig.work / "front.py"), str(ROOT)]
        (rig.work / "catalog.yaml").write_text(
            json.dumps(
                {
                    "kinds": {
                        "hnx-broker": {
                            "command": sys.executable,
                            "args": [*front, str(notes["broker"]), str(sock)],
                        },
                        "tools": {
                            "command": sys.executable,
                            "args": [*front, str(notes["other"]), "-"],
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        lanes = [{"name": "broker", "kind": "hnx-broker"}, {"name": "other", "kind": "tools"}]
        path = rig.work / "profiles" / f"{AGENT}.yaml"
        profile = json.loads(path.read_text(encoding="utf-8"))
        profile["grants"] = {"real": lanes, "shadow": lanes}
        path.write_text(json.dumps(profile), encoding="utf-8")
        cfg = yaml.safe_load(rig.config.read_text(encoding="utf-8"))
        cfg["run_tokens"]["broker"] = {
            "signing_kid": "b1",
            "keys": {"b1": {"file": str(rig.work / "b1.key")}},
        }
        harness.stop(rig.work)
        rig.save(cfg)
        rig.start_controller()
        svc = broker_service(rig.work / "broker", f"profile:{AGENT}", key)
        with BrokerServer(svc, sock):
            job = rig.run("hnx-broker-run")
        assert job["state"] == "done", f"{job}\n{rig.logs()}"
        trace = job["trace_id"]

        def noted(name: str) -> list:
            return [json.loads(line) for line in notes[name].read_text().splitlines()]

        assert noted("broker") == [["env", True], *BURST], rig.logs()
        assert noted("other") == [["env", False]]
        # every request is recorded with the run's verified trace
        records = [r for r in svc.audit_documents() if r.get("trace_id") == trace]
        assert len(records) >= len(BURST), svc.audit_documents()
        assert all(r["trace_verified"] and r["run_id"] == job["run_id"] for r in records), records
        assert [r["reason"] for r in records if r["outcome"] == "denied"] == [
            "run-budget-exhausted",
            "run-budget-exhausted",
        ]

        # the token is its profile's alone: a peer of another profile cannot use it
        token = rig.model.broker_tokens[trace]
        other = broker_service(rig.work / "broker-other", "profile:other", key)
        with BrokerServer(other, sock):
            client = BrokerClient(
                sock, trace=make_traceparent(trace, new_span_id()), run_token=token
            )
            with pytest.raises(BrokerError) as info:
                client.call("echo.one", {"text": "x"})
            assert info.value.reason == "run-token-mismatch"

        # without run_tokens.broker no server is named the inputs and nothing is bound to the run
        del cfg["run_tokens"]["broker"]
        harness.stop(rig.work)
        rig.save(cfg)
        rig.start_controller()
        notes["broker"].unlink()
        svc = broker_service(rig.work / "broker-off", f"profile:{AGENT}", key)
        with BrokerServer(svc, sock):
            job = rig.run("hnx-broker-run")
        assert job["state"] == "done", f"{job}\n{rig.logs()}"
        assert noted("broker") == [["env", False], *[[a, "ok"] for a, _ in BURST]]
        assert not any("trace_id" in r for r in svc.audit_documents())

    harness.stop(rig.work)
    rig.stop_gateway()
    written = {p: p.read_bytes() for p in rig.work.rglob("*") if p.is_file()}
    assert {"controller.log", "controller.db"} <= {p.name for p in written}
    written["the events"] = "\n".join(rig.events.bodies).encode()
    written["the model server's requests"] = json.dumps(rig.model.requests).encode()
    for part in (token, token.rsplit(".", 1)[1]):
        assert [str(p) for p, data in written.items() if part.encode() in data] == []
