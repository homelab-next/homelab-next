#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: fleet-stop-drill
#   kind: tool
#   purpose: Drill the fleet stop on loopback against the repository's own controller, gateway and broker with runs in flight, one named check for every requirement of ADR-0047 decision 11.
#   owner: maintainers
#   trigger: [ci:ci/fleet-stop-drill]
#   inputs: a built orchestrator/cmd/controller and cmd/gateway; an empty or missing work directory; as root, --service-uid and --agent-uid
#   outputs: the work directory (configurations, logs); one line per check; with --out, a drill records file
#   exit:
#     "0": every check passed
#     "1": a check failed, or a process did not come up
#     "2": usage error
#     "3": no check failed, and one or more could not be measured
"""The fleet stop drill (ADR-0047 decision 11, "A drill proves it").

``run`` starts the controller (exec runner, a fake runtime that only sleeps), the gateway (the
conformance spec, the fake inference server behind it) and the broker (the example manifest) on
loopback and a Unix socket, puts runs in flight, stops the fleet with ``hnx fleet stop`` and
checks every requirement by itself: ``CHECKS``.  Nothing but loopback is needed; CI runs it in a
network namespace.

Two user ids are needed for what only they can show.  Run as root with ``--service-uid`` (the
three services) and ``--agent-uid`` (the agents' side): the broker knows a caller by its uid, and
the operator's relay is root.  Without them everything runs as one user, the broker is stopped by
its stop file alone, and what needs a second uid is COULD NOT MEASURE, never a pass.

A redeploy here is each role's own task that creates the stop directory, its
``fleet_stop_kept.yml`` and the file it hands its service (configuration, compose file, unit), run
twice by ansible-playbook over the drill's directories, then each process started again with the
switch that file passes: no installed unit, no systemd, no container.

The 15 s of decision 11 are measured from the start of the stop command.  The same probes are
timed before the stop; where that control round was slow, a late answer is COULD NOT MEASURE.

    go build -o build/controller ./cmd/controller; go build -o build/gateway ./cmd/gateway  # in orchestrator/
    python3 tools/fleet_stop_drill.py run --controller build/controller --gateway build/gateway --work /tmp/fsd
"""

from __future__ import annotations

import argparse
import contextlib
import grp
import hashlib
import json
import os
import pwd
import re
import secrets
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "tools"))
import orchestration_conformance as controller_harness  # noqa: E402

from homelabnext.recovery import service_drill  # noqa: E402

LOOPBACK = controller_harness.LOOPBACK
GATEWAY_SPEC = REPO / "compose/lab-in-a-box/config/llm-gateway-conformance/gateway.yml"
UPSTREAM_PORT = 8000  # the conformance spec's own
UPSTREAM_MODELS = (
    "conformance-chat",
    "conformance-spare",
    "example-embed-8d",
    "example-cloud-chat",
)
ROW = "fleet-stop"
LIMIT_S = 15.0
#: a control round of the probes slower than this makes a late answer the machine's
SLOW_CONTROL_S = 3.0
UP_S = 60.0
#: every route the gateway serves a caller's key on (orchestrator/internal/gateway, server.go and
#: messages.go; tests/orchestration/test_fleet_stop_drill.py holds this list to them): a stopped fleet answers an
#: agent's key 403 fleet_stopped on each
_TURN = [{"role": "user", "content": "drill"}]
_ANTHROPIC = {"anthropic-version": "2023-06-01"}
_MESSAGES = {"model": "fast-classifier", "max_tokens": 16, "messages": _TURN}
AGENT_ROUTES = (
    ("POST", "/v1/chat/completions", {"model": "fast-classifier", "messages": _TURN}, {}),
    ("POST", "/v1/messages", _MESSAGES, _ANTHROPIC),
    ("POST", "/v1/messages/count_tokens", _MESSAGES, _ANTHROPIC),
    ("POST", "/v1/embeddings", {"model": "embedder", "input": "drill"}, {}),
    ("POST", "/v1/systemone", {"model": "fast-classifier", "input": "drill"}, {}),
    ("GET", "/v1/models", None, {}),
    ("GET", "/v1/models", None, _ANTHROPIC),
    ("GET", "/v1/usage?start=0&end=1", None, {}),
    ("GET", "/metrics", None, {}),
)
#: the fake upstream, answering every chat with this run's own word: a reply that carries it came
#: from this process and not from whatever else listens on the port
UPSTREAM = """
import sys, threading
sys.path.insert(0, sys.argv[1])
from conformance.fakes.openai_server import FakeOpenAIServer
FakeOpenAIServer(models=sys.argv[6:], default_reply=sys.argv[3], host=sys.argv[4],
                 port=int(sys.argv[5])).start()
threading.Event().wait()
"""
RUNS = 3  # with a concurrency of 2: two running, one queued

PASS, FAIL, UNMEASURED = "PASS", "FAIL", "COULD NOT MEASURE"

CHECKS = (
    "runs-cancelled",
    "submits-refused",
    "agent-keys-refused",
    "agent-broker-calls-refused",
    "optional-key-refused",
    "telemetry-and-operator-reads-work",
    "stop-key-cannot-start",
    "agent-uid-cannot-clear-a-switch",
    "restart-stays-stopped",
    "redeploy-stays-stopped",
    "unreadable-stop-file-reads-stopped",
)

#: the agents' side, run under the agent uid: standard library only, and it imports nothing of the
#: checkout, which that uid may not be able to read
AGENT_PROBE = """
import json, os, socket, sys, urllib.request, urllib.error
req = json.loads(sys.stdin.read())
if req["kind"] == "broker":
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(30)
        s.connect(req["socket"])
        s.sendall(json.dumps(req["body"]).encode() + b"\\n")
        s.shutdown(socket.SHUT_WR)
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    print(data.decode())
else:
    out = {"uid": os.getuid(), "seen": [], "done": []}
    for path in req["see"]:
        try:
            os.stat(path)
            out["seen"].append(path)
        except OSError:
            pass
    for path in req["paths"]:
        for name, act in (
            ("write", lambda p: os.close(os.open(p, os.O_WRONLY))),
            ("unlink", os.unlink),
            ("rename", lambda p: os.rename(p, p + ".taken")),
        ):
            try:
                act(path)
                out["done"].append(name + " " + path)
            except OSError:
                pass
    print(json.dumps(out))
"""

SLEEPER = """
import os, sys, time
open(os.path.join(sys.argv[1], str(os.getpid())), "w").close()
sys.stdin.read()
time.sleep(600)
"""


class Unmeasured(Exception):
    pass


def check(ok: bool, message: str) -> None:
    if not ok:
        raise AssertionError(message)


def http(
    method: str, url: str, token: str | None = None, body=None, headers=None
) -> tuple[int, dict]:
    """``(status, JSON object)``; 0 where nothing answered."""
    req = urllib.request.Request(url, method=method, headers=headers or {})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    if body is not None:
        req.data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=30) as resp:
            status, raw = resp.status, resp.read(1 << 20)
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read(1 << 16)
    except OSError:
        return 0, {}
    try:
        doc = json.loads(raw)
    except ValueError:
        doc = {}
    return status, doc if isinstance(doc, dict) else {}


class Drill:
    def __init__(self, args: argparse.Namespace) -> None:
        self.work: Path = args.work
        self.controller = args.controller.resolve()
        self.gateway = args.gateway.resolve()
        root = os.geteuid() == 0
        self.two_uids = root and args.service_uid is not None and args.agent_uid is not None
        self.uid = args.service_uid if self.two_uids else os.geteuid()
        self.gid = pwd.getpwuid(self.uid).pw_gid
        self.agent_uid = args.agent_uid if self.two_uids else self.uid
        self.agent_gid = pwd.getpwuid(self.agent_uid).pw_gid
        self.procs: dict[str, subprocess.Popen] = {}
        self.gw_port = controller_harness.free_port()
        self.api_port = controller_harness.free_port()
        self.gw = f"http://{LOOPBACK}:{self.gw_port}"
        self.api = f"http://{LOOPBACK}:{self.api_port}"
        self.stop_dirs = {r: self.work / f"stop-{r}" for r in ("controller", "gateway", "broker")}
        self.stop_files = {r: d / "stop" for r, d in self.stop_dirs.items()}
        self.socket = self.work / "broker-run" / "broker.sock"
        self.env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy")} | {
            "PYTHONPATH": str(REPO),
            "HOME": str(self.work),
        }
        self.run_ids: list[str] = []
        self.request_id = ""
        self.control_s = 0.0
        self.seconds: dict[str, float] = {}
        self.left: dict[str, str] = {}
        self.nonce = f"drill-{secrets.token_hex(8)}"
        #: the stop file each service is started with; a redeploy takes it from what the role rendered
        self.switch: dict[str, Path | None] = dict(self.stop_files)
        self.running: list[str] = []

    # ---------------------------------------------------------------- setting up
    def own(self, *paths: Path) -> None:
        if self.two_uids:
            for top in paths:
                for p in (top, *top.rglob("*")):
                    os.chown(p, self.uid, self.gid)

    def prepare(self) -> None:
        self.work.mkdir(parents=True, exist_ok=True)
        check(not any(self.work.iterdir()), f"{self.work} is not empty")
        # the agent uid must reach the stop files and the socket, or "it cannot" proves nothing
        self.work.chmod(0o755)
        for d in self.stop_dirs.values():
            d.mkdir()
            d.chmod(0o755)
        self._prepare_controller()
        self._prepare_gateway()
        self._prepare_broker()

    def _prepare_controller(self) -> None:
        w = self.work / "controller"
        w.mkdir(mode=0o755)
        path = controller_harness.write_config(w, self.api_port, "exec")
        cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
        sleeper = w / "sleeper.py"
        sleeper.write_text(SLEEPER, encoding="utf-8")
        (w / "home").mkdir(mode=0o700)
        cfg["runner"]["exec"]["argv"] = [sys.executable, "-I", str(sleeper), str(w / "pids")]
        cfg["concurrency"] = RUNS - 1
        cfg["fleet_stop_file"] = str(self.stop_files["controller"])
        path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
        profile = {
            "id": "hnx-drill-v1",
            "agent_key": "hnx-drill",
            "toolsets": {"real": "hnx-conform", "shadow": "hnx-conform"},
            "local_only": True,
            "default_task_description": "fleet stop drill",
        }
        (w / "profiles" / "hnx-drill.yaml").write_text(json.dumps(profile), encoding="utf-8")
        self.admin_token = controller_harness.caller_token(w)
        self.stop_token = secrets.token_hex(32)
        tokens = json.loads((w / "api-tokens.yaml").read_text(encoding="ascii"))
        digest = hashlib.sha256(self.stop_token.encode()).hexdigest()
        tokens["tokens"].append({"caller": "stopper", "sha256": digest, "scopes": ["stop"]})
        (w / "api-tokens.yaml").write_text(json.dumps(tokens) + "\n", encoding="ascii")
        self.own(w)
        self.controller_dir = w

    def _prepare_gateway(self) -> None:
        w = self.work / "gateway"
        w.mkdir(mode=0o755)
        self._run_checked(
            [sys.executable, "-m", "homelabnext.cli", "gen", "gateway", "render", str(GATEWAY_SPEC),
             str(w / "render"), "--conformance", "--conformance-host", LOOPBACK]
        )  # fmt: skip
        self.gateway_config = w / "render" / "gateway" / "gateway.json"
        config = json.loads(self.gateway_config.read_text(encoding="utf-8"))

        def names(node):
            if isinstance(node, dict):
                for key, value in node.items():
                    if key == "run_token_keys":
                        yield from value.values()
                    elif key.endswith("_env") and isinstance(value, str):
                        yield value
                    else:
                        yield from names(value)
            elif isinstance(node, list):
                for item in node:
                    yield from names(item)

        self.gateway_env = {n: secrets.token_hex(32) for n in sorted(set(names(config)))}
        keys = {k["alias"]: self.gateway_env[k["key_env"]] for k in config["keys"]}
        # the keys the stop counts as an agent's, read from what was rendered
        self.agent_keys = {
            k["alias"]: keys[k["alias"]]
            for k in config["keys"]
            if k.get("run_binding") or k.get("agent") or k["owner"].startswith("profile:")
        }
        self.optional_keys = {
            k["alias"]: keys[k["alias"]]
            for k in config["keys"]
            if k.get("run_binding") == "optional"
        }
        self.gw_stop_key = self.gateway_env[config["fleet_stop_key_env"]]
        self.gw_admin_key = self.gateway_env[config["admin_key_env"]]
        self.gw_telemetry_key = self.gateway_env[config["telemetry_reader"]["key_env"]]
        state = w / "state"
        state.mkdir(mode=0o700)
        self.gateway_flag = state / "fleet-stop.flag"
        self.usage = state / "usage.jsonl"
        self.own(state)

    def _prepare_broker(self) -> None:
        w = self.work / "broker"
        shutil.copytree(REPO / "examples" / "broker", w / "manifest")
        path = w / "manifest" / "manifest.yml"
        manifest = yaml.safe_load(path.read_text(encoding="utf-8"))
        manifest.pop("dev_identity", None)
        manifest["callers"] = [{"uid": self.agent_uid, "profile": "profile:triage"}]
        if self.two_uids:
            manifest["approval_relays"] = [{"uid": 0, "issuer": "sso"}]
        path.write_text(yaml.safe_dump(manifest), encoding="utf-8")
        self.manifest = path
        state = w / "state"
        state.mkdir(mode=0o700)
        self.broker_state = state
        run = self.socket.parent
        run.mkdir(mode=0o750)
        self.own(state, run)
        if self.two_uids:
            os.chown(run, self.uid, self.agent_gid)
        for p in (w, *(w / "manifest").rglob("*"), w / "manifest"):
            p.chmod(p.stat().st_mode | 0o555 if p.is_dir() else p.stat().st_mode | 0o444)

    def _run_checked(self, argv: list[str], **kw) -> str:
        r = subprocess.run(argv, capture_output=True, text=True, cwd=REPO, env=self.env, **kw)
        check(
            r.returncode == 0, f"{argv[:4]} exited {r.returncode}: {(r.stdout + r.stderr)[-800:]}"
        )
        return r.stdout

    # ---------------------------------------------------------------- processes
    def spawn(self, name: str, argv: list[str], env: dict | None = None) -> None:
        kw: dict = {}
        if self.two_uids:
            kw = {"user": self.uid, "group": self.gid, "extra_groups": [self.agent_gid]}
        with open(self.work / f"{name}.log", "ab") as log:
            self.procs[name] = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                cwd=REPO,
                env=self.env | (env or {}),
                start_new_session=True,
                **kw,
            )

    def kill(self, name: str) -> None:
        proc = self.procs.pop(name, None)
        if proc is not None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.wait(timeout=30)

    def wait(self, what: str, fn, seconds: float = UP_S) -> None:
        end = time.monotonic() + seconds
        while not fn():
            check(time.monotonic() < end, f"{what}: not within {seconds:.0f} s")
            time.sleep(0.1)

    def start_upstream(self) -> None:
        self.spawn(
            "upstream",
            [sys.executable, "-I", "-c", UPSTREAM, str(REPO), str(self.work) + "/", self.nonce,
             LOOPBACK, str(UPSTREAM_PORT), *UPSTREAM_MODELS],
        )  # fmt: skip

        def answers() -> bool:
            check(
                self.procs["upstream"].poll() is None,
                f"the fake upstream exited: is something else on port {UPSTREAM_PORT}?",
            )
            body = {"model": UPSTREAM_MODELS[0], "messages": _TURN}
            url = f"http://{LOOPBACK}:{UPSTREAM_PORT}/v1/chat/completions"
            return self.nonce in json.dumps(http("POST", url, body=body)[1])

        self.wait("the fake upstream's own answer", answers)

    def start_controller(self) -> None:
        path = self.controller_dir / "controller.yaml"
        cfg = yaml.safe_load(path.read_text(encoding="utf-8"))
        cfg.pop("fleet_stop_file", None)
        if self.switch["controller"]:
            cfg["fleet_stop_file"] = str(self.switch["controller"])
        path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
        self.spawn(
            "controller",
            [
                str(self.controller),
                "serve",
                "--config",
                str(self.controller_dir / "controller.yaml"),
            ],
        )
        self.wait("the controller", lambda: http("GET", f"{self.api}/healthz")[0] == 200)

    def start_gateway(self) -> None:
        argv = [str(self.gateway), "-config", str(self.gateway_config), "-conformance",
                "-listen", f"{LOOPBACK}:{self.gw_port}", "-usage", str(self.usage),
                "-fleet-stop-flag", str(self.gateway_flag)]  # fmt: skip
        if self.switch["gateway"]:
            argv += ["-fleet-stop-file", str(self.switch["gateway"])]
        self.spawn("gateway", argv, self.gateway_env)
        self.wait("the gateway", lambda: http("GET", f"{self.gw}/healthz")[0] == 200)

    def start_broker(self) -> None:
        if self.socket.is_socket():
            self.socket.unlink()
        argv = [sys.executable, "-m", "homelabnext.cli", "broker", "serve",
                "--manifest", str(self.manifest), "--state", str(self.broker_state),
                "--socket", str(self.socket)]  # fmt: skip
        if self.two_uids:
            group = grp.getgrgid(self.agent_gid).gr_name
            argv += ["--socket-mode", "660", "--socket-group", group]
        switch = self.switch["broker"]  # as the role's unit passes it
        self.spawn("broker", argv, {"HNX_BROKER_FLEET_STOP_FILE": str(switch or "")})
        self.wait("the broker", lambda: bool(self.broker_ask("actions")))  # refused, while stopped

    def start_all(self) -> None:
        self.start_controller()
        self.start_gateway()
        self.start_broker()

    def restart_all(self) -> None:
        for name in ("controller", "gateway", "broker"):
            self.kill(name)
        self.start_all()

    def end_sleepers(self) -> None:
        """Each fake runtime is in a process group of its own, so ending the controller leaves it.
        Only a process whose command line still names this run's sleeper is ended."""
        sleeper = str(self.work / "controller" / "sleeper.py")
        pids = self.work / "controller" / "pids"
        seen = {int(p.name) for p in pids.iterdir() if p.name.isdigit()} if pids.is_dir() else set()
        # one started and not yet past its own first line has no file in pids
        for pid in seen | set(processes_naming(sleeper)):
            if pid in processes_naming(sleeper):
                with contextlib.suppress(ProcessLookupError):
                    os.kill(pid, signal.SIGKILL)

    def close(self) -> None:
        for name in sorted(self.procs, key=lambda n: n != "controller"):  # it starts sleepers
            self.kill(name)
        self.end_sleepers()
        for d in self.stop_dirs.values():
            with contextlib.suppress(OSError):
                d.chmod(0o755)

    def left_behind(self, seconds: float = 10.0) -> list[int]:
        """The processes that still name this run's work directory."""
        end = time.monotonic() + seconds
        while (left := processes_naming(f"{self.work}/")) and time.monotonic() < end:
            time.sleep(0.1)
        return left

    # ---------------------------------------------------------------- probes
    def agent(self, request: dict) -> str:
        """The agent's side, under the agent uid."""
        kw: dict = {}
        if self.two_uids:
            kw = {"user": self.agent_uid, "group": self.agent_gid, "extra_groups": []}
        # the system's interpreter where there is one: the agent uid may not reach the services' own
        system = Path("/usr/bin/python3")
        python = str(system) if system.exists() else sys.executable
        r = subprocess.run(
            [python, "-I", "-c", AGENT_PROBE],
            input=json.dumps(request),
            capture_output=True,
            text=True,
            cwd="/",
            timeout=60,
            **kw,
        )
        check(r.returncode == 0, f"the agent's probe exited {r.returncode}: {r.stderr[-400:]}")
        return r.stdout

    def broker_ask(self, op: str, **fields) -> dict:
        body = {"v": 1, "op": op, **fields}
        try:
            out = self.agent({"kind": "broker", "socket": str(self.socket), "body": body})
            return json.loads(out)
        except (AssertionError, ValueError):
            return {}

    def relay(self, op: str, **fields):
        """The operator's approval relay (root), where there is one."""
        if not self.two_uids:
            raise Unmeasured("the broker's relay needs a uid of its own, and there is one here")
        from homelabnext.broker.client import BrokerClient

        return BrokerClient(str(self.socket), timeout_s=30).request(op, **fields)

    def broker_calls(self) -> dict[str, dict]:
        action = {"action": "service.status", "target": "svc:web", "params": {}}
        rid = {"request_id": self.request_id}
        return {
            "call": self.broker_ask("call", **action),
            "submit": self.broker_ask("submit", **action),
            "status": self.broker_ask("status", **rid),
            "run": self.broker_ask("run", **rid),
        }

    def submit(self, token: str) -> tuple[int, dict]:
        body = {
            "agent_key": "hnx-drill",
            "priority": 50,
            "idempotency_key": secrets.token_hex(8),
            "task_description": "fleet stop drill",
        }
        return http("POST", f"{self.api}/jobs", token, body)

    def model_call(self, key: str, route: tuple = AGENT_ROUTES[0]) -> tuple[int, str, dict]:
        method, path, body, headers = route
        status, doc = http(method, f"{self.gw}{path}", key, body, headers)
        error = doc.get("error")
        return status, str(error.get("code", "")) if isinstance(error, dict) else "", doc

    def key_refused(self, name: str, key: str) -> str:
        """Empty where every route refuses ``key`` as stopped; else what one of them answered."""
        for route in AGENT_ROUTES:
            status, code, _ = self.model_call(key, route)
            if (status, code) != (403, "fleet_stopped"):
                how = " (Anthropic)" if route[3] else ""
                return f"the key {name} on {route[0]} {route[1]}{how}: HTTP {status} {code!r}"
        return ""

    def states(self) -> list[str]:
        return [
            str(http("GET", f"{self.api}/jobs/{i}", self.admin_token)[1].get("state"))
            for i in self.run_ids
        ]

    def held(self, role: str) -> dict:
        """The point's health; the broker's as an agent sees it (a call refused or not)."""
        if role == "broker":
            reply = self.broker_ask("call", action="service.status", target="svc:web", params={})
            check(bool(reply), "the broker did not answer")
            reason = str(reply.get("error", ""))
            return {"fleet_stopped": reason == "fleet-stopped"}
        url = f"{self.api}/health" if role == "controller" else f"{self.gw}/healthz"
        status, doc = http("GET", url)
        check(status == 200, f"the {role}'s health: HTTP {status}")
        return doc

    def all_stopped(self) -> None:
        """Every point says stopped and refuses new work."""
        for role in self.stop_files:
            check(self.held(role).get("fleet_stopped") is True, f"the {role} is not stopped")
        status, doc = self.submit(self.admin_token)
        check((status, doc.get("reason")) == (503, "fleet_stopped"), f"a submit: HTTP {status}")
        for name, key in self.agent_keys.items():
            check(not (problem := self.key_refused(name, key)), problem)

    # ---------------------------------------------------------------- in flight, control, stop
    def approved_record(self) -> str:
        """The proposal the restart carries out: filed by the agent, approved as the user that
        owns the broker's records tree.  A run with one user id has no approval relay, so
        both kinds of run use the command line, past the broker that serves the tree."""
        note = {"title": "Restart web for the drill", "risk": "low", "rollback": "none needed"}
        reply = self.broker_ask(
            "call", action="proposal.file", params={"note": note, "slug": "drill-restart"}
        )
        check(reply.get("ok") is True, f"the drill's proposal: {reply}")
        name = Path(reply["result"]["result"]["path"]).name
        owner = {"user": self.uid, "group": self.gid, "extra_groups": []} if self.two_uids else {}
        root = self.broker_state / "lanes" / "records"  # the broker's default data root
        self._run_checked(
            [sys.executable, "-m", "homelabnext.cli", "records", "decide", "approve", name,
             "--root", str(root), "--by", "sso:operator-one", "--break-glass"],
            **owner,
        )  # fmt: skip
        return name

    def in_flight(self) -> None:
        """Runs running and queued, a request pending at the broker, and the control round: every
        probe that must later be refused is answered now."""
        pids = self.controller_dir / "pids"
        for _ in range(RUNS):
            status, doc = self.submit(self.admin_token)
            check(status in (200, 201, 202), f"a submit before the stop: HTTP {status} {doc}")
            self.run_ids.append(str(doc.get("run_id") or doc.get("id")))
        self.wait("runs in flight", lambda: len(list(pids.iterdir())) == RUNS - 1)
        self.running = [
            i for i, s in zip(self.run_ids, self.states(), strict=True) if s == "running"
        ]
        check(len(self.running) == RUNS - 1, f"runs before the stop: {self.states()}")
        reply = self.broker_ask(
            "submit",
            action="service.restart",
            target="svc:web",
            params={"grace_s": 1},
            related=self.approved_record(),
        )
        check(reply.get("ok") is True, f"a submit to the broker before the stop: {reply}")
        self.request_id = reply["result"]["request_id"]
        begin = time.monotonic()
        for name, key in self.optional_keys.items():
            for route in AGENT_ROUTES[:2]:  # chat and Messages
                status, _, doc = self.model_call(key, route)
                check(
                    status == 200, f"control: {name} on {route[1]} before the stop: HTTP {status}"
                )
                check(self.nonce in json.dumps(doc), f"control: {route[1]}: not the fake's answer")
        for name, key in self.agent_keys.items():
            for route in AGENT_ROUTES:
                code = self.model_call(key, route)[1]
                check(code != "fleet_stopped", f"control: {name} is stopped already")
        reply = self.broker_ask("call", action="service.status", target="svc:web", params={})
        check(reply.get("ok") is True, f"control: a broker call before the stop: {reply}")
        self.states()
        self.control_s = time.monotonic() - begin

    def stop(self) -> str:
        """``hnx fleet stop``; returns what it printed."""
        points: dict = {
            "controller": {
                "url": self.api,
                "token_env": "HNX_DRILL_STOP",
                "start_token_env": "HNX_DRILL_ADMIN",
            },
            "gateway": {
                "url": self.gw,
                "token_env": "HNX_DRILL_GW_STOP",
                "start_token_env": "HNX_DRILL_GW_ADMIN",
            },
        }
        if self.two_uids:
            points["broker"] = {"socket": str(self.socket), "approver": "sso:operator-one"}
        else:
            self.stop_files["broker"].touch()
        cfg = self.work / "fleet.yaml"
        cfg.write_text(yaml.safe_dump({"points": points}), encoding="utf-8")
        return self.fleet("stop")

    def fleet(self, verb: str) -> str:
        env = self.env | {
            "HNX_DRILL_STOP": self.stop_token,
            "HNX_DRILL_ADMIN": self.admin_token,
            "HNX_DRILL_GW_STOP": self.gw_stop_key,
            "HNX_DRILL_GW_ADMIN": self.gw_admin_key,
        }
        r = subprocess.run(
            [sys.executable, "-m", "homelabnext.cli", "fleet", verb,
             "--config", str(self.work / "fleet.yaml")],
            capture_output=True, text=True, cwd=REPO, env=env, timeout=180,
        )  # fmt: skip
        check(r.returncode == 0, f"hnx fleet {verb} exited {r.returncode}: {r.stdout}{r.stderr}")
        return r.stdout

    def start_fleet(self) -> None:
        for f in self.stop_files.values():
            f.unlink(missing_ok=True)
        self.fleet("start")
        for role in self.stop_files:
            check(self.held(role).get("fleet_stopped") is False, f"the {role} did not start again")

    # ---------------------------------------------------------------- the 15 s of decision 11
    def _left_runs(self) -> str:
        states = self.states()
        want = ["cancelled" if i in self.running else "queued" for i in self.run_ids]
        if states != want:
            return f"run states {states}, not {want}"
        for p in (self.controller_dir / "pids").iterdir():
            with contextlib.suppress(FileNotFoundError):
                stat = Path(f"/proc/{int(p.name)}/stat").read_text()
                if stat.rpartition(")")[2].split()[0] != "Z":
                    return f"the runtime's process {p.name} is alive"
        return ""

    def _left_submits(self) -> str:
        status, doc = self.submit(self.admin_token)
        ok = (status, doc.get("reason")) == (503, "fleet_stopped")
        return "" if ok else f"a submit: HTTP {status} {doc.get('reason')}"

    def _left_agent_keys(self) -> str:
        for name, key in self.agent_keys.items():
            if problem := self.key_refused(name, key):
                return problem
        return "" if self.agent_keys else "the rendered gateway has no agent key"

    def _left_broker(self) -> str:
        for op, reply in self.broker_calls().items():
            if reply.get("ok") is not False or reply.get("error") != "fleet-stopped":
                return f"{op}: ok={reply.get('ok')} error={reply.get('error')}"
        return ""

    def time_refusals(self, begin: float) -> None:
        """Ask all four until each has answered as stopped, noting when it first did: one that is
        slow does not count against the next."""
        waiting = {
            "runs-cancelled": self._left_runs,
            "submits-refused": self._left_submits,
            "agent-keys-refused": self._left_agent_keys,
            "agent-broker-calls-refused": self._left_broker,
        }
        while waiting and time.monotonic() - begin < 3 * LIMIT_S:
            for name, left in list(waiting.items()):
                try:
                    self.left[name] = left()
                except Exception as exc:  # said by its own check
                    self.left[name] = f"{type(exc).__name__}: {exc}"
                if not self.left[name]:
                    self.seconds[name] = time.monotonic() - begin
                    del waiting[name]
            time.sleep(0.1)

    def within(self, name: str) -> str:
        if name not in self.seconds:
            raise AssertionError(f"{self.left.get(name)}, still {3 * LIMIT_S:.0f} s after the stop")
        took = self.seconds[name]
        note = f"{took:.1f} s after the stop (control round {self.control_s:.1f} s)"
        if took > LIMIT_S:
            if self.control_s > SLOW_CONTROL_S:
                raise Unmeasured(f"{note}: the machine was slow before the stop")
            raise AssertionError(f"{note}: over {LIMIT_S:.0f} s")
        return note

    # ---------------------------------------------------------------- the checks
    def runs_cancelled(self, begin: float) -> str:
        note = self.within("runs-cancelled")
        kept = RUNS - len(self.running)
        return f"{len(self.running)} running runs cancelled, {kept} queued kept unstarted: {note}"

    def submits_refused(self, begin: float) -> str:
        return self.within("submits-refused")

    def agent_keys_refused(self, begin: float) -> str:
        note = self.within("agent-keys-refused")
        return f"keys {sorted(self.agent_keys)} on {len(AGENT_ROUTES)} routes: {note}"

    def agent_broker_calls_refused(self, begin: float) -> str:
        how = "the relay" if self.two_uids else "the stop file alone"
        note = self.within("agent-broker-calls-refused")
        return f"call, submit, status, run (stopped by {how}): {note}"

    def optional_key_refused(self, begin: float) -> str:
        check(bool(self.optional_keys), "the rendered gateway has no key with run_binding optional")
        for name, key in self.optional_keys.items():
            check(not (problem := self.key_refused(name, key)), problem)
        return f"keys {sorted(self.optional_keys)}: 403 fleet_stopped, 200 before the stop"

    def telemetry_and_operator_reads_work(self, begin: float) -> str:
        reads = [
            ("usage (telemetry key)", f"{self.gw}/v1/usage?start=0&end=1", self.gw_telemetry_key),
            ("gateway fleet state (admin key)", f"{self.gw}/admin/fleet", self.gw_admin_key),
            ("a run (operator token)", f"{self.api}/jobs/{self.run_ids[0]}", self.admin_token),
            ("controller fleet state", f"{self.api}/admin/fleet", self.admin_token),
        ]
        for what, url, token in reads:
            status = http("GET", url, token)[0]
            check(status == 200, f"{what}: HTTP {status}")
        read = [what for what, _, _ in reads]
        records = self.relay("audit", tail=50)  # Unmeasured with one uid
        check(bool(records), "the broker's audit trail came back empty")
        self.relay("pending")
        return f"200: {', '.join(read)}; the broker's audit and pending over the relay"

    def stop_key_cannot_start(self, begin: float) -> str:
        status = http("POST", f"{self.gw}/admin/fleet/start", self.gw_stop_key)[0]
        check(status in (401, 403), f"the gateway's stop key started: HTTP {status}")
        status = http("POST", f"{self.api}/admin/fleet/start", self.stop_token)[0]
        check(status in (401, 403), f"the controller's stop token started: HTTP {status}")
        for role in ("controller", "gateway"):
            check(self.held(role).get("fleet_stopped") is True, f"the {role} is not stopped")
        return "403 or 401 from the gateway and the controller; the broker has no stop key"

    def agent_uid_cannot_clear_a_switch(self, begin: float) -> str:
        for f in self.stop_files.values():
            f.touch()
        flags = [self.gateway_flag, self.controller_dir / "state" / "controller.db"]
        if self.two_uids:  # with one uid nobody stopped the broker by its flag
            flags.append(self.broker_state / "fleet-stop-flag")
        for f in flags:
            check(f.exists(), f"no stop flag or store at {f}")
        # keys an agent holds cannot start anything either
        for name, key in self.agent_keys.items():
            status = http("POST", f"{self.gw}/admin/fleet/start", key)[0]
            check(status in (401, 403), f"the key {name} started the gateway: HTTP {status}")
        status = http("POST", f"{self.api}/admin/fleet/start")[0]
        check(status in (401, 403), f"an anonymous start: HTTP {status}")
        reply = self.broker_ask(
            "fleet-start", approver={"issuer": "sso", "subject": "operator-one"}
        )
        check(reply.get("ok") is False, f"an agent's fleet-start at the broker: {reply}")
        if not self.two_uids:
            raise Unmeasured(
                "one uid: the files are the services' own (the API refusals above held)"
            )
        stops = [str(f) for f in self.stop_files.values()]
        out = json.loads(
            self.agent(
                {
                    "kind": "files",
                    "see": stops,
                    "paths": stops
                    + [str(f) for f in flags]
                    + [str(d) for d in self.stop_dirs.values()],
                }
            )
        )
        check(out["uid"] == self.agent_uid != self.uid, f"the probe ran as uid {out['uid']}")
        check(out["seen"] == stops, "the agent uid cannot even reach the stop files: nothing shown")
        check(out["done"] == [], f"the agent uid could: {out['done']}")
        self.all_stopped()
        return f"uid {self.agent_uid} sees all three stop files and can change no file or flag"

    def restart_stays_stopped(self, begin: float) -> str:
        for f in self.stop_files.values():  # the flags alone must hold it
            f.unlink(missing_ok=True)
        broker_file = not self.two_uids
        if broker_file:
            self.stop_files["broker"].touch()
        self.restart_all()
        self.all_stopped()
        check(not self._left_runs(), f"after the restart: {self._left_runs()}")
        how = "each on its stop flag, no stop file"
        return how + ("; the broker on its stop file (one uid)" if broker_file else "")

    def redeploy_stays_stopped(self, begin: float) -> str:
        if shutil.which("ansible-playbook") is None:
            raise Unmeasured("no ansible-playbook on this machine")
        for f in self.stop_files.values():
            f.touch()
        for name in ("controller", "gateway", "broker"):
            self.kill(name)
        try:
            stripped = self._redeploy()
            kept = all(f.exists() for f in self.stop_files.values())
            check(kept, "the redeploy removed a stop file")
            self.start_all()  # with the switch each rendered file passes, if it passes one
            self.all_stopped()
            both = {"stop-file", "stop-flag"}
            for role in ("controller", "gateway", "broker"):
                if role == "broker" and not self.two_uids:
                    continue  # no flag: it is stopped by the file alone, and all_stopped saw that
                doc = self.relay("health") if role == "broker" else self.held(role)
                switches = {h.get("switch") for h in doc.get("held_by", [])}
                check(switches == both, f"the {role} is held by {switches}")
            for role, path in self.switch.items():
                check(path == self.stop_files[role], f"the {role}'s rendered file passes {path}")
        finally:  # the next check needs all three running, on the drill's own switches
            if self.switch != self.stop_files or "broker" not in self.procs:
                self.switch = dict(self.stop_files)
                self.restart_all()
        note = "each role's stop-directory task, fleet_stop_kept.yml and rendered service file"
        return note + (f" ({stripped})" if stripped else "")

    def _redeploy(self) -> str:
        """The stand-in for a redeploy, run twice (the install, then the redeploy over it): each
        role's own task files and the file it hands its service (the controller's configuration,
        the gateway's compose file, the broker's unit) over the drill's paths.  The switch each
        service is started with next is read from those files."""
        w = self.work / "redeploy"
        for part in ("compose", "systemd", "etc"):
            (w / part).mkdir(parents=True)
        owner = pwd.getpwuid(self.uid).pw_name
        group = grp.getgrgid(self.gid).gr_name
        variables = {
            "ansible_python_interpreter": sys.executable,
            "ansible_host": "drill.example.com",
            "orchestration_logical_id": "orchestrator",
            "orchestration_config_dir": str(w / "etc"),
            "orchestration_fleet_stop_dir": str(self.stop_dirs["controller"]),
            "orchestration_owner": owner,
            "orchestration_owner_group": group,
            "gateway_logical_id": "inference",
            "gateway_image": f"localhost/hnx-llm-gateway:drill@sha256:{'0' * 64}",
            "gateway_dir": str(w / "compose"),
            "gateway_data_root": str(w / "data"),
            "gateway_owner": owner,
            "gateway_fleet_stop_dir": str(self.stop_dirs["gateway"]),
            "broker_logical_id": "broker",
            "broker_systemd_dir": str(w / "systemd"),
            "broker_fleet_stop_dir": str(self.stop_dirs["broker"]),
        }
        controller = REPO / "modules/orchestration/roles/orchestration"
        gateway = REPO / "modules/gateway/roles/gateway"
        broker = REPO / "ansible/roles/broker"
        compose_app = REPO / "ansible/roles/compose_app"
        tasks, stripped = [], ""
        for role_dir in (controller, gateway, broker, compose_app):
            for part in ("defaults", "vars"):
                if (values := role_dir / part / "main.yml").is_file():
                    tasks.append({"ansible.builtin.include_vars": {"file": str(values)}})
        for role, where, source in (
            ("orchestration", controller, "fleet_stop_dir.yml"),
            ("gateway", gateway, "main.yml"),
            ("broker", broker, "main.yml"),
        ):
            tasks.append(
                {"ansible.builtin.include_tasks": str(where / "tasks/fleet_stop_kept.yml")}
            )
            found = [
                t
                for t in yaml.safe_load((where / "tasks" / source).read_text(encoding="utf-8"))
                if t.get("name") == "Create the fleet stop's directory"
            ]
            check(len(found) == 1, f"{role}: {len(found)} tasks create the stop directory")
            if os.geteuid() != 0 and found[0]["ansible.builtin.file"].get("owner") == "root":
                del found[0]["ansible.builtin.file"]["owner"]
                del found[0]["ansible.builtin.file"]["group"]
                stripped = f"not root: the {role}'s directory task ran without its owner and group"
            tasks += found

        def render(source: Path, dest: str) -> dict:
            args = {"src": str(source), "dest": str(w / dest), "mode": "0644"}
            return {"ansible.builtin.template": args}

        compose_vars = {
            f"compose_app_{k}": f"{{{{ gateway_app.compose_app_{k} }}}}"
            for k in ("name", "dir", "spec")
        }
        tasks += [
            render(controller / "templates/controller.yaml.j2", "etc/controller.yaml"),
            render(broker / "templates/hnx-broker.service.j2", "systemd/hnx-broker.service"),
            {"ansible.builtin.include_tasks": str(gateway / "tasks/app.yml")},
            {"ansible.builtin.set_fact": compose_vars},
            render(compose_app / "templates/compose.yml.j2", "compose/docker-compose.yml"),
        ]
        play = [
            {"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": tasks}
        ]
        (w / "play.yml").write_text(yaml.safe_dump(play, sort_keys=False))
        (w / "vars.json").write_text(json.dumps(variables))
        argv = ["ansible-playbook", "-i", "localhost,", "-e", f"@{w / 'vars.json'}"]
        env = dict(
            os.environ,
            ANSIBLE_CONFIG=str(REPO / "ansible/ansible.cfg"),
            ANSIBLE_HOME=str(w / ".ansible"),
            ANSIBLE_NOCOLOR="1",
        )
        for run in ("install", "redeploy"):
            r = subprocess.run(
                [*argv, str(w / "play.yml")],
                capture_output=True, text=True, cwd=w, timeout=600, env=env,
            )  # fmt: skip
            check(r.returncode == 0, f"the {run}'s playbook: {(r.stdout + r.stderr)[-4000:]}")
        self.switch = rendered_switches(w)
        return stripped

    def unreadable_stop_file_reads_stopped(self, begin: float) -> str:
        self.start_fleet()
        if os.geteuid() == 0 and not self.two_uids:
            raise Unmeasured("root reads every file: the services need a uid of their own")
        said = []
        for role, directory in self.stop_dirs.items():
            directory.chmod(0o000)
            try:
                doc = self.held(role)
                check(
                    doc.get("fleet_stopped") is True,
                    f"the {role} runs over a stop file it cannot read",
                )
                if role == "controller":
                    status, reply = self.submit(self.admin_token)
                    check(reply.get("reason") == "fleet_stopped", f"a submit: HTTP {status}")
                if role == "gateway":
                    for name, key in self.agent_keys.items():
                        check(not (problem := self.key_refused(name, key)), problem)
                reasons = sorted({h.get("reason") for h in doc.get("held_by", [])})
                said.append(f"{role}" + (f" ({', '.join(reasons)})" if reasons else ""))
            finally:
                directory.chmod(0o755)
            check(self.held(role).get("fleet_stopped") is False, f"the {role} stayed stopped")
        return f"stopped with its directory closed, running again when opened: {'; '.join(said)}"

    def run_checks(self) -> dict[str, tuple[str, str]]:
        results: dict[str, tuple[str, str]] = {}
        try:
            self.prepare()
            self.start_upstream()
            self.start_all()
            self.in_flight()
            begin = time.monotonic()
            print(self.stop(), end="", flush=True)
            self.time_refusals(begin)
        except Exception as exc:  # nothing can be measured without it
            results = dict.fromkeys(CHECKS, (UNMEASURED, "the drill did not get to its stop"))
            results["setup"] = (FAIL, f"{type(exc).__name__}: {exc}")
            for name, result in results.items():
                say(name, *result)
            return results
        for name in CHECKS:
            method = getattr(self, name.replace("-", "_"))
            try:
                results[name] = (PASS, method(begin))
            except Unmeasured as exc:
                results[name] = (UNMEASURED, str(exc))
            except Exception as exc:  # one check's failure is not another's
                results[name] = (FAIL, f"{type(exc).__name__}: {exc}")
            say(name, *results[name])
        upstream = self.procs.get("upstream")
        if upstream is not None and upstream.poll() is not None:
            results["upstream"] = (FAIL, f"the fake upstream exited {upstream.returncode}")
            say("upstream", *results["upstream"])
        return results


def processes_naming(text: str) -> list[int]:
    """The other processes whose command line holds ``text``."""
    found = []
    for entry in Path("/proc").iterdir():
        if entry.name.isdigit() and int(entry.name) != os.getpid():
            with contextlib.suppress(OSError):
                if text.encode() in (entry / "cmdline").read_bytes():
                    found.append(int(entry.name))
    return found


def rendered_switches(w: Path) -> dict[str, Path | None]:
    """The stop file each rendered service file passes to its service; None where it passes none."""
    controller = yaml.safe_load((w / "etc/controller.yaml").read_text(encoding="utf-8"))
    compose = yaml.safe_load((w / "compose/docker-compose.yml").read_text(encoding="utf-8"))
    gateway = compose["services"]["gateway"]
    command = gateway["command"]
    inside = None
    if "-fleet-stop-file" in command:
        inside = Path(command[command.index("-fleet-stop-file") + 1])
    mounted = None
    for volume in gateway.get("volumes", []):
        host, target, *_ = volume.split(":")
        if inside is not None and str(inside.parent) == target:
            mounted = Path(host) / inside.name
    unit = (w / "systemd/hnx-broker.service").read_text(encoding="utf-8")
    passed = re.search(r"^Environment=HNX_BROKER_FLEET_STOP_FILE=(\S+)$", unit, re.M)
    named = controller.get("fleet_stop_file")
    return {
        "controller": Path(named) if named else None,
        "gateway": mounted,
        "broker": Path(passed[1]) if passed else None,
    }


def keep_records(out: Path, outcome: dict, uid: int, gid: int) -> None:
    """Add the run to the records file.  Run as root, the file stays its owner's, and a new one is
    the services' user's: the writer makes it 0600, which root would keep to itself."""
    before = out.stat() if out.exists() else None
    service_drill.save(out, ROW, outcome)
    if os.geteuid() == 0:
        owner = (before.st_uid, before.st_gid) if before else (uid, gid)
        for path in (out, out.with_name(f"{out.name}.lock")):
            if path.exists():
                os.chown(path, *owner)


def say(name: str, status: str, detail: str) -> None:
    print(f"{status:17} {name}: {detail}", flush=True)


def record(results: dict[str, tuple[str, str]], duration: float, now: datetime) -> dict:
    """The drill record of one run, in the form the recovery drills keep (docs/recovery-drills.md).
    A run with something unmeasured sets neither time: it proved nothing and disproved nothing."""
    failed = sorted(n for n, (status, _) in results.items() if status == FAIL)
    unmeasured = sorted(n for n, (status, _) in results.items() if status == UNMEASURED)
    out: dict = {
        "kind": "service",
        "verified": not failed and not unmeasured,
        "duration": round(duration),
        "checks": {n: status for n, (status, _) in sorted(results.items())},
    }
    at = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    if failed:
        out["last_failure"] = at
        out["failure"] = "; ".join(f"{n}: {results[n][1]}"[:300] for n in failed)
    elif not unmeasured:
        out["last_verified"] = at
    return out


def exit_code(results: dict[str, tuple[str, str]]) -> int:
    statuses = {status for status, _ in results.values()}
    return 1 if FAIL in statuses else 3 if UNMEASURED in statuses else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("cmd", choices=["run"])
    p.add_argument("--controller", type=Path, required=True)
    p.add_argument("--gateway", type=Path, required=True)
    p.add_argument("--work", type=Path, required=True)
    p.add_argument(
        "--out", type=Path, help="a drill records file: the run is added under fleet-stop"
    )
    p.add_argument("--service-uid", type=int, help="with root: the uid of the three services")
    p.add_argument("--agent-uid", type=int, help="with root: the uid of the agents' side")
    args = p.parse_args(argv)
    if not args.work.is_absolute() or len(str(args.work)) > 60:
        p.error("--work is an absolute path of at most 60 characters (it holds a Unix socket)")
    if (args.service_uid is None) != (args.agent_uid is None):
        p.error("--service-uid and --agent-uid go together")
    if args.service_uid is not None and (os.geteuid() != 0 or args.service_uid == args.agent_uid):
        p.error("--service-uid and --agent-uid need root and two different uids")
    drill = Drill(args)
    began = time.monotonic()
    # a time limit or a cancelled job sends SIGTERM, which by default skips the clean-up below
    before = signal.signal(signal.SIGTERM, lambda *_: sys.exit(128 + signal.SIGTERM))
    try:
        results = drill.run_checks()
    finally:
        drill.close()
        signal.signal(signal.SIGTERM, before)
    if left := drill.left_behind():
        results["left-behind"] = (FAIL, f"processes of the drill are still running: {left}")
    print("--- the eleven checks of decision 11")
    for name in CHECKS:
        print(f"{results[name][0]:17} {name}")
    for name in results.keys() - set(CHECKS):
        say(name, *results[name])
    print(
        "stood in: a fake runtime under the exec runner for the agents; the fake inference server "
        "for a model; role task and service files under ansible-playbook for a redeploy; loopback for the network"
    )
    code = exit_code(results)
    print(f"fleet stop drill: exit {code}; users: {'two' if drill.two_uids else 'one'}")
    if args.out:
        outcome = record(results, time.monotonic() - began, datetime.now(UTC))
        keep_records(args.out, outcome, drill.uid, drill.gid)
    if code == 1:
        for log in sorted(args.work.glob("*.log")):
            print(f"--- {log.name}\n{log.read_text(errors='replace')[-2000:]}")
    return code


if __name__ == "__main__":
    sys.exit(main())
