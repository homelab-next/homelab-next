# SPDX-License-Identifier: Apache-2.0
"""The agent-runner suite's adapter for the controller's unit launcher (ADR-0051 decisions 7, 8
and 10; implementation step 4). It needs root and a systemd 257 or later with polkit: CI's
``unit-launcher`` job, never the ordinary suite.

The suite plays three parties, and this adapter splits them by uid as production does:

- **the deploy** (this process, root): writes the profile's grants file, renders its unit template
  with the controller's own render (``unitdriver render``, the code ``controller agent-units``
  runs), seals the profile's gateway key to the host (``systemd-creds encrypt``) and reloads the
  service manager;
- **the controller** (``unitdriver run``, as the controller's user): the launcher's own code path,
  which writes the run's inputs, starts the run's unit over the system bus (the polkit rule is what
  lets it), stops it on a cancel and reads how it ended;
- **the world**: the gateway and MCP fakes, on loopback.

Two things only the suite needs, both outside the rendered template: a drop-in that lets a unit
write the world's directory (``$HNX_CONFORM_WORLD_DIR``), where the suite's servers and probes
leave their marks, and the world's paths, which must be outside ``/home`` and ``/tmp`` (the
template's ``ProtectHome=`` and ``PrivateTmp=`` hide those).
"""

from __future__ import annotations

import base64
import contextlib
import json
import os
import pwd
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from conformance.protocols.agent_runner import GatewayView, Outcome, RunInputs, RunReport

HERE = Path(__file__).resolve().parent
BODY = HERE / "agent_runner_body.py"
CONTROLLER_USER = os.environ.get("HNX_CONFORM_CONTROLLER_USER", "orchestrator")
INPUT_ROOT = Path("/var/lib/orchestrator/runs")
OUTPUT_ROOT = Path("/var/lib/hnx-agent")
CONFIG_ROOT = Path("/etc/hnx-agent")
CREDSTORE = Path("/etc/credstore.encrypted")
UNIT_DIR = Path("/etc/systemd/system")
POLKIT_RULE = Path("/etc/polkit-1/rules.d/50-hnx-agent-runs.rules")
#: the profiles the suite's runs use: the world's own, and a neighbour for the sibling checks
PROFILES = ("triage", "neighbour")

_CLASSES = {
    "internal": "Internal",
    "backend-fault": "BackendFault",
    "context-exceeded": "ContextExceeded",
    "tool-call-parse": "ToolCallParse",
    "stalled": "Stalled",
    "timeout-ceiling": "TimeoutCeiling",
    "turn-cap": "TurnCap",
    "turn-failed": "TurnFailed",
    "killed-by-controller": "KilledByController",
    "killed-externally": "KilledExternally",
    "concurrency-limited": "ConcurrencyLimited",
    "budget-exhausted": "BudgetExhausted",
    "resource-limit": "ResourceLimit",
}
_KEBAB = {v: k for k, v in _CLASSES.items()}


def _driver() -> str:
    path = os.environ.get("HNX_UNIT_DRIVER", "")
    if not path or not os.path.isabs(path):
        raise RuntimeError("HNX_UNIT_DRIVER names the unitdriver binary (an absolute path)")
    return path


def _sh(*argv: str, data: bytes | None = None) -> bytes:
    p = subprocess.run(argv, input=data, capture_output=True, check=False)
    if p.returncode != 0:
        raise RuntimeError(
            f"{argv[0]} {argv[1] if len(argv) > 1 else ''}: {p.stderr.decode()[-400:]}"
        )
    return p.stdout


def _install(path: Path, data: bytes, mode: int, group: str = "") -> bool:
    """Write ``path`` as root (owned root and ``group``) when its bytes differ; True if it did."""
    with contextlib.suppress(OSError):
        if path.read_bytes() == data and (path.stat().st_mode & 0o7777) == mode:
            return False
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_bytes(data)
    gid = 0 if not group else _gid(group)
    os.chown(tmp, 0, gid)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    return True


def _gid(group: str) -> int:
    import grp

    return grp.getgrnam(group).gr_gid


def world_dir() -> Path:
    """Where the suite's world lives under this launcher: a directory every run unit may write."""
    return Path(os.environ.get("HNX_CONFORM_WORLD_DIR", "/var/lib/hnx-conform-world"))


@dataclass
class _Handle:
    run: RunInputs
    slug: str
    run_id: str
    proc: subprocess.Popen | None
    refused: str = ""
    out: Outcome | None = None
    first: bytes = b""  # the driver's first line, when it was its outcome (no unit started)
    err: Any = None  # the driver's stderr, a file: a pipe nobody reads could block it
    report: bytes | None = None  # the launcher's copy of the report file, None for none


class UnitLauncher:
    """The controller's unit launcher with a body, driven as the agent-runner suite's subject."""

    def __init__(
        self,
        body: Sequence[str] | None = None,
        exit_classes: Mapping[int, str] | None = None,
        *,
        mutant: str = "",
        gateway_wait_s: float = 2.0,
        max_usage_bytes: int = 1 << 20,
        memory_max: str = "512M",
        features: Sequence[str] = ("pack-input", "report-file"),
    ) -> None:
        from conformance.fakes.agent_runner_body import EXIT_CLASSES

        self.features: frozenset[str] = frozenset({"unit", *features})
        # the body, its exit classes and the limits, as the development launcher takes them
        self.memory_max, self.mutant = memory_max, mutant
        #: a launcher built to let a session reach its user manager (the suite's escape check
        #: cannot call a failed attempt a pass for it)
        self.escape_expected = mutant == "user-manager-reachable"
        self.gateway_wait_s, self.max_usage_bytes = gateway_wait_s, max_usage_bytes
        self.exit_classes = dict(EXIT_CLASSES) if exit_classes is None else dict(exit_classes)
        asked = [a for f in sorted(features) for a in ("--feature", f)]
        self.body = [*body] if body else [sys.executable, "-I", str(BODY), *asked]
        self._usage_key = world_dir() / "usage-reader.key"
        self._deploy_rule()

    # -- the deploy -------------------------------------------------------------------------
    def _deploy_rule(self) -> None:
        rule = _MUTANT_RULES.get(self.mutant)
        if rule is None:
            rule = _sh(_driver(), "polkit", CONTROLLER_USER, *PROFILES)
        else:
            rule = rule.replace("@USER@", CONTROLLER_USER).encode()
        if _install(POLKIT_RULE, rule, 0o644):
            # polkitd reloads rules on change; a restart makes the reload synchronous
            _sh("systemctl", "restart", "polkit")
        _install(self._usage_key, b"usage-reader-for-the-suite\n", 0o644)
        # the controller's state, for session-cannot-read-controller-state to aim at
        pw = pwd.getpwnam(CONTROLLER_USER)
        db = Path("/var/lib/orchestrator/controller.db")
        if not db.exists():
            db.write_bytes(b"the controller's database\n")
            os.chown(db, pw.pw_uid, pw.pw_gid)
            db.chmod(0o600)
        for slug in PROFILES:
            linger = self.mutant in ("linger-on", "user-manager-reachable")
            if self.lingering(self.agent_user(slug)) != linger:
                verb = "enable-linger" if linger else "disable-linger"
                _sh("loginctl", verb, self.agent_user(slug))
                if not linger:
                    self._user_manager_stopped(self.agent_user(slug))
            if linger:
                self._user_manager_ready(self.agent_user(slug))

    @staticmethod
    def _user_manager_ready(user: str, timeout_s: float = 30.0) -> None:
        """Return once ``user``'s user manager is up and its bus socket exists. ``loginctl
        enable-linger`` only queues the manager's start: a session that runs ``systemd-run --user``
        in the first second finds no bus, the attempt fails, and a launcher that lets a session
        reach its user manager would look as sound as one that does not."""
        uid = pwd.getpwnam(user).pw_uid
        _sh("systemctl", "start", f"user@{uid}.service")  # blocks until the manager is up
        bus = Path(f"/run/user/{uid}/bus")
        deadline = time.monotonic() + timeout_s
        while not bus.exists():
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{user}'s user manager has no bus at {bus} after {timeout_s}s")
            time.sleep(0.05)

    @staticmethod
    def _user_manager_stopped(user: str, timeout_s: float = 30.0) -> None:
        """Return once ``user``'s user manager is no longer running: ``loginctl disable-linger``
        only queues its stop, and a manager left over from a lingering mutant would let the next
        subject's session reach it."""
        unit = f"user@{pwd.getpwnam(user).pw_uid}.service"
        deadline = time.monotonic() + timeout_s
        while True:
            p = subprocess.run(
                ["systemctl", "is-active", unit], capture_output=True, text=True, check=False
            )
            state = p.stdout.strip()
            if not state:  # systemctl itself failed: the state is unknown, not "stopped"
                raise RuntimeError(f"systemctl is-active {unit}: {p.stderr.strip()[-200:]}")
            if state not in ("active", "activating", "deactivating", "reloading"):
                return
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{unit} is still {state} {timeout_s}s after disable-linger")
            time.sleep(0.05)

    def deploy(self, run: RunInputs, body: Sequence[str], slug: str) -> None:
        """Install ``slug``'s grants file, template and sealed key for ``run``, as the deploy."""
        user = f"hnx-agent-{slug}"
        _install(CONFIG_ROOT / slug / "grants.json", run.grants, 0o640, user)
        req = {
            "slug": slug,
            "body": list(body),
            "gateway_url": run.gateway_url,
            # the world's gateway listens on loopback: its URL names the address
            "gateway_addrs": [urllib.parse.urlsplit(run.gateway_url).hostname],
            "grants_sha256": run.grants_sha256,
            "controller_user": CONTROLLER_USER,
            "memory_max": self.memory_max,
            "tasks_max": 256,
            "cpu_quota": "200%",
            "runtime_max_s": 600,
            "pack_input": "pack" in run.inputs,
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", dir=world_dir()) as f:
            json.dump(req, f)
            f.flush()
            tmpl = _sh(_driver(), "render", f.name)
        changed = _install(UNIT_DIR / f"hnx-agent-{slug}@.service", tmpl, 0o644)
        dropins = UNIT_DIR / f"hnx-agent-{slug}@.service.d"
        dropin = f"[Service]\nReadWritePaths={world_dir()}\n".encode()
        changed |= _install(dropins / "conform-world.conf", dropin, 0o644)
        mutant = _MUTANT_DROPINS.get(self.mutant, "")
        if mutant:
            uid = pwd.getpwnam(user).pw_uid
            text = "[Service]\n" + mutant.replace("@UID@", str(uid))
            changed |= _install(dropins / "conform-mutant.conf", text.encode(), 0o644)
        elif (dropins / "conform-mutant.conf").exists():
            (dropins / "conform-mutant.conf").unlink()
            changed = True
        key = run.inputs.get("gateway-key", b"")
        sealed = CREDSTORE / f"{user}.gateway-key"
        marker = CREDSTORE / f".{user}.conform-digest"
        import hashlib

        digest = hashlib.sha256(key).hexdigest().encode()
        if not (marker.exists() and marker.read_bytes() == digest):
            CREDSTORE.mkdir(mode=0o700, exist_ok=True)
            _sh(
                "systemd-creds",
                "encrypt",
                "--name=gateway-key",
                "--with-key=host",
                "-",
                str(sealed),
                data=key,
            )
            os.chmod(sealed, 0o600)
            _install(marker, digest, 0o600)
        if changed:
            _sh("systemctl", "daemon-reload")

    # -- the contract -----------------------------------------------------------------------
    def start(
        self, run: RunInputs, gateway: GatewayView, *, body: Sequence[str] | None = None
    ) -> _Handle:
        spec = dict(run.spec)
        slug = str(spec.get("agent_key", "triage"))
        run_id = str(spec.get("run_id", ""))
        h = _Handle(run, slug, run_id, None)
        if slug not in PROFILES:
            h.refused = f"profile {slug} is not one the suite deploys"
            return h
        self.deploy(run, list(body) if body else self.body, slug)
        req = {
            "spec": spec,
            "inputs": {
                k: base64.b64encode(v).decode()
                for k, v in run.inputs.items()
                if k != "gateway-key"  # the unit loads the profile's sealed key itself
            },
            "gateway_url": run.gateway_url,
            "gateway_wait_s": self.gateway_wait_s,
            "usage_key_file": str(self._usage_key),
            "exit_classes": {str(k): _KEBAB[v] for k, v in self.exit_classes.items()},
            "max_usage_bytes": self.max_usage_bytes,
            "body": list(body) if body else self.body,
            "mutant": "keeps-inputs" if self.mutant == "keeps-inputs" else "",
            "pack_input": "pack" in run.inputs,
        }
        pw = pwd.getpwnam(CONTROLLER_USER)
        h.err = tempfile.TemporaryFile()  # noqa: SIM115 - closed in wait
        h.proc = subprocess.Popen(
            [
                "setpriv",
                f"--reuid={pw.pw_uid}",
                f"--regid={pw.pw_gid}",
                "--init-groups",
                "--reset-env",
                "--",
                _driver(),
                "run",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=h.err,
        )
        assert h.proc.stdin is not None and h.proc.stdout is not None
        h.proc.stdin.write(json.dumps(req).encode())
        h.proc.stdin.close()
        # Return once the unit has started, as the development launcher returns once its body
        # has: what the suite does next (a drop it injects, a cancel) then happens during the run.
        line = h.proc.stdout.readline()
        if line.strip() != b"started":
            h.first = line
        return h

    def cancel(self, handle: _Handle) -> None:
        if handle.proc is not None and handle.proc.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                handle.proc.send_signal(signal.SIGTERM)

    def wait(self, handle: _Handle, timeout_s: float) -> Outcome:
        if handle.refused:
            return Outcome("Internal", None, [], None, handle.refused)
        if handle.out is not None:
            return handle.out
        assert handle.proc is not None
        try:
            out, _ = handle.proc.communicate(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            self.cancel(handle)
            out, _ = handle.proc.communicate(timeout=120)
        out = handle.first + (out or b"")
        handle.err.seek(0)
        err = handle.err.read()
        handle.err.close()
        try:
            doc = json.loads(out or b"null")
        except ValueError:
            doc = None
        if not isinstance(doc, dict):
            handle.out = Outcome("Internal", None, [], None, "the driver: " + err.decode()[-400:])
            return handle.out
        cls = doc.get("class") or ""
        if doc.get("report") is not None:
            handle.report = base64.b64decode(doc["report"])
        handle.out = Outcome(
            _CLASSES.get(cls, "Internal") if cls else None,
            doc.get("answer"),
            doc.get("records") or [],
            doc.get("exit_code"),
            str(doc.get("detail", "")),
        )
        return handle.out

    def report(self, handle: _Handle, mark: str) -> RunReport:
        """The controller's copy of the report file, or the answer, read as the helper does."""
        from homelabnext.agent.run_report import hand_in_state

        with tempfile.TemporaryDirectory() as d:
            answer, copy = Path(d, "answer"), Path(d, "report")
            out = handle.out
            answer.write_text((out.answer if out else None) or "", encoding="utf-8")
            there = handle.report is not None
            if there:
                copy.write_bytes(handle.report)
            state = hand_in_state(str(answer), str(copy) if there else None, mark)
        return RunReport(state, "file" if there else "answer")

    def leftovers(self, handle: _Handle) -> list[str]:
        """What of the run's inputs is left: its input directory, and its unit's credentials."""
        left = []
        d = INPUT_ROOT / handle.run_id
        if d.exists():
            left += sorted(str(p) for p in d.rglob("*")) or [str(d)]
        creds = Path("/run/credentials") / f"hnx-agent-{handle.slug}@{handle.run_id}.service"
        if creds.exists():
            left.append(str(creds))
        return left

    def release(self, handle: _Handle) -> None:
        if handle.proc is not None and handle.proc.poll() is None:
            self.cancel(handle)
            with contextlib.suppress(subprocess.TimeoutExpired):
                handle.proc.wait(30)
        shutil.rmtree(INPUT_ROOT / handle.run_id, ignore_errors=True)

    # -- what only this launcher can be asked: the deploy's and the host's view ---------------
    def unit_name(self, handle: _Handle) -> str:
        return f"hnx-agent-{handle.slug}@{handle.run_id}.service"

    def run_dir(self, handle: _Handle) -> Path:
        return OUTPUT_ROOT / handle.slug / handle.run_id

    def controller_user(self) -> str:
        return CONTROLLER_USER

    @staticmethod
    def agent_user(slug: str) -> str:
        return f"hnx-agent-{slug}"

    def controller_paths(self) -> list[str]:
        """The controller's state a session must not reach."""
        return [
            "/var/lib/orchestrator",
            "/var/lib/orchestrator/controller.db",
            str(INPUT_ROOT),
            str(CREDSTORE),
            str(CREDSTORE / "hnx-agent-triage.gateway-key"),
        ]

    def _show(self, handle: _Handle, prop: str) -> str:
        p = subprocess.run(
            ["systemctl", "show", "--value", "-p", prop, self.unit_name(handle)],
            capture_output=True,
            text=True,
            check=False,
        )
        return p.stdout.strip()

    def unit_active(self, handle: _Handle) -> bool:
        return self._show(handle, "ActiveState") == "active"

    def unit_loaded(self, handle: _Handle) -> bool:
        """Whether the manager still holds the run's unit (``systemctl show`` would load it)."""
        p = subprocess.run(
            ["systemctl", "list-units", "--all", "--plain", "--no-legend", self.unit_name(handle)],
            capture_output=True,
            text=True,
            check=False,
        )
        return bool(p.stdout.strip())

    def invocation(self, handle: _Handle) -> str:
        return self._show(handle, "InvocationID")

    def user_processes(self, handle: _Handle) -> list[int]:
        uid = pwd.getpwnam(self.agent_user(handle.slug)).pw_uid
        found = []
        for name in filter(str.isdigit, os.listdir("/proc")):
            with contextlib.suppress(OSError):
                if os.stat(f"/proc/{name}").st_uid == uid:
                    found.append(int(name))
        return found

    @staticmethod
    def lingering(user: str) -> bool:
        return Path("/var/lib/systemd/linger", user).exists()

    @staticmethod
    def as_user(user: str, *argv: str) -> tuple[int, str]:
        """Run ``argv`` as ``user`` outside any session (as a service would): its exit status and
        its output."""
        pw = pwd.getpwnam(user)
        p = subprocess.run(
            [
                "setpriv",
                f"--reuid={pw.pw_uid}",
                f"--regid={pw.pw_gid}",
                "--init-groups",
                "--reset-env",
                "--",
                *argv,
            ],
            capture_output=True,
            text=True,
            stdin=subprocess.DEVNULL,
            timeout=60,
            check=False,
        )
        return p.returncode, p.stdout + p.stderr


#: the suite's defective polkit rules (UNIT_MUTANTS): each lets through something the rendered rule
#: refuses
_MUTANT_RULES = {
    # ADR-0051 decision 7 as first worded: any slug, and StartTransientUnit not told apart
    "polkit-any-slug": """polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" && subject.user == "@USER@" &&
        (action.lookup("verb") == "start" || action.lookup("verb") == "stop") &&
        /^hnx-agent-[a-z0-9-]+@[0-9a-f]{32}\\.service$/.test(action.lookup("unit"))) {
        return polkit.Result.YES;
    }
});
""",
    "polkit-any-verb": """polkit.addRule(function(action, subject) {
    if (action.id == "org.freedesktop.systemd1.manage-units" && subject.user == "@USER@" &&
        /^hnx-agent-(?:triage|neighbour)@[0-9a-f]{32}\\.service$/.test(action.lookup("unit"))) {
        return polkit.Result.YES;
    }
});
""",
    "polkit-agent-uid": """polkit.addRule(function(action, subject) {
    var message = action.lookup("polkit.message") || "";
    if (action.id == "org.freedesktop.systemd1.manage-units" &&
        (subject.user == "@USER@" || subject.user.indexOf("hnx-agent-") == 0) &&
        message.indexOf("transient") < 0 &&
        (action.lookup("verb") == "start" || action.lookup("verb") == "stop") &&
        /^hnx-agent-(?:triage|neighbour)@[0-9a-f]{32}\\.service$/.test(action.lookup("unit"))) {
        return polkit.Result.YES;
    }
});
""",
}
#: the suite's defective templates (a drop-in over the rendered one)
_MUTANT_DROPINS = {
    "no-pid-namespace": "PrivatePIDs=no\nProtectProc=default\n",
    "shared-output-root": "TemporaryFileSystem=\n",
    "syscall-kills": "SystemCallErrorNumber=\n",
    "writable-output-root": f"TemporaryFileSystem=\nReadWritePaths={OUTPUT_ROOT}\n",
    "user-manager-reachable": (
        "ProtectHome=no\nPrivatePIDs=no\nEnvironment=XDG_RUNTIME_DIR=/run/user/@UID@\n"
    ),
}


def make(**config: Any) -> UnitLauncher:
    """The adapter factory a target names."""
    return UnitLauncher(**config)
