# SPDX-License-Identifier: Apache-2.0
"""What both sandbox arms share: the pool slot, the host's broker relay and the executor.

A *slot* is one warm sandbox (started by a launcher: gVisor or the systemd baseline) holding
``sandbox_server.py``.  The host creates both sockets of the slot: a control socket the server
connects to (the slot's ready signal and its request/reply line), and a broker socket the server
connects to for each broker call, which the host relays to the run's real broker endpoint.  The
sandbox has no network interface of its own to reach it with.  Each run is a fresh child that
the server's engine forks inside the warm sandbox.
"""

from __future__ import annotations

import contextlib
import dataclasses
import json
import os
import shutil
import socket
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from conformance.protocols.codemode_executor import (
    DEFAULT_BROKER_BIND,
    BrokerEndpoint,
    ExecutionError,
    ExecutionResult,
    Limits,
)

from .wire import RAISED, Relay, read_line, result_from_dict

REPO = Path(__file__).resolve().parents[2]
#: the files the sandbox needs, relative to the repo (staged read-only into the sandbox)
STAGE_FILES = (
    "conformance/protocols/codemode_executor.py",
    "conformance/fakes/code_executor.py",
    "conformance/fakes/code_executor_child.py",
    "conformance/spike_codemode_cm7/sandbox_server.py",
    "conformance/spike_codemode_cm7/wire.py",
)
START_TIMEOUT_S = 60.0
RUN_GRACE_S = 5.0  # past a run's own wall cap before the host calls the slot hung


class SlotLost(Exception):
    """The slot did not answer; it is gone and the next run starts a new one."""


@dataclasses.dataclass(frozen=True)
class SlotPaths:
    """Where one slot's files are.  ``stage`` is read-only inside; the sockets are the host's."""

    root: Path
    stage: Path
    ctl: Path
    broker: Path


class Launcher(Protocol):
    def start(self) -> None: ...
    def stop(self) -> None: ...
    def memory(self) -> dict[str, Any]: ...


def stage(dest: Path) -> None:
    """Copy the sandbox's files flat-by-package into ``dest`` (world-readable, never writable)."""
    for rel in STAGE_FILES:
        name = Path(rel)
        target = dest / (name.name if name.parent.name == "spike_codemode_cm7" else rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / rel, target)
        target.chmod(0o644)
    for d in [dest, *dest.rglob("*")]:
        if d.is_dir():
            d.chmod(0o755)


def make_base_dir(prefix: str = "hnx-cm7-") -> Path:
    """A private working folder the sandbox's user can traverse: under /run when that is ours
    to use (a systemd unit with a private /tmp does not see /tmp), else the temp folder."""
    run = Path("/run")
    parent = str(run) if os.access(run, os.W_OK) else None
    base = Path(tempfile.mkdtemp(prefix=prefix, dir=parent))
    base.chmod(0o755)
    return base


def memory_of(pids: list[int]) -> dict[str, Any]:
    """Resident and proportional memory of ``pids`` from /proc, in kB (what is readable)."""
    rss = pss = 0
    seen = 0
    for pid in pids:
        try:
            for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                if line.startswith("VmRSS:"):
                    rss += int(line.split()[1])
            seen += 1
        except (OSError, ValueError):
            continue
        with contextlib.suppress(OSError, ValueError):
            for line in Path(f"/proc/{pid}/smaps_rollup").read_text().splitlines():
                if line.startswith("Pss:"):
                    pss += int(line.split()[1])
    return {"processes": seen, "rss_kb": rss, "pss_kb": pss or None}


def pids_matching(needle: str) -> list[int]:
    """Process ids whose command line holds ``needle`` (this process excluded)."""
    out = []
    for p in Path("/proc").iterdir():
        if p.name.isdigit() and int(p.name) != os.getpid():
            with contextlib.suppress(OSError):
                if needle.encode() in (p / "cmdline").read_bytes():
                    out.append(int(p.name))
    return out


class Slot:
    """One warm sandbox and its two host sockets."""

    def __init__(self, paths: SlotPaths, launcher: Launcher) -> None:
        self.paths, self.launcher = paths, launcher
        self._ctl: socket.socket | None = None
        self._listener: socket.socket | None = None
        self._relay: Relay | None = None
        self._target: tuple[str, int] | None = None
        self._lock = threading.Lock()
        self.alive = False

    # the broker socket's upstream: the endpoint of the run in flight
    def _connect_upstream(self) -> socket.socket:
        if self._target is None:
            raise OSError("no run in flight")
        return socket.create_connection(self._target, timeout=10)

    def _listen(self, path: Path) -> socket.socket:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(str(path))
        path.chmod(0o666)
        s.listen(16)
        return s

    def start(self) -> None:
        """Launch the sandbox and wait for the server's ready line."""
        self._listener = self._listen(self.paths.ctl)
        self._relay = Relay(self._listen(self.paths.broker), self._connect_upstream)
        self.launcher.start()
        self._listener.settimeout(START_TIMEOUT_S)
        try:
            conn, _ = self._listener.accept()
            conn.settimeout(START_TIMEOUT_S)
            line = read_line(conn)
        except OSError as exc:
            self.stop()
            raise SlotLost(f"the sandbox did not report ready: {exc}") from None
        if json.loads(line or b"{}").get("ready") is not True:
            self.stop()
            raise SlotLost("the sandbox's first line was not ready")
        self._ctl, self.alive = conn, True

    def run(self, request: dict[str, Any], wall_s: float, target: tuple[str, int]) -> dict:
        with self._lock:
            if not self.alive or self._ctl is None:
                raise SlotLost("the slot is not running")
            self._target = target
            try:
                self._ctl.settimeout(wall_s + RUN_GRACE_S)
                self._ctl.sendall(json.dumps(request).encode() + b"\n")
                line = read_line(self._ctl)
                if not line.endswith(b"\n"):
                    raise SlotLost("the sandbox ended the connection")
                return json.loads(line)
            except (OSError, ValueError) as exc:
                self.alive = False
                raise SlotLost(f"{type(exc).__name__}: {exc}") from None
            finally:
                self._target = None

    def stop(self) -> None:
        self.alive = False
        for closer in (
            lambda: self._ctl and self._ctl.close(),
            self.launcher.stop,
            lambda: self._relay and self._relay.close(),
            lambda: self._listener and self._listener.close(),
        ):
            with contextlib.suppress(Exception):
                closer()
        self._ctl = self._relay = self._listener = None


class SlotExecutor:
    """The executor contract over one warm slot (pool size one, which is all the spike needs).

    ``make_launcher(paths)`` builds the arm's launcher for a slot.  ``languages`` is Python only.
    """

    languages = frozenset({"python"})
    broker_bind = DEFAULT_BROKER_BIND

    def __init__(self, make_launcher: Callable[[SlotPaths], Launcher], *, name: str) -> None:
        self.name = name
        self._make_launcher = make_launcher
        self._base = make_base_dir()
        self._stage = self._base / "stage"
        stage(self._stage)
        self._slot: Slot | None = None
        self._count = 0
        self._lock = threading.Lock()

    def start(self) -> None:
        """Start the slot (the cold start); ``run`` does it itself when there is none."""
        with self._lock:
            self._ensure_locked()

    def _ensure_locked(self) -> Slot:
        if self._slot is None or not self._slot.alive:
            if self._slot is not None:
                self._slot.stop()
            self._count += 1
            root = self._base / f"slot{self._count}"
            root.mkdir()
            root.chmod(0o755)
            socks = root / "sock"  # only the two sockets, so a sandbox that mounts it sees no more
            socks.mkdir()
            socks.chmod(0o755)
            paths = SlotPaths(root, self._stage, socks / "ctl.sock", socks / "broker.sock")
            slot = Slot(paths, self._make_launcher(paths))
            slot.start()
            self._slot = slot
        return self._slot

    def memory(self) -> dict[str, Any]:
        return self._slot.launcher.memory() if self._slot else {}

    def run(
        self,
        program: str,
        *,
        language: str,
        broker: BrokerEndpoint,
        limits: Limits,
        prelude: str = "",
    ) -> ExecutionResult:
        request = {
            "program": program,
            "prelude": prelude,
            "language": language,
            "host": broker.host,
            "port": broker.port,
            "token": broker.token,
            "limits": dataclasses.asdict(limits),
        }
        with self._lock:
            try:
                slot = self._ensure_locked()
            except SlotLost as exc:
                return _sandbox_error(str(exc))
        try:
            reply = slot.run(request, limits.wall_s, (broker.host, broker.port))
        except SlotLost as exc:
            # a slot that did not answer within the cap: the wall cap, whatever the program did
            slot.stop()
            return (
                ExecutionResult("limit", limit="wall", output="")
                if "timed out" in str(exc)
                else _sandbox_error(str(exc))
            )
        if "raise" in reply:
            raise RAISED[reply["raise"]](reply.get("message", ""))
        return result_from_dict(reply.get("result", {}))

    def close(self) -> None:
        with self._lock:
            if self._slot is not None:
                self._slot.stop()
                self._slot = None
        shutil.rmtree(self._base, ignore_errors=True)


def _sandbox_error(message: str) -> ExecutionResult:
    return ExecutionResult(
        "error", error=ExecutionError("sandbox", message[:500].replace("\n", " "))
    )


def timed_ms(fn: Callable[[], Any]) -> tuple[float, Any]:
    t0 = time.perf_counter()
    out = fn()
    return (time.perf_counter() - t0) * 1000.0, out
