# SPDX-License-Identifier: Apache-2.0
"""``codemode-executor`` with bubblewrap inside a systemd scope (ADR-0031 CM-8b).

**Not shown to be an isolation boundary.**  It passes the executor contract suite; the egress,
isolation and escape probes (CM-13, CM-14, CM-15, ``docs/codemode.md``) have not run against it.

One run is one fresh ``bwrap`` child in one transient ``systemd --user`` scope:

* **The box** (:func:`bwrap_arguments`): every namespace unshared (so no network), an empty
  environment, ``/usr`` read-only and the usual links into it, ``/proc``, a minimal ``/dev``, one
  size-limited tmpfs as working folder, ``HOME`` and ``TMPDIR``, the root and ``/dev`` remounted
  read-only, an unprivileged user with no capability and no further user namespaces, and a
  seccomp deny list (:func:`seccomp_filter`, which also refuses ``socket()``) handed in by
  descriptor.
* **The limits** (:func:`unit_properties`): the scope holds memory (no swap), the CPU rate and the
  number of tasks.  The executor reads them back from the scope's cgroup before it hands over the
  program: a limit that is not there means the program is not sent.  CPU seconds come from the
  cgroup's counter and an out-of-memory kill from its events; wall time, printed output and the
  result's size are the executor's own.
* **The broker** (:class:`Relay`): the box's only way out is one inherited stream socket.  The
  executor reads one request a line, refuses what is not well formed, adds the run's token (which
  never enters the box) and sends it to the endpoint over its own connection.  The call cap and
  the pause are decided here, outside the box.

When ``run`` returns, the scope's cgroup has been killed and is empty.  A run that ended before
its scope was seen was sent no program; there the first process has been killed and reaped, and
``--die-with-parent`` and ``RuntimeMaxSec`` end what it may have started.
"""

from __future__ import annotations

import contextlib
import errno
import json
import math
import os
import platform
import secrets
import select
import shutil
import signal
import socket
import struct
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from conformance.protocols.codemode_executor import (
    DEFAULT_BROKER_BIND,
    BrokerEndpoint,
    ExecutionError,
    ExecutionResult,
    Limits,
    PendingCall,
)

from .executor_common import (
    check_program,
    clean_message,
    cut_text,
    ok_result,
    reported_error,
)

__all__ = ["BWRAP_ENV", "BwrapExecutor", "ExecutorUnavailable"]

#: the setting that names the bwrap program (else the one on ``PATH``)
BWRAP_ENV = "HNX_CODEMODE_BWRAP"

CHILD = Path(__file__).with_name("bwrap_child.py")
CHILD_IN_BOX = "/box/child.py"
WORK = "/work"
BOX_USER = 65534  # the unprivileged user and group inside the box
#: the directories of a merged-/usr system that are links (or, where not merged, directories)
USR_LINKS = ("/bin", "/sbin", "/lib", "/lib32", "/lib64")
#: what ``systemd-run --user`` needs to reach the user's manager; nothing else is passed on
MANAGER_ENV = ("XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")

TASKS_MAX = 64  # processes and threads in one scope, bwrap's own two included
SCRATCH_BYTES = 64 << 20  # the working folder's size; it counts against the memory cap too
CPU_QUOTA_PERCENT = 100  # one CPU's worth of rate

MAX_LINE_BYTES = 1 << 20  # one request line from the box
MAX_REPLY_BYTES = 4 << 20  # one reply line from the broker
_HEADER_MAX = 65536  # the result header's line
_REQUEST_KEYS = frozenset({"action", "args", "op", "target", "related"})
_POLL_S = 0.005
_REAP_S = 5.0  # how long a killed scope may take to be empty
_CPU_PERIOD_US = 100_000

# ------------------------------------------------------------------------------------- seccomp
# classic BPF over struct seccomp_data {int nr; __u32 arch; ...}
_LD_W_ABS, _JEQ, _JGE, _RET = 0x20, 0x15, 0x35, 0x06
_ALLOW, _KILL, _ERRNO = 0x7FFF0000, 0x80000000, 0x00050000
_X32_BIT = 0x40000000

#: system calls the box answers ``EPERM``: making a socket of any family (the box's one way out
#: is the descriptor it is given), mounting, namespaces, tracing, other processes' memory,
#: kernel modules, keys, BPF, perf, io_uring and the like
DENIED_SYSCALLS = (
    "socket",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "mount",
    "umount2",
    "pivot_root",
    "chroot",
    "unshare",
    "setns",
    "open_tree",
    "move_mount",
    "fsopen",
    "fsconfig",
    "fsmount",
    "fspick",
    "mount_setattr",
    "open_by_handle_at",
    "name_to_handle_at",
    "bpf",
    "perf_event_open",
    "userfaultfd",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "keyctl",
    "add_key",
    "request_key",
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
    "reboot",
    "swapon",
    "swapoff",
    "acct",
    "quotactl",
    "syslog",
)

#: machine -> (audit architecture, numbers in the order of DENIED_SYSCALLS)
_ARCHS: dict[str, tuple[int, str]] = {
    "x86_64": (
        0xC000003E,
        "41 101 310 311 165 166 155 161 272 308 428 429 430 431 432 433 442 304 303 321 298 323 "
        "425 426 427 250 248 249 246 320 175 313 176 169 167 168 163 179 103",
    ),
    "aarch64": (
        0xC00000B7,
        "198 117 270 271 40 39 41 51 97 268 428 429 430 431 432 433 442 265 264 280 241 282 "
        "425 426 427 219 217 218 104 294 105 273 106 142 224 225 89 60 116",
    ),
}


def syscall_numbers(machine: str) -> dict[str, int]:
    return dict(zip(DENIED_SYSCALLS, map(int, _ARCHS[machine][1].split()), strict=True))


def seccomp_filter(machine: str) -> bytes:
    """The filter bwrap loads: a deny list (not an allow list).  Another architecture's calls
    kill the process; a call of :data:`DENIED_SYSCALLS` (and on x86_64 any x32 call) is
    ``EPERM``; everything else is allowed."""
    arch = _ARCHS[machine][0]
    refuse = (_RET, 0, 0, _ERRNO | errno.EPERM)
    code = [(_LD_W_ABS, 0, 0, 4), (_JEQ, 1, 0, arch), (_RET, 0, 0, _KILL), (_LD_W_ABS, 0, 0, 0)]
    if machine == "x86_64":
        code += [(_JGE, 0, 1, _X32_BIT), refuse]
    for number in syscall_numbers(machine).values():
        code += [(_JEQ, 0, 1, number), refuse]
    code.append((_RET, 0, 0, _ALLOW))
    return b"".join(struct.pack("=HBBI", *instruction) for instruction in code)


# ------------------------------------------------------------------------------------ the box
def usr_links(root: Path = Path("/")) -> list[tuple[str, str | None]]:
    """``(path, link target)`` for each of USR_LINKS that exists; no target for a real
    directory, which is bound read-only instead."""
    out: list[tuple[str, str | None]] = []
    for name in USR_LINKS:
        p = root / name.lstrip("/")
        if p.is_symlink():
            out.append((name, os.readlink(p)))
        elif p.is_dir():
            out.append((name, None))
    return out


def bwrap_arguments(
    bwrap: str,
    python: str,
    *,
    child_fd: int,
    seccomp_fd: int,
    scratch_bytes: int,
    links: Sequence[tuple[str, str | None]],
) -> list[str]:
    """The whole ``bwrap`` command of one run.  Nothing of the caller is in it."""
    args = [bwrap, "--unshare-all", "--unshare-user", "--disable-userns"]
    args += ["--die-with-parent", "--new-session", "--cap-drop", "ALL"]
    args += ["--uid", str(BOX_USER), "--gid", str(BOX_USER), "--hostname", "sandbox"]
    args += ["--clearenv"]
    for key, value in (("HOME", WORK), ("TMPDIR", WORK), ("LC_ALL", "C.UTF-8")):
        args += ["--setenv", key, value]
    args += ["--ro-bind", "/usr", "/usr"]
    for path, target in links:
        args += ["--ro-bind", path, path] if target is None else ["--symlink", target, path]
    args += ["--proc", "/proc", "--dev", "/dev"]
    args += ["--ro-bind-data", str(child_fd), CHILD_IN_BOX]
    args += ["--size", str(scratch_bytes), "--tmpfs", WORK, "--chdir", WORK]
    args += ["--remount-ro", "/dev", "--remount-ro", "/"]
    args += ["--seccomp", str(seccomp_fd)]
    args += ["--", python, "-I", "-S", "-B", "-u", CHILD_IN_BOX]
    return args


def unit_properties(limits: Limits, tasks_max: int = TASKS_MAX) -> list[str]:
    """The scope's properties.  ``RuntimeMaxSec`` only backs up the executor's own wall cap;
    ``OOMPolicy=continue`` leaves the box standing long enough to say what was killed."""
    return [
        f"MemoryMax={int(limits.memory_bytes)}",
        "MemorySwapMax=0",
        f"CPUQuota={CPU_QUOTA_PERCENT}%",
        f"CPUQuotaPeriodSec={_CPU_PERIOD_US // 1000}ms",
        f"TasksMax={tasks_max}",
        f"RuntimeMaxSec={math.ceil(limits.wall_s) + 10}",
        "OOMPolicy=continue",
    ]


def scope_command(
    systemd_run: str, unit: str, properties: Sequence[str], inner: Sequence[str]
) -> list[str]:
    """``inner`` in a scope of its own, started with an empty environment (``env -i``), so that
    not even bwrap's own process carries one."""
    args = [systemd_run, "--user", "--scope", "--quiet", "--collect", f"--unit={unit}"]
    for prop in properties:
        args += ["-p", prop]
    return [*args, "--", "/usr/bin/env", "-i", *inner]


class Cgroup:
    """The cgroup of one run's scope: its limits, counters and end."""

    def __init__(self, path: Path) -> None:
        self.path = path

    @classmethod
    def of(cls, pid: int, unit: str, *, proc: Path, root: Path) -> Cgroup | None:
        """The cgroup ``pid`` is in, only when it is the scope named ``unit``."""
        try:
            text = (proc / str(pid) / "cgroup").read_text()
        except OSError:
            return None
        for line in text.splitlines():
            if line.startswith("0::") and line.rsplit("/", 1)[-1] == unit:
                return cls(root / line[3:].lstrip("/"))
        return None

    def _read(self, name: str) -> str:
        return (self.path / name).read_text().strip()

    def _field(self, name: str, key: str) -> int | None:
        try:
            for line in self._read(name).splitlines():
                k, _, v = line.partition(" ")
                if k == key:
                    return int(v)
        except (OSError, ValueError):
            return None
        return None

    def missing_limits(self, limits: Limits, tasks_max: int = TASKS_MAX) -> list[str]:
        """The limits the kernel does not hold as asked (empty: all are there)."""
        page = os.sysconf("SC_PAGE_SIZE")
        wanted: list[tuple[str, Callable[[str], bool]]] = [
            (
                "memory.max",
                lambda v: int(limits.memory_bytes) - page < int(v) <= limits.memory_bytes,
            ),
            ("memory.swap.max", lambda v: int(v) == 0),
            ("pids.max", lambda v: int(v) == tasks_max),
            ("cpu.max", lambda v: int(v.split()[0]) <= int(v.split()[1])),
        ]
        out = []
        for name, holds in wanted:
            try:
                ok = holds(self._read(name))
            except (OSError, ValueError, IndexError):
                ok = False
            if not ok:
                out.append(name)
        return out

    def cpu_seconds(self) -> float | None:
        usec = self._field("cpu.stat", "usage_usec")
        return None if usec is None else usec / 1_000_000

    def oom_kills(self) -> int | None:
        return self._field("memory.events", "oom_kill")

    def kill(self) -> None:
        with contextlib.suppress(OSError):
            (self.path / "cgroup.kill").write_text("1")

    def empty(self) -> bool:
        """No process left (a removed cgroup has none)."""
        populated = self._field("cgroup.events", "populated")
        return populated == 0 or not self.path.exists()


# ---------------------------------------------------------------------------------- the relay
class Relay:
    """What the executor does with one run's request lines.  It holds the token, counts the
    calls and remembers a pause; it does no input or output of its own."""

    def __init__(self, token: str, max_calls: float) -> None:
        self._token = token
        self.max_calls = max_calls
        self.sent = 0
        self.pending: PendingCall | None = None
        self._asked: tuple[int, str] | None = None

    def request(self, request: object) -> tuple[bytes | None, dict[str, Any] | None]:
        """``(line for the broker, None)`` or ``(None, reply for the box)``."""
        if self.pending is not None:
            return None, {"ok": False, "pending": True}
        if not (
            isinstance(request, dict)
            and set(request) <= _REQUEST_KEYS
            and isinstance(request.get("action"), str)
            and request["action"]
            and isinstance(request.get("args"), dict)
            and request.get("op", "call") in ("call", "submit")
            and all(isinstance(request.get(k, ""), str) for k in ("target", "related"))
        ):
            return None, _reply_error("request-malformed")
        if self.sent >= self.max_calls:
            return None, {"ok": False, "denied": True, "reason": "call-cap-reached"}
        try:
            line = json.dumps({"token": self._token, **request}, allow_nan=False).encode() + b"\n"
        except (ValueError, RecursionError):
            return None, _reply_error("request-malformed")
        if len(line) > MAX_LINE_BYTES:
            return None, _reply_error("request-too-large")
        self._asked = (self.sent, request["action"])
        self.sent += 1
        return line, None

    def reply(self, line: bytes) -> dict[str, Any]:
        """The broker's line as the reply for the box; a pending one pauses the run."""
        try:
            reply = json.loads(line)
        except (ValueError, RecursionError):
            return _reply_error("broker-unreachable")
        if not isinstance(reply, dict):
            return _reply_error("broker-unreachable")
        if reply.get("ok") is not True and not reply.get("denied") and reply.get("pending"):
            assert self._asked is not None
            step, action = self._asked
            texts = (action, reply.get("request_id"), reply.get("request_digest"))
            self.pending = PendingCall(step, *(clean_message(str(t or "")) for t in texts))
        return reply


def _reply_error(reason: str) -> dict[str, Any]:
    return {"ok": False, "error": True, "reason": reason}


# ----------------------------------------------------------------------------------- results
def _sandbox_error(why: str, output: str = "") -> ExecutionResult:
    return ExecutionResult(
        "error", error=ExecutionError("sandbox", clean_message(why)), output=output
    )


def outcome(header: object, body: bytes, truncated: bool, output: str) -> ExecutionResult:
    """The result of a run that no cap and no pause ended, from what the box wrote.  All of it
    is the program's to forge, so it is checked, never trusted."""
    status = header.get("status") if isinstance(header, dict) else None
    if status == "denied":
        return ExecutionResult("denied", output=output)
    if status == "error":
        error = reported_error(header.get("error"))
        if error is None:
            return _sandbox_error("the sandbox wrote a malformed error", output)
        return ExecutionResult("error", error=error, output=output)
    if status != "ok":  # a limit and a pause are the executor's to decide
        return _sandbox_error("the sandbox wrote an unknown status", output)
    result = ok_result(body, truncated, output)
    return result or _sandbox_error("the sandbox wrote a value that is not JSON", output)


# ------------------------------------------------------------------------------------ one run
class _Run:
    """The loop of one run: the box's socket, its output and at most one call to the broker."""

    def __init__(
        self,
        ex: BwrapExecutor,
        proc: subprocess.Popen,
        unit: str,
        chan: socket.socket,
        out_fd: int,
        job: bytes,
        broker: BrokerEndpoint,
        limits: Limits,
        deadline: float,
    ) -> None:
        self.ex, self.proc, self.unit, self.chan, self.out_fd = ex, proc, unit, chan, out_fd
        self.job, self.broker, self.limits, self.deadline = job, broker, limits, deadline
        self.relay = Relay(broker.token, limits.max_calls)
        self.cgroup: Cgroup | None = None
        self.output = bytearray()
        self.inbuf, self.outbuf = bytearray(), bytearray()
        self.upstream: socket.socket | None = None
        self.upbuf = bytearray()
        self.cpu_start = 0.0
        self.header: object = None
        self.body_size: int | None = None  # set once the header is read
        self.finished = False  # the box has said all it will
        self.stop: str | None = None  # the cap that ended the run
        self.fault: str | None = None  # why the box failed
        self.open = {chan.fileno(), out_fd}

    def loop(self) -> None:
        while not (self.finished or self.stop or self.fault):
            now = self.ex.monotonic()
            if now >= self.deadline:
                self.stop = "wall"
                return
            if self.cgroup is not None:
                cpu = self.cgroup.cpu_seconds()
                if cpu is not None and cpu - self.cpu_start > self.limits.cpu_s:
                    self.stop = "cpu"
                    return
            self._wait(min(_POLL_S, self.deadline - now))

    def _wait(self, timeout: float) -> None:
        read = list(self.open)
        # backpressure: a box that sends faster than it is answered waits in its own socket
        if self.body_size is None and len(self.inbuf) > 2 * MAX_LINE_BYTES:
            read = [fd for fd in read if fd != self.chan.fileno()]
        if self.upstream is not None:
            read.append(self.upstream.fileno())
        write = [self.chan.fileno()] if self.outbuf else []
        ready, writable, _ = select.select(read, write, [], timeout)
        if writable:
            try:
                del self.outbuf[: self.chan.send(self.outbuf)]
            except OSError:
                self.outbuf.clear()
        for fd in ready:
            if self.upstream is not None and fd == self.upstream.fileno():
                self._from_broker()
            elif fd == self.out_fd:
                self._read_output()
            else:
                self._read_box()
        self._consume()

    def _read_output(self) -> bool:
        try:
            chunk = os.read(self.out_fd, 65536)
        except BlockingIOError:
            return False
        if not chunk:
            self.open.discard(self.out_fd)
            return False
        self.output += chunk
        if len(self.output) > self.limits.output_bytes:
            if self.cgroup is not None:  # before the program runs, it is not program output
                self.stop = "output"
            del self.output[int(self.limits.output_bytes) + 4 :]
        return True

    def drain(self) -> None:
        """What the box printed before its last message is in the pipe by now."""
        while self.stop is None and self.out_fd in self.open and self._read_output():
            pass

    def _read_box(self) -> None:
        try:
            chunk = self.chan.recv(65536)
        except BlockingIOError:
            return
        except OSError:
            chunk = b""
        if chunk:
            self.inbuf += chunk
            return
        self.open.discard(self.chan.fileno())

    def _consume(self) -> None:
        """Act on what the box has sent, one message at a time: none while a call is out, nor
        while the box has not taken the replies it was already given."""
        while not (self.upstream or self.finished or self.stop or self.fault):
            if len(self.outbuf) > MAX_LINE_BYTES and self.cgroup is not None:
                break
            if self.body_size is not None:
                keep = min(self.body_size, int(self.limits.result_bytes))
                if len(self.inbuf) >= keep:
                    self.finished = True
                break
            end = self.inbuf.find(b"\n")
            if end < 0:
                if len(self.inbuf) > MAX_LINE_BYTES:
                    self.fault = "the sandbox sent a line over the bound"
                break
            line = bytes(self.inbuf[:end])
            del self.inbuf[: end + 1]
            self._message(line)
        gone = self.chan.fileno() not in self.open
        if gone:
            self.outbuf.clear()
        if gone and not (self.finished or self.stop or self.upstream or b"\n" in self.inbuf):
            self.fault = self.fault or "the sandbox ended without a result"

    def _message(self, line: bytes) -> None:
        try:
            msg = json.loads(line) if len(line) <= MAX_LINE_BYTES else None
        except (ValueError, RecursionError):
            msg = None
        if not isinstance(msg, dict):
            self.fault = "the sandbox sent an unreadable message"
        elif self.cgroup is None:
            self._ready(msg)
        elif "broker" in msg:
            self._call(msg["broker"])
        elif "done" in msg and len(line) <= _HEADER_MAX:
            size = msg.get("size")
            if isinstance(size, bool) or not isinstance(size, int) or size < 0:
                self.fault = "the sandbox sent a malformed result"
            else:
                self.header, self.body_size = msg["done"], size
        elif "exit" in msg:
            self.finished = True  # the program's process ended without a result
        else:
            self.fault = "the sandbox sent an unknown message"

    def _ready(self, msg: dict) -> None:
        """The box is up: hand over the program only if its limits are really there."""
        self.drain()
        cgroup = Cgroup.of(
            self.proc.pid, self.unit, proc=self.ex.proc_root, root=self.ex.cgroup_root
        )
        if msg.get("ready") is not True or cgroup is None:
            self.fault = "the sandbox is not in its own scope, so the program was not run"
            return
        missing = cgroup.missing_limits(self.limits, self.ex.tasks_max)
        if missing:
            self.fault = f"the scope does not hold {', '.join(missing)}, so the program was not run"
            return
        start = cgroup.cpu_seconds()
        if start is None or cgroup.oom_kills() is None:
            self.fault = "the scope's counters cannot be read, so the program was not run"
            return
        self.cgroup, self.cpu_start = cgroup, start
        self.output.clear()  # anything printed so far was not the program's
        self.outbuf += self.job

    def _call(self, request: object) -> None:
        line, reply = self.relay.request(request)
        if line is None:
            self._answer(reply)
            return
        try:
            conn = socket.create_connection(
                (self.broker.host, self.broker.port),
                timeout=max(self.deadline - self.ex.monotonic(), 0.001),
            )
        except OSError:
            self._answer(_reply_error("broker-unreachable"))
            return
        try:
            conn.sendall(line)
        except OSError:
            conn.close()
            self._answer(_reply_error("broker-unreachable"))
            return
        self.upstream = conn
        self.upbuf.clear()

    def _from_broker(self) -> None:
        assert self.upstream is not None
        try:
            chunk = self.upstream.recv(65536)
        except OSError:
            chunk = b""
        self.upbuf += chunk
        if chunk and b"\n" not in chunk and len(self.upbuf) <= MAX_REPLY_BYTES:
            return
        line = bytes(self.upbuf).partition(b"\n")[0]
        self.close_upstream()
        if len(line) > MAX_REPLY_BYTES:
            self._answer(_reply_error("reply-too-large"))
        else:
            self._answer(self.relay.reply(line))

    def _answer(self, reply: Mapping[str, Any] | None) -> None:
        self.outbuf += json.dumps(reply).encode() + b"\n"

    def close_upstream(self) -> None:
        if self.upstream is not None:
            self.upstream.close()
            self.upstream = None

    def result(self) -> ExecutionResult:
        """Called while the scope still stands, so its counters can be read."""
        self.drain()
        stop = self.stop
        if self.cgroup is not None:
            oom, cpu = self.cgroup.oom_kills(), self.cgroup.cpu_seconds()
            if oom:
                stop = "memory"
            elif stop is None and cpu is not None and cpu - self.cpu_start > self.limits.cpu_s:
                stop = "cpu"
            elif stop is None and (oom is None or cpu is None) and not self.fault:
                self.fault = "the scope was gone before its counters were read"
        ran = self.cgroup is not None
        output = cut_text(bytes(self.output), int(self.limits.output_bytes)) if ran else ""
        if stop is None and ran and len(self.output) > self.limits.output_bytes:
            stop = "output"
        if stop is None and self.ex.monotonic() >= self.deadline:
            stop = "wall"
        if stop is not None:
            return ExecutionResult("limit", limit=stop, output=output)
        if self.relay.pending is not None:  # a pause stands however the program ended
            pending = self.relay.pending
            if not (pending.request_id and pending.request_digest):
                return _sandbox_error("the broker's pending reply names no request", output)
            return ExecutionResult("paused", pending=(pending,), output=output)
        if self.fault is not None:
            said = "" if ran else cut_text(bytes(self.output), 500)
            return _sandbox_error(f"{self.fault}: {said}" if said else self.fault, output)
        if self.body_size is None:
            return _sandbox_error("the program's process ended without a result", output)
        keep = min(self.body_size, int(self.limits.result_bytes))  # "exit" may follow the body
        return outcome(self.header, bytes(self.inbuf[:keep]), self.body_size > keep, output)


# ------------------------------------------------------------------------------- the executor
class ExecutorUnavailable(RuntimeError):
    """The box cannot be made here; the message is one sentence that says why."""


class BwrapExecutor:
    """Runs Python programs, each in a fresh ``bwrap`` child in a ``systemd`` scope with limits.
    Constructing it makes one run of a harmless program and raises
    :class:`ExecutorUnavailable` when that does not work: a program never runs without its
    limits.  Not shown to be an isolation boundary (module docstring)."""

    languages = frozenset({"python"})
    broker_bind = DEFAULT_BROKER_BIND

    def __init__(
        self,
        *,
        bwrap: str | None = None,
        python: str = "/usr/bin/python3",
        environ: Mapping[str, str] | None = None,
        tasks_max: int = TASKS_MAX,
        scratch_bytes: int = SCRATCH_BYTES,
        monotonic: Callable[[], float] = time.monotonic,
        proc_root: Path = Path("/proc"),
        cgroup_root: Path = Path("/sys/fs/cgroup"),
        probe: bool = True,
    ) -> None:
        environ = os.environ if environ is None else environ
        self.machine = platform.machine()
        if not hasattr(os, "memfd_create") or self.machine not in _ARCHS:
            raise ExecutorUnavailable(
                f"the bubblewrap executor needs Linux on {' or '.join(_ARCHS)}."
            )
        if os.geteuid() == 0:
            raise ExecutorUnavailable("the bubblewrap executor does not run as root.")
        named = bwrap or environ.get(BWRAP_ENV) or "bwrap"
        self.bwrap = shutil.which(named, path=environ.get("PATH"))
        if self.bwrap is None:
            raise ExecutorUnavailable(f"bwrap was not found ({named}); set {BWRAP_ENV}.")
        self.systemd_run = shutil.which("systemd-run", path=environ.get("PATH"))
        if self.systemd_run is None:
            raise ExecutorUnavailable(
                "systemd-run was not found, and a program is never run without limits."
            )
        for program in (self.bwrap, self.systemd_run):
            if not os.path.isabs(program):  # it is started from "/", not from this folder
                raise ExecutorUnavailable(f"{program} must be named by its absolute path.")
        self.python = python
        self.manager_env = {k: environ[k] for k in MANAGER_ENV if environ.get(k)}
        self.tasks_max, self.scratch_bytes = tasks_max, scratch_bytes
        self.monotonic = monotonic
        self.proc_root, self.cgroup_root = proc_root, cgroup_root
        self._seccomp = seccomp_filter(self.machine)
        self._child = CHILD.read_bytes()
        if probe:
            self._probe()

    def _probe(self) -> None:
        """One harmless run, to learn at the start whether the box can be made here."""
        nobody = BrokerEndpoint(*DEFAULT_BROKER_BIND, token="")
        res = self.run("result = 1", language="python", broker=nobody, limits=Limits(wall_s=10.0))
        if (res.status, res.value) != ("ok", 1):
            why = res.error.message if res.error else f"{res.status} {res.limit or ''}".strip()
            raise ExecutorUnavailable(
                f"the box cannot be made here (user namespaces and a user systemd with the "
                f"memory, cpu and pids controllers are needed): {why.rstrip('.')[:300]}."
            )

    def run(
        self,
        program: str,
        *,
        language: str,
        broker: BrokerEndpoint,
        limits: Limits,
        prelude: str = "",
    ) -> ExecutionResult:
        check_program(self.languages, language, program, prelude)
        job = {"program": program, "prelude": prelude}
        job["cpu_backstop_s"] = math.ceil(limits.cpu_s) + 1
        try:
            return self._run(json.dumps(job).encode() + b"\n", broker, limits)
        except OSError as exc:
            return _sandbox_error(f"the sandbox could not be run: {exc}")

    def _memfd(self, name: str, data: bytes) -> int:
        fd = os.memfd_create(name)  # close-on-exec; Popen's pass_fds hands it to bwrap
        try:
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view) :]
            os.lseek(fd, 0, os.SEEK_SET)
        except OSError:
            os.close(fd)
            raise
        return fd

    def _run(self, job: bytes, broker: BrokerEndpoint, limits: Limits) -> ExecutionResult:
        deadline = self.monotonic() + limits.wall_s
        unit = f"hnx-codemode-{secrets.token_hex(12)}.scope"
        fds: list[int] = []
        socks: list[socket.socket] = []
        proc: subprocess.Popen | None = None
        run: _Run | None = None
        ended = True
        try:
            child_fd = self._memfd("hnx-codemode-child", self._child)
            fds.append(child_fd)
            seccomp_fd = self._memfd("hnx-codemode-seccomp", self._seccomp)
            fds.append(seccomp_fd)
            out_r, out_w = os.pipe()
            fds += [out_r, out_w]
            ours, theirs = socket.socketpair()
            socks += [ours, theirs]
            inner = bwrap_arguments(
                self.bwrap,
                self.python,
                child_fd=child_fd,
                seccomp_fd=seccomp_fd,
                scratch_bytes=self.scratch_bytes,
                links=usr_links(),
            )
            proc = subprocess.Popen(
                scope_command(
                    self.systemd_run, unit, unit_properties(limits, self.tasks_max), inner
                ),
                stdin=theirs.fileno(),
                stdout=out_w,
                stderr=out_w,
                cwd="/",
                env=self.manager_env,
                pass_fds=(child_fd, seccomp_fd),
                start_new_session=True,
            )
            theirs.close()
            os.close(out_w)
            fds.remove(out_w)
            ours.setblocking(False)
            os.set_blocking(out_r, False)
            run = _Run(self, proc, unit, ours, out_r, job, broker, limits, deadline)
            run.loop()
            result = run.result()
        finally:
            if run is not None:
                run.close_upstream()
            if proc is not None:
                ended = self._end(proc, unit, run.cgroup if run else None)
            for sock in socks:
                sock.close()
            for fd in fds:
                os.close(fd)
        if not ended:
            return _sandbox_error("processes of the run were still alive after it was ended")
        return result

    def _end(self, proc: subprocess.Popen, unit: str, cgroup: Cgroup | None) -> bool:
        """Kill the run's scope and say whether nothing of it is left."""
        cgroup = cgroup or Cgroup.of(proc.pid, unit, proc=self.proc_root, root=self.cgroup_root)
        if cgroup is not None:
            cgroup.kill()
        if proc.poll() is None:  # also a run that has not reached its scope yet
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, signal.SIGKILL)
            proc.kill()
        try:
            proc.wait(timeout=_REAP_S)
        except subprocess.TimeoutExpired:
            return False
        if cgroup is None:
            return True
        until = self.monotonic() + _REAP_S
        while not cgroup.empty():
            if self.monotonic() > until:
                return False
            time.sleep(_POLL_S)
        return True
