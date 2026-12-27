# SPDX-License-Identifier: Apache-2.0
"""The bubblewrap executor's own parts, without bwrap or systemd (ADR-0031 CM-8b).

Where a run is driven end to end, the in-box child runs **with no box at all** beside a cgroup made
of plain files: only the harmless programs written here, to test the executor's side of the socket.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import struct
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from conformance.protocols.codemode_executor import BrokerEndpoint, Limits
from homelabnext.codemode import bwrap_child
from homelabnext.codemode import bwrap_executor as bx
from homelabnext.codemode.service import ServiceError, make_executor

pytestmark = pytest.mark.skipif(
    not hasattr(os, "memfd_create") or bx.platform.machine() not in bx._ARCHS,
    reason="memfd_create and a filter for this machine are not available",
)

LIMITS = Limits(cpu_s=2.0, memory_bytes=256 << 20, wall_s=10.0, output_bytes=4096)
NOBODY = BrokerEndpoint(*bx.DEFAULT_BROKER_BIND, token="t")


# -- the exact command ----------------------------------------------------------------------------


def test_the_bwrap_arguments():
    links = [("/bin", "usr/bin"), ("/lib", None)]
    got = bx.bwrap_arguments(
        "/opt/bwrap", "/usr/bin/python3", child_fd=7, seccomp_fd=8, scratch_bytes=1024, links=links
    )
    assert got == [
        "/opt/bwrap", "--unshare-all", "--unshare-user", "--disable-userns",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--uid", "65534", "--gid", "65534", "--hostname", "sandbox",
        "--clearenv",
        "--setenv", "HOME", "/work", "--setenv", "TMPDIR", "/work", "--setenv", "LC_ALL", "C.UTF-8",
        "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/bin", "/bin", "--ro-bind", "/lib", "/lib",
        "--proc", "/proc", "--dev", "/dev",
        "--ro-bind-data", "7", "/box/child.py",
        "--size", "1024", "--tmpfs", "/work", "--chdir", "/work",
        "--remount-ro", "/dev", "--remount-ro", "/",
        "--seccomp", "8",
        "--", "/usr/bin/python3", "-I", "-S", "-B", "-u", "/box/child.py",
    ]  # fmt: skip


def test_only_usr_is_bound_from_the_host(tmp_path):
    (tmp_path / "usr/lib").mkdir(parents=True)
    (tmp_path / "bin").symlink_to("usr/bin")
    (tmp_path / "lib").mkdir()
    (tmp_path / "etc").mkdir()
    assert bx.usr_links(tmp_path) == [("/bin", "usr/bin"), ("/lib", None)]


def test_the_scope_and_its_properties():
    props = bx.unit_properties(Limits(memory_bytes=64 << 20, wall_s=2.5), 16)
    assert props == [
        "MemoryMax=67108864",
        "MemorySwapMax=0",
        "CPUQuota=100%",
        "CPUQuotaPeriodSec=100ms",
        "TasksMax=16",
        "RuntimeMaxSec=13",
        "OOMPolicy=continue",
    ]
    got = bx.scope_command("/bin/systemd-run", "u.scope", props[:1], ["/opt/bwrap", "x"])
    assert got == [
        "/bin/systemd-run", "--user", "--scope", "--quiet", "--collect", "--unit=u.scope",
        "-p", "MemoryMax=67108864",
        "--", "/usr/bin/env", "-i", "/opt/bwrap", "x",
    ]  # fmt: skip


# -- the seccomp filter ----------------------------------------------------------------------------


def _verdict(code: bytes, nr: int, arch: int) -> int:
    """The classic-BPF instructions the filter uses, evaluated."""
    ins = list(struct.iter_unpack("=HBBI", code))
    data = {0: nr, 4: arch}
    pc, acc = 0, 0
    while True:
        op, jt, jf, k = ins[pc]
        pc += 1
        if op == 0x20:
            acc = data[k]
        elif op == 0x15:
            pc += jt if acc == k else jf
        elif op == 0x35:
            pc += jt if acc >= k else jf
        else:
            assert op == 0x06
            return k


@pytest.mark.parametrize("machine", sorted(bx._ARCHS))
def test_the_seccomp_filter(machine):
    code = bx.seccomp_filter(machine)
    arch = bx._ARCHS[machine][0]
    numbers = bx.syscall_numbers(machine)
    assert len(set(numbers.values())) == len(numbers) == len(bx.DENIED_SYSCALLS)
    for name, nr in numbers.items():
        assert _verdict(code, nr, arch) == 0x00050001, name  # EPERM
    for nr in (0, 1):
        assert _verdict(code, nr, arch) == 0x7FFF0000
    assert _verdict(code, 0, arch ^ 1) == 0x80000000  # another architecture: killed
    assert (_verdict(code, 0x40000000, arch) == 0x00050001) is (machine == "x86_64")


def test_the_syscall_numbers_match_the_kernel_headers():
    header = Path("/usr/include/x86_64-linux-gnu/asm/unistd_64.h")
    if not header.is_file():
        pytest.skip("the x86_64 kernel headers are not installed")
    known = {}
    for line in header.read_text().splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[1].startswith("__NR_"):
            known[parts[1][5:]] = int(parts[2])
    for name, nr in bx.syscall_numbers("x86_64").items():
        assert known.get(name, nr) == nr, name


# -- the relay ------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "request_",
    [
        None,
        [],
        "echo",
        {},
        {"action": "echo"},
        {"action": "", "args": {}},
        {"action": 1, "args": {}},
        {"action": "echo", "args": []},
        {"action": "echo", "args": {}, "token": "mine"},
        {"action": "echo", "args": {}, "op": "approve"},
        {"action": "echo", "args": {}, "target": 3},
        {"action": "echo", "args": {"n": float("nan")}},
    ],
)
def test_the_relay_refuses_a_request_that_is_not_well_formed(request_):
    relay = bx.Relay("secret", 5)
    line, reply = relay.request(request_)
    assert line is None and reply == {"ok": False, "error": True, "reason": "request-malformed"}
    assert relay.sent == 0


def test_the_relay_refuses_an_oversized_request(monkeypatch):
    monkeypatch.setattr(bx, "MAX_LINE_BYTES", 100)
    line, reply = bx.Relay("t", 5).request({"action": "echo", "args": {"x": "y" * 100}})
    assert line is None and reply["reason"] == "request-too-large"


def test_the_relay_adds_the_token_caps_the_calls_and_holds_a_pause():
    relay = bx.Relay("secret", 2)
    line, _ = relay.request({"action": "echo", "args": {}})
    assert json.loads(line) == {"token": "secret", "action": "echo", "args": {}}
    assert relay.reply(b'{"ok": true, "value": 1}') == {"ok": True, "value": 1}
    assert relay.request({"action": "hold", "args": {}, "op": "submit", "target": "svc:a"})[0]
    relay.reply(b'{"ok": false, "pending": true, "request_id": "r1", "request_digest": "d\\n1"}')
    assert relay.pending == bx.PendingCall(1, "hold", "r1", "d 1")
    assert relay.request({"action": "echo", "args": {}}) == (None, {"ok": False, "pending": True})
    capped = bx.Relay("t", 0).request({"action": "echo", "args": {}})
    assert capped == (None, {"ok": False, "denied": True, "reason": "call-cap-reached"})


@pytest.mark.parametrize("line", [b"", b"nope", b"[1]", b"\xff"])
def test_an_unreadable_broker_reply_is_broker_unreachable(line):
    assert bx.Relay("t", 1).reply(line)["reason"] == "broker-unreachable"


# -- what the box says is checked -------------------------------------------------------------------


@pytest.mark.parametrize(
    "header",
    [None, [], {"status": "paused"}, {"status": "limit"}, {"status": "error", "error": "x"}],
)
def test_a_forged_result_header_is_a_sandbox_error(header):
    res = bx.outcome(header, b"", False, "")
    assert (res.status, res.error.kind) == ("error", "sandbox")


# -- the limits are read back -----------------------------------------------------------------------


def _cgroup(path: Path, limits: Limits, tasks: int, **over: str) -> None:
    files = {
        "memory.max": str(int(limits.memory_bytes)),
        "memory.swap.max": "0",
        "pids.max": str(tasks),
        "cpu.max": "100000 100000",
        "cpu.stat": "usage_usec 1000",
        "memory.events": "low 0\noom_kill 0",
        "cgroup.events": "populated 0",
        "cgroup.kill": "",
    }
    files.update({k.replace("_", ".", 1): v for k, v in over.items()})
    path.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (path / name).write_text(text + "\n")


@pytest.mark.parametrize(
    ("name", "text"),
    [
        ("memory.max", "max"),
        ("memory.swap.max", "max"),
        ("pids.max", "max"),
        ("cpu.max", "max 100000"),
        ("cpu.max", "200000 100000"),
    ],
)
def test_a_limit_the_kernel_does_not_hold_is_named(tmp_path, name, text):
    _cgroup(tmp_path, LIMITS, 64)
    assert bx.Cgroup(tmp_path).missing_limits(LIMITS, 64) == []
    (tmp_path / name).write_text(text)
    assert bx.Cgroup(tmp_path).missing_limits(LIMITS, 64) == [name]


def test_only_the_scope_of_the_run_is_accepted(tmp_path):
    (tmp_path / "7").mkdir()
    (tmp_path / "7/cgroup").write_text("0::/user.slice/other.scope\n")
    assert bx.Cgroup.of(7, "mine.scope", proc=tmp_path, root=tmp_path) is None
    assert bx.Cgroup.of(8, "mine.scope", proc=tmp_path, root=tmp_path) is None
    (tmp_path / "7/cgroup").write_text("0::/user.slice/mine.scope\n")
    got = bx.Cgroup.of(7, "mine.scope", proc=tmp_path, root=tmp_path)
    assert got.path == tmp_path / "user.slice/mine.scope"


# -- a run, with the child outside any box ----------------------------------------------------------


class Fake:
    """An executor whose ``Popen`` starts the child with no box, beside a cgroup of files."""

    def __init__(self, tmp_path, monkeypatch, *, child=None, **over):
        self.tmp, self.over, self.spawned, self.procs = tmp_path, over, [], []
        self.argv = child or [sys.executable, "-I", "-S", "-B", "-u", str(bx.CHILD)]
        real = subprocess.Popen

        def popen(args, **kw):
            self.spawned.append((args, kw))
            unit = next(a for a in args if a.startswith("--unit=")).split("=", 1)[1]
            proc = real(
                self.argv,
                stdin=kw["stdin"],
                stdout=kw["stdout"],
                stderr=kw["stderr"],
                cwd=str(tmp_path),
                env={},
                start_new_session=True,
            )
            self.procs.append(proc)
            (tmp_path / "proc" / str(proc.pid)).mkdir(parents=True)
            (tmp_path / "proc" / str(proc.pid) / "cgroup").write_text(f"0::/{unit}\n")
            limits = dict(self.limits)
            _cgroup(tmp_path / "cg" / unit, limits["limits"], 64, **self.over)
            return proc

        monkeypatch.setattr(bx.subprocess, "Popen", popen)
        monkeypatch.setattr(bx.shutil, "which", lambda name, path=None: f"/fake/{Path(name).name}")
        monkeypatch.setattr(bx.os, "geteuid", lambda: 1000)
        self.ex = bx.BwrapExecutor(
            environ={"XDG_RUNTIME_DIR": "/run/x", "HNX_CANARY": "c", "PATH": "/usr/bin"},
            proc_root=tmp_path / "proc",
            cgroup_root=tmp_path / "cg",
            probe=False,
        )

    def run(self, program, broker=NOBODY, limits=LIMITS, **kw):
        self.limits = {"limits": limits}
        return self.ex.run(program, language="python", broker=broker, limits=limits, **kw)


@contextlib.contextmanager
def broker_that_answers(*replies: bytes):
    """A listener that answers one connection per reply and keeps the lines it got."""
    server = socket.socket()
    server.bind((bx.DEFAULT_BROKER_BIND[0], 0))
    server.listen()
    server.settimeout(10)
    got: list[dict] = []

    def serve():
        for reply in replies:
            with contextlib.suppress(OSError):
                conn, _ = server.accept()
                with conn:
                    buf = b""
                    while not buf.endswith(b"\n"):
                        buf += conn.recv(65536)
                    got.append(json.loads(buf))
                    conn.sendall(reply + b"\n")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield BrokerEndpoint(*server.getsockname()[:2], token="secret"), got
    finally:
        server.close()


def _fds() -> int:
    return len(os.listdir("/proc/self/fd"))


def test_a_run_passes_the_calls_on_with_the_token_the_box_never_sees(tmp_path, monkeypatch):
    fake = Fake(tmp_path, monkeypatch)
    before = _fds()
    with broker_that_answers(b'{"ok": true, "value": 5}') as (endpoint, got):
        res = fake.run("print('hi')\nresult = broker.call('echo', {'n': 1})", broker=endpoint)
    assert (res.status, res.value, res.output) == ("ok", 5, "hi\n"), res
    assert got == [{"token": "secret", "action": "echo", "args": {"n": 1}}]
    assert _fds() == before and fake.procs[0].poll() is not None
    args, kw = fake.spawned[0]
    assert kw["env"] == {"XDG_RUNTIME_DIR": "/run/x"}  # nothing else of the caller's
    assert len(kw["pass_fds"]) == 2 and kw["cwd"] == "/" and kw["start_new_session"]
    assert "secret" not in " ".join(args)


def test_the_program_is_not_sent_when_a_limit_is_missing(tmp_path, monkeypatch):
    fake = Fake(tmp_path, monkeypatch, memory_max="max")
    res = fake.run("print('ran')")
    assert (res.status, res.error.kind, res.output) == ("error", "sandbox", ""), res
    assert "memory.max" in res.error.message and "not run" in res.error.message


@pytest.mark.parametrize(("over", "cap"), [({"memory_events": "oom_kill 1"}, "memory"), ({}, None)])
def test_an_out_of_memory_kill_in_the_scope_is_the_memory_limit(tmp_path, monkeypatch, over, cap):
    # "oom_kill" is zero when the limits are first read in the second case
    res = Fake(tmp_path, monkeypatch, **over).run("result = 1")
    assert (res.status, res.limit) == (("limit", cap) if cap else ("ok", None)), res


def test_a_child_that_dies_before_it_is_ready_is_a_sandbox_error(tmp_path, monkeypatch):
    child = [sys.executable, "-c", "print('bwrap: no user namespaces')"]
    res = Fake(tmp_path, monkeypatch, child=child).run("result = 1")
    assert (res.status, res.error.kind, res.output) == ("error", "sandbox", ""), res
    assert "no user namespaces" in res.error.message


def test_a_line_over_the_bound_ends_the_run(tmp_path, monkeypatch):
    talk = (
        "import os\n"
        "os.write(0, b'{\"ready\": true}' + bytes([10]))\n"
        "os.read(0, 65536)\n"
        "data = b'x' * (3 << 20)\n"
        "while data:\n"
        "    data = data[os.write(0, data):]\n"
    )
    res = Fake(tmp_path, monkeypatch, child=[sys.executable, "-c", talk]).run("result = 1")
    assert (res.status, res.error.kind) == ("error", "sandbox"), res
    assert "over the bound" in res.error.message


def test_a_request_too_large_is_the_programs_own_error(tmp_path, monkeypatch):
    assert bwrap_child.LINE_MAX == bx.MAX_LINE_BYTES
    program = (
        "try:\n"
        "    broker.call('echo', {'x': 'y' * (2 << 20)})\n"
        "except broker.Error as exc:\n"
        "    result = str(exc)\n"
    )
    res = Fake(tmp_path, monkeypatch).run(program)
    assert res.status == "ok" and "request-too-large" in str(res.value), res


def test_the_wall_cap_ends_a_running_program(tmp_path, monkeypatch):
    fake = Fake(tmp_path, monkeypatch)
    res = fake.run("import time\nprint('started')\ntime.sleep(30)", limits=Limits(wall_s=1.0))
    assert (res.status, res.limit, res.output) == ("limit", "wall", "started\n"), res
    assert fake.procs[0].poll() is not None


def test_an_exception_in_the_run_still_ends_the_process_and_closes(tmp_path, monkeypatch):
    fake = Fake(tmp_path, monkeypatch)

    def broken(_run):
        raise RuntimeError("boom")

    monkeypatch.setattr(bx._Run, "loop", broken)
    before = _fds()
    with pytest.raises(RuntimeError, match="boom"):
        fake.run("result = 1")
    assert fake.procs[0].poll() is not None and _fds() == before


def test_a_program_that_cannot_be_started_is_a_sandbox_error(tmp_path, monkeypatch):
    fake = Fake(tmp_path, monkeypatch)

    def refuse(*_a, **_k):
        raise OSError("no more processes")

    monkeypatch.setattr(bx.subprocess, "Popen", refuse)
    before = _fds()
    res = fake.run("result = 1")
    assert (res.status, res.error.kind) == ("error", "sandbox") and _fds() == before


# -- it does not start ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("missing", "says"),
    [("bwrap", "bwrap was not found"), ("systemd-run", "without limits")],
)
def test_it_does_not_start_without_its_programs(monkeypatch, missing, says):
    monkeypatch.setattr(bx.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(
        bx.shutil, "which", lambda name, path=None: None if name == missing else f"/x/{name}"
    )
    with pytest.raises(bx.ExecutorUnavailable, match=says):
        bx.BwrapExecutor(environ={})


@pytest.mark.parametrize("relative", ["bwrap", "systemd-run"])
def test_its_programs_are_named_by_an_absolute_path(monkeypatch, relative):
    monkeypatch.setattr(bx.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(
        bx.shutil,
        "which",
        lambda name, path=None: f"tools/{name}" if name == relative else f"/x/{name}",
    )
    with pytest.raises(bx.ExecutorUnavailable, match=f"tools/{relative} must be named"):
        bx.BwrapExecutor(environ={}, probe=False)


def test_it_does_not_run_as_root(monkeypatch):
    monkeypatch.setattr(bx.os, "geteuid", lambda: 0)
    with pytest.raises(bx.ExecutorUnavailable, match="root"):
        bx.BwrapExecutor(environ={})


def test_it_does_not_start_when_the_probe_run_fails(monkeypatch):
    monkeypatch.setattr(bx.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(bx.shutil, "which", lambda name, path=None: "/x/y")
    failed = bx._sandbox_error("bwrap: no user namespaces.")
    monkeypatch.setattr(bx.BwrapExecutor, "run", lambda *_a, **_k: failed)
    with pytest.raises(bx.ExecutorUnavailable) as exc:
        bx.BwrapExecutor(environ={})
    assert str(exc.value).endswith("bwrap: no user namespaces.") and "\n" not in str(exc.value)


def test_the_service_says_why_it_does_not_start(monkeypatch):
    monkeypatch.setenv(bx.BWRAP_ENV, "/nonexistent/bwrap")
    with pytest.raises(ServiceError, match=r"bwrap was not found|does not run as root"):
        make_executor("bubblewrap")
