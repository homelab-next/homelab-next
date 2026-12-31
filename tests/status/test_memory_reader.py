# SPDX-License-Identifier: Apache-2.0
"""``hnx status memory-reader`` (ADR-0070 step 4b): a real socket and real ``SO_PEERCRED``; the
other machine is a stand-in program in ssh's place.  No ssh runs and no memory folder is read."""

from __future__ import annotations

import contextlib
import json
import logging
import os
import socket
import sys
import threading
import time
from pathlib import Path

import pytest

from homelabnext.broker.server import supported
from homelabnext.status import cli
from homelabnext.status import memory_reader as mr

pytestmark = pytest.mark.skipif(not supported(), reason="needs SO_PEERCRED and pidfd (Linux)")

ROOT = Path(__file__).resolve().parents[2]
PLANTED = "planted-" + "entry-text-5b1c"
NOW = 1_790_000_000.0

#: records what it was started with, then does what the file ``mode`` beside it says
STAND_IN = """#!{python}
import json, os, subprocess, sys, time
from pathlib import Path
here = Path(__file__).resolve().parent
mode = (here / "mode").read_text()
line = sys.stdin.readline()
(here / "call.json").write_text(json.dumps(
    {{"argv": sys.argv[1:], "env": dict(os.environ), "stdin": line}}))
good = (here / "page.json").read_text()

def stay():
    child = subprocess.Popen(["/bin/sleep", "60"])
    (here / "pids").write_text(f"{{os.getpid()}} {{child.pid}}")
    time.sleep(60)

if mode == "good":
    sys.stdout.write(good)
elif mode == "leaves-a-child":
    child = subprocess.Popen(["/bin/sleep", "60"])
    (here / "pids").write_text(str(child.pid))
    sys.stdout.write(good)
elif mode == "slow-to-connect":
    stay()
elif mode == "half":
    sys.stdout.write(good[: len(good) // 2])
    sys.stdout.flush()
    stay()
elif mode == "too-big":
    (here / "pids").write_text(str(os.getpid()))
    while True:
        sys.stdout.write("x" * 65536)
elif mode == "not-json":
    sys.stdout.write("Welcome to " + (here / "secret").read_text())
elif mode == "wrong-schema":
    doc = json.loads(good)
    doc["extra"] = (here / "secret").read_text()
    sys.stdout.write(json.dumps(doc))
elif mode == "other-want":
    sys.stdout.write(json.dumps(dict(json.loads(good), want="all")))
elif mode == "date-is-text":
    sys.stdout.write(json.dumps(dict(json.loads(good), indexed_at=(here / "secret").read_text())))
elif mode in ("no-connection", "sign-in", "exit-2"):
    said = {{"no-connection": "ssh: connect to host far.example.com port 22: Connection timed out",
            "sign-in": "far@far.example.com: Permission denied (publickey)."}}.get(mode, "page: no")
    print(said, (here / "secret").read_text(), file=sys.stderr)
    sys.exit(2 if mode == "exit-2" else 255)
"""


def page() -> dict:
    doc = json.loads(
        (ROOT / "schemas/status/examples/memory_page.two-entries.json").read_text("utf-8")
    )
    doc["entries"][0]["text"] = PLANTED
    return doc


class Machine:
    def __init__(self, tmp_path: Path) -> None:
        self.dir = tmp_path / "far"
        self.dir.mkdir()
        self.ssh = self.dir / "ssh"
        self.ssh.write_text(STAND_IN.format(python=sys.executable))
        self.ssh.chmod(0o700)
        (self.dir / "page.json").write_text(json.dumps(page()) + "\n")
        # what a failing machine says; its own string, so that the test's files hold PLANTED once
        (self.dir / "secret").write_text("planted-" + "said-by-ssh-77aa")
        self.mode("good")

    def mode(self, name: str) -> None:
        (self.dir / "mode").write_text(name)

    def call(self) -> dict:
        return json.loads((self.dir / "call.json").read_text())

    def pids(self) -> list[int]:
        return [int(p) for p in (self.dir / "pids").read_text().split()]


CONFIG = mr.Config("far.example.com", 22, "keeper", "/etc/x/id_memory", "/etc/x/known_hosts")


@pytest.fixture
def machine(tmp_path):
    return Machine(tmp_path)


def reader(machine, total_s=10.0):
    return mr.MemoryReader(CONFIG, ssh=str(machine.ssh), total_s=total_s, clock=lambda: NOW)


def ask(r, want="marked"):
    return r.handle(json.dumps({"want": want}).encode())


def gone(pid: int) -> bool:
    """No process, or only one that waits to be reaped."""
    for _ in range(200):
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0]
        except OSError:
            return True
        if state == "Z":
            return True
        time.sleep(0.01)
    return False


def nowhere_but_the_answer(machine, caplog, *replies):
    said = caplog.text + json.dumps(replies)
    for planted in (PLANTED, "planted-said-by-ssh-77aa"):
        assert planted not in said
    call = machine.call()
    assert PLANTED not in json.dumps(call) and "planted-said" not in json.dumps(call)
    assert PLANTED not in json.dumps(dict(os.environ))


def test_a_good_answer_is_handed_on_unchanged(machine, caplog):
    caplog.set_level(logging.DEBUG)
    reply = ask(reader(machine))
    assert reply == {"ok": True, "asked_at": "2026-09-21T14:13:20Z", "page": page()}
    call = machine.call()
    assert call["stdin"] == '{"want": "marked"}\n'
    assert call["argv"] == mr.ssh_argv(CONFIG, str(machine.ssh))[1:]
    assert set(call["env"]) <= {"LC_ALL", "LC_CTYPE"}  # Python itself may add the second
    assert PLANTED not in caplog.text and PLANTED not in json.dumps(call)
    assert "ok in " in caplog.text


def test_the_command_line_is_fixed_and_holds_no_word_of_the_request():
    argv = mr.ssh_argv(CONFIG)
    assert argv[:6] == ["/usr/bin/ssh", "-F", "none", "-T", "-a", "-x"]
    assert argv[-2:] == ["--", "far.example.com"]  # no remote command
    for option in (
        "BatchMode=yes",
        "StrictHostKeyChecking=yes",
        "UserKnownHostsFile=/etc/x/known_hosts",
        "GlobalKnownHostsFile=/dev/null",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "ControlPath=none",
    ):
        assert option in argv
    assert argv.count("-i") == 1
    assert not any(want in word for word in argv for want in ("want", "marked", "taken-out"))


@pytest.mark.parametrize("raw", [
    b"", b"{}", b"marked", b'"all"', b'{"want": "everything"}', b'{"want": "all", "x": 1}',
    b'{"want": "all", "want": "all"}', b'{"want": ["all"]}', b'[["want", "all"]]',
    b'{"want": "all"}' + b" " * 256, b"\xff", b"[" * 200,
])  # fmt: skip
def test_anything_else_is_a_bad_request_and_asks_nothing(machine, raw):
    assert reader(machine).handle(raw) == {"ok": False, "code": "bad_request", "last": None}
    assert not (machine.dir / "call.json").exists()


@pytest.mark.parametrize("mode, code", [
    ("not-json", "bad_answer"),
    ("wrong-schema", "bad_answer"),
    ("other-want", "bad_answer"),
    ("date-is-text", "bad_answer"),
    ("too-big", "bad_answer"),
    ("half", "bad_answer"),
    ("slow-to-connect", "asleep"),
    ("no-connection", "asleep"),
    ("sign-in", "refused"),
    ("exit-2", "refused"),
])  # fmt: skip
def test_what_is_not_a_page_is_a_code_and_keeps_the_last_counts(machine, caplog, mode, code):
    caplog.set_level(logging.DEBUG)
    r = reader(machine, total_s=3.0)
    assert ask(r)["ok"]
    machine.mode(mode)
    started = time.monotonic()
    reply = ask(r)
    assert time.monotonic() - started < 8
    assert reply == {
        "ok": False,
        "code": code,
        "last": {
            "asked_at": "2026-09-21T14:13:20Z",
            "indexed_at": "2026-01-02T03:04:05Z",
            "counts": page()["counts"],
        },
    }
    assert f"{code} in " in caplog.text
    nowhere_but_the_answer(machine, caplog, reply)
    if mode in ("too-big", "half", "slow-to-connect"):
        assert all(gone(pid) for pid in machine.pids())


def test_what_the_child_started_ends_with_it(machine):
    machine.mode("leaves-a-child")
    started = time.monotonic()
    assert ask(reader(machine))["ok"]
    assert time.monotonic() - started < 5  # its open output does not hold the answer back
    assert all(gone(pid) for pid in machine.pids())


def test_a_program_that_cannot_run_is_refused(tmp_path, caplog):
    r = mr.MemoryReader(CONFIG, ssh=str(tmp_path / "none"), clock=lambda: NOW)
    assert ask(r) == {"ok": False, "code": "refused", "last": None}
    assert "FileNotFoundError" in caplog.text


class Served:
    def __init__(self, r, path, hub_uid):
        self.path = str(path)
        up = threading.Event()
        kept = []  # ``mr.serve``'s exception, shown to the test rather than a timeout

        def ready(server):
            self.server = server
            up.set()

        def run():
            try:
                mr.serve(r, self.path, hub_uid, ready=ready, read_s=2.0)
            except Exception as exc:
                kept.append(exc)
                up.set()

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        assert up.wait(5)
        if kept:
            raise kept[0]

    def connect(self, line=b'{"want": "marked"}\n'):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(10)
        s.connect(self.path)
        # a wrong peer is hung up on at once and a busy reader answers without reading: then even
        # an empty write can find the other end closed (what comes back is the test's to judge)
        with contextlib.suppress(BrokenPipeError):
            s.sendall(line)
        return s

    @staticmethod
    def read(s) -> bytes:
        got = b""
        with s, contextlib.suppress(ConnectionResetError):  # after an answer to an unread question
            while chunk := s.recv(65536):
                got += chunk
        return got

    def close(self):
        self.server.shutdown()
        self.thread.join(5)
        assert not self.thread.is_alive()


def test_a_long_socket_path_is_refused(machine):
    long = "/tmp/" + "x" * 120  # over ``sun_path``'s 108 bytes on Linux
    with pytest.raises(OSError):
        Served(reader(machine), long, os.getuid())


def test_over_the_socket_one_line_each_way(machine, short_sock_dir):
    served = Served(reader(machine), short_sock_dir / "r.sock", os.getuid())
    try:
        assert os.stat(served.path).st_mode & 0o777 == 0o660
        got = served.read(served.connect())
        assert got.endswith(b"\n") and got.count(b"\n") == 1
        assert json.loads(got)["page"] == page()
        long = served.read(served.connect(b"x" * 300))
        assert json.loads(long)["code"] == "bad_request"
    finally:
        served.close()


def test_a_wrong_peer_gets_nothing(machine, short_sock_dir, caplog):
    served = Served(reader(machine), short_sock_dir / "r.sock", os.getuid() + 1)
    try:
        s = served.connect(b"")
        assert served.read(s) == b""
    finally:
        served.close()
    assert not (machine.dir / "call.json").exists()
    assert "refused a peer" in caplog.text


def test_a_second_question_meanwhile_is_busy(machine, short_sock_dir):
    machine.mode("slow-to-connect")
    served = Served(reader(machine, total_s=4.0), short_sock_dir / "r.sock", os.getuid())
    try:
        first = served.connect()
        deadline = time.monotonic() + 5
        while not (machine.dir / "pids").exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        second = json.loads(served.read(served.connect()))
        assert second == {"ok": False, "code": "busy", "last": None}
        assert json.loads(served.read(first))["code"] == "asleep"
    finally:
        served.close()


def test_it_writes_no_file(machine, tmp_path):
    before = set(tmp_path.rglob("*"))
    assert ask(reader(machine))["ok"]
    new = set(tmp_path.rglob("*")) - before
    assert new == {machine.dir / "call.json"}  # the stand-in's own record


def written(tmp_path, **changed):
    doc = {
        "host": "far.example.com",
        "port": 22,
        "user": "keeper",
        "identity_file": "/etc/x/id",
        "known_hosts": "/etc/x/known_hosts",
        **changed,
    }
    path = tmp_path / "reader.json"
    path.write_text(json.dumps(doc))
    return path


@pytest.mark.parametrize("bad", [
    {"host": "-oProxyCommand=x"}, {"host": "a b"}, {"port": "22"}, {"port": 0}, {"port": True},
    {"user": "-x"}, {"user": "a b"}, {"identity_file": "id"}, {"identity_file": "/a b"},
    {"known_hosts": "/a/%h"}, {"known_hosts": "~/k"}, {"extra": 1},
])  # fmt: skip
def test_the_configuration_is_checked(tmp_path, bad):
    assert mr.load_config(written(tmp_path)).host == "far.example.com"
    with pytest.raises(ValueError):
        mr.load_config(written(tmp_path, **bad))


def test_the_command_says_what_it_cannot_use(tmp_path, capsys):
    argv = ["memory-reader", "--socket", str(tmp_path / "s"), "--config", str(tmp_path / "none")]
    assert cli.main([*argv, "--hub-user", str(os.getuid())]) == 2
    assert cli.main([*argv, "--hub-user", "no-such-user-here"]) == 2
    assert "no such user" in capsys.readouterr().err
