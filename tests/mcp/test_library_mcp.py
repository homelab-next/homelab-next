# SPDX-License-Identifier: Apache-2.0
"""``hnx library mcp``: a made-up library over stdio behind the connector, over real HTTP."""

from __future__ import annotations

import contextlib
import dataclasses
import ipaddress
import json
import os
import select
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from homelabnext import library_mcp
from homelabnext.library_mcp import Library, SettingsError, load_settings, main, make_server

LOOP = str(ipaddress.IPv4Address(0x7F000001))
ME, OTHER = 4242, 4343
USERS = {ME: "agent-user", OTHER: "stranger"}
COMMIT = "0123456789abcdef" * 2 + "01234567"
ROOT = Path(library_mcp.__file__).resolve().parents[1]

#: the made-up library: the file ``mode`` beside it switches what a tools/call does
FAKE = r"""
import json, os, subprocess, sys, time

TOOLS = [
    {"name": "demo_get", "description": "d" * 3000,
     "inputSchema": {"type": "object", "properties": {"id": {"type": "string"}}}},
    {"name": "demo_list", "description": "lists", "inputSchema": {"type": "object"}},
    {"name": "demo_extra", "description": "not on the list", "inputSchema": {"type": "object"}},
]

def say(message):
    sys.stdout.write(json.dumps(message) + "\n")
    sys.stdout.flush()

def mode():
    try:
        with open("mode") as f:
            return f.read().strip()
    except OSError:
        return "ok"

with open("pids", "a") as f:
    f.write(f"{os.getpid()}\n")
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    mid, method, params = msg["id"], msg["method"], msg.get("params", {})
    if method == "initialize":
        say({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18"}})
    elif method == "tools/list":
        at = int(params.get("cursor", "0"))
        page = {"tools": [TOOLS[at]]}
        if at + 1 < len(TOOLS):
            page["nextCursor"] = str(at + 1)
        say({"jsonrpc": "2.0", "id": mid, "result": page})
    else:
        now = mode()
        print("STDERR-PLANTED", params, file=sys.stderr, flush=True)
        if now == "silent":
            time.sleep(30)
        elif now == "long":
            say({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "x" * 5000}]}})
        elif now == "notjson":
            print("this is not JSON", flush=True)
        elif now == "wrongid":
            say({"jsonrpc": "2.0", "id": mid + 1, "result": {"content": []}})
        elif now == "dead":
            os._exit(3)
        elif now == "grandchild":
            other = subprocess.Popen(["/bin/sleep", "30"])
            with open("grandchild", "w") as f:
                f.write(str(other.pid))
            os._exit(0)
        elif now == "error":
            say({"jsonrpc": "2.0", "id": mid, "error": {"code": -1, "message": "LIBRARY-TEXT"}})
        else:
            say({"jsonrpc": "2.0", "method": "notifications/message", "params": {"data": "n"}})
            say({"jsonrpc": "2.0", "id": 99, "method": "sampling/createMessage", "params": {}})
            text = json.dumps(sorted(os.environ)) if now == "env" else json.dumps(params)
            say({"jsonrpc": "2.0", "id": mid, "result": {
                "content": [
                    {"type": "text", "text": text, "annotations": {"a": 1}},
                    {"type": "image", "data": "IMAGE-DATA", "mimeType": "image/png"},
                    {"type": "resource", "resource": {"uri": "file:///x"}},
                ],
                "structuredContent": {"hidden": "STRUCTURED"},
                "isError": now == "toolerror",
            }})
if mode() == "lingers":
    time.sleep(30)
"""


@pytest.fixture
def copy_dir(tmp_path):
    pkg = tmp_path / "copy" / "demolib"
    pkg.mkdir(parents=True)
    (pkg / "__init__.py").write_text("")
    (pkg / "mcp.py").write_text(FAKE)
    return pkg.parent


def switch(copy_dir, mode):
    (copy_dir / "mode").write_text(mode)


def doc_for(copy_dir, **over):
    return {
        "name": "demo",
        "path_dir": str(copy_dir),
        "module": "demolib.mcp",
        "commit": COMMIT,
        "tools": ["demo_get", "demo_list"],
        "listen_host": LOOP,
        "listen_port": 9199,
        "callers": [{"user": "agent-user"}],
        **over,
    }


def write(tmp_path, doc):
    p = tmp_path / "settings.yml"
    p.write_text(json.dumps(doc))
    return p


class Srv:
    def __init__(self, library):
        self.library = library
        self.srv = make_server(library.s, library)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://{LOOP}:{self.srv.server_address[1]}/mcp"

    def post(self, msg):
        req = urllib.request.Request(
            self.url,
            data=json.dumps(msg).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                raw = r.read()
                return r.status, json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            return e.code, None

    def rpc(self, method, params=None):
        status, body = self.post(
            {"jsonrpc": "2.0", "id": 7, "method": method, "params": params or {}}
        )
        assert status == 200, status
        return body

    def call(self, name="demo_get", args=None):
        res = self.rpc("tools/call", {"name": name, "arguments": args or {}})["result"]
        return res["isError"], [c["text"] for c in res["content"]]

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.library.close()


@pytest.fixture
def served(tmp_path, copy_dir):
    made = []

    def start(uid=ME, seams=None, **over):
        s = load_settings(write(tmp_path, doc_for(copy_dir)))
        s = dataclasses.replace(s, listen_port=0, **over)
        library = Library(s, lookup=lambda peer, local: uid, user_of=USERS.get, **(seams or {}))
        library.start()
        made.append(Srv(library))
        return made[-1]

    yield start
    for srv in made:
        srv.close()


def ended(pid, within=3.0):
    """Whether the process is gone (or a zombie) within ``within`` seconds. By /proc: not every
    build of Python has ``os.pidfd_open``."""
    stat = Path(f"/proc/{pid}/stat")
    until = time.monotonic() + within
    while time.monotonic() < until:
        try:
            state = stat.read_text().rsplit(")", 1)[1].split()[0]
        except (FileNotFoundError, ProcessLookupError):
            return True
        if state in ("Z", "X"):
            return True
        time.sleep(0.02)
    return False


def pids(copy_dir):
    return [int(p) for p in (copy_dir / "pids").read_text().split()]


# ---------------------------------------------------------------- listing and calling


def test_lists_only_the_listed_tools(served):
    srv = served()
    tools = srv.rpc("tools/list")["result"]["tools"]
    assert [t["name"] for t in tools] == ["demo_get", "demo_list"]
    assert tools[0]["description"] == "d" * 2000
    assert set(tools[0]) == {"name", "description", "inputSchema", "annotations"}
    hello = srv.rpc("initialize")["result"]
    assert hello["serverInfo"]["name"] == "demo"
    assert COMMIT in hello["instructions"]
    assert library_mcp.ADVICE in hello["instructions"]


def test_a_call_passes_text_and_iserror_only(served, copy_dir):
    srv = served()
    res = srv.rpc("tools/call", {"name": "demo_get", "arguments": {"id": "a1"}})["result"]
    assert set(res) == {"content", "isError"} and res["isError"] is False
    assert [set(c) for c in res["content"]] == [{"type", "text"}]
    assert json.loads(res["content"][0]["text"]) == {"name": "demo_get", "arguments": {"id": "a1"}}
    switch(copy_dir, "toolerror")
    assert srv.call()[0] is True
    assert len(pids(copy_dir)) == 1  # started once


def test_off_the_list_and_other_methods(served):
    srv = served()
    for name in ("demo_extra", "nothing"):
        assert srv.rpc("tools/call", {"name": name})["error"]["message"] == "unknown tool"
    with pytest.raises(library_mcp.ToolError):
        srv.library.call("demo_extra", {})
    for method in ("prompts/list", "resources/read", "sampling/createMessage"):
        assert srv.rpc(method)["error"]["code"] == -32601


def test_arguments_are_a_bounded_object_of_the_tools_own_names(served):
    srv = served()
    assert srv.call(args={"other": 1})[0] is True
    assert srv.rpc("tools/call", {"name": "demo_get", "arguments": "x"})["result"]["isError"]
    assert srv.call(args={"id": "y" * 17000}) == (True, [library_mcp._BIG_ARGS])
    assert srv.call(args={"id": "y" * 16000})[0] is False


def test_an_unknown_caller_is_refused(served):
    assert served(uid=OTHER).post({"jsonrpc": "2.0", "id": 1, "method": "ping"}) == (403, None)


def test_two_calls_at_once_each_get_their_own_answer(served):
    srv = served()
    got = {}

    def one(n):
        got[n] = srv.call(args={"id": str(n)})

    threads = [threading.Thread(target=one, args=(n,)) for n in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=4)
    assert {n: json.loads(v[1][0])["arguments"]["id"] for n, v in got.items()} == {
        n: str(n) for n in range(6)
    }


def test_a_call_that_finds_the_child_taken_gives_up(served):
    srv = served(timeout_s=1)
    with srv.library._lock:
        assert srv.call() == (True, [library_mcp._BUSY])


# ---------------------------------------------------------------- the child fails


@pytest.mark.parametrize(
    "mode, sentence",
    [
        ("silent", library_mcp._LATE),
        ("long", library_mcp._LONG),
        ("notjson", library_mcp._UNREADABLE),
        ("wrongid", library_mcp._UNREADABLE),
        ("dead", library_mcp._ENDED),
        ("grandchild", library_mcp._ENDED),
    ],
)
def test_a_failing_child_is_killed_and_a_new_one_answers(served, copy_dir, mode, sentence):
    srv = served(timeout_s=2, answer_max_bytes=2048)
    switch(copy_dir, mode)
    assert srv.call() == (True, [sentence])
    assert ended(pids(copy_dir)[0])
    if mode == "grandchild":
        assert ended(int((copy_dir / "grandchild").read_text()))
    switch(copy_dir, "ok")
    assert srv.call()[0] is False
    # one that ended is replaced within the call, and the new one asked the same, once
    assert len(pids(copy_dir)) == (3 if sentence == library_mcp._ENDED else 2)


def test_a_child_that_ends_as_it_is_asked_is_replaced(served, copy_dir, monkeypatch):
    """The moment between the end of the process and the time it can be seen."""
    srv = served()
    first = pids(copy_dir)[0]
    os.kill(first, 9)
    assert ended(first)
    seen = library_mcp._Child.exited
    late = [False]  # what the first look, before the call, still says

    def exited(child):
        return late.pop() if late else seen(child)

    monkeypatch.setattr(library_mcp._Child, "exited", exited)
    assert srv.call()[0] is False
    assert not late
    assert len(pids(copy_dir)) == 2


def test_a_new_child_that_ends_is_not_asked_again(served, copy_dir):
    srv = served()
    os.kill(pids(copy_dir)[0], 9)
    assert ended(pids(copy_dir)[0])
    switch(copy_dir, "dead")
    assert srv.call() == (True, [library_mcp._ENDED])
    assert len(pids(copy_dir)) == 2


def test_a_child_that_ended_between_calls_is_replaced(served, copy_dir):
    srv = served()
    first = pids(copy_dir)[0]
    os.kill(first, 9)
    assert ended(first)
    assert srv.call()[0] is False
    assert len(pids(copy_dir)) == 2


def test_a_library_error_keeps_the_child_and_its_text_stays_out(served, copy_dir):
    srv = served()
    switch(copy_dir, "error")
    assert srv.call() == (True, [library_mcp._REFUSED])
    switch(copy_dir, "ok")
    assert srv.call()[0] is False
    assert len(pids(copy_dir)) == 1


def test_the_start_limit(served, copy_dir):
    now = [1000.0]
    srv = served(seams={"clock": lambda: now[0], "max_starts": 3, "window_s": 60.0})
    switch(copy_dir, "dead")
    for _ in range(2):  # the first call uses the running one and a new one
        assert srv.call() == (True, [library_mcp._ENDED])
    switch(copy_dir, "ok")
    assert srv.call() == (True, [library_mcp._TOO_OFTEN])
    now[0] += 59
    assert srv.call() == (True, [library_mcp._TOO_OFTEN])
    now[0] += 1
    assert srv.call()[0] is False
    assert len(pids(copy_dir)) == 4


def test_close_stops_the_child_and_starts_no_more(served, copy_dir):
    srv = served()
    switch(copy_dir, "lingers")
    srv.library.close()
    assert ended(pids(copy_dir)[0])
    assert srv.call() == (True, [library_mcp._NO_START])


# ---------------------------------------------------------------- what stays in


def test_no_variable_of_the_parent_reaches_the_child(served, copy_dir, monkeypatch):
    monkeypatch.setenv("PLANTED_PARENT", "value")
    srv = served()
    switch(copy_dir, "env")
    names = set(json.loads(srv.call()[1][0]))
    assert {"LANG", "PATH", "PYTHONPATH"} <= names <= {"LANG", "PATH", "PYTHONPATH", "LC_CTYPE"}


def test_the_log_holds_no_argument_answer_or_stderr(served, copy_dir, capfd):
    srv = served()
    srv.call(args={"id": "ARGUMENT-PLANTED"})
    srv.rpc("tools/call", {"name": "NAME-PLANTED", "arguments": {}})
    srv.call(args={"ARGUMENT-PLANTED": 1})
    switch(copy_dir, "error")
    srv.call(args={"id": "ARGUMENT-PLANTED"})
    switch(copy_dir, "dead")
    srv.call(args={"id": "ARGUMENT-PLANTED"})
    out, err = capfd.readouterr()
    log = out + err
    assert "PLANTED" not in log and "LIBRARY-TEXT" not in log and "IMAGE" not in log
    assert "caller=agent-user tool=demo_get outcome=ok" in log
    assert "tool=- outcome=unknown_tool" in log
    assert "outcome=refused" in log
    assert "stderr lines dropped: 3" in log


# ---------------------------------------------------------------- settings, --check, the end


@pytest.mark.parametrize(
    "over, needle",
    [
        ({"bogus": 1}, "unknown setting"),
        ({"name": "Demo"}, "name"),
        ({"path_dir": "relative"}, "path_dir"),
        ({"path_dir": "/srv/a:b"}, "colon"),
        ({"module": "a-b"}, "module"),
        ({"module": "-c"}, "module"),
        ({"python": "python3"}, "python"),
        ({"commit": "abc"}, "commit"),
        ({"tools": []}, "tools"),
        ({"tools": ["a", "a"]}, "tools"),
        ({"tools": [f"t{i}" for i in range(41)]}, "tools"),
        ({"listen_host": "0.0.0.0"}, "listen_host"),
        ({"listen_port": 80}, "listen_port"),
        ({"callers": []}, "callers"),
        ({"callers": [{"user": "a", "agent": "b"}]}, "callers"),
        ({"callers": [{"user": "a"}, {"user": "a"}]}, "callers"),
        ({"timeout_s": 121}, "timeout_s"),
        ({"answer_max_bytes": (2 << 20) + 1}, "answer_max_bytes"),
    ],
)
def test_settings_refusals(tmp_path, over, needle):
    p = write(tmp_path, doc_for("/srv/example/copy", **over))
    with pytest.raises(SettingsError, match=needle):
        load_settings(p)


def test_settings_defaults(tmp_path):
    s = load_settings(write(tmp_path, doc_for("/srv/example/copy")))
    assert (s.python, s.path, s.timeout_s, s.answer_max_bytes) == (
        sys.executable, "/mcp", 30, 262144,
    )  # fmt: skip


def test_check(tmp_path, copy_dir, capsys):
    argv = ["mcp", "--config", "", "--check"]
    argv[2] = str(write(tmp_path, doc_for(copy_dir)))
    assert main(argv) == 0
    assert "ok (demo at 0123456789ab, 2 tool(s), 1 caller(s))" in capsys.readouterr().out
    assert ended(pids(copy_dir)[0])
    write(tmp_path, doc_for(copy_dir, tools=["demo_get", "demo_gone"]))
    assert main(argv) == 100
    assert "demo_gone" in capsys.readouterr().err
    assert main(argv[:3]) == 100  # the start fails too
    assert "demo_gone" in capsys.readouterr().err
    write(tmp_path, doc_for(copy_dir, module="demolib.absent"))
    assert main(argv) == 100
    write(tmp_path, doc_for(copy_dir / "missing"))
    assert main(argv) == 100
    write(tmp_path, doc_for(copy_dir, bogus=1))
    assert main(argv) == 2
    assert main(["mcp"]) == 2


def test_sigterm_stops_the_child(tmp_path, copy_dir):
    with socket.socket() as s:
        s.bind((LOOP, 0))
        port = s.getsockname()[1]
    switch(copy_dir, "lingers")  # it would outlive its closed stdin by itself
    config = write(tmp_path, doc_for(copy_dir, listen_port=port))
    server = subprocess.Popen(
        [sys.executable, "-m", "homelabnext.cli", "library", "mcp", "--config", str(config)],
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        stderr=subprocess.PIPE,
    )
    try:
        assert select.select([server.stderr], [], [], 4)[0]
        assert b"serving /mcp" in server.stderr.readline()
        server.terminate()
        assert server.wait(timeout=3) == 0
        assert ended(pids(copy_dir)[0])
    finally:
        server.kill()
        server.wait()
        server.stderr.close()
        with contextlib.suppress(OSError):
            os.kill(pids(copy_dir)[0], 9)


def test_a_refused_call_also_leaves_the_shared_line(served, capsys):
    srv = served()
    assert srv.call(args={"id": "y" * 17000})[0] is True
    (got,) = [
        json.loads(ln) for ln in capsys.readouterr().err.splitlines() if ln.startswith('{"event"')
    ]
    assert (got["caller"], got["tool"], got["outcome"]) == ("agent-user", "demo_get", "refused")
    assert got["at"].startswith("library_mcp.py:")
