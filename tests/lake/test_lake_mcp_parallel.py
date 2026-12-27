# SPDX-License-Identifier: Apache-2.0
"""``hnx lake mcp --http`` runs several reads at once, each on its own engine client.

Events and barriers order the threads; a timeout here is only how a failure shows itself.
"""

from __future__ import annotations

import json
import queue
import threading

import pytest
from test_lake_mcp_http import LOOP, Engine, call, settings

from homelabnext.lake import calllog, mcp_http, mcp_tools
from homelabnext.lake import cli as lake_cli
from homelabnext.lake.errors import LakeError
from homelabnext.lake.mcp_tools import LakeReader, SettingsError, load_settings

SLOW = "SELECT n FROM soc.events WHERE n > 100"
FAST = "SELECT n FROM soc.events"
LATE = 5  # seconds: nothing here waits this long unless it is broken


class Gate:
    """What the fake engines of one test share."""

    def __init__(self, together: int = 0):
        self.started: queue.Queue = queue.Queue()  # one entry per slow statement running
        self.release = threading.Event()
        self.barrier = threading.Barrier(together, timeout=LATE) if together else None
        self.engines: list[Client] = []
        self.shared: list[str] = []  # statements that found their client already in use

    def client(self, *_args, **_kw) -> Client:
        self.engines.append(Client(self))
        return self.engines[-1]


class Client(Engine):
    """An engine client that notices a second thread inside it."""

    def __init__(self, gate: Gate):
        super().__init__()
        self.gate = gate
        self.in_use = threading.Lock()

    def execute(self, sql, args=(), **kw):
        if not self.in_use.acquire(blocking=False):
            self.gate.shared.append(sql)
            raise AssertionError("one client, two threads")
        try:
            if sql == SLOW:
                self.gate.started.put(None)
                assert self.gate.release.wait(LATE * 2)
            if self.gate.barrier is not None:
                self.gate.barrier.wait()  # passes only with that many statements at once
            return super().execute(sql, args, **kw)
        finally:
            self.in_use.release()


def pool_of(tmp_path, gate: Gate, size: int, **kw):
    s = settings(tmp_path)
    return mcp_http.ReaderPool([LakeReader(gate.client(), s) for _ in range(size)], **kw)


def message(name, args):
    params = {"name": name, "arguments": args}
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}


class Call(threading.Thread):
    """One tool call in its own thread."""

    def __init__(self, pool, name, args, caller):
        super().__init__(daemon=True)
        self.work = (pool, message(name, args))
        self.caller = caller
        self.reply = None
        self.start()

    def run(self):
        self.reply = mcp_http.handle_message(*self.work, caller=self.caller)

    def answered(self):
        self.join(LATE)
        assert not self.is_alive(), "the call never ended"
        return self.reply["result"]


def waiting(pool) -> threading.Event:
    """Set once a call has to wait for its place in ``pool``."""
    seen = threading.Event()
    wait = pool._changed.wait

    def noted(timeout=None):
        seen.set()
        return wait(timeout)

    pool._changed.wait = noted
    return seen


def run_cli(monkeypatch, tmp_path, gate, **kw):
    """``hnx lake mcp --config FILE --http`` as the command runs it, its engine clients faked:
    the URL, and a function that stops it."""
    s = settings(tmp_path, **kw)
    monkeypatch.setattr(mcp_tools, "load_settings", lambda _path: s)
    monkeypatch.setattr(mcp_tools, "engine_for", gate.client)
    made: queue.Queue = queue.Queue()
    make = mcp_http.make_server

    def noted(*args, **kwargs):
        server = make(*args, **kwargs)
        made.put(server)
        return server

    monkeypatch.setattr(mcp_http, "make_server", noted)
    ns = lake_cli._parser().parse_args(["mcp", "--config", "unused", "--http"])
    thread = threading.Thread(target=lake_cli._mcp, args=(ns,), daemon=True)
    thread.start()
    server = made.get(timeout=LATE)

    def stop():
        gate.release.set()
        server.shutdown()
        thread.join(LATE)

    return f"http://{LOOP}:{server.server_address[1]}/mcp", stop


def test_a_slow_query_does_not_hold_up_another_call(monkeypatch, tmp_path):
    gate = Gate()
    url, stop = run_cli(monkeypatch, tmp_path, gate)
    slow = threading.Thread(target=call, args=(url, "query", {"sql": SLOW}), daemon=True)
    try:
        slow.start()
        gate.started.get(timeout=LATE)
        failed, data = call(url, "list_tables", {})  # times out if it waits behind the query
        assert not failed and data["tables"] == ["soc.events"]
        assert slow.is_alive() and not gate.release.is_set()
    finally:
        stop()
        slow.join(LATE)
    assert gate.shared == []


@pytest.mark.parametrize("size", [1, 3, None])
def test_the_command_builds_one_engine_client_per_place(monkeypatch, tmp_path, size):
    gate = Gate()
    _url, stop = run_cli(
        monkeypatch, tmp_path, gate, **({"concurrent_reads": size} if size else {})
    )
    stop()
    assert len(gate.engines) == (size or 4)


def test_no_client_is_ever_used_by_two_threads(tmp_path):
    gate = Gate(together=3)
    pool = pool_of(tmp_path, gate, 3)
    calls = [Call(pool, "query", {"sql": FAST}, f"agent-{i}") for i in range(12)]
    assert all(c.answered()["isError"] is False for c in calls)
    assert gate.shared == [] and sum(len(e.sent) for e in gate.engines) == 12


@pytest.mark.parametrize("error", [LakeError("no"), RuntimeError("no")])
def test_a_place_is_given_back_after_an_error(tmp_path, error):
    gate = Gate()
    pool = pool_of(tmp_path, gate, 1)

    def fail(*_a, **_kw):
        raise error

    gate.engines[0].execute = fail
    assert Call(pool, "query", {"sql": FAST}, "a").answered()["isError"] is True
    del gate.engines[0].execute
    assert Call(pool, "query", {"sql": FAST}, "a").answered()["isError"] is False


def test_a_place_is_given_back_after_what_no_handler_catches(tmp_path):
    pool = pool_of(tmp_path, Gate(), 1)
    with pytest.raises(KeyboardInterrupt), pool.borrow("a"):
        raise KeyboardInterrupt
    assert Call(pool, "query", {"sql": FAST}, "a").answered()["isError"] is False


def test_one_caller_cannot_take_every_place(tmp_path):
    gate = Gate()
    pool = pool_of(tmp_path, gate, 3)
    waits = waiting(pool)
    held = [Call(pool, "query", {"sql": SLOW}, "greedy") for _ in range(2)]
    for _ in held:
        gate.started.get(timeout=LATE)
    third = Call(pool, "query", {"sql": SLOW}, "greedy")
    assert waits.wait(LATE)  # a place is free, and it may not take it
    assert gate.started.empty()
    assert Call(pool, "list_tables", {}, "other").answered()["isError"] is False
    assert third.is_alive() and gate.started.empty()
    gate.release.set()
    assert all(c.answered()["isError"] is False for c in [*held, third])


def test_without_callers_the_client_address_is_the_caller(tmp_path, capsys):
    gate = Gate()
    pool = pool_of(tmp_path, gate, 2)  # so one place per caller
    waits = waiting(pool)
    srv = mcp_http.make_server(settings(tmp_path), pool)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://{LOOP}:{srv.server_address[1]}/mcp"
    two = [
        threading.Thread(target=call, args=(url, "query", {"sql": SLOW}), daemon=True)
        for _ in range(2)
    ]
    try:
        two[0].start()
        gate.started.get(timeout=LATE)
        two[1].start()
        assert waits.wait(LATE)
        assert gate.started.empty()
    finally:
        gate.release.set()
        for t in two:
            t.join(LATE)
        srv.shutdown()
        srv.server_close()
    lines = [s for s in capsys.readouterr().err.splitlines() if s.startswith("{")]
    assert [json.loads(s)["caller"] for s in lines] == [None, None]  # the address is not logged


def test_with_one_place_a_caller_may_take_it(tmp_path):
    pool = pool_of(tmp_path, Gate(), 1)
    assert Call(pool, "query", {"sql": FAST}, "a").answered()["isError"] is False


def test_a_pool_needs_a_reader():
    with pytest.raises(ValueError):
        mcp_http.ReaderPool([])


def test_the_line_says_how_long_the_call_waited_for_its_place(tmp_path, capsys):
    ticks = iter([1.0, 1.5])
    pool = pool_of(tmp_path, Gate(), 1, clock=ticks.__next__)
    mcp_http.handle_message(pool, message("query", {"sql": FAST}))
    assert json.loads(capsys.readouterr().err)["wait_ms"] == 500


def test_the_line_is_written_under_one_lock(monkeypatch):
    held = []

    class Stream:
        def write(self, _text):
            held.append(calllog._WRITING.locked())

        def flush(self):
            held.append(calllog._WRITING.locked())

    monkeypatch.setattr(calllog.sys, "stderr", Stream())
    calllog.emit("a", "query", "ok", None, 1)
    assert held == [True, True]


def load(tmp_path, extra):
    cred = tmp_path / "pw"
    cred.write_text("pw\n")
    cred.chmod(0o600)
    doc = {
        "endpoint": "https://lake-query.example.internal",
        "user": "lake-mcp",
        "catalog": "lake_ro",
        "schemas": ["soc"],
        "credential_file": str(cred),
    }
    path = tmp_path / "settings.yml"
    path.write_text(json.dumps({**doc, **extra}))
    return load_settings(path)


def test_concurrent_reads_defaults_to_four_and_takes_one_to_sixteen(tmp_path):
    assert load(tmp_path, {}).concurrent_reads == 4
    for n in (1, 16):
        assert load(tmp_path, {"concurrent_reads": n}).concurrent_reads == n


@pytest.mark.parametrize("bad", [0, -1, 17, 1.5, "4", True, None])
def test_any_other_concurrent_reads_is_refused(tmp_path, bad):
    with pytest.raises(SettingsError, match="concurrent_reads is an integer from 1 to 16"):
        load(tmp_path, {"concurrent_reads": bad})
