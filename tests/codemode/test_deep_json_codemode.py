# SPDX-License-Identifier: Apache-2.0
"""JSON nested too deeply for the parser raises ``RecursionError``, not ``ValueError``: the runner
service, its relay, its client and the execute-client refuse it as they refuse other bad JSON."""

from __future__ import annotations

import io
import json
import socket
import sys
import threading
from types import SimpleNamespace

import pytest

from homelabnext.codemode import cli, client, runner, service

DEEP = b"[" * 60_000  # under every line cap, far past the parser's depth


def test_a_deeply_nested_request_to_the_runner_service_is_malformed(monkeypatch):
    monkeypatch.setattr(service, "read_line", lambda *_a, **_kw: DEEP)
    served = object.__new__(service.RunnerService)
    served.__dict__.update(max_line_bytes=len(DEEP), timeout_s=1, monotonic=lambda: 0.0)
    answer = served.answer(None)
    assert answer == service._refusal("request-malformed", "one JSON object on one line")


def test_a_deeply_nested_line_of_a_program_reaches_the_relay_as_no_message():
    seen = []

    def serve_call(_run, msg):
        seen.append(msg)
        return {"ok": False}

    relay = object.__new__(runner._Relay)
    relay.__dict__.update(
        runner=SimpleNamespace(monotonic=lambda: 0.0, serve_call=serve_call),
        run=None,
        timeout=5,
        _guard=threading.Lock(),
    )
    ours, theirs = socket.socketpair()
    with ours, theirs:
        theirs.settimeout(5)
        sender = threading.Thread(target=theirs.sendall, args=(DEEP + b"\n",), daemon=True)
        sender.start()
        relay._serve(ours, ["reading"])
        sender.join(5)
        assert json.loads(theirs.recv(65536)) == {"ok": False}
    assert seen == [None]


class _Socket:
    """A connected socket that takes a request and has nothing to say."""

    def __init__(self, *_a):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False

    def __getattr__(self, _name):
        return lambda *_a: None


def test_a_deeply_nested_answer_of_the_runner_is_no_answer(monkeypatch):
    fake = SimpleNamespace(socket=_Socket, AF_UNIX=0, SOCK_STREAM=0, SHUT_WR=0)
    monkeypatch.setattr(client, "socket", fake)
    monkeypatch.setattr(client.BrokerClient, "_receive", staticmethod(lambda _sock: DEEP))
    with pytest.raises(client.ClientError) as refused:
        client.execute("unused.sock", {})
    assert refused.value.reason == "runner-unreachable" and refused.value.unreachable


def test_deeply_nested_params_of_the_execute_client_are_not_json(monkeypatch, capsys):
    monkeypatch.setenv("HNX_BROKER_REQUEST_ID", "r1")
    monkeypatch.setenv("HNX_BROKER_ACTOR", "profile:test")
    monkeypatch.setattr(sys, "stdin", io.StringIO(DEEP.decode()))
    assert cli._execute_client(SimpleNamespace(socket="unused.sock", timeout_s=1)) == 2
    assert "stdin is not JSON" in capsys.readouterr().err
