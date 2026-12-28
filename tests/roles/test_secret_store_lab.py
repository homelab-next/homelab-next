# SPDX-License-Identifier: Apache-2.0
"""The lab's secret store in server mode (``server-secrets.yml``, ADR-0042 decision 6): the unseal
gate against a throw-away server of the pinned release, and the override's own shape."""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "compose" / "lab-in-a-box"
sys.path.insert(0, str(LAB))

import server_secrets
from secret_store_support import free_port, pinned_binary, running_server

TOKEN = "lab-token-for-this-test"


@pytest.fixture
def server(tmp_path, short_sock_dir):
    with running_server(pinned_binary(), tmp_path / "bao", short_sock_dir / "a.sock", "lab") as s:
        yield s


def url(server):
    return f"http://{server.tcp[0]}:{server.tcp[1]}"


def seal(gate):
    gate._ok("PUT", "sys/seal", token=gate.token)


def test_the_gate_initialises_unseals_and_after_a_seal_unseals_again(server):
    gate = server_secrets.Gate(url(server), TOKEN)
    gate()
    assert gate.unsealed == 1 and not gate._sealed()
    who = gate._ok("GET", "auth/token/lookup-self", token=TOKEN)["data"]
    assert who["policies"] == ["root"] and who["ttl"] == 0
    seal(gate)
    assert gate._sealed()
    gate()
    assert gate.unsealed == 2 and not gate._sealed()


def test_a_store_that_did_not_seal_proves_nothing(server):
    gate = server_secrets.Gate(url(server), TOKEN)
    gate()
    with pytest.raises(server_secrets.GateError, match="did not come back sealed"):
        gate()


def test_a_marker_that_does_not_read_back_fails(server):
    gate = server_secrets.Gate(url(server), TOKEN)
    gate()
    gate._ok("POST", server_secrets.MARKER, {"data": {"marker": "other"}}, TOKEN)
    seal(gate)
    with pytest.raises(server_secrets.GateError, match="did not read back"):
        gate()


def test_one_share_short_that_unseals_is_refused(server, monkeypatch):
    gate = server_secrets.Gate(url(server), TOKEN)
    monkeypatch.setattr(gate, "_sealed", lambda: False)
    with pytest.raises(server_secrets.GateError, match="fewer than"):
        gate()


def test_an_earlier_runs_store_is_said_and_no_value_is_printed(server, monkeypatch, capsys):
    host, port = server.tcp
    monkeypatch.setenv("LAB_BIND", host)
    monkeypatch.setenv("LAB_PORT_SECRETS", str(port))
    monkeypatch.setenv("LAB_SECRETS_DEV_TOKEN", TOKEN)
    assert server_secrets.main([]) == 0
    assert server_secrets.main([]) == 1
    got = capsys.readouterr()
    assert "shares are gone" in got.err and TOKEN not in got.out + got.err


def test_no_token_is_refused_and_an_unreachable_store_is_named_by_kind():
    with pytest.raises(server_secrets.GateError, match="LAB_SECRETS_DEV_TOKEN"):
        server_secrets.Gate("", "")
    nobody = f"http://{socket.gethostbyname('localhost')}:{free_port()}"
    with pytest.raises(server_secrets.GateError, match="URLError"):
        server_secrets.Gate(nobody, TOKEN)()


@pytest.mark.static
def test_the_override_is_off_by_default_and_changes_only_the_secret_store():
    base = yaml.safe_load((LAB / "docker-compose.yml").read_text())
    over = yaml.safe_load((LAB / "server-secrets.yml").read_text())
    assert "-dev" in base["services"]["secrets"]["command"]
    assert list(over["services"]) == ["secrets"] and over["services"]["secrets"]["command"] == [
        "server"
    ]
    assert "image" not in over["services"]["secrets"]  # the pinned one of the base file
    assert json.dumps(over).count("sealedcode=200") == 1
    smoke = (LAB / "smoke.sh").read_text()
    assert "server_secrets=0" in smoke and "--server-secrets) server_secrets=1" in smoke
