# SPDX-License-Identifier: Apache-2.0
"""The push ingest over TLS with the server's certificate only, against the agent runner's real
sender: real handshakes on loopback with certificates minted in the test's own directory."""

from __future__ import annotations

import contextlib
import http.client
import importlib.util
import socket
import ssl
import subprocess
import threading

import pytest
from agent_helpers import post_json, summary
from status_helpers import ROOT
from test_status_tls import _ca, _leaf

from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.config import IngestSettings, Sender
from homelabnext.status.agents.ingest import make_ingest_server
from homelabnext.status.cli import main as cli_main
from homelabnext.status.serve import LOOPBACK, make_server
from homelabnext.status.tls import ServerTLSSettings, TLSConfigError

pytestmark = pytest.mark.requires_tool("openssl")

PLUGIN = ROOT / "modules/agent-runtime-hermes/runtime/plugin/hnx-usage"
_spec = importlib.util.spec_from_file_location("hnx_activity_tls_test", PLUGIN / "activity.py")
activity = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(activity)

TOKEN = "fake-ingest-token-runner"
SETTINGS = IngestSettings(senders=(Sender("runner", TOKEN),), rate_per_min=100)
IDENT = {"session_id": "run-1", "agent": "triage", "host": "runner-1"}


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")
    try:
        ca = _ca(d, "lab-ca")
        rogue = _ca(d, "rogue-ca")
    except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover - the marker checks
        pytest.fail(f"openssl could not mint the test CA: {exc}")
    return {
        "ca": ca[0],
        "rogue_ca": rogue[0],
        "server": _leaf(d, "server", ca, san=f"DNS:localhost,IP:{LOOPBACK}", eku="serverAuth"),
        "misnamed": _leaf(d, "misnamed", ca, san="DNS:other.example.invalid", eku="serverAuth"),
    }


@pytest.fixture
def listen(tmp_path):
    servers = []

    def start(leaf):
        store = ActivityStore(tmp_path / f"activity-{len(servers)}.db")
        srv = make_ingest_server(store, SETTINGS, tls=ServerTLSSettings(*leaf))
        threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
        servers.append(srv)
        return srv.server_address[1], store

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def _send(tmp_path, url, ca_file, **kw):
    run = tmp_path / f"run-{len(list(tmp_path.glob('run-*')))}"
    run.mkdir()
    s = activity.Sender(url, TOKEN, str(run), IDENT, ca_file=str(ca_file or ""), **kw)
    s.emit("session_start")
    s.close()
    return s


def _url(port, scheme="https"):
    return f"{scheme}://localhost:{port}/ingest/agent-activity"


def test_the_right_ca_delivers_without_a_client_certificate(listen, pki, tmp_path):
    port, store = listen(pki["server"])
    s = _send(tmp_path, _url(port), pki["ca"])
    assert (s.sent, s.failed_posts) == (1, 0)
    assert [e["kind"] for e in store.events()] == ["session_start"]


@pytest.mark.parametrize(
    ("leaf", "ca", "scheme"),
    [
        ("server", "rogue_ca", "https"),  # another CA's trust
        ("server", None, "https"),  # the machine's store does not hold the test CA
        ("misnamed", "ca", "https"),  # the right CA, another name
        ("server", "ca", "http"),  # plain HTTP to the TLS port
    ],
)
def test_an_unverified_hub_or_plain_http_gets_nothing(listen, pki, tmp_path, leaf, ca, scheme):
    port, store = listen(pki[leaf])
    s = _send(
        tmp_path, _url(port, scheme), pki[ca] if ca else None, allow_plain_http=scheme == "http"
    )
    assert s.enabled and (s.sent, s.failed_posts) == (0, 1)
    assert store.events() == []


def test_a_ca_file_that_cannot_be_loaded_turns_reporting_off(tmp_path):
    junk = tmp_path / "junk.pem"
    junk.write_text("not a certificate\n")
    for ca in (junk, tmp_path / "absent.pem"):
        s = activity.Sender(_url(1), TOKEN, str(tmp_path), IDENT, ca_file=str(ca))
        assert not s.enabled


def test_the_sender_has_no_way_to_skip_verification(pki):
    ctx = activity.tls_context(str(pki["ca"]))
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    assert ctx.minimum_version >= ssl.TLSVersion.TLSv1_2
    assert len(ctx.get_ca_certs()) == 1  # a CA file replaces the machine's store


def test_the_listener_speaks_nothing_older_than_tls_1_2_and_still_wants_the_token(listen, pki):
    port, store = listen(pki["server"])
    assert ServerTLSSettings(*pki["server"]).context().minimum_version == ssl.TLSVersion.TLSv1_2
    ctx = ssl.create_default_context(cafile=str(pki["ca"]))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    with (
        socket.create_connection((LOOPBACK, port), timeout=5) as raw,
        ctx.wrap_socket(raw, server_hostname="localhost") as tls,
    ):
        tls.sendall(b"POST /ingest/agent-activity HTTP/1.1\r\nHost: localhost\r\n\r\n")
        assert b" 401 " in tls.recv(4096).split(b"\r\n", 1)[0]
    # plain HTTP: refused in the handshake; the client sees a reset, or a TLS alert for an answer
    with contextlib.suppress(OSError, http.client.HTTPException):
        post_json(f"http://{LOOPBACK}:{port}", {"summary": [summary()]}, TOKEN)
    assert store.events() == []


def test_the_console_refuses_server_only_tls(pki):
    with pytest.raises(ValueError, match="client certificates"):
        make_server(lambda: {}, tls=ServerTLSSettings(*pki["server"]))


def test_a_server_certificate_that_cannot_be_loaded_fails_the_start(tmp_path):
    with pytest.raises(TLSConfigError, match="server certificate"):
        ServerTLSSettings(tmp_path / "no.crt", tmp_path / "no.key").context()


@pytest.mark.parametrize(
    "args",
    [
        ["--server-tls-only"],
        ["--server-tls-only", "--tls-cert", "c"],
        ["--server-tls-only", "--tls-cert", "c", "--tls-key", "k", "--client-ca", "a"],
        ["--server-tls-only", "--tls-cert", "c", "--tls-key", "k", "--client-name", "a.example"],
        ["--server-tls-only", "--tls-cert", "c", "--tls-key", "k", "--plain-http"],
    ],
)
def test_the_command_refuses_an_ambiguous_listener(args, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("HNX_SECRET_STATUS_INGEST_T", TOKEN)
    agents = tmp_path / "agents.yml"
    agents.write_text(
        "agents_version: 1\nstore: a.db\n"
        "ingest: {senders: [{name: t, token: 'secret:status/ingest/t'}]}\n"
    )
    monkeypatch.chdir(tmp_path)
    rc = cli_main(
        [
            "ingest",
            "--agents",
            str(agents),
            "--registry",
            str(ROOT / "examples/services.yml"),
            *args,
        ]
    )
    assert rc == 2 and "--server-tls-only" in capsys.readouterr().err
