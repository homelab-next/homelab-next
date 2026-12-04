# SPDX-License-Identifier: Apache-2.0
"""The alert webhook's TLS trust, through the real entry script as the integration daemon runs it.

The manager's own Python finds no certificate authority at its built-in default path, so every https
delivery failed and was held.  The entry script names the trust store; verification is never turned
off.  Here a stand-in manager tree runs the entry script and the forwarder in a child process whose
default trust store is empty, against a loopback https server whose certificate a throwaway CA
signed.
"""

from __future__ import annotations

import http.server
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import threading
from pathlib import Path

import pytest

from tests.suite_policy import require_tool

LOOPBACK = socket.gethostbyname("localhost")
ROOT = Path(__file__).resolve().parents[2]
FILES = next((ROOT / "modules").glob("*/roles/*/files/hnx_*_rules.py")).parent
ENTRY = "custom-hnx-alert"
OS_BUNDLE = "/etc/pki/tls/cert.pem"  # the manager image's own bundle
ALERT = {"id": "1700000000.1", "rule": {"id": "1", "level": 12, "description": "test"}}


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    openssl = require_tool("openssl")
    d = tmp_path_factory.mktemp("alert-pki")

    def run(*args):
        subprocess.run([openssl, *args], check=True, capture_output=True, cwd=d, timeout=60)

    ec = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes")
    run("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "2", "-subj", "/CN=t-ca",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")  # fmt: skip
    run("req", *ec, "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=t-server")
    (d / "ext").write_text(f"subjectAltName=IP:{LOOPBACK}\nextendedKeyUsage=serverAuth\n")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
        "-out", "server.pem", "-days", "2", "-extfile", "ext")  # fmt: skip
    return d


@pytest.fixture
def intake(pki):
    seen: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(json.loads(self.rfile.read(int(self.headers["Content-Length"])))["id"])
            self.send_response(202)
            self.end_headers()

        def log_message(self, *a):
            return None

    class Server(http.server.HTTPServer):
        def handle_error(self, request, client_address):  # the refused handshake is the point
            return None

    srv = Server((LOOPBACK, 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(pki / "server.pem", pki / "server.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True).start()
    yield f"https://{LOOPBACK}:{srv.server_address[1]}/v1/alerts", seen
    srv.shutdown()
    srv.server_close()


@pytest.fixture
def manager(tmp_path):
    """The manager's tree: the entry script, the forwarder, its settings and "its own Python", which
    records the trust store it was started with and then runs this interpreter."""
    integrations = tmp_path / "integrations"
    pybin = tmp_path / "framework" / "python" / "bin"
    empty = tmp_path / "no-certs"
    for d in (integrations, pybin, empty):
        d.mkdir(parents=True)
    for name in (ENTRY, ENTRY + ".py"):
        shutil.copy(FILES / name, integrations / name)
        (integrations / name).chmod(0o750)
    (integrations / "hnx-alert.json").write_text(json.dumps({"source": "svc:siem"}))
    (integrations / "hnx-alert.auth").write_text("Bearer " + "x" * 24 + "\n")
    (tmp_path / "alert.json").write_text(json.dumps(ALERT))
    (pybin / "python3").write_text(
        f'#!/bin/sh\nprintf %s "$SSL_CERT_FILE" > {tmp_path}/trust\nexec {sys.executable} -B "$@"\n'
    )
    (pybin / "python3").chmod(0o755)
    return tmp_path


def _run(manager: Path, url: str, **env: str) -> None:
    base = {k: v for k, v in os.environ.items() if k not in ("SSL_CERT_FILE", "HNX_ALERT_CA_FILE")}
    base.update(
        SSL_CERT_DIR=str(manager / "no-certs"),
        HNX_ALERT_OUTBOX=str(manager / "outbox"),
        HNX_ALERT_LOG=str(manager / "integrations.log"),
        **env,
    )
    argv = [str(manager / "integrations" / ENTRY), str(manager / "alert.json"), "unused", url]
    done = subprocess.run(argv, env=base, capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr


def _held(manager: Path) -> list[str]:
    outbox = manager / "outbox"
    return sorted(p.name for p in outbox.iterdir()) if outbox.is_dir() else []


def test_the_entry_script_names_the_images_os_bundle_when_nothing_else_does(manager, intake):
    url, _seen = intake
    _run(manager, url)
    assert (manager / "trust").read_text() == OS_BUNDLE


def test_an_empty_default_trust_store_holds_the_event_and_a_trusted_ca_delivers_it(
    manager, intake, pki
):
    url, seen = intake
    nothing = manager / "empty.pem"
    nothing.write_text("")
    _run(manager, url, SSL_CERT_FILE=str(nothing))
    assert seen == [] and len(_held(manager)) == 1  # fails closed: nothing was sent
    log = (manager / "integrations.log").read_text()
    assert "held (TLS certificate verification failed)" in log
    _run(manager, url, SSL_CERT_FILE=str(pki / "ca.pem"))
    assert len(seen) == 2 and _held(manager) == []  # the held one first, then this run's


def test_an_untrusted_certificate_is_refused_with_the_default_bundle(manager, intake):
    url, seen = intake
    _run(manager, url)  # whatever the OS bundle holds, it does not hold the throwaway CA
    assert seen == [] and len(_held(manager)) == 1


def test_the_sites_ca_file_is_used_instead_of_the_bundle(manager, intake, pki):
    url, seen = intake
    _run(manager, url, HNX_ALERT_CA_FILE=str(pki / "ca.pem"), SSL_CERT_FILE="/nonexistent")
    assert len(seen) == 1 and (manager / "trust").read_text() == str(pki / "ca.pem")
    _run(manager, url, HNX_ALERT_CA_FILE="")  # empty means unset
    assert (manager / "trust").read_text() == OS_BUNDLE
