# SPDX-License-Identifier: Apache-2.0
"""The root-token recovery rehearsal (LL-566): on a throwaway server of the pinned release, with
the initial root token revoked, a new root token is minted from the unseal shares.

The procedure is the operator's once-a-year path (ADR-0042 decision 6; the role README, "A new
root token"), so it is run here against a real server instead of being trusted to the
documentation of another release.  Since 2.5.3 the legacy unauthenticated root-generation
endpoints are off on every listener, and the 2.7 CLI calls only the authenticated one, so the
rehearsal drives the legacy endpoint over a root-only unix listener, the shape the role's
the role's ``*_admin_socket`` option renders.

The server is a child of the test: raft storage and a loopback TCP listener (the cluster port raft
needs) in a pytest tmp_path, stopped by the test.  It never reads or writes a real host, share or
token.  The binary is ``$HNX_BAO`` or ``bao`` on PATH; a binary that is not the pinned release
(the ``*_version`` pin in the role defaults) is skipped, so a version bump is re-proved by CI's job
that installs the new pin (``HNX_REQUIRE_TOOLS=bao`` makes a missing binary fail there).
``HNX_BAO_ANY_VERSION=1`` runs it against whatever release is installed (a local rehearsal)."""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import socket
import subprocess
import time
from pathlib import Path

import pytest

from tests.suite_policy import require_tool

ROOT = Path(__file__).resolve().parents[2]
ROLE_DEFAULTS = next(  # the secret store's role: the one whose defaults carry the admin socket option
    p for p in sorted((ROOT / "ansible/roles").glob("*/defaults/main.yml"))
    if "_admin_socket:" in p.read_text()
)  # fmt: skip
PINNED = re.search(r'^\w+_version: "(\d+\.\d+\.\d+)"', ROLE_DEFAULTS.read_text(), re.M).group(1)
SHARES, THRESHOLD = 3, 2


class UnixHTTP(http.client.HTTPConnection):
    """HTTP over the unix listener (no curl, no CLI: the CLI cannot reach a unix address)."""

    def __init__(self, path: str):
        super().__init__("localhost", timeout=20)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(20)
        self.sock.connect(self._path)


def call(sock: str, method: str, path: str, body=None, token: str | None = None):
    conn = UnixHTTP(sock)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-Vault-Token"] = token
    conn.request(method, "/v1/" + path, json.dumps(body) if body is not None else None, headers)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    return resp.status, (json.loads(raw) if raw else {})


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("localhost", 0))
        return s.getsockname()[1]


def xor_decode(encoded: str, otp: str) -> str:
    """The server's root-token encoding: base64 (no padding) of token XOR otp."""
    raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4))
    key = otp.encode()
    assert len(raw) == len(key)
    return bytes(a ^ b for a, b in zip(raw, key, strict=True)).decode()


@pytest.fixture
def server(tmp_path):
    binary = os.environ.get("HNX_BAO") or require_tool("bao")
    out = subprocess.run([binary, "version"], capture_output=True, text=True, check=False).stdout
    found = re.search(r"v(\d+\.\d+\.\d+)", out)
    if os.environ.get("HNX_BAO_ANY_VERSION") != "1" and (not found or found.group(1) != PINNED):
        pytest.skip(f"pinned release {PINNED} is not available (found {found and found.group(1)})")
    d = tmp_path / "bao"
    (d / "raft").mkdir(parents=True)
    sock = str(d / "a.sock")
    api, cluster = free_port(), free_port()
    (d / "c.hcl").write_text(
        f'storage "raft" {{\n  path = "{d}/raft"\n  node_id = "rehearsal"\n}}\n'
        f'listener "tcp" {{\n  address = "localhost:{api}"\n  cluster_address = "localhost:{cluster}"\n'
        "  tls_disable = true\n}\n"
        f'listener "unix" {{\n  address = "{sock}"\n  socket_mode = "0600"\n'
        "  disable_unauthed_generate_root_endpoints = false\n}\n"
        f'api_addr = "http://localhost:{api}"\ncluster_addr = "http://localhost:{cluster}"\n'
        "disable_mlock = true\n"
    )
    log = (d / "log").open("w")
    proc = subprocess.Popen([binary, "server", f"-config={d}/c.hcl"], stdout=log, stderr=log)
    try:
        deadline = time.monotonic() + 30  # hermetic: allow a bounded wait for the child to listen
        while True:
            try:
                call(sock, "GET", "sys/seal-status")
                break
            except OSError:
                if proc.poll() is not None or time.monotonic() > deadline:
                    pytest.fail("the throwaway server did not start:\n" + (d / "log").read_text())
                time.sleep(0.2)
        yield sock
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        log.close()


def test_root_token_is_regenerated_from_the_shares_after_the_initial_root_is_revoked(server):
    sock = server
    code, init = call(sock, "PUT", "sys/init",
                      {"secret_shares": SHARES, "secret_threshold": THRESHOLD})  # fmt: skip
    assert code == 200, init
    keys, first_root = init["keys_base64"], init["root_token"]
    for key in keys[:THRESHOLD]:
        code, st = call(sock, "PUT", "sys/unseal", {"key": key})
        assert code == 200, st
    assert st["sealed"] is False

    code, who = call(sock, "GET", "auth/token/lookup-self", token=first_root)
    assert code == 200 and who["data"]["policies"] == ["root"]

    # ADR-0042 decision 6: the initial root token is revoked, so nothing authenticates as root.
    code, _ = call(sock, "POST", "auth/token/revoke-self", token=first_root)
    assert code in (200, 204)
    code, _ = call(sock, "GET", "auth/token/lookup-self", token=first_root)
    assert code == 403

    # The recovery: start an attempt, send threshold shares, decode the token with the one-time pad.
    code, attempt = call(sock, "PUT", "sys/generate-root/attempt", {})
    assert code == 200, attempt
    otp, nonce = attempt["otp"], attempt["nonce"]
    done = {}
    for key in keys[:THRESHOLD]:
        code, done = call(sock, "PUT", "sys/generate-root/update", {"key": key, "nonce": nonce})
        assert code == 200, done
    assert done["complete"] is True
    new_root = xor_decode(done["encoded_token"], otp)
    assert new_root != first_root

    code, who = call(sock, "GET", "auth/token/lookup-self", token=new_root)
    assert code == 200 and who["data"]["policies"] == ["root"]
    # the revoked token stays dead, and a wrong share does not mint anything
    assert call(sock, "GET", "auth/token/lookup-self", token=first_root)[0] == 403
    code, attempt = call(sock, "PUT", "sys/generate-root/attempt", {})
    assert code == 200
    code, bad = call(sock, "PUT", "sys/generate-root/update",
                     {"key": base64.b64encode(bytes(range(1, 33))).decode(),  # a fixed wrong share
                      "nonce": attempt["nonce"]})  # fmt: skip
    assert code != 200 or bad.get("complete") is not True
    call(sock, "DELETE", "sys/generate-root/attempt")
