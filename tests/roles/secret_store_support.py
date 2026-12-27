# SPDX-License-Identifier: Apache-2.0
"""A throwaway secret store server of the role's pinned release, shared by the two rehearsals
(test_secret_store_recovery.py, test_secret_store_restore.py).

A server is a child of the test: raft storage, a loopback TCP listener and a root-only unix
listener, all under a pytest tmp_path, stopped by the test.  It never reads or writes a real host,
share or token.  The binary is ``$HNX_BAO`` or ``bao`` on PATH; a binary that is not the pinned
release (the ``*_version`` pin in the role defaults) is skipped, so a version bump is re-proved by
CI, which fetches the new pin and sets ``HNX_REQUIRE_TOOLS=bao``: there a missing binary and a
wrong release are both failures.  ``HNX_BAO_ANY_VERSION=1`` runs against whatever release is
installed (a local rehearsal)."""

from __future__ import annotations

import base64
import contextlib
import http.client
import json
import os
import re
import select
import socket
import subprocess
import time
from pathlib import Path

import pytest

from tests.suite_policy import require_tool, required_tools

ROOT = Path(__file__).resolve().parents[2]
ROLE_DEFAULTS = next(  # the secret store's role: the one whose defaults carry the admin socket option
    p for p in sorted((ROOT / "ansible/roles").glob("*/defaults/main.yml"))
    if "_admin_socket:" in p.read_text()
)  # fmt: skip
ROLE = ROLE_DEFAULTS.parent.parent
PINNED = re.search(r'^\w+_version: "(\d+\.\d+\.\d+)"', ROLE_DEFAULTS.read_text(), re.M).group(1)
SHARES, THRESHOLD = 3, 2


class Hidden(str):
    """A share, a token or a secret_id: a failing test must not print it."""

    def __repr__(self) -> str:
        return "<hidden>"


class HiddenBytes(bytes):
    """A snapshot's content, likewise."""

    def __repr__(self) -> str:
        return f"<{len(self)} hidden bytes>"


class UnixHTTP(http.client.HTTPConnection):
    """HTTP over the unix listener (no curl, no CLI: the CLI cannot reach a unix address)."""

    def __init__(self, path: str):
        super().__init__("localhost", timeout=60)
        self._path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self._path)


def call(addr, method: str, path: str, body=None, token: str | None = None):
    """One API request to ``addr`` (the unix socket's path, or a TCP ``(host, port)``).  Bytes are
    sent as a snapshot is; an answer that is not JSON is a snapshot and comes back hidden."""
    conn = (
        UnixHTTP(addr) if isinstance(addr, str) else http.client.HTTPConnection(*addr, timeout=60)
    )
    sent_bytes = isinstance(body, bytes)
    headers = {"Content-Type": "application/octet-stream" if sent_bytes else "application/json"}
    if token:
        headers["X-Vault-Token"] = token
    payload = body if sent_bytes or body is None else json.dumps(body)
    conn.request(method, "/v1/" + path, payload, headers)
    resp = conn.getresponse()
    raw = resp.read()
    kind = resp.headers.get("Content-Type", "")
    conn.close()
    if raw and "json" not in kind:
        return resp.status, HiddenBytes(raw)
    return resp.status, (json.loads(raw) if raw else {})


def errors(answer) -> str:
    """What a refusal says, and nothing else of the answer."""
    return "; ".join(answer.get("errors", [])) if isinstance(answer, dict) else "(not JSON)"


def ok(addr, method: str, path: str, body=None, token: str | None = None):
    code, answer = call(addr, method, path, body, token)
    assert code in (200, 204), f"{method} {path}: {code} {errors(answer)}"
    return answer


def wait_active(sock: str) -> None:
    """Return once the server leads its own cluster.  An unsealed raft node is a standby for a
    moment, answers a read, and refuses a write: 500 "local node not active", or a redirect."""
    deadline = time.monotonic() + 30  # hermetic: allow a bounded wait for the child's election
    while (code := call(sock, "GET", "sys/health")[0]) != 200:
        if time.monotonic() > deadline:
            pytest.fail(f"the unsealed server did not become active: sys/health says {code}")
        time.sleep(0.05)


def wait_versioned(sock: str, mount: str, token: str) -> None:
    """Return once a new KV v2 mount takes writes: it upgrades itself first and refuses them with
    400 "Upgrading from non-versioned to versioned data" (the store's adapter waits alike)."""
    deadline = time.monotonic() + 30  # hermetic: allow a bounded wait for the child's upgrade
    while (code := call(sock, "GET", f"{mount}/config", token=token)[0]) != 200:
        if time.monotonic() > deadline:
            pytest.fail(f"the new mount {mount} did not become ready: its config says {code}")
        time.sleep(0.05)


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("localhost", 0))
        return s.getsockname()[1]


def xor_decode(encoded: str, otp: str) -> str:
    """The server's root-token encoding: base64 (no padding) of token XOR otp."""
    raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4))
    key = otp.encode()
    assert len(raw) == len(key)
    return Hidden(bytes(a ^ b for a, b in zip(raw, key, strict=True)).decode())


def init(sock: str, shares: int = SHARES, threshold: int = THRESHOLD) -> tuple[list[str], str]:
    """Initialise: the unseal shares and the initial root token."""
    said = ok(sock, "PUT", "sys/init", {"secret_shares": shares, "secret_threshold": threshold})
    return [Hidden(k) for k in said["keys_base64"]], Hidden(said["root_token"])


def unseal(sock: str, keys: list[str]) -> None:
    """Enter shares until the server is unsealed and return once it is active."""
    for key in keys:
        state = ok(sock, "PUT", "sys/unseal", {"key": key})
        if not state["sealed"]:
            break
    assert state["sealed"] is False
    wait_active(sock)


def root_from_shares(sock: str, keys: list[str]) -> str:
    """A new root token from the shares, over the listener that still allows it."""
    attempt = ok(sock, "PUT", "sys/generate-root/attempt", {})
    otp, nonce = Hidden(attempt["otp"]), attempt["nonce"]
    for key in keys[:THRESHOLD]:
        done = ok(sock, "PUT", "sys/generate-root/update", {"key": key, "nonce": nonce})
    assert done["complete"] is True
    return xor_decode(done["encoded_token"], otp)


def pinned_binary() -> str:
    """The server binary of the pinned release, else a skip, or a failure where it is required."""
    binary = os.environ.get("HNX_BAO") or require_tool("bao")
    out = subprocess.run([binary, "version"], capture_output=True, text=True, check=False).stdout
    found = re.search(r"v(\d+\.\d+\.\d+)", out)
    if os.environ.get("HNX_BAO_ANY_VERSION") != "1" and (not found or found.group(1) != PINNED):
        problem = f"pinned release {PINNED} is not available (found {found and found.group(1)})"
        if "bao" in required_tools():
            pytest.fail(f"{problem}, and HNX_REQUIRE_TOOLS requires it", pytrace=False)
        pytest.skip(problem)
    return binary


def typed(command: list[str], env: dict, answer: str) -> tuple[int, str]:
    """Run ``command`` on a terminal of its own and type ``answer`` at its hidden prompt, as a
    share holder does.  The output (it can hold new shares) comes back hidden."""
    main, other = os.openpty()
    proc = subprocess.Popen(command, env=env, stdin=other, stdout=other, stderr=other)
    os.close(other)
    said, sent = b"", False
    deadline = time.monotonic() + 30  # hermetic: allow a bounded wait for the child's answer
    try:
        while time.monotonic() < deadline:
            if not select.select([main], [], [], 0.2)[0]:
                continue
            try:
                chunk = os.read(main, 4096)
            except OSError:  # the child closed the terminal
                break
            if not chunk:
                break
            said += chunk
            if not sent and b"will be hidden" in said:
                os.write(main, answer.encode() + b"\n")
                sent = True
        return proc.wait(timeout=30), Hidden(said.decode(errors="replace"))
    finally:
        proc.kill()
        os.close(main)


class Server:
    """One server process over the storage in ``dir``."""

    def __init__(self, binary: str, sock: str, tcp: tuple[str, int], d: Path):
        self.sock = sock  #: the root-only unix listener
        self.tcp = tcp  #: the listener the role's hooks use
        self.dir = d  #: everything the server keeps
        self._binary = binary
        self._proc = None

    def start(self) -> None:
        with (self.dir / "log").open("a") as log:
            self._proc = subprocess.Popen(
                [self._binary, "server", f"-config={self.dir}/c.hcl"], stdout=log, stderr=log
            )
        deadline = time.monotonic() + 30  # hermetic: allow a bounded wait for the child to listen
        while True:
            try:
                call(self.sock, "GET", "sys/seal-status")
                return
            except OSError:
                if self._proc.poll() is not None or time.monotonic() > deadline:
                    pytest.fail("the server did not start:\n" + (self.dir / "log").read_text())
                time.sleep(0.2)

    def stop(self) -> None:
        if self._proc is None:
            return
        self._proc.terminate()
        try:
            self._proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait()

    def restart(self) -> None:
        """The same storage in a new process: it comes back sealed."""
        self.stop()
        self.start()


@contextlib.contextmanager
def running_server(binary: str, d: Path, sock: Path, node_id: str):
    """A new, uninitialised server with its storage under ``d``, stopped on the way out."""
    (d / "raft").mkdir(parents=True)
    sock = str(sock)
    api, cluster = free_port(), free_port()
    host = socket.gethostbyname("localhost")  # numeric: the AppRole is bound to an address
    (d / "c.hcl").write_text(
        f'storage "raft" {{\n  path = "{d}/raft"\n  node_id = "{node_id}"\n}}\n'
        f'listener "tcp" {{\n  address = "{host}:{api}"\n  cluster_address = "{host}:{cluster}"\n'
        "  tls_disable = true\n}\n"
        f'listener "unix" {{\n  address = "{sock}"\n  socket_mode = "0600"\n'
        "  disable_unauthed_generate_root_endpoints = false\n}\n"
        f'api_addr = "http://{host}:{api}"\ncluster_addr = "http://{host}:{cluster}"\n'
        "disable_mlock = true\n"
    )
    server = Server(binary, sock, (host, api), d)
    try:
        server.start()
        yield server
    finally:
        server.stop()
