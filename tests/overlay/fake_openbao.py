# SPDX-License-Identifier: Apache-2.0
"""A fake OpenBao on loopback for the vault password client and the ``hnx_secret`` lookup.

It answers the calls those clients make, over a real socket so the stdlib opener's own
redirect handling is what is tested: an AppRole login (``POST /v1/auth/approle/login``, mints a
token), a KV v2 read (``GET /v1/<mount>/data/<name>``, needs a live token) and
``POST /v1/auth/token/revoke-self`` (kills the calling token).  For ``hnx secrets seed`` it also
answers a KV v2 metadata read (``GET /v1/<mount>/metadata/<name>``) and a write
(``POST /v1/<mount>/data/<name>``, honouring ``options.cas``) and the mount's description
(``GET /v1/sys/internal/ui/mounts/<mount>``, KV version ``kv_version``); ``tokens`` are operator
tokens that are live from the start, ``deleted`` names whose current version is soft-deleted,
``deletion_times`` a name's scheduled ``deletion_time`` (``delete_version_after``).  With ``redirect_to`` set it
answers every request with a 307 to that origin instead, the way a hostile or misconfigured
proxy would.  Every request is recorded as ``(method, path, X-Vault-Token)``.

For ``hnx secrets rotate`` and ``audit`` a name has versions (``values`` holds the current one;
a write checks ``options.cas`` against their number), ``?version=N`` reads an older one,
``metadata`` is listed (``?list=true``), written (``custom``) and versions are destroyed.
``created`` sets when a name's current version was written (default ``now``).  A token in
``no_data`` may not read or write a value.  ``fault(method, path, n)``, called before the ``n``-th
request is handled, may return a status, ``"drop"`` (close the connection), ``"short"`` (a body
cut off), ``"badline"`` (no status line, the stored values instead) or ``"garbled"`` (200 with a broken JSON body that holds the stored value).
"""

from __future__ import annotations

import json
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class FakeOpenBao:
    def __init__(
        self,
        values: dict[str, dict[str, str]] | None = None,
        *,
        tls: ssl.SSLContext | None = None,
        redirect_to: str | None = None,
        revoke_status: int = 204,
        tokens: tuple[str, ...] = (),
        kv_version: str = "2",
        deleted: tuple[str, ...] = (),
        deletion_times: dict[str, str] | None = None,
    ):
        self.values = values or {}  # "<mount>/<name>" -> {field: value}
        self.redirect_to = redirect_to
        self.revoke_status = revoke_status
        self.calls: list[tuple[str, str, str | None]] = []
        self.live: set[str] = set(tokens)
        self.kv_version = kv_version
        self.deleted = set(deleted)
        self.deletion_times = dict(deletion_times or {})  # name -> scheduled deletion_time
        self.minted = 0
        self.older: dict[str, list[dict]] = {}  # key -> the versions before the current one
        self.created: dict[str, str] = {}  # key -> created_time of the current version
        self.custom: dict[str, dict] = {}
        self.no_data: set[str] = set()
        self.now = "2026-01-01T00:00:00.000000000Z"
        self.max_versions = 0  # the mount's (0: the store's own 10)
        self.name_max_versions: dict[str, int] = {}  # key -> its own
        self.fault = None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # quiet
                pass

            def _reply(self, status: int, doc: object | None = None, headers=()):
                body = b"" if doc is None else json.dumps(doc).encode()
                self.send_response(status)
                for k, v in headers:
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _handle(self, method: str):
                token = self.headers.get("X-Vault-Token")
                fake.calls.append((method, self.path, token))
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                if fake.fault:
                    what = fake.fault(method, self.path, len(fake.calls))
                    if what and self._broken(what):
                        return None
                if fake.redirect_to:
                    # a fixed target: the request line never reaches a response header
                    return self._reply(
                        307, None, [("Location", fake.redirect_to + "/v1/redirected")]
                    )
                if method == "POST" and self.path == "/v1/auth/approle/login":
                    body = json.loads(raw or b"{}")
                    if not (body.get("role_id") and body.get("secret_id")):
                        return self._reply(400, {"errors": ["missing"]})
                    fake.minted += 1
                    tok = f"fake-minted-token-{fake.minted}"
                    fake.live.add(tok)
                    return self._reply(200, {"auth": {"client_token": tok}})
                if method == "POST" and self.path == "/v1/auth/token/revoke-self":
                    if fake.revoke_status == 204:
                        fake.live.discard(token or "")
                        return self._reply(204)
                    return self._reply(fake.revoke_status, {"errors": ["denied"]})
                if self.path.startswith("/v1/sys/internal/ui/mounts/"):
                    if token not in fake.live:
                        return self._reply(403, {"errors": ["permission denied"]})
                    opts = {"version": fake.kv_version} if fake.kv_version else {}
                    return self._reply(200, {"data": {"type": "kv", "options": opts}})
                if method == "GET" and self.path.endswith("/config"):
                    if token not in fake.live:
                        return self._reply(403, {"errors": ["permission denied"]})
                    return self._reply(200, {"data": {"max_versions": fake.max_versions}})
                if self.path == "/v1/auth/token/lookup-self":
                    if token not in fake.live:
                        return self._reply(403, {"errors": ["permission denied"]})
                    return self._reply(200, {"data": {"display_name": "userpass-operator"}})
                if self.path.startswith("/v1/") and "/destroy/" in self.path:
                    if token not in fake.live:
                        return self._reply(403, {"errors": ["permission denied"]})
                    mount, _, rest = self.path[len("/v1/") :].partition("/destroy/")
                    for n in json.loads(raw or b"{}").get("versions", []):
                        fake.older[f"{mount}/{rest}"][n - 1].update(destroyed=True, data=None)
                    return self._reply(204)
                if self.path.endswith("?list=true"):
                    if token not in fake.live:
                        return self._reply(403, {"errors": ["permission denied"]})
                    mount, _, rest = self.path[: -len("?list=true")][len("/v1/") :].partition(
                        "/metadata/"
                    )
                    under = f"{mount}/{rest}"
                    keys = set()
                    for key in {*fake.values, *fake.deleted}:
                        if key.startswith(under):
                            head, sep, _ = key[len(under) :].partition("/")
                            keys.add(head + sep)
                    if not keys:
                        return self._reply(404, {"errors": []})
                    return self._reply(200, {"data": {"keys": sorted(keys)}})
                if self.path.startswith("/v1/") and "/metadata/" in self.path:
                    if token not in fake.live:
                        return self._reply(403, {"errors": ["permission denied"]})
                    mount, _, rest = self.path[len("/v1/") :].partition("/metadata/")
                    key = f"{mount}/{rest}"
                    if key not in fake.values and key not in fake.deleted:
                        return self._reply(404, {"errors": []})
                    if method == "POST":
                        fake.custom[key] = json.loads(raw or b"{}").get("custom_metadata")
                        return self._reply(204)
                    gone = "2026-01-01T00:00:00Z" if key in fake.deleted else ""
                    gone = fake.deletion_times.get(key, gone)
                    versions = {
                        str(n): {
                            "created_time": v["created_time"],
                            "deletion_time": "",
                            "destroyed": v["destroyed"],
                        }
                        for n, v in enumerate(fake.older.get(key, []), 1)
                        if not v.get("pruned")
                    }
                    current = len(fake.older.get(key, [])) + 1
                    versions[str(current)] = {
                        "created_time": fake.created.get(key, fake.now),
                        "deletion_time": gone,
                        "destroyed": False,
                    }
                    doc = {"current_version": current, "versions": versions}
                    doc["custom_metadata"] = fake.custom.get(key)
                    doc["max_versions"] = fake.name_max_versions.get(key, 0)
                    return self._reply(200, {"data": doc})
                if method == "POST" and self.path.startswith("/v1/") and "/data/" in self.path:
                    if token not in fake.live or token in fake.no_data:
                        return self._reply(403, {"errors": ["permission denied"]})
                    mount, _, rest = self.path[len("/v1/") :].partition("/data/")
                    key = f"{mount}/{rest}"
                    body = json.loads(raw or b"{}")
                    cas = (body.get("options") or {}).get("cas")
                    current = len(fake.older.get(key, [])) + 1 if key in fake.values else 0
                    if cas is not None and cas != current:
                        msg = "check-and-set parameter did not match the current version"
                        return self._reply(400, {"errors": [msg]})
                    fake.put(key, dict(body.get("data") or {}))
                    return self._reply(200, {"data": {"version": current + 1}})
                if method == "GET" and self.path.startswith("/v1/"):
                    if token not in fake.live or token in fake.no_data:
                        return self._reply(403, {"errors": ["permission denied"]})
                    path, _, version = self.path.partition("?version=")
                    mount, _, rest = path[len("/v1/") :].partition("/data/")
                    key = f"{mount}/{rest}"
                    data = fake.values.get(key)
                    if version and int(version) <= len(fake.older.get(key, [])):
                        data = fake.older[key][int(version) - 1]["data"]
                    if data is None:
                        return self._reply(404, {"errors": []})
                    return self._reply(200, {"data": {"data": data}})
                return self._reply(404, {"errors": []})

            def _broken(self, what) -> bool:
                if isinstance(what, int):
                    self._reply(what, {"errors": ["fault"]})
                    return True
                if what == "drop":
                    self.close_connection = True
                    return True
                held = json.dumps([v for d in fake.values.values() for v in d.values()])
                if what == "badline":  # no HTTP status line: the client's error quotes it
                    self.wfile.write(held.encode() + b"\r\n\r\n")
                    self.close_connection = True
                    return True
                body = ('{"data": {"data": {"value": ' + held).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body) + (50 if what == "short" else 0)))
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True
                return True

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.scheme = "https" if tls else "http"
        if tls:
            self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def put(self, key: str, data: dict) -> None:
        """A new version of ``key`` (what any other writer of the store does)."""
        if key in self.values:
            was = {"data": self.values[key], "destroyed": False}
            was["created_time"] = self.created.get(key, self.now)
            old = self.older.setdefault(key, [])
            old.append(was)
            kept = self.name_max_versions.get(key) or self.max_versions or 10
            for entry in old[: max(0, len(old) + 1 - kept)]:  # what the store drops for good
                entry.update(pruned=True, destroyed=True, data=None)
        self.values[key] = data
        self.created[key] = self.now

    def ever(self) -> set[str]:
        """Every value the store holds or has held (destroyed ones it was asked to forget)."""
        docs = [*self.values.values(), *(v["data"] for o in self.older.values() for v in o)]
        return {str(v) for d in docs if d for v in d.values()}

    @property
    def url(self) -> str:
        host = "localhost" if self.scheme == "https" else "127.0.0.1"
        return f"{self.scheme}://{host}:{self.server.server_address[1]}"

    def __enter__(self) -> FakeOpenBao:
        self.thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self.server.shutdown()
        self.server.server_close()


def self_signed(directory: Path) -> tuple[ssl.SSLContext, Path] | None:
    """A server context with a fresh self-signed certificate for ``localhost`` and the CA file a
    client verifies it with; ``None`` without the ``openssl`` command."""
    key, cert = directory / "bao-key.pem", directory / "bao-cert.pem"
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-keyout", str(key), "-out", str(cert), "-subj", "/CN=localhost",
             "-addext", "subjectAltName=DNS:localhost"],
            check=True, capture_output=True, timeout=60,
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        return None
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = ssl.TLSVersion.TLSv1_2
    server.load_cert_chain(cert, key)
    return server, cert
