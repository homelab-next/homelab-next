# SPDX-License-Identifier: Apache-2.0
"""The catalog client's own token (client credentials), against loopback stand-ins.

* one token serves calls until it is about to end, and a 401 fetches another exactly once;
* plain http to a host that is not loopback is refused, for the token endpoint and for the catalog;
* neither the secret nor the token is in any message;
* no token, no commit: the engine is sent no statement while the token endpoint gives none.
"""

from __future__ import annotations

import http.server
import json
import threading
import urllib.parse

import pytest
from fake_lab import LOOPBACK, FakeLab

from homelabnext.conform.adapters._env import AdapterConfigError
from homelabnext.conform.adapters.lake import make_clients, make_lake
from homelabnext.lake import LakeError
from homelabnext.lake.client_credentials import ClientCredentials
from homelabnext.lake.rest_catalog import RestCatalog

VALUE = "-".join(["cl13nt", "v4lue"] * 3)  # built at run time: nothing here looks like a key
REMOTE = "http://idp.example.com/token"
REMOTE_CATALOG = f"http://catalog.example.com:{8181}"


class Idp(http.server.ThreadingHTTPServer):
    """A token endpoint and a catalog that takes only the newest ``accept``-ed token."""

    def __init__(self):
        super().__init__((LOOPBACK, 0), _H)
        self.forms, self.catalog, self.issued = [], [], 0
        self.expires_in, self.token_status, self.refuse = 300, 200, 0

    @property
    def url(self):
        return f"http://{LOOPBACK}:{self.server_address[1]}"


class _H(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, doc):
        raw = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        s = self.server
        form = dict(
            urllib.parse.parse_qsl(self.rfile.read(int(self.headers["Content-Length"])).decode())
        )
        s.forms.append(form)
        if s.token_status != 200:  # a server that echoes the request back
            return self._send(s.token_status, {"error": "invalid_client", "echo": form})
        s.issued += 1
        self._send(200, {"access_token": f"tok{s.issued}", "expires_in": s.expires_in})

    def do_GET(self):
        s = self.server
        s.catalog.append(self.headers.get("Authorization"))
        if s.refuse:
            s.refuse -= 1
            return self._send(401, {"error": {"message": "no", "type": "Unauthorized"}})
        self._send(200, {"defaults": {"prefix": "p"}, "namespaces": []})


@pytest.fixture
def idp():
    srv = Idp()
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def auth(idp, clock=lambda: 0.0, **kw):
    return ClientCredentials(idp.url + "/token", "writer", lambda: VALUE, monotonic=clock, **kw)


def catalog(idp, **kw):
    return RestCatalog(idp.url, warehouse="lake", auth=auth(idp, **kw))


def test_one_token_serves_until_it_is_about_to_end(idp):
    now = [0.0]
    a = auth(idp, clock=lambda: now[0], scope="s1", audience="aud")
    assert a() == a() == "Bearer tok1"
    assert idp.forms == [{"grant_type": "client_credentials", "client_id": "writer",
                          "client_secret": VALUE, "scope": "s1", "audience": "aud"}]  # fmt: skip
    now[0] = 269.0
    assert a() == "Bearer tok1"
    now[0] = 271.0  # 300 s of life, renewed 30 s before
    assert a() == "Bearer tok2"


def test_a_401_fetches_another_token_exactly_once(idp):
    cat = catalog(idp)
    idp.refuse = 1
    assert cat.list_namespaces() == []
    assert idp.catalog[:2] == ["Bearer tok1", "Bearer tok2"]
    idp.refuse, idp.issued, before = 99, 0, len(idp.catalog)
    with pytest.raises(LakeError, match="HTTP 401"):
        cat.list_namespaces()
    assert len(idp.catalog) - before == 2 and idp.issued == 1


@pytest.mark.parametrize("status", [401, 500])
def test_no_token_means_no_catalog_call_and_no_secret_in_the_message(idp, status):
    idp.token_status = status
    with pytest.raises(LakeError) as err:
        catalog(idp).list_namespaces()
    assert f"HTTP {status} (invalid_client)" in str(err.value) and VALUE not in str(err.value)
    assert idp.catalog == [] and VALUE not in repr(auth(idp))


def test_plain_http_off_this_host_is_refused(monkeypatch):
    with pytest.raises(LakeError, match="plaintext"):
        ClientCredentials(REMOTE, "writer", lambda: VALUE)
    monkeypatch.setenv("HNX_SECRET_LAKE_WRITER_CLIENT", VALUE)
    # the engine on loopback, the catalog on another host over plain http
    monkeypatch.setenv("HNX_ENDPOINT_LAKE_QUERY", f"http://{LOOPBACK}:1")
    monkeypatch.setenv("HNX_ENDPOINT_LAKE_CATALOG", REMOTE_CATALOG)
    kw = {"warehouse": "lake", "allow_plaintext": True,
          "domain": "unused", "catalog_client_id": "writer",
          "catalog_token_url": "https://idp.example.com/token",
          "catalog_client_secret": "secret:lake-writer/client"}  # fmt: skip
    with pytest.raises(LakeError, match="https only"):
        make_clients(**kw)


def test_a_catalog_client_is_whole_and_never_beside_a_fixed_token():
    with pytest.raises(AdapterConfigError, match="together"):
        make_clients(warehouse="lake", catalog_client_id="writer")
    with pytest.raises(AdapterConfigError, match="in place of"):
        make_clients(warehouse="lake", catalog_credential="secret:a/b", catalog_client_id="w",
                     catalog_token_url="https://idp.example.com/token",
                     catalog_client_secret="secret:a/c")  # fmt: skip


def test_no_token_no_commit(idp, monkeypatch):
    with FakeLab() as lab:
        monkeypatch.setenv("HNX_ENDPOINT_LAKE_QUERY", lab.url)
        monkeypatch.setenv("HNX_ENDPOINT_LAKE_CATALOG", lab.url)
        monkeypatch.setenv("HNX_SECRET_LAKE_WRITER_CLIENT", VALUE)
        kw = {"domain": "unused", "warehouse": "lab", "namespace": "t_client"}
        make_lake(**kw)  # the tables, on a catalog without sign-in
        lake = make_lake(
            **kw,
            ensure=False,
            catalog_client_id="writer",
            catalog_token_url=idp.url + "/token",
            catalog_client_secret="secret:lake-writer/client",
        )
        idp.token_status, before = 503, len(lab.statements)
        row = {"time": "2026-03-01T08:00:00Z", "uid": "u1", "tlp": "amber", "class_uid": 3002,
               "category_uid": 3, "activity_id": 1, "severity_id": 1, "user_name": "u"}  # fmt: skip
        with pytest.raises(LakeError, match="catalog sign-in"):
            lake.write_batch("authentication", [row], idempotency_key="k1")
        assert lab.statements[before:] == []
