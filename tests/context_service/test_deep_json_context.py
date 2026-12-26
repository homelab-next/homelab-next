# SPDX-License-Identifier: Apache-2.0
"""JSON nested too deeply for the parser raises ``RecursionError``, not ``ValueError``: the context
service, its document source and its command line treat it as they treat other bad JSON."""

from __future__ import annotations

import io
import ipaddress
import json
import threading
import urllib.error
import urllib.request
from types import SimpleNamespace

import pytest

from homelabnext.context_service import cli, docsource, server

LOOP = str(ipaddress.IPv4Address(0x7F000001))
DEEP = b"[" * 60_000  # far past the parser's depth


def test_a_deeply_nested_request_body_is_not_json():
    routes = SimpleNamespace(service=SimpleNamespace(cfg=SimpleNamespace(max_body_bytes=1 << 20)))
    srv = server.make_server(routes, LOOP, 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    req = urllib.request.Request(
        f"http://{LOOP}:{srv.server_address[1]}/v1/query", data=DEEP, method="POST"
    )
    try:
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(req, timeout=5)
        assert refused.value.code == 400
        assert json.load(refused.value) == {"error": "the body is not JSON"}
    finally:
        srv.shutdown()
        srv.server_close()


def test_a_deeply_nested_answer_of_a_document_store_is_not_json():
    opener = SimpleNamespace(open=lambda *_a, **_kw: io.BytesIO(DEEP))
    source = SimpleNamespace(name="docs", timeout=1)
    with pytest.raises(docsource.SourceError, match="answer is not JSON"):
        docsource._get(source, opener, "http://store.invalid/", {})


def test_a_deeply_nested_error_answer_of_the_service_is_empty(monkeypatch):
    def refuse(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 503, "no", {}, io.BytesIO(DEEP))

    monkeypatch.setattr(urllib.request, "urlopen", refuse)
    assert cli._post(SimpleNamespace(port=1), "/v1/check", {}, 1) == (503, {})


def test_a_deeply_nested_answer_of_the_service_is_reported(monkeypatch, capsys):
    class Answer(io.BytesIO):
        status = 200

    monkeypatch.setattr(urllib.request, "urlopen", lambda *_a, **_kw: Answer(DEEP))
    monkeypatch.setattr(cli, "load", lambda _path: SimpleNamespace(port=1))
    assert cli.main(["check"], {}) == 2
    assert json.loads(capsys.readouterr().out) == {
        "ok": False,
        "error": "unreachable (RecursionError)",
    }
