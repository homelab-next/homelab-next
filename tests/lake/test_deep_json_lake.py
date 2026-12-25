# SPDX-License-Identifier: Apache-2.0
"""JSON nested too deeply for the parser raises ``RecursionError``, not ``ValueError``: every place
in the lake that reads another process's answer refuses it as it refuses other bad JSON."""

from __future__ import annotations

import io
import urllib.error
from types import SimpleNamespace

import pytest

from homelabnext.lake import blue_planner, defence_probes, explain, rest_catalog, trino_http
from homelabnext.lake.errors import LakeError

DEEP = "[" * 60_000  # far past the parser's depth


def opener(open_):
    return SimpleNamespace(open=open_)


def too_deep(*_a, **_kw):
    raise RecursionError


def test_a_deeply_nested_trino_reply_is_not_json():
    engine = trino_http.TrinoHTTP(
        "http://engine.invalid:8080",
        user="test",
        opener=opener(lambda *_a, **_kw: io.BytesIO(DEEP.encode())),
    )
    with pytest.raises(LakeError, match="reply is not JSON"):
        engine._request("http://engine.invalid:8080/v1/statement", b"SELECT 1")


def catalog(open_):
    return rest_catalog.RestCatalog(
        "http://catalog.invalid:8181", warehouse="w", opener=opener(open_)
    )


def test_a_deeply_nested_catalog_reply_is_not_json():
    with pytest.raises(LakeError, match="reply is not JSON"):
        catalog(lambda *_a, **_kw: io.BytesIO(DEEP.encode()))._call("GET", "/v1/config")


def test_a_deeply_nested_catalog_error_body_keeps_the_status(monkeypatch):
    def refuse(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 500, "no", {}, io.BytesIO(b"[["))

    # the body read is short: only an interpreter with a low recursion limit can fail on it
    monkeypatch.setattr(rest_catalog, "json", SimpleNamespace(loads=too_deep))
    with pytest.raises(LakeError, match="HTTP 500"):
        catalog(refuse)._call("GET", "/v1/config")


def test_a_deeply_nested_explain_answer_is_not_in_the_expected_form():
    with pytest.raises(LakeError, match="not in the expected form"):
        explain.read_plan([{"Query Plan": DEEP}])


def test_a_deeply_nested_draft_is_not_valid_json(monkeypatch):
    # the reply is capped: only an interpreter with a low recursion limit can fail on it
    monkeypatch.setattr(blue_planner, "json", SimpleNamespace(loads=too_deep))
    assert blue_planner.accept_draft('{"title": 1}') == (None, "the reply is not valid JSON")


def test_a_deeply_nested_probe_reply_carries_no_version():
    assert defence_probes.extract({"json": "version"}, DEEP, {}) == ""


def test_a_deeply_nested_inventory_reply_is_not_a_query_reply():
    with pytest.raises(ValueError, match="not a query reply"):
        defence_probes.inventory_rows({"product": "p", "version": "v"}, DEEP)
