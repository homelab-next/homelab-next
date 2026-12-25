# SPDX-License-Identifier: Apache-2.0
"""JSON nested too deeply for the parser raises ``RecursionError``, not ``ValueError``: every place
in the lake that reads another process's answer refuses it as it refuses other bad JSON."""

from __future__ import annotations

import io
import ipaddress
import urllib.error
from types import SimpleNamespace

import pytest

import homelabnext.conform.adapters.lake as adapter
from homelabnext.lake import blue_planner, defence_probes, explain, rest_catalog
from homelabnext.lake.errors import LakeError

DEEP = "[" * 60_000  # far past the parser's depth


LOOP = str(ipaddress.IPv4Address(0x7F000001))
URL = f"http://{LOOP}:9"  # never dialled: each client gets a stand-in opener


def too_deep(*_a, **_kw):
    raise RecursionError


@pytest.fixture
def clients(monkeypatch):
    """The lake's engine and catalog clients, each answering with what the test hands it."""
    monkeypatch.setenv("HNX_ENDPOINT_LAKE_QUERY", URL)
    monkeypatch.setenv("HNX_ENDPOINT_LAKE_CATALOG", URL)
    engine, catalog = adapter.make_clients(domain="example.internal", warehouse="w")

    def answering(client, open_):
        monkeypatch.setattr(client, "_opener", SimpleNamespace(open=open_))
        return client

    return SimpleNamespace(
        engine=lambda open_: answering(engine, open_),
        catalog=lambda open_: answering(catalog, open_),
    )


def deep_reply(*_a, **_kw):
    return io.BytesIO(DEEP.encode())


def test_a_deeply_nested_engine_reply_is_not_json(clients):
    with pytest.raises(LakeError, match="reply is not JSON"):
        clients.engine(deep_reply)._request(f"{URL}/v1/statement", b"SELECT 1")


def test_a_deeply_nested_catalog_reply_is_not_json(clients):
    with pytest.raises(LakeError, match="reply is not JSON"):
        clients.catalog(deep_reply)._call("GET", "/v1/config")


def test_a_deeply_nested_catalog_error_body_keeps_the_status(clients, monkeypatch):
    def refuse(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 500, "no", {}, io.BytesIO(b"[["))

    # the body read is short: only an interpreter with a low recursion limit can fail on it
    catalog = clients.catalog(refuse)
    monkeypatch.setattr(rest_catalog, "json", SimpleNamespace(loads=too_deep))
    with pytest.raises(LakeError, match="HTTP 500"):
        catalog._call("GET", "/v1/config")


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
