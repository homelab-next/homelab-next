# SPDX-License-Identifier: Apache-2.0
"""JSON nested too deeply for the parser raises ``RecursionError``, not ``ValueError``: every place
that reads a request or another process's answer refuses it as it refuses JSON that is not JSON."""

from __future__ import annotations

import io
import ipaddress
import json
import threading
import urllib.error
import urllib.request
from types import SimpleNamespace

import pytest

from homelabnext import backups_mcp, cases_mcp, clients_mcp, dns_mcp, facts_mcp, ghidra_mcp
from homelabnext.mcp import cli
from homelabnext.metrics_mcp import MetricsStore, Settings, ToolError, make_http_server

LOOP = str(ipaddress.IPv4Address(0x7F000001))
DEEP = b"[" * 60_000  # under the request body cap, far past the parser's depth


def answer(*_a, **_kw):
    return io.BytesIO(DEEP)


def settings(**kw):
    return SimpleNamespace(timeout_s=1, max_bytes=1 << 20, **kw)


def bare(cls, **attrs):
    """A reader with only what its one request needs."""
    obj = object.__new__(cls)
    obj.__dict__.update(attrs)
    return obj


def test_a_deeply_nested_request_is_a_parse_error():
    server = make_http_server(LOOP, 0, "/mcp", 5, lambda _msg: None, name="t")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    req = urllib.request.Request(
        f"http://{LOOP}:{server.server_address[1]}/mcp",
        data=DEEP,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with pytest.raises(urllib.error.HTTPError) as refused:
            urllib.request.urlopen(req, timeout=5)
        assert refused.value.code == 400
        assert json.load(refused.value)["error"] == {"code": -32700, "message": "parse error"}
    finally:
        server.shutdown()
        server.server_close()


def test_a_deeply_nested_answer_of_the_metrics_store_is_not_json():
    store = MetricsStore(
        Settings(store_url="http://store.invalid", listen_host=LOOP, listen_port=0),
        opener=answer,
    )
    with pytest.raises(ToolError, match="did not answer JSON"):
        store._get("/api/v1/query", {})


def test_a_deeply_nested_answer_of_a_hypervisor_is_not_json():
    reader = bare(
        backups_mcp.BackupOutcomes, s=settings(), _tok={"alpha": "t"}, _open={"alpha": answer}
    )
    node = SimpleNamespace(name="alpha", url="https://node.invalid")
    with pytest.raises(ToolError, match="did not answer JSON"):
        reader._get(node, "/version")


@pytest.mark.parametrize(
    ("cls", "attrs", "call"),
    [
        (
            cases_mcp.CaseStore,
            {"s": settings(url="https://cases.invalid"), "_tok": "t", "_open": answer},
            lambda r: r._get("/alerts/1"),
        ),
        (
            clients_mcp.ClientTable,
            {
                "s": settings(controller_url="https://net.invalid", api_prefix="", key_file=""),
                "_open": answer,
            },
            lambda r: r._get("/sites"),
        ),
    ],
)
def test_a_deeply_nested_answer_of_a_product_is_not_json(monkeypatch, cls, attrs, call):
    monkeypatch.setattr(clients_mcp, "_key", lambda _f: "k")
    with pytest.raises(ToolError, match="did not answer JSON"):
        call(bare(cls, **attrs))


def test_a_deeply_nested_answer_of_a_name_server_is_not_json():
    reader = bare(dns_mcp.DnsStats, s=settings(), _tokens={"ns": "t"}, _open={"ns": answer})
    node = SimpleNamespace(name="ns", url="https://ns.invalid")
    with pytest.raises(ToolError, match="did not answer JSON"):
        reader._get(node, {})


def test_a_deeply_nested_controller_answer_and_schedule_file_are_not_json():
    reader = bare(
        facts_mcp.Facts,
        s=SimpleNamespace(schedule_file="s.json"),
        _get=lambda *_a: DEEP,
        _file=lambda *_a: DEEP,
    )
    with pytest.raises(ToolError, match="not JSON"):
        reader._controller_json("/jobs")
    with pytest.raises(ToolError, match="not JSON"):
        reader._schedule("HEAD")


def test_a_deeply_nested_results_file_is_skipped(tmp_path):
    (tmp_path / "summary.json").write_bytes(DEEP)
    (tmp_path / "rows.jsonl").write_bytes(DEEP + b'\n{"a": 1}\n')
    assert ghidra_mcp._json_file(str(tmp_path), "summary.json") is None
    assert list(ghidra_mcp._lines(str(tmp_path), "rows.jsonl", 10)) == [{"a": 1}]


def test_deeply_nested_call_arguments_are_not_valid_json(capsys):
    assert cli.main(["call", "find_services", "--args", DEEP.decode()]) == 2
    assert "--args is not valid JSON" in capsys.readouterr().err
