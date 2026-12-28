# SPDX-License-Identifier: Apache-2.0
"""The rotation drill against a throwaway server of the pinned release: rotate, the way back,
rotate again and finish, on the real store's API (check-and-set, custom metadata, destroy, the
mount's version limit) with stand-in verifiers.

The server, and which release of it counts: ``secret_store_support``."""

from __future__ import annotations

import datetime
import json
import sys
from pathlib import Path

import pytest
from secret_store_support import (
    ROOT,
    init,
    ok,
    pinned_binary,
    running_server,
    unseal,
    wait_versioned,
)

from homelabnext.secretseed.cli import main

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay"))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "secretseed"))
from test_secret_rotate import Verifier

NOW = datetime.datetime(2026, 6, 1, tzinfo=datetime.UTC)
NAME = "drill/gateway-key"


@pytest.fixture
def server(tmp_path, short_sock_dir):
    with running_server(
        pinned_binary(), tmp_path / "store", short_sock_dir / "a.sock", "drill"
    ) as s:
        yield s


def test_a_drill_passes_against_the_real_store(server, tmp_path, monkeypatch):
    sock = server.sock
    keys, root = init(sock)
    unseal(sock, keys)
    ok(sock, "POST", "sys/mounts/secret", {"type": "kv", "options": {"version": "2"}}, root)
    wait_versioned(sock, "secret", root)
    host, port = server.tcp
    monkeypatch.setenv("BAO_ADDR", f"http://{host}:{port}")
    monkeypatch.setenv("BAO_TOKEN", str(root))

    def current() -> str:
        return ok(sock, "GET", f"secret/data/{NAME}", token=root)["data"]["data"]["value"]

    with Verifier() as gateway:
        spec, record = tmp_path / "secrets.yml", tmp_path / "drills.json"
        spec.write_text(
            "secrets_version: " + "1\n"
            'rules: [{match: "drill/*", kind: token}]\n'
            f"drill: [{NAME}]\n"
            f'probes: [{{match: {NAME}, verifier: "service:llm-gateway", url: "{gateway.url}"}}]\n'
        )

        def drill(step: str) -> int:
            args = ["drill", step, "--spec", spec, "--registry", ROOT / "examples/services.yml"]
            args += ["--record", record, "--site", spec]
            return main([str(a) for a in args], now=NOW)

        assert drill("run") == 100  # created
        for step, code in (("run", 0), ("verify", 100), ("verify", 100), ("verify", 0)):
            gateway.accept = {current()}  # the deploy
            assert drill(step) == code

    entry = json.loads(record.read_text())["entries"][-1]
    assert entry["result"] == "passed" and set(entry["checks"].values()) == {"passed"}
    meta = ok(sock, "GET", f"secret/metadata/{NAME}", token=root)["data"]
    versions = meta["versions"]
    assert meta["current_version"] == 4
    assert [versions[n]["destroyed"] for n in "1234"] == [True, True, True, False]
    assert meta["custom_metadata"]["drill_made"] == "yes"
    assert "drill_stage" not in meta["custom_metadata"]
