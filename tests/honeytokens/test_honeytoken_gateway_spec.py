# SPDX-License-Identifier: Apache-2.0
"""The gateway spec's ``honeytokens`` block (ADR-0047 decision 10): absent by default, whole or
refused, and nothing else of the render moves."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext.generators import llm_gateway as gen

FIXTURES = Path(__file__).resolve().parents[1] / "roles" / "fixtures" / "gateway"
BLOCK = {
    "digests_file": "gateway.digests.json",
    "digest_key": "secret:gateway/honeytoken-digest-key",
    "canary_zone": "canary.example.com",
}


def spec(tmp_path: Path, block=None):
    shutil.copy(FIXTURES / "model_roles.json", tmp_path / "model_roles.json")
    doc = yaml.safe_load((FIXTURES / "gateway.yml").read_text())
    if block is not None:
        doc["honeytokens"] = block
    path = tmp_path / "gateway.yml"
    path.write_text(yaml.safe_dump(doc))
    return gen.load_spec(path)


def neutral(loaded) -> dict:
    return json.loads(gen.render(loaded)["gateway/gateway.json"])


def test_the_block_adds_its_three_settings_and_changes_nothing_else(tmp_path):
    plain = neutral(spec(tmp_path))
    assert "honeytokens" not in plain
    with_block = neutral(spec(tmp_path, BLOCK))
    assert with_block.pop("honeytokens") == {
        "digests_file": "gateway.digests.json",
        "digest_key_env": "HNX_SECRET_GATEWAY_HONEYTOKEN_DIGEST_KEY",
        "canary_zone": "canary.example.com",
    }
    assert with_block == plain


@pytest.mark.parametrize(
    "block",
    [
        {},
        None.__class__,
        {k: v for k, v in BLOCK.items() if k != "digest_key"},
        BLOCK | {"extra": 1},
        BLOCK | {"digests_file": "../x.digests.json"},
        BLOCK | {"digests_file": "gateway.json"},
        BLOCK | {"canary_zone": "canary"},
        BLOCK | {"digest_key": "a-literal-value"},
        BLOCK | {"digest_key": "secret:gateway/admin-key"},
    ],
)
def test_a_half_set_or_unsafe_block_is_refused(tmp_path, block):
    with pytest.raises(gen.GatewaySpecError):
        spec(tmp_path, "on" if block is None.__class__ else block)


def test_the_audit_refuses_a_config_whose_block_is_not_the_specs(tmp_path):
    loaded = spec(tmp_path, BLOCK)
    doc = neutral(loaded)
    assert gen._neutral_spec_problems(doc, loaded) == []
    del doc["honeytokens"]
    assert any("honeytokens" in p for p in gen._neutral_spec_problems(doc, loaded))
