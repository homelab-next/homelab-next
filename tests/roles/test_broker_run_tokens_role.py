# SPDX-License-Identifier: Apache-2.0
"""The broker role's run token keys (ADR-0047 decision 5): each name the manifest gives needs a
secret reference, or the broker would not start."""

from __future__ import annotations

from pathlib import Path

import yaml
from test_control_plane_roles import BROKER, _here_registry, _manifest, _refusals


def test_a_run_token_key_needs_a_secret_reference(tmp_path):
    base = Path(_manifest(tmp_path, "lab-broker-proof"))
    doc = yaml.safe_load(base.read_text(encoding="utf-8"))
    doc["run_token_keys"] = {"k1": "RUN_TOKEN_A"}
    path = tmp_path / "keys.yml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    refs = {**BROKER["broker_secret_refs"], "RUN_TOKEN_A": "secret:broker/run-token-a"}
    good = {
        **BROKER,
        "broker_manifest": str(path),
        "broker_secret_refs": refs,
        "hnx_registry_file": _here_registry(tmp_path),
    }
    _refusals(tmp_path, "broker", good, [{"broker_secret_refs": BROKER["broker_secret_refs"]}])
