# SPDX-License-Identifier: Apache-2.0
"""The broker role's honeytoken settings (ADR-0047 decision 10): the digest set and the
manifest's block come together, and only the broker reads the set."""

from __future__ import annotations

from pathlib import Path

import yaml
from test_control_plane_roles import BROKER, ROLES, _here_registry, _manifest, _refusals

TASKS = ROLES / "broker/tasks"
BLOCK = {
    "digests_file": "broker.digests.json",
    "digest_key": "DECOY_KEY",
    "canary_zone": "canary.example.com",
}
REFS = {**BROKER["broker_secret_refs"], "DECOY_KEY": "secret:broker/decoy-key"}


def _with_block(tmp_path, **block):
    base = _manifest(tmp_path, "lab-broker-proof")
    doc = yaml.safe_load(Path(base).read_text(encoding="utf-8"))
    doc["honeytokens"] = {**BLOCK, **block}
    path = tmp_path / "decoys.yml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return str(path)


def test_the_set_is_installed_for_the_broker_alone():
    tasks = yaml.safe_load((TASKS / "manifest.yml").read_text())
    [task] = [t for t in tasks if t["name"] == "Install the honeytoken digest set"]
    copy = task["ansible.builtin.copy"]
    assert (copy["owner"], copy["mode"]) == ("{{ broker_user }}", "0400")
    assert task["no_log"] is True and task["diff"] is False
    assert "broker_digest_file" in (TASKS / "main.yml").read_text()


def test_the_set_and_the_block_come_together(tmp_path):
    plain = {
        **BROKER,
        "broker_manifest": _manifest(tmp_path, "lab-broker-proof"),
        "hnx_registry_file": _here_registry(tmp_path),
    }
    good = {
        **plain,
        "broker_manifest": _with_block(tmp_path),
        "broker_secret_refs": REFS,
        "broker_honeytoken_digests": "/srv/site/broker.digests.json",
    }
    _refusals(tmp_path, "broker", good, [
        {"broker_honeytoken_digests": ""},
        {"broker_manifest": plain["broker_manifest"]},
        {"broker_secret_refs": BROKER["broker_secret_refs"]},
    ])  # fmt: skip
