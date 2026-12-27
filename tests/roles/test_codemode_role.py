# SPDX-License-Identifier: Apache-2.0
"""Role ``codemode`` (modules/codemode/roles/codemode), run on localhost (CI is unprivileged): no
action list and bad inputs are refused before anything is written, the unit carries the listed
actions, the firewall table closes all four users and opens only the broker's SSH port to the two
link users, and the inbound key is restricted to the one command."""

from __future__ import annotations

import os
import pwd
from pathlib import Path

import pytest
from rolerun import fake, run_role

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "codemode" / "roles" / "codemode")
USER = pwd.getpwuid(os.getuid()).pw_name
KEY = "ssh-ed25519 " + "A" * 68 + " broker-handler"
BROKER = "192.0.2.10"  # no-raw-endpoint: allow a documentation address, nothing connects


def role_vars(tmp_path: Path, **kw) -> dict:
    index = tmp_path / "index-src" / "operator"
    index.mkdir(parents=True, exist_ok=True)
    (index / "search.json").write_text("{}\n")
    v = {
        "codemode_logical_id": "codemode",
        "codemode_broker_address": BROKER,
        "codemode_broker_host_key": BROKER + " ssh-ed25519 " + "B" * 68,
        "codemode_index_src": str(tmp_path / "index-src"),
        "codemode_allow_actions": ["service.status"],
    }
    v.update(kw)
    return v


@pytest.mark.parametrize(
    "over",
    [{}, {"codemode_read_tier_only": True, "codemode_allow_actions": []}],
)
def test_validate_passes(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, **over))
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "over",
    [
        {"codemode_allow_actions": []},  # neither list nor read tier
        {"codemode_allow_actions": ["codemode.execute"]},
        {"codemode_allow_actions": ["service.status --executor test-fake"]},
        {"codemode_allow_actions": "service.status"},
        {"codemode_broker_address": "broker.example.com"},
        {"codemode_broker_sandbox_login": "hnx-codemode"},
        {"codemode_sandbox_key_ref": "secret:codemode/runner-key"},
        {"codemode_sandbox_link_user": "hnx-cm-run"},
        {"codemode_user": "root"},
        {"codemode_inbound_keys": [KEY]},  # a key with no address it comes from
        {"codemode_inbound_keys": ["no-pty " + KEY], "codemode_inbound_from": [BROKER]},
        {"codemode_inbound_keys": [KEY], "codemode_inbound_from": ["0.0.0.0/0"]},
        {"codemode_run_dir": "/var/lib/x"},
    ],
)
def test_validate_refuses(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path, **over))
    assert r.returncode != 0, r.stdout


def test_the_rendered_unit_table_and_key(tmp_path):
    sshd = fake(tmp_path / "sshd", "pass\n")
    for d in ("etc", "units", "data"):
        (tmp_path / d).mkdir()
    v = role_vars(
        tmp_path,
        codemode_user=USER,
        codemode_inbound_user="root",
        codemode_config_dir=str(tmp_path / "etc"),
        codemode_unit_dir=str(tmp_path / "units"),
        codemode_data_root=str(tmp_path / "data"),
        codemode_root_owner=USER,
        codemode_sshd_cli=str(sshd),
        codemode_sshd_dropin=str(tmp_path / "sshd.conf"),
        codemode_systemd_manage=False,
        codemode_inbound_keys=[KEY],
        codemode_inbound_from=[BROKER],
    )
    for hook in ("firewall", "inbound"):
        r = run_role(tmp_path, ROLE, hook, v)
        assert r.returncode == 0, r.stdout + r.stderr
    v = {**v, "codemode_uid": "4001", "codemode_inbound_uid": "4002"}
    r = run_role(tmp_path, ROLE, "config", v)
    assert r.returncode == 0, r.stdout + r.stderr

    unit = (tmp_path / "units" / "hnx-codemode.service").read_text()
    assert "--allow-uid 4002 --relay-uid 4001" in unit
    assert "--allow-action service.status" in unit and "--read-tier-only" not in unit
    assert "test-fake" not in unit and "--executor bubblewrap" in unit
    assert "BindReadOnlyPaths=/run/user/4001" in unit
    assert (tmp_path / "units" / "user-4001.slice.d" / "50-hnx-codemode.conf").is_file()
    assert (tmp_path / "etc" / "index" / "operator" / "search.json").is_file()

    nft = (tmp_path / "etc" / "codemode.nft").read_text()
    rules = [ln.strip() for ln in nft.splitlines() if ln.strip().startswith("meta skuid")]
    accepts = [r for r in rules if " accept " in r]
    assert [r.split('"')[1] for r in accepts] == ["hnx-cm-run", "hnx-cm-box"]
    assert all("ip daddr " + BROKER + " tcp dport 22" in r for r in accepts)
    closed = [r.split('"')[1] for r in rules if " reject " in r]
    assert closed == [USER, "root", "hnx-cm-run", "hnx-cm-box"]
    assert rules[: len(accepts)] == accepts  # every accept stands before the rejects

    keys = (tmp_path / "data" / "inbound" / ".ssh" / "authorized_keys").read_text()
    assert keys.splitlines()[-1] == (
        f'restrict,from="{BROKER}",command="/usr/bin/socat -t 600 STDIO '
        f'UNIX-CONNECT:/run/hnx-codemode/runner.sock" {KEY}'
    )
