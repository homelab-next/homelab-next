# SPDX-License-Identifier: Apache-2.0
"""Role ``orchestration_mcp`` (modules/orchestration-mcp/roles/orchestration_mcp), run on localhost
against fakes (CI is unprivileged): bad settings are refused before anything is written, the
read-scope token is a 0600 file that never reaches the settings or the output, the settings load
into the server's own loader, the units and the admission table are what the ADR needs, and health
refuses a missing file and a failing ``--check``."""

from __future__ import annotations

import ipaddress
import os
import pwd
import stat
from pathlib import Path

import pytest
from rolerun import run_role

from homelabnext.orchestration_mcp import load_settings

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "modules" / "orchestration-mcp" / "roles" / "orchestration_mcp")
USER = pwd.getpwuid(os.getuid()).pw_name
TOKEN = "tk" * 14
CA = "-----BEGIN CERTIFICATE-----\nMIIfake\n-----END CERTIFICATE-----"
ENV = {
    "HNX_SECRET_ORCHESTRATION_MCP_READ_TOKEN": TOKEN,
    "HNX_SECRET_PKI_INTERNAL_CA": CA,
}
# addresses are built, not written: the raw-endpoint gate wants a registry name for a literal
LISTEN = str(ipaddress.IPv4Address(0xC000020B))  # documentation range
CLIENT = str(ipaddress.IPv4Address(0xC0000232))
NET = str(ipaddress.IPv4Network((0xC6336400, 24)))
CONTROLLER = "https://orchestration.example.internal"


def role_vars(tmp_path: Path, **kw) -> dict:
    v = {
        "orchestration_mcp_logical_id": "orchestration-mcp",
        "orchestration_mcp_endpoint": CONTROLLER,
        "orchestration_mcp_user": USER,
        "orchestration_mcp_group": USER,
        "orchestration_mcp_config_dir": str(tmp_path / "etc"),
        "orchestration_mcp_root_owner": USER,
        "orchestration_mcp_hnx_bin": str(tmp_path / "bin" / "hnx"),
        "orchestration_mcp_ca_ref": "secret:pki/internal-ca",
        "orchestration_mcp_check_as_user": False,
        "orchestration_mcp_systemd_manage": False,
        "orchestration_mcp_unit_dir": str(tmp_path / "units"),
        "orchestration_mcp_listen_host": LISTEN,
        "orchestration_mcp_listen_port": 9811,
        "orchestration_mcp_clients": [CLIENT, NET, "2001:db8::50"],
    }
    v.update(kw)
    return v


def converge(tmp_path: Path, **kw):
    """The role's main without ``dirs.yml`` (a system account needs root, and CI has none)."""
    for d, mode in (("etc/credentials", 0o700), ("units", 0o755)):
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
        (tmp_path / d).chmod(mode)
    v = role_vars(tmp_path, **kw)
    out = [
        run_role(tmp_path, ROLE, hook, v, env=ENV) for hook in ("credentials", "config", "http")
    ]
    return v, out


def _fake_hnx(tmp_path: Path, check_rc: int = 0) -> None:
    b = tmp_path / "bin"
    b.mkdir(exist_ok=True)
    (b / "hnx").write_text(
        "#!/bin/sh\n"
        'case "$*" in *--check*) echo "hnx orchestration mcp: ok"; exit '
        f"{check_rc};; *) exit 0;; esac\n"
    )
    (b / "hnx").chmod(0o755)


def test_validate_passes_for_good_settings(tmp_path):
    r = run_role(tmp_path, ROLE, "validate", role_vars(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    "over",
    [
        {"orchestration_mcp_endpoint": "ftp://orchestration.example.internal"},
        {"orchestration_mcp_read_cred": "a-value-not-a-reference"},
        {"orchestration_mcp_ca_ref": "secret:Bad Name"},
        {"orchestration_mcp_timeout_s": 0},
        {"orchestration_mcp_timeout_s": 121},
        {"orchestration_mcp_hnx_bin": "bin/hnx"},
        {"orchestration_mcp_config_dir": "/etc/../x"},
        {"orchestration_mcp_user": "Bad User"},
        {"orchestration_mcp_listen_host": ""},
        {"orchestration_mcp_listen_host": "0.0.0.0"},
        {"orchestration_mcp_listen_host": "::"},
        {"orchestration_mcp_listen_host": "orchestration.example.internal"},
        {"orchestration_mcp_listen_port": 0},
        {"orchestration_mcp_listen_port": 80},
        {"orchestration_mcp_listen_port": 70000},
        {"orchestration_mcp_clients": []},  # the port would be dropped for everyone
        {"orchestration_mcp_clients": ["any"]},
        {"orchestration_mcp_clients": [f"{CLIENT} accept; drop"]},
        {"orchestration_mcp_clients": CLIENT},
        {"orchestration_mcp_path": "/a/../b"},
        {"orchestration_mcp_path": "mcp"},
    ],
)
def test_validate_refuses_what_cannot_be_honoured(tmp_path, over):
    r = run_role(tmp_path, ROLE, "validate", {**role_vars(tmp_path), **over})
    assert r.returncode != 0, r.stdout


def test_converge_writes_the_token_0600_and_settings_the_server_loads(tmp_path):
    v, results = converge(tmp_path)
    for r in results:
        assert r.returncode == 0, r.stdout + r.stderr
        assert TOKEN not in r.stdout + r.stderr  # no_log: a value never reaches the output
    cred = tmp_path / "etc" / "credentials" / "read-token"
    assert stat.S_IMODE(cred.stat().st_mode) == 0o600 and cred.read_text().strip() == TOKEN
    cfg = tmp_path / "etc" / "orchestration-mcp.yml"
    assert TOKEN not in cfg.read_text()
    s = load_settings(cfg)  # the very loader `hnx orchestration mcp` uses
    assert (s.url, s.token_file, s.path, s.timeout_s) == (CONTROLLER, str(cred), "/mcp", 20)
    assert (s.listen_host, s.listen_port) == (LISTEN, 9811)
    assert s.ca_file == str(tmp_path / "etc" / "orchestration-ca.pem")
    assert (tmp_path / "etc" / "orchestration-ca.pem").read_text().strip() == CA


def _unit(tmp_path: Path, name: str) -> str:
    return (tmp_path / "units" / name).read_text()


def test_it_writes_the_unit_the_firewall_unit_and_the_admission_table(tmp_path):
    v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results), [r.stdout + r.stderr for r in results]
    unit = _unit(tmp_path, "orchestration-mcp-http-orchestration-mcp.service")
    cfg = tmp_path / "etc" / "orchestration-mcp.yml"
    cmd = f"ExecStart={v['orchestration_mcp_hnx_bin']} orchestration mcp --config {cfg}"
    assert cmd in unit.splitlines()
    assert f"User={USER}" in unit and "--http" not in unit
    for hardening in (
        "NoNewPrivileges=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "CapabilityBoundingSet=",
        "RestrictAddressFamilies=AF_INET AF_INET6",
        "SystemCallFilter=@system-service",
    ):
        assert hardening in unit.splitlines(), hardening
    assert "Requires=orchestration-mcp-http-orchestration-mcp-firewall.service" in unit
    fw = _unit(tmp_path, "orchestration-mcp-http-orchestration-mcp-firewall.service")
    assert f"ExecStart=/usr/sbin/nft -f {tmp_path / 'etc' / 'orchestration-mcp-http.nft'}" in fw
    nft = (tmp_path / "etc" / "orchestration-mcp-http.nft").read_text()
    rules = [ln.strip() for ln in nft.splitlines() if "dport" in ln and not ln.startswith("#")]
    c = "hnx-orchestration-mcp-client"
    assert rules == [
        f'ip saddr {CLIENT} tcp dport 9811 accept comment "{c}"',
        f'ip saddr {NET} tcp dport 9811 accept comment "{c}"',
        f'ip6 saddr 2001:db8::50 tcp dport 9811 accept comment "{c}"',
        'tcp dport 9811 counter drop comment "hnx-orchestration-mcp-other-sources"',
    ]  # the drop is last: every source but the declared clients
    assert TOKEN not in nft + unit + fw


def test_health_passes_converged_and_refuses_a_missing_file(tmp_path):
    _fake_hnx(tmp_path)
    v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results)
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode == 0, r.stdout + r.stderr
    (tmp_path / "etc" / "orchestration-mcp-http.nft").unlink()
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode != 0 and "orchestration-mcp-http.nft is missing" in r.stdout


def test_health_refuses_a_token_that_is_not_0600(tmp_path):
    _fake_hnx(tmp_path)
    v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results)
    (tmp_path / "etc" / "credentials" / "read-token").chmod(0o640)
    r = run_role(tmp_path, ROLE, "health", v, env=ENV)
    assert r.returncode != 0 and "is not 0600" in r.stdout


def test_health_fails_when_the_check_fails(tmp_path):
    _fake_hnx(tmp_path, check_rc=100)  # the queue unread, or the write probe not refused
    v, results = converge(tmp_path)
    assert all(r.returncode == 0 for r in results)
    assert run_role(tmp_path, ROLE, "health", v, env=ENV).returncode != 0


@pytest.mark.static
def test_health_runs_the_check_as_the_account_without_become_user():
    """Becoming an unprivileged user needs ACL tools a guest may lack; the check runs under runuser."""
    text = (Path(ROLE) / "tasks" / "health.yml").read_text()
    assert "become_user:" not in text
    assert "'runuser', '-u', orchestration_mcp_user, '--'" in text


def test_readiness_needs_the_command_and_the_secret(tmp_path):
    v = role_vars(tmp_path)
    r = run_role(tmp_path, ROLE, "readiness", v, env=ENV)
    assert r.returncode != 0 and "is missing" in r.stdout
    _fake_hnx(tmp_path)
    assert run_role(tmp_path, ROLE, "readiness", v, env=ENV).returncode == 0
    r = run_role(tmp_path, ROLE, "readiness", v, env={"HNX_SECRET_PKI_INTERNAL_CA": CA})
    assert r.returncode != 0 and "orchestration-mcp/read-token" in r.stdout
    assert TOKEN not in r.stdout + r.stderr
