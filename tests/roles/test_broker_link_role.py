# SPDX-License-Identifier: Apache-2.0
"""Role ``broker_link`` (ansible/roles/broker_link), run on localhost without root (accounts and the
socket are not touched): it writes the two units under the given name, the key as an owner-only file that
never reaches the output, the pinned known_hosts and the tmpfiles entry; it refuses a bad host key line,
key reference or socket mode before writing anything."""

from __future__ import annotations

import grp
import os
import pwd
import stat
from pathlib import Path

import pytest
from rolerun import run_role

ROOT = Path(__file__).resolve().parents[2]
ROLE = str(ROOT / "ansible" / "roles" / "broker_link")
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
KEY = "lk" * 14
ENV = {"HNX_SECRET_LINK_TEST_KEY": KEY}
HOST_KEY = "broker.example.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExample0"


def link_vars(tmp_path: Path, **kw) -> dict:
    v = {
        "broker_link_name": "hnx-test-broker",
        "broker_link_host": "broker.example.internal",
        "broker_link_ssh_user": "hnx-test",
        "broker_link_ssh_port": 2222,
        "broker_link_host_key": HOST_KEY,
        "broker_link_key_ref": "secret:link-test/key",
        "broker_link_socket_dir": "/run/hnx-test-broker",
        "broker_link_user": USER,
        "broker_link_group": GROUP,
        "broker_link_state_dir": str(tmp_path / "state"),
        "broker_link_unit_dir": str(tmp_path / "units"),
        "broker_link_tmpfiles_dir": str(tmp_path / "tmpfiles"),
        "broker_link_root_owner": USER,
        "broker_link_accounts": False,
        "broker_link_start": False,
    }
    v.update(kw)
    return v


def converge(tmp_path: Path, **kw):
    for d in ("units", "tmpfiles"):
        (tmp_path / d).mkdir(exist_ok=True)
    return run_role(tmp_path, ROLE, "main", link_vars(tmp_path, **kw), env=ENV)


def test_the_link_writes_both_units_the_key_and_the_pinned_host_key(tmp_path):
    r = converge(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    units = tmp_path / "units"
    sock = (units / "hnx-test-broker.socket").read_text()
    assert "ListenStream=/run/hnx-test-broker/broker.sock" in sock
    assert f"SocketUser={USER}" in sock and f"SocketGroup={GROUP}" in sock
    assert "SocketMode=0660" in sock and "MaxConnections=8" in sock
    svc = (units / "hnx-test-broker@.service").read_text()
    assert "ssh -T -p 2222" in svc and "hnx-test@broker.example.internal" in svc
    assert f"-i {tmp_path}/state/broker.key" in svc
    assert "StrictHostKeyChecking=yes" in svc and "ClearAllForwardings=yes" in svc
    assert "NoNewPrivileges=yes" in svc and "ProtectSystem=strict" in svc
    key = tmp_path / "state" / "broker.key"
    assert stat.S_IMODE(key.stat().st_mode) == 0o400
    assert key.read_text() == KEY + "\n"
    assert KEY not in r.stdout + r.stderr
    assert (tmp_path / "state" / "known_hosts").read_text() == HOST_KEY + "\n"
    conf = (tmp_path / "tmpfiles" / "hnx-test-broker.conf").read_text()
    assert conf == f"d /run/hnx-test-broker 0750 {USER} {GROUP} -\n"


def test_a_second_run_changes_nothing(tmp_path):
    assert converge(tmp_path).returncode == 0
    r = converge(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "changed=0" in r.stdout


def test_check_mode_writes_nothing(tmp_path):
    for d in ("units", "tmpfiles"):
        (tmp_path / d).mkdir()
    r = run_role(tmp_path, ROLE, "main", link_vars(tmp_path), env=ENV, check=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert not (tmp_path / "units" / "hnx-test-broker.socket").exists()


@pytest.mark.parametrize(
    "over",
    [
        {"broker_link_host_key": "no-key-type here"},
        {"broker_link_host_key": HOST_KEY + "\nother ssh-rsa AAAA"},
        {"broker_link_host_key": ""},
        {"broker_link_key_ref": "a-value-not-a-reference"},
        {"broker_link_key_ref": "ref:Bad/Key"},
        {"broker_link_socket_mode": "0666"},
        {"broker_link_socket_mode": "660"},
        {"broker_link_max_connections": 0},
        {"broker_link_ssh_port": 70000},
        {"broker_link_name": "bad name"},
        {"broker_link_host": "host name"},
        {"broker_link_socket_dir": "/run/../etc"},
    ],
)
def test_bad_settings_are_refused_before_anything_is_written(tmp_path, over):
    r = converge(tmp_path, **over)
    assert r.returncode != 0, over
    assert "broker_link" in r.stdout + r.stderr
    assert not (tmp_path / "state").exists()
    assert not list((tmp_path / "units").iterdir())


def test_socket_mode_0600_is_accepted(tmp_path):
    r = converge(tmp_path, broker_link_socket_mode="0600")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SocketMode=0600" in (tmp_path / "units" / "hnx-test-broker.socket").read_text()


def test_a_socket_user_alone_owns_the_socket_and_can_reach_its_directory(tmp_path):
    r = converge(tmp_path, broker_link_socket_user="hnx-agent-one", broker_link_socket_mode="0600")
    assert r.returncode == 0, r.stdout + r.stderr
    sock = (tmp_path / "units" / "hnx-test-broker.socket").read_text()
    assert "SocketUser=hnx-agent-one\n" in sock and "SocketMode=0600\n" in sock
    service = (tmp_path / "units" / "hnx-test-broker@.service").read_text()
    assert f"User={USER}\n" in service  # the relay and its key stay the relay user's
    tmpfiles = (tmp_path / "tmpfiles" / "hnx-test-broker.conf").read_text()
    assert tmpfiles.startswith(f"d /run/hnx-test-broker 0755 {USER} {GROUP} ")


def test_without_a_socket_user_the_directory_stays_closed(tmp_path):
    r = converge(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    tmpfiles = (tmp_path / "tmpfiles" / "hnx-test-broker.conf").read_text()
    assert tmpfiles.startswith(f"d /run/hnx-test-broker 0750 {USER} {GROUP} ")


@pytest.mark.parametrize(
    "over",
    [
        {"broker_link_socket_user": "hnx-agent-one"},  # mode 0660 would let the group in too
        {"broker_link_socket_user": "Bad User", "broker_link_socket_mode": "0600"},
        {
            "broker_link_socket_user": USER,
            "broker_link_socket_mode": "0600",
        },  # the relay's user could read the key
    ],
)
def test_a_bad_socket_user_is_refused_before_anything_is_written(tmp_path, over):
    r = converge(tmp_path, **over)
    assert r.returncode != 0, over
    assert not (tmp_path / "state").exists()


def test_the_sockets_directory_may_be_given_to_another_owner(tmp_path):
    r = converge(
        tmp_path,
        broker_link_socket_user="hnx-agent-one",
        broker_link_socket_mode="0600",
        broker_link_socket_dir_owner="root",
    )
    assert r.returncode == 0, r.stdout + r.stderr
    tmpfiles = (tmp_path / "tmpfiles" / "hnx-test-broker.conf").read_text()
    assert tmpfiles.startswith(f"d /run/hnx-test-broker 0755 root {GROUP} ")


def test_a_bad_directory_owner_is_refused(tmp_path):
    r = converge(tmp_path, broker_link_socket_dir_owner="Bad Owner")
    assert r.returncode != 0 and not (tmp_path / "state").exists()
