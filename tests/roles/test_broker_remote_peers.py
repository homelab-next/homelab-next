# SPDX-License-Identifier: Apache-2.0
"""Broker remote peers (broker_remote_peers; docs/broker.md "Remote agents"): a peer on another host
reaches the broker's socket over SSH as a login whose key and sshd Match block let it run one stdio
relay to the socket and nothing else.  The role creates accounts and reloads sshd, so what runs
here is the input validation (each refusal shown failing on a bad input), the rendered drop-in and
key line, and that a plain peer keeps its nologin account."""

import contextlib
import ipaddress
import socket
import subprocess
import threading
import time

import pytest
import yaml
from test_control_plane_roles import (
    BROKER,
    HUB_ADDR,
    ROLES,
    _here_registry,
    _manifest,
    _refusals,
    _render,
)

pytestmark = pytest.mark.requires_tool("ansible-playbook")

#: the key and the source are built, never a literal of either
KEY_B64 = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "Q" * 43
PUBKEY = f"ssh-ed25519 {KEY_B64} vault-bridge@workstation"
FROM = str(ipaddress.IPv4Address(HUB_ADDR) + 1)
PEER = {"user": "hnx-agent-vault", "from": [FROM], "pubkey": PUBKEY}
TASKS = ROLES / "broker/tasks"


def _tasks(name):
    return yaml.safe_load((TASKS / name).read_text())


def _task(name, file="main.yml"):
    return next(t for t in _tasks(file) if t.get("name", "").startswith(name))


def test_broker_refuses_a_remote_peer_that_could_do_more_than_relay(tmp_path):
    """A remote peer lands in an authorized_keys line, a sshd Match block and an account: no
    option or second key, no newline, no open source, no name that is already someone's."""
    good = {**BROKER, "broker_manifest": _manifest(tmp_path, "lab-broker-proof"),
            "hnx_registry_file": _here_registry(tmp_path), "broker_remote_peers": [PEER]}  # fmt: skip

    def peers(**kw):
        return {"broker_remote_peers": [dict(PEER, **kw)]}

    _refusals(tmp_path, "broker", good, [
        peers(pubkey=PUBKEY + "\nssh-ed25519 AAAA other"),
        peers(pubkey='command="/bin/sh" ' + PUBKEY),
        peers(pubkey="ssh-rsa AAAAB3NzaC1yc2E" + "Q" * 53),
        peers(pubkey=PUBKEY + '" x'),
        peers(pubkey=KEY_B64),
        {"broker_remote_peers": [{k: v for k, v in PEER.items() if k != "pubkey"}]},
        {"broker_remote_peers": [{k: v for k, v in PEER.items() if k != "from"}]},
        peers(**{"from": []}),
        peers(**{"from": FROM}),  # a string, not a list
        peers(**{"from": [str(ipaddress.IPv4Network((0, 0)))]}),
        peers(**{"from": [str(ipaddress.IPv4Address(0))]}),
        peers(**{"from": [FROM + "/16"]}),
        peers(**{"from": [FROM + '",permitopen="any']}),
        peers(user="root"),
        peers(user="hnx-broker"),
        peers(user="hnx-broker-relay"),
        peers(user="Bad\nMatch All"),
        peers(shell="/bin/bash"),  # no other key
        {"broker_remote_peers": [PEER, PEER]},
        {"broker_remote_peers": PEER},
        {"broker_remote_home": "/var"},
        {"broker_remote_sshd_dropin": "/etc/ssh/sshd_config"},
        {"broker_remote_socat": "socat"},
        {"broker_remote_relay_wait_s": 0},
        {"broker_remote_relay_wait_s": 3601},
        {"broker_remote_relay_wait_s": "1; id"},
    ])  # fmt: skip


def test_broker_accepts_the_hand_built_shape_and_a_cidr(tmp_path):
    """A bare host address and a key comment (what a hand-built login already has) pass, so the
    first deploy over it is a no-op; so does a /32, an ecdsa key and a peer that is also in
    broker_client_users (the manifest's caller list)."""
    from rolerun import run_cases

    base = {**BROKER, "broker_manifest": _manifest(tmp_path, "lab-broker-proof"),
            "hnx_registry_file": _here_registry(tmp_path)}  # fmt: skip
    ecdsa = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHA" + "Q" * 70
    results = run_cases(tmp_path, "broker", "validate", base, [
        {"broker_remote_peers": [PEER]},
        {"broker_remote_peers": [dict(PEER, **{"from": [FROM + "/32"]})]},
        {"broker_remote_peers": [dict(PEER, pubkey=ecdsa)]},
        {"broker_remote_peers": [dict(PEER, pubkey=f"ssh-ed25519 {KEY_B64}")]},
        {"broker_remote_peers": [PEER], "broker_client_users": ["hnx-agent-vault", "hnx-hub"]},
    ])  # fmt: skip
    assert results == [(False, results[0][1])] * 5, results


def test_broker_remote_peer_may_run_the_socket_relay_alone(tmp_path):
    """The rendered Match block forbids every kind of forwarding and holds the login to the one
    command, the same one its key pins."""
    other = dict(PEER, user="hnx-agent-two")
    files = _render(tmp_path, "broker", {**BROKER, "broker_remote_peers": [PEER, other]})
    conf = files["sshd-remote.conf"]
    cmd = "ForceCommand /usr/bin/socat -t 600 STDIO UNIX-CONNECT:/run/hnx-broker/broker.sock"
    body = [line.strip() for line in conf.splitlines() if line.strip() and not line.startswith("#")]
    block = ["DisableForwarding yes", "PermitListen none", "PermitTTY no", "PermitTunnel no",
             "PermitUserRC no", cmd]  # fmt: skip
    assert body == ["Match User hnx-agent-vault", *block, "Match User hnx-agent-two", *block], conf
    task = _task("Each remote peer's one key", "remote_peers.yml")["ansible.builtin.copy"]
    assert task["content"] == (
        "restrict,from=\"{{ item['from'] | join(',') }}\","
        'command="{{ broker_remote_socat }} -t {{ broker_remote_relay_wait_s }} STDIO UNIX-CONNECT:{{ broker_socket }}" {{ item.pubkey }}\n'
    )
    assert task["owner"] == "root" and task["mode"] == "0644"  # root's: the login cannot edit it
    # with no remote peer there is no Match block at all
    none = _render(tmp_path / "none", "broker", BROKER)["sshd-remote.conf"]
    assert "Match" not in "".join(ln for ln in none.splitlines() if not ln.startswith("#"))


def test_broker_remote_peer_account_has_a_shell_and_a_plain_peer_keeps_nologin():
    """A forced command runs through the login shell, so a remote peer's shell is /bin/sh under a
    root-owned home; every other peer is still nologin with no home, and the generic task skips
    the remote ones (it would put them back to nologin)."""
    remote = _task("Each remote peer's account", "remote_peers.yml")["ansible.builtin.user"]
    assert remote["shell"] == "/bin/sh" and remote["create_home"] is False
    assert remote["home"] == "{{ broker_remote_home }}/{{ item.user }}"
    assert "{{ broker_clients_group }}" in remote["groups"] and remote["append"] is True
    plain = _task("Create each peer's account")
    user = plain["ansible.builtin.user"]
    assert user["shell"] == "/usr/sbin/nologin" and user["home"] == "/nonexistent"
    assert plain["loop"] == "{{ broker_client_users | difference(broker_remote_users) }}"
    homes = _task("Each remote peer's home and .ssh", "remote_peers.yml")["ansible.builtin.file"]
    assert homes["owner"] == "root" and homes["mode"] == "0755"
    # sshd is reloaded after a tested drop-in, never restarted
    dropin = _task("Install the sshd drop-in", "remote_peers.yml")["ansible.builtin.template"]
    assert dropin["validate"].endswith("-t -f %s")
    reload = _task("Reload sshd", "remote_peers.yml")["ansible.builtin.systemd_service"]
    assert reload["state"] == "reloaded"


def _names(file):
    return [t.get("name", "") for t in _tasks(file)]


def test_broker_creates_every_account_before_the_manifest_and_the_restart():
    """LL-724: the broker reads its callers' accounts when it starts, so the peers' accounts (the
    remote ones too) exist before the manifest is installed and before any broker restart, and the
    host-account check runs before the validated manifest replaces the live one."""
    names = _names("main.yml")
    remote = names.index("Install the remote peers' logins")
    assert remote < names.index("Install the manifest and its handlers, validated before they replace the live ones")  # fmt: skip
    assert remote < next(i for i, n in enumerate(names) if n.startswith("Enable and start the broker"))  # fmt: skip
    assert remote > names.index("Create each peer's account, in the socket's group")
    manifest = _names("manifest.yml")
    check = manifest.index("Check that every account the staged manifest names exists on this host")
    assert manifest.index("Validate the staged manifest and its handlers with the running release") < check  # fmt: skip
    assert check < manifest.index("Install the validated handlers")
    assert check < manifest.index("Install the validated manifest")


def _staged(tmp_path, doc):
    staged = tmp_path / "etc" / "staged"
    staged.mkdir(parents=True)
    (staged / "manifest.yml").write_text(yaml.safe_dump(doc))
    return {"broker_config_dir": str(tmp_path / "etc")}


def test_broker_refuses_a_staged_manifest_naming_an_account_the_host_lacks(tmp_path):
    """The check reads the host's real passwd: root exists, an invented name does not; an entry
    that gives a uid names no account; an account the role would create counts only in --check
    (in a real run it exists by then, so a missing one is real)."""
    from rolerun import run_cases, run_role

    ghost = "hnx-agent-nobody-here"
    assert ghost not in pwd_names()
    base = _staged(tmp_path, {"callers": [{"user": "root", "profile": "p"}]})
    missing = {"callers": [{"user": "root"}, {"user": ghost}]}
    by_uid = {"callers": [{"uid": 4242, "profile": "p"}], "operators": [{"user": "root"}]}
    sandbox = {"callers": [{"user": "root"}], "codemode": {"sandboxes": [{"user": ghost}]}}
    results = run_cases(tmp_path, "broker", "manifest_users", {**BROKER, **base}, [
        {}, _staged(tmp_path / "a", missing), _staged(tmp_path / "b", by_uid),
        _staged(tmp_path / "c", sandbox),
        {**_staged(tmp_path / "d", missing), "broker_client_users": [ghost]},
    ])  # fmt: skip
    failed = [f for f, _ in results]
    assert failed == [False, True, False, True, True], results
    assert ghost in results[1][1] and ghost in results[3][1]
    assert "keeps its manifest" in results[1][1]
    # in --check the account this run would create is not yet there: it still passes
    check = run_role(tmp_path / "e", "broker", "manifest_users", {**BROKER, **_staged(tmp_path / "e", missing), "broker_client_users": [ghost]}, check=True)  # fmt: skip
    assert check.returncode == 0, check.stdout + check.stderr
    check = run_role(tmp_path / "f", "broker", "manifest_users", {**BROKER, **_staged(tmp_path / "f", missing)}, check=True)  # fmt: skip
    assert check.returncode != 0 and ghost in check.stdout


def pwd_names():
    import pwd

    return {e.pw_name for e in pwd.getpwall()}


@pytest.mark.requires_tool("socat")
def test_the_relay_delivers_an_answer_slower_than_socats_own_half_second(short_sock_dir):
    """The client half-closes after its request. The forced command's `-t` keeps the relay up for the
    answer; without it (the negative case) the same slow answer is lost."""
    path = str(short_sock_dir / "s")
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(2)

    def answer_late():
        for _ in range(2):
            conn, _addr = server.accept()
            with conn:
                while conn.recv(4096):
                    pass
                time.sleep(1.5)
                with contextlib.suppress(OSError):
                    conn.sendall(b"late\n")

    threading.Thread(target=answer_late, daemon=True).start()

    def relay(*options):
        argv = ["socat", *options, "STDIO", f"UNIX-CONNECT:{path}"]
        return subprocess.run(argv, input=b"request\n", capture_output=True, timeout=30).stdout

    defaults = yaml.safe_load((TASKS.parent / "defaults" / "main.yml").read_text())
    with server:
        assert relay("-t", str(defaults["broker_remote_relay_wait_s"])) == b"late\n"
        assert relay() == b""
