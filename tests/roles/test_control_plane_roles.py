# SPDX-License-Identifier: Apache-2.0
"""The control plane's roles (ansible/playbooks/control_plane.yml; docs/broker.md "Deploying with
Ansible"): hnx_runtime, events_bus, broker and status_hub.

They create system users, install packages and start units, so what runs here is each role's
input validation (every refusal shown failing on a bad input and passing on a good one) and its
templates rendered with the role's own defaults; the install path is proven by
``--syntax-check`` of the playbook and on a real host (the broker scenario,
compose/lab-in-a-box/broker_e2e.py, against the deployed units)."""

import grp
import hashlib
import ipaddress
import json
import os
import pwd
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from rolerun import calls, fake, first_run, logging_fake, run_cases, run_role

ROOT = Path(__file__).resolve().parents[2]
ANSIBLE = ROOT / "ansible"
ROLES = ANSIBLE / "roles"
pytestmark = pytest.mark.requires_tool("ansible-playbook")
SHA = "a" * 64
HUB_ADDR = "198.51.100.7"  # no-raw-endpoint: allow a documentation address the hub binds under test
LOOP = "127.0.0.1"  # no-raw-endpoint: allow loopback, what the bus and the hub may bind
PLAIN_REMOTE_BUS = "nats://events.lab.example:4222"  # no-raw-endpoint: allow the refused endpoint
NAMED_LOOP_BUS = "nats://localhost:4222"  # no-raw-endpoint: allow refused, a name is not an address
LOOKALIKE_BUS = "nats://127.0.0.1.10:4222"  # no-raw-endpoint: allow refused, not an address
V6_OTHER_BUS = "nats://[::2]:4222"  # no-raw-endpoint: allow refused, not loopback
V6_LOOP_BUS = "nats://[::1]:4222"  # no-raw-endpoint: allow the IPv6 loopback bus
TLS_BUS = "tls://events.lab.example:4222"  # no-raw-endpoint: allow a remote bus over TLS
REGISTRY = ANSIBLE / "inventory/example/registry.yml"

RUNTIME = {
    "hnx_runtime_wheel": "/srv/dist/homelabnext-0.1.0-py3-none-any.whl",
    "hnx_runtime_wheel_sha256": SHA,
    "hnx_runtime_constraints": str(ROOT / "constraints/ci.txt"),
    "hnx_runtime_bootstrap": str(ROOT / "constraints/bootstrap.txt"),
}
BUS_USERS = [
    {"user": "hnx-broker", "password_ref": "secret:events/broker",
     "publish": ["lab.homelabnext.decision.>", "$JS.API.STREAM.INFO.LAB"],
     "subscribe": ["_INBOX.hnx-broker.>"]},
    {"user": "hnx-events-admin", "password_ref": "secret:events/admin",
     "publish": ["$JS.API.STREAM.CREATE.LAB"], "subscribe": ["_INBOX.hnx-events-admin.>"]},
]  # fmt: skip
EVENTS = {
    "events_bus_logical_id": "events",
    "events_bus_archive_url": "https://releases.example.internal/nats-server-v2.15.3-linux-amd64.tar.gz",
    "events_bus_archive_sha256": SHA,
    "events_bus_users": BUS_USERS,
    "events_bus_streams": [{"name": "LAB", "subject_prefix": "lab", "max_bytes": 1048576}],
    "events_bus_admin_user": "hnx-events-admin",
    "events_bus_admin_password_ref": "secret:events/admin",
}
#: a pull durable for the bridge (events_bus_durables) and the users that go with it: the bridge
#: holds its INFO, MSG.NEXT and acks; the provisioner its INFO and filtered CREATE
DURABLE = {"stream": "LAB", "durable": "bridge-x", "user": "hnx-bus-bridge",
           "filter": "lab.homelabnext.decision.returned", "ack_wait": 30, "max_deliver": 5}  # fmt: skip
BRIDGE_USER = {"user": "hnx-bus-bridge", "password_ref": "secret:events/bus-bridge",
               "publish": ["$JS.API.STREAM.INFO.LAB",
                           "$JS.API.CONSUMER.INFO.LAB.bridge-x",
                           "$JS.API.CONSUMER.MSG.NEXT.LAB.bridge-x",
                           "$JS.ACK.LAB.bridge-x.*.*.*.*.*",
                           "$JS.ACK._.hKkTAyOX.LAB.bridge-x.*.*.*.*.>"],
               "subscribe": ["_INBOX.hnx-bus-bridge.>"]}  # fmt: skip
PROVISIONER = dict(BUS_USERS[1], publish=[
    *BUS_USERS[1]["publish"], "$JS.API.CONSUMER.INFO.LAB.bridge-x",
    "$JS.API.CONSUMER.CREATE.LAB.bridge-x.lab.homelabnext.decision.returned"])  # fmt: skip
BRIDGE_CASE = {"events_bus_users": [BUS_USERS[0], PROVISIONER, BRIDGE_USER],
               "events_bus_durables": [DURABLE]}  # fmt: skip
PRODUCTION_MANIFEST = ROOT / "examples/broker/manifest.production.yml"


def _manifest(tmp_path, manifest_id, builtin_only=False):
    """The example production manifest under another id, optionally with its exec actions removed
    (then with no handler units either: ``broker_handler_units: []``)."""
    doc = yaml.safe_load(PRODUCTION_MANIFEST.read_text())
    doc["manifest_id"] = manifest_id
    if builtin_only:
        doc["actions"] = [a for a in doc["actions"] if a["handler"].startswith("builtin/")]
        doc.pop("handler_docs", None)
    path = tmp_path / f"{manifest_id}.yml"
    path.write_text(yaml.safe_dump(doc))
    return str(path)


BROKER = {
    "broker_logical_id": "broker",
    "broker_manifest": str(PRODUCTION_MANIFEST),
    "broker_handlers": [
        str(p) for p in sorted((ROOT / "examples/broker/handlers").glob("service-*"))
    ],
    "broker_client_users": ["hnx-agent-triage", "hnx-hub"],
    "broker_secret_refs": {"DEMO_API_TOKEN": "secret:broker/demo-api-token"},
    # every exec action of the manifest runs as a user of its own
    "broker_handler_units": [
        {
            "action": f"service.{verb}",
            "user": f"hnx-h-service-{verb}",
            "network": False,
            "read_write_paths": [],
        }
        for verb in ("status", "restart")
    ],
    "broker_relay_events_endpoint": "nats://127.0.0.1:4222",  # no-raw-endpoint: allow loopback bus under test
    "broker_relay_password_ref": "secret:events/broker",
    "broker_relay_stream": "LAB",
    "broker_relay_subject_prefix": "lab",
}
HUB = {
    "status_hub_logical_id": "status-hub",
    "status_hub_registry": str(ROOT / "examples/services.yml"),
    "status_hub_bind_address": HUB_ADDR,
    "status_hub_allowed_hosts": ["status.lab.example"],
    "status_hub_secret_refs": [
        "secret:status/front-door-secret",
        "secret:status/approvals-csrf-secret",
    ],
    "status_hub_approvals_socket": "/run/hnx-broker/broker.sock",
    "status_hub_approvals_csrf_key_ref": "secret:status/approvals-csrf-secret",
    "status_hub_public_origin": "https://status.lab.example",
    # plain HTTP off loopback: the explicit opt-in (Stage 5's mTLS listener is HUB_TLS)
    "status_hub_plain_http": True,
}
#: the hub with its mTLS listener (Stage 5, H1): certificates by secret: reference, the edge pinned
HUB_TLS = {
    **{k: v for k, v in HUB.items() if k != "status_hub_plain_http"},
    "status_hub_tls_cert_ref": "secret:status/hub-tls-cert",
    "status_hub_tls_key_ref": "secret:status/hub-tls-key",
    "status_hub_client_ca_ref": "secret:status/hub-client-ca",
    "status_hub_client_names": ["edge.example.internal"],
    "status_hub_tls_server_name": "status-hub.svc.example.internal",
}


#: the example edge's address widened to its /24: a range, never a host
_EDGE_RANGE = str(ipaddress.ip_network(
    yaml.safe_load((ROOT / "examples/services.yml").read_text())["hosts"]["edge-core"]["address"]
    + "/24", strict=False))  # fmt: skip


def _refusals(tmp_path, role, good, bad):
    results = run_cases(tmp_path, role, "validate", good, [{}, *bad], parallel=True)
    assert results[0] == (False, results[0][1]), results[0]
    refused = [failed for failed, _ in results[1:]]
    assert all(refused), [b for b, r in zip(bad, refused, strict=True) if not r]


def test_hnx_runtime_refuses_bad_inputs(tmp_path):
    _refusals(tmp_path, "hnx_runtime", RUNTIME, [
        {"hnx_runtime_wheel_sha256": "abc"},
        {"hnx_runtime_wheel": "/srv/dist/evil.whl"},
        {"hnx_runtime_extras": ["core]; rm"]},
        {"hnx_runtime_prefix": "/opt/../etc"},
        {"hnx_runtime_source_commit": "main"},
        {"hnx_runtime_restart_stale": "sometimes"},
        {"hnx_runtime_restart_exclude": ["a.service; reboot"]},
        {"hnx_runtime_proc_dir": "/proc/../etc"},
        {"hnx_runtime_systemctl_cli": "systemctl --force"},
    ])  # fmt: skip


def test_events_bus_refuses_bad_inputs(tmp_path):
    def broker_grant(**kw):
        return [dict(BUS_USERS[0], **kw), BUS_USERS[1]]

    _refusals(tmp_path, "events_bus", EVENTS, [
        {"events_bus_listen_address": "0.0.0.0"},  # no-raw-endpoint: allow the refused wildcard
        # loopback only until the role has a TLS listener (a password would cross the wire)
        {"events_bus_listen_address": HUB_ADDR},
        {"events_bus_archive_url": "http://releases.example.internal/nats-server-v2.15.3-linux-amd64.tar.gz"},
        {"events_bus_archive_url": "https://releases.example.internal/nats-server-v2.14.0-linux-amd64.tar.gz"},
        {"events_bus_archive_sha256": "0"},
        # the subject ceiling, token by token (not only the literal spellings)
        {"events_bus_users": broker_grant(publish=["$JS.API.>"])},
        {"events_bus_users": broker_grant(publish=["$JS.API.*.>"])},
        {"events_bus_users": broker_grant(publish=["$JS.>"])},
        {"events_bus_users": broker_grant(publish=["$JS.API.STREAM.>"])},
        {"events_bus_users": broker_grant(publish=["$JS.API.STREAM.PURGE.LAB"])},
        {"events_bus_users": broker_grant(publish=["$JS.API.STREAM.DELETE.*"])},
        {"events_bus_users": broker_grant(publish=["$JS.API.STREAM.UPDATE.LAB"])},
        {"events_bus_users": broker_grant(publish=["$JS.API.STREAM.MSG.DELETE.LAB"])},
        {"events_bus_users": broker_grant(publish=["$JS.API.STREAM.*.LAB"])},
        {"events_bus_users": broker_grant(publish=["$JS.API.STREAM.MSG.*.LAB"])},
        {"events_bus_users": broker_grant(publish=[">"])},
        {"events_bus_users": broker_grant(publish=["*.homelabnext.decision.>"])},
        {"events_bus_users": broker_grant(subscribe=["$SYS.>"])},
        {"events_bus_users": broker_grant(subscribe=["$SYS.ACCOUNT.*.CONNECT"])},
        {"events_bus_users": broker_grant(subscribe=["_INBOX.>"])},
        {"events_bus_users": broker_grant(subscribe=["_INBOX.*"])},
        {"events_bus_users": broker_grant(subscribe=["_INBOX.*.>"])},
        {"events_bus_users": broker_grant(subscribe=["_INBOX.hnx-events-admin.>"])},
        {"events_bus_users": broker_grant(subscribe=["_INBOX.hnx-broker"])},
        {"events_bus_users": broker_grant(publish=["lab..decision"])},
        {"events_bus_users": broker_grant(publish=["lab.>.decision"])},
        {"events_bus_users": [dict(BUS_USERS[0], password_ref="hunter2")]},
        # an allow-list, not a deny-list, under $JS/$KV/$O: nothing but the named-stream calls
        {"events_bus_users": broker_grant(publish=["$JS.API.CONSUMER.DELETE.LAB.bridge-x"])},
        {"events_bus_users": broker_grant(publish=["$JS.API.STREAM.CREATE.LAB"])},  # not the admin
        {"events_bus_users": broker_grant(publish=["$JS.API.STREAM.SNAPSHOT.LAB"])},
        {"events_bus_users": broker_grant(publish=["$JS.API.CONSUMER.MSG.NEXT.LAB.*"])},
        {"events_bus_users": broker_grant(publish=["$KV.>"])},
        {"events_bus_users": broker_grant(publish=["$O.store.>"])},
        {"events_bus_users": [BUS_USERS[0], dict(BUS_USERS[1], publish=["$JS.API.STREAM.DELETE.LAB"])]},
        # NATS reads an empty publish allow-list as no restriction: refused unless subscribe-only
        {"events_bus_users": broker_grant(publish=[])},
        {"events_bus_users": [{k: v for k, v in BUS_USERS[0].items() if k != "publish"}, BUS_USERS[1]]},
        {"events_bus_users": broker_grant(subscribe_only=True)},  # but it publishes
        {"events_bus_users": broker_grant(publish=[], subscribe_only="yes")},
        {"events_bus_admin_user": "nobody"},
        {"events_bus_streams": [{"name": "lab", "subject_prefix": "lab", "max_bytes": 1}]},
        # round 7 follow-up (N6): a declared stream named as another's dead-letter stream (the
        # provisioner would create LAB_DLQ as LAB's DLQ and then skip the declared one), or twice
        {"events_bus_streams": [{"name": "LAB", "subject_prefix": "lab", "max_bytes": 1},
                                {"name": "LAB_DLQ", "subject_prefix": "dlq", "max_bytes": 1}]},
        {"events_bus_streams": [{"name": "LAB", "subject_prefix": "lab", "max_bytes": 1},
                                {"name": "LAB", "subject_prefix": "lab2", "max_bytes": 1}]},
        # round 4: a consumer create is the provisioner's alone (it can push the stream to any
        # subject), no one holds STREAM.UPDATE (it deletes by shrinking), acks are exact
        {"events_bus_users": broker_grant(publish=["$JS.API.CONSUMER.CREATE.LAB.bridge-x.lab.x"])},
        {"events_bus_users": [BUS_USERS[0], dict(BUS_USERS[1], publish=["$JS.API.STREAM.UPDATE.LAB"])]},
        # a consumer grant on a durable not declared for that user (two users naming one, the
        # other create forms, NAMES and loose acks: tests/roles/test_hnx_bus_filter.py)
        {"events_bus_users": broker_grant(publish=["$JS.API.CONSUMER.MSG.NEXT.LAB.bridge-x"])},
        # a push durable (a deliver_subject)
        {**BRIDGE_CASE, "events_bus_durables": [dict(DURABLE, deliver_subject="_INBOX.hnx-broker.x")]},
        # provisioning a durable needs the provisioner's INFO and filtered CREATE of it
        {**BRIDGE_CASE, "events_bus_provision_durables": True,
         "events_bus_users": [*BRIDGE_CASE["events_bus_users"][:1], BUS_USERS[1],
                              BRIDGE_CASE["events_bus_users"][2]]},
        # a boolean, not a string that merely reads as one
        {**BRIDGE_CASE, "events_bus_provision_durables": "yes"},
        # round 5: a client lives in an account of its own and subscribes to its own replies
        # alone (it reads the stream through a durable); MSG.GET reads every stored message (the
        # provisioner's alone); a v2 ack names the domain "_" and the account's 8-character hash
        {"events_bus_users": [BUS_USERS[0], BUS_USERS[1], dict(READER, subscribe=[
            "lab.homelabnext.decision.>", "_INBOX.hnx-reader.>"])]},
        {**BRIDGE_CASE, "events_bus_users": [BUS_USERS[0], PROVISIONER, dict(BRIDGE_USER, publish=[
            *BRIDGE_USER["publish"], "$JS.API.STREAM.MSG.GET.LAB"])]},
        {**BRIDGE_CASE, "events_bus_users": [BUS_USERS[0], PROVISIONER, dict(BRIDGE_USER, publish=[
            *BRIDGE_USER["publish"][:-1], "$JS.ACK.dom.hKkTAyOX.LAB.bridge-x.*.*.*.*.>"])]},
        # round 6: the v2 ack hash is the bus account's own (another account's, any other)
        {**BRIDGE_CASE, "events_bus_users": [BUS_USERS[0], PROVISIONER, dict(BRIDGE_USER, publish=[
            *BRIDGE_USER["publish"][:-1], "$JS.ACK._.ABCDEFGH.LAB.bridge-x.*.*.*.*.>"])]},
        {**BRIDGE_CASE, "events_bus_account": "OTHER"},  # hKkTAyOX is HNX's, not OTHER's
        # a client that publishes nothing receives nothing (it subscribes to its own _INBOX)
        {"events_bus_users": [*BUS_USERS, READER]},
        # a client's grants: under a declared stream's prefix, no server _ subject
        {"events_bus_users": broker_grant(publish=["other.homelabnext.decision.>"])},
        {"events_bus_users": broker_grant(publish=["lab.homelabnext.decision.>", "_R_.x.>"])},
        # the provisioner neither pulls nor acks (it lives in the JetStream account)
        {**BRIDGE_CASE, "events_bus_users": [BUS_USERS[0], dict(PROVISIONER, publish=[
            *PROVISIONER["publish"], "$JS.API.CONSUMER.MSG.NEXT.LAB.bridge-x"]), BRIDGE_USER]},
        # round 7: the provisioner holds its JetStream calls and its own _INBOX alone (no _R_,
        # whose replies carry the clients' PubAcks and deliveries in the bus account; no stream
        # subject; no subscription but its replies) and creates the declared streams alone
        {"events_bus_users": [BUS_USERS[0], dict(BUS_USERS[1], publish=[
            *BUS_USERS[1]["publish"], "_R_.>"])]},
        {"events_bus_users": [BUS_USERS[0], dict(BUS_USERS[1], subscribe=[
            "_INBOX.hnx-events-admin.>", "_R_.>"])]},
        {"events_bus_users": [BUS_USERS[0], dict(BUS_USERS[1], publish=[
            *BUS_USERS[1]["publish"], "lab.homelabnext.decision.x"])]},
        {"events_bus_users": [BUS_USERS[0], dict(BUS_USERS[1], subscribe=[
            "_INBOX.hnx-events-admin.>", "$JS.API.STREAM.INFO.LAB"])]},
        {"events_bus_users": [BUS_USERS[0], dict(BUS_USERS[1], publish=[
            *BUS_USERS[1]["publish"], "$JS.API.STREAM.CREATE.TESTX"])]},
        # the monitor: a name of its own (not one of the users) and a secret: reference
        {"events_bus_monitor_user": "hnx-broker", "events_bus_monitor_password_ref": "secret:events/w"},
        {"events_bus_monitor_user": "hnx-watch"},
        {"events_bus_monitor_user": "Bad Name", "events_bus_monitor_password_ref": "secret:events/w"},
    ])  # fmt: skip


def test_events_bus_accepts_the_narrow_grants_a_bridge_needs(tmp_path):
    """Single JetStream calls inside the refused sets stay allowed: the ceiling refuses reach, not
    the API's prefix (the StackStorm bridge's grants in docs/broker.md), with its durable declared
    for it; the provisioner may create and delete a named durable."""
    admin = dict(PROVISIONER, publish=[*PROVISIONER["publish"],
                                       "$JS.API.CONSUMER.DELETE.LAB.e2e-scratch"])  # fmt: skip
    results = run_cases(tmp_path, "events_bus", "validate", EVENTS, [
        BRIDGE_CASE,
        {**BRIDGE_CASE, "events_bus_provision_durables": True},
        {**BRIDGE_CASE, "events_bus_users": [BUS_USERS[0], admin, BRIDGE_USER],
         "events_bus_monitor_user": "hnx-watch",
         "events_bus_monitor_password_ref": "secret:events/watch"},
    ])  # fmt: skip
    assert results == [(False, "")] * 3, results


#: a forward login (events_bus_forward_logins): a client on another host reaches the loopback bus
#: through ssh -L as this login; the key and the source are built, never a literal of either
FWD_ED = "AAAAC3NzaC1lZDI1NTE5AAAAI" + "Q" * 43
FWD_FROM = str(ipaddress.IPv4Address(HUB_ADDR) + 1)
FWD = {"user": "hnx-events-fwd", "ed25519": FWD_ED, "from": [FWD_FROM]}


def test_events_bus_refuses_a_forward_login_that_could_do_more_than_forward(tmp_path):
    """A forward login lands in an authorized_keys line, a sshd Match block and an account: no
    second key or option, no newline, no open source, no name that is already someone's."""
    good = {**EVENTS, "events_bus_forward_logins": [FWD]}
    _refusals(tmp_path, "events_bus", good, [
        {"events_bus_forward_logins": [dict(FWD, ed25519=FWD_ED + "\nssh-ed25519 AAAA other")]},
        {"events_bus_forward_logins": [dict(FWD, ed25519="AAAAB3NzaC1yc2E" + "Q" * 53)]},
        {"events_bus_forward_logins": [dict(FWD, ed25519="ssh-ed25519 " + FWD_ED)]},
        {"events_bus_forward_logins": [dict(FWD, ed25519=FWD_ED + ' x",permitopen="any')]},
        {"events_bus_forward_logins": [{k: v for k, v in FWD.items() if k != "ed25519"}]},
        {"events_bus_forward_logins": [{k: v for k, v in FWD.items() if k != "from"}]},
        {"events_bus_forward_logins": [dict(FWD, **{"from": []})]},
        {"events_bus_forward_logins": [dict(FWD, **{"from": FWD_FROM})]},  # a string, not a list
        {"events_bus_forward_logins": [dict(FWD, **{"from": [str(ipaddress.IPv4Network((0, 0)))]})]},
        {"events_bus_forward_logins": [dict(FWD, **{"from": [str(ipaddress.IPv4Address(0))]})]},  # any
        {"events_bus_forward_logins": [dict(FWD, **{"from": [FWD_FROM + "/16"]})]},
        {"events_bus_forward_logins": [dict(FWD, **{"from": [FWD_FROM + '",permitopen="any']})]},
        {"events_bus_forward_logins": [dict(FWD, user="root")]},
        {"events_bus_forward_logins": [dict(FWD, user="hnx-events")]},  # the bus's own account
        {"events_bus_forward_logins": [dict(FWD, user="Bad\nMatch All")]},
        {"events_bus_forward_logins": [dict(FWD, state="disabled")]},
        {"events_bus_forward_logins": [dict(FWD, shell="/bin/sh")]},  # no other key
        {"events_bus_forward_logins": [FWD, FWD]},
        {"events_bus_forward_logins": FWD},
        {"events_bus_forward_sshd_dropin": "/etc/ssh/sshd_config"},
        {"events_bus_forward_home": "/var"},
    ])  # fmt: skip
    (tmp_path / "ok").mkdir()
    results = run_cases(tmp_path / "ok", "events_bus", "validate", EVENTS, [
        {"events_bus_forward_logins": [dict(FWD, **{"from": [FWD_FROM + "/24"]})]},
        {"events_bus_forward_logins": [{"user": "hnx-events-fwd", "state": "absent"}]},
    ])  # fmt: skip
    assert results == [(False, "")] * 2, results


def test_events_bus_forward_login_may_open_the_bus_alone(tmp_path):
    """The rendered Match block holds each present login to a local forward to the bus's own
    listen address and port (sshd -T reads these settings back before the drop-in goes live)."""
    retired = {"user": "hnx-old-fwd", "state": "absent"}
    files = _render(tmp_path, "events_bus", {**EVENTS, "events_bus_forward_logins": [FWD, retired],
                                             "events_bus_rendered_users": _rendered_users(BUS_USERS),
                                             "inventory_hostname": "bus-01.example.internal"})  # fmt: skip
    conf = files["sshd-forward.conf"]
    body = [line.strip() for line in conf.splitlines() if line.strip() and not line.startswith("#")]
    assert body == [
        "Match User hnx-events-fwd", "AllowTcpForwarding local", f"PermitOpen {LOOP}:4222",
        "PermitListen none", "AllowStreamLocalForwarding no", "AllowAgentForwarding no",
        "X11Forwarding no", "PermitTTY no", "PermitTunnel no", "GatewayPorts no",
        "PermitUserRC no", "ForceCommand /bin/false",
    ], conf  # fmt: skip
    assert "hnx-old-fwd" not in conf
    v6 = _render(tmp_path / "v6", "events_bus", {**EVENTS, "events_bus_forward_logins": [FWD],
                                                 "events_bus_listen_address": "::1",
                                                 "events_bus_rendered_users": _rendered_users(BUS_USERS),
                                                 "inventory_hostname": "bus-01.example.internal"})  # fmt: skip
    assert "PermitOpen [::1]:4222" in v6["sshd-forward.conf"]
    # the key's line, as the forward-login tasks write it: one key, every restriction before it
    task = next(t for t in yaml.safe_load((ROLES / "events_bus/tasks/forward_logins.yml").read_text())
                if "authorized_keys" in str(t.get("ansible.builtin.copy", {}).get("dest", "")))  # fmt: skip
    content = task["ansible.builtin.copy"]["content"]
    assert content == (
        'restrict,port-forwarding,permitopen="{{ events_bus_forward_target }}",'
        "from=\"{{ item['from'] | join(',') }}\",command=\"/bin/false\" ssh-ed25519 {{ item.ed25519 }} {{ item.user }}\n"
    )


def _here_registry(tmp_path) -> str:
    """The example registry with the events bus on the host the tests run the role on
    (``localhost``): a loopback relay endpoint is accepted only when the bus is this host's."""
    doc = yaml.safe_load(REGISTRY.read_text())
    doc["services"]["events"]["host"] = "localhost"
    path = tmp_path / "registry-here.yml"
    path.write_text(yaml.safe_dump(doc))
    return str(path)


def test_broker_refuses_bad_inputs(tmp_path):
    proof = {**BROKER, "broker_manifest": _manifest(tmp_path, "lab-broker-proof"),
             "hnx_registry_file": _here_registry(tmp_path)}  # fmt: skip
    _refusals(tmp_path, "broker", proof, [
        # a password over plaintext to another host
        {"broker_relay_events_endpoint": PLAIN_REMOTE_BUS},
        # loopback is an address the bus role calls loopback, never a name or a look-alike
        {"broker_relay_events_endpoint": NAMED_LOOP_BUS},
        {"broker_relay_events_endpoint": LOOKALIKE_BUS},
        {"broker_relay_events_endpoint": V6_OTHER_BUS},
        # a loopback endpoint while the registry puts the bus on another host, or another port
        {"hnx_registry_file": str(REGISTRY)},
        {"broker_relay_events_endpoint": f"nats://{LOOP}:4223"},  # not the row's port
        # the bus by its registry id: a row that is not the events capability
        {"broker_relay_events_id": "query-core"},
        {"broker_socket_mode": "666"},
        {"broker_socket_dir": "/tmp/hnx-broker"},
        {"broker_clients_group": "hnx-broker"},
        {"broker_client_users": ["root"]},
        {"broker_secret_refs": {"TOKEN": "a-literal-value"}},
        {"broker_approvals_url": "http://status.lab.example/approvals"},
        # the orchestrator jobs URL: https, or http to loopback only; not also a secret ref
        {"broker_orchestrator_jobs_url": "http://orchestrator.lab.example/jobs"},
        {"broker_orchestrator_jobs_url": "http://localhost.evil.example/jobs"},
        {"broker_orchestrator_jobs_url": f"http://{HUB_ADDR}/jobs"},
        {"broker_orchestrator_jobs_url": "https://orch.lab.example/jobs?x=1"},
        {"broker_orchestrator_jobs_url": "https://orch.lab.example/jobs",
         "broker_secret_refs": {"ORCHESTRATOR_JOBS_URL": "secret:broker/jobs-url"}},
        {"broker_relay_stream": "lab"},
        {"broker_handlers": ["/x/a.sh", "/y/a.sh"]},
        # exec handlers with no user of their own, whatever the manifest is called
        {"broker_handler_units": []},
        # the events bus role's account on this host: the relay's prefix must be its import's
        {"events_bus_account": "HNX", "broker_relay_api_prefix": "$JS.API"},
        {"events_bus_account": "LAB", "broker_relay_api_prefix": "JS.HNX.API"},
        # round 7: the account declared in the broker's argspec, checked as the bus role does
        {"events_bus_account": "hnx", "broker_relay_api_prefix": "JS.hnx.API"},
    ])  # fmt: skip


def test_broker_deploys_builtin_only_manifests_under_any_id(tmp_path):
    """Only exec handlers need a unit: lanes (builtin/) run in the broker.  And
    a loopback bus is accepted in either family when the registry puts it on this host."""
    here = {**BROKER, "hnx_registry_file": _here_registry(tmp_path)}
    proof = _manifest(tmp_path, "lab-broker-proof")
    # the registry's row in another form of this host's name (compared short on both sides)
    fqdn = yaml.safe_load(REGISTRY.read_text())
    fqdn["services"]["events"]["host"] = "localhost.example.internal"
    (tmp_path / "registry-fqdn.yml").write_text(yaml.safe_dump(fqdn))
    results = run_cases(tmp_path, "broker", "validate", here, [
        {"broker_manifest": _manifest(tmp_path, "lab-broker", builtin_only=True),
         "broker_handler_units": []},
        {"broker_manifest": proof, "broker_orchestrator_jobs_url": "https://orch.lab.example/jobs"},
        {"broker_manifest": proof, "broker_orchestrator_jobs_url": f"http://{LOOP}/jobs"},
        {"broker_manifest": proof, "broker_relay_events_endpoint": V6_LOOP_BUS},
        {"broker_manifest": proof, "broker_relay_events_endpoint": TLS_BUS},
        {"broker_manifest": proof, "hnx_registry_file": str(tmp_path / "registry-fqdn.yml"),
         "events_bus_account": "HNX"},  # JS.HNX.API, the default prefix
    ])  # fmt: skip
    assert results == [(False, "")] * 6, results


def _platform_registry(tmp_path, bus_host: str) -> str:
    """A platform-shape registry (a ``hosts:`` map, rows with ``protocol:``) whose events bus is
    placed on ``bus_host``: there ``field='host'`` names the service alias, never a host."""
    doc = {
        "lab": {"name": "demo", "domain": "example.internal", "svc_label": "svc", "owner": "ops"},
        "hosts": {"localhost": {"zone": "mgmt"}, "other-01": {"zone": "mgmt"}},
        "services": {
            "events": {"capability": "events", "host": bus_host, "protocol": "nats",
                       "port": 4222, "tls": "none"},
        },
    }  # fmt: skip
    path = tmp_path / f"platform-{bus_host}.yml"
    path.write_text(yaml.safe_dump(doc))
    return str(path)


def test_broker_places_a_loopback_bus_by_host_id_on_a_platform_registry(tmp_path):
    """Regression: the placement check compared the alias's first label (the capability) with the
    inventory host, so it refused a bus that is on this host; it compares the row's host id."""
    base = {**BROKER, "broker_manifest": _manifest(tmp_path, "lab-broker-proof")}
    results = run_cases(tmp_path, "broker", "validate", base, [
        {"hnx_registry_file": _platform_registry(tmp_path, "localhost")},
        {"hnx_registry_file": _platform_registry(tmp_path, "other-01")},
    ])  # fmt: skip
    assert results[0] == (False, ""), results[0]
    assert results[1][0], results[1]


def test_status_hub_refuses_bad_inputs(tmp_path):
    _refusals(tmp_path, "status_hub", HUB, [
        {"status_hub_bind_address": "0.0.0.0"},  # no-raw-endpoint: allow the refused wildcard
        {"status_hub_allowed_hosts": []},  # off loopback without a host name
        {"status_hub_public_origin": "http://status.lab.example"},
        {"status_hub_approvals_csrf_key_ref": "secret:status/not-delivered"},
        {"status_hub_secret_refs": ["plain"]},
        {"status_hub_title": "a\nExecStart=/bin/sh"},
        # Stage 5 (H1): off loopback, plain HTTP only by the explicit opt-in
        {"status_hub_plain_http": False},
        # the trusted proxies: never empty, no wildcard or range, each a registry host
        {"status_hub_trusted_proxies": []},
        {"status_hub_trusted_proxies": ["*"]},
        {"status_hub_trusted_proxies": ["edge-core", "nowhere"]},
        {"status_hub_trusted_proxies": [str(ipaddress.IPv4Address(0))]},  # the wildcard address
        {"status_hub_trusted_proxies": [_EDGE_RANGE]},  # a range around the edge's address
        {"status_hub_trusted_proxies": "edge-core"},  # a string, not a list
    ])  # fmt: skip


def test_status_hub_refuses_bad_tls_inputs(tmp_path):
    def without(*keys):
        return {k: (False if k == "status_hub_plain_http" else "") for k in keys}

    _refusals(tmp_path, "status_hub", HUB_TLS, [
        without("status_hub_tls_key_ref"),  # a partial set
        without("status_hub_client_ca_ref"),
        {"status_hub_plain_http": True},  # exclusive with TLS
        {"status_hub_tls_cert_ref": "-----BEGIN CERTIFICATE-----"},  # never inline
        {"status_hub_tls_key_ref": "/etc/ssl/private/hub.key"},
        # a certificate is a file, not an environment variable
        {"status_hub_secret_refs": [*HUB["status_hub_secret_refs"], "secret:status/hub-tls-key"]},
        {"status_hub_client_names": ["*.example.internal"]},
        {"status_hub_client_names": ["Edge Proxy"]},
        {"status_hub_tls_server_name": ""},  # TLS needs the name the probe verifies
        # the pin needs TLS
        {**without("status_hub_tls_cert_ref", "status_hub_tls_key_ref", "status_hub_client_ca_ref"),
         "status_hub_plain_http": True},
        # the hooks' certificate: both references, and its name when the pin is set
        {"status_hub_health_client_cert_ref": "secret:status/hub-probe-cert"},
        {"status_hub_health_client_cert_ref": "secret:status/hub-probe-cert",
         "status_hub_health_client_key_ref": "secret:status/hub-probe-key"},
        # the hooks' name is bound to the hub's address, so it cannot also be the edge's (any source)
        {"status_hub_client_names": ["edge.example.internal"],
         "status_hub_health_client_name": "edge.example.internal"},
    ])  # fmt: skip


def test_status_hub_accepts_a_trusted_proxy_by_its_registry_address(tmp_path):
    edge = yaml.safe_load((ROOT / "examples/services.yml").read_text())["hosts"]["edge-core"]
    results = run_cases(tmp_path, "status_hub", "validate", HUB_TLS, [
        {"status_hub_trusted_proxies": [edge["address"]]},
        {"status_hub_trusted_proxies": ["edge-core", edge["address"]]},
        {"status_hub_bind_address": LOOP, "status_hub_plain_http": False,
         "status_hub_tls_cert_ref": "", "status_hub_tls_key_ref": "",
         "status_hub_client_ca_ref": "", "status_hub_client_names": []},  # loopback: no opt-in
        {"status_hub_health_client_cert_ref": "secret:status/hub-probe-cert",
         "status_hub_health_client_key_ref": "secret:status/hub-probe-key",
         "status_hub_health_client_name": "hub-probe.example.internal"},
    ], parallel=True)  # fmt: skip
    assert results == [(False, "")] * 4, results


# ---------------------------------------------------------------- the rendered files
def _render(tmp_path, role, extra):
    """Every template of ``role`` rendered with its defaults, vars and ``extra``."""
    defaults = yaml.safe_load((ROLES / role / "defaults/main.yml").read_text())
    fixed = ROLES / role / "vars/main.yml"
    vars_ = {**defaults, **(yaml.safe_load(fixed.read_text()) if fixed.is_file() else {}), **extra}
    tmp_path.mkdir(parents=True, exist_ok=True)
    out = tmp_path / role
    out.mkdir()
    play = [{
        "hosts": "localhost", "connection": "local", "gather_facts": False,
        "vars": {"inventory_hostname_short": "host"},
        "tasks": [{"ansible.builtin.copy": {
            "dest": f"{out}/{{{{ (item | basename)[:-3] }}}}",
            "content": "{{ lookup('template', item) }}"},
            "loop": [str(p) for p in sorted((ROLES / role / "templates").glob("*.j2"))]}],
    }]  # fmt: skip
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    (tmp_path / "vars.json").write_text(
        json.dumps({"ansible_python_interpreter": sys.executable,
                    "hnx_registry_file": str(REGISTRY), **vars_})
    )  # fmt: skip
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-e", f"@{tmp_path / 'vars.json'}", str(tmp_path / "play.yml")],
        capture_output=True, text=True, cwd=tmp_path,
        env=dict(os.environ, ANSIBLE_CONFIG=str(ANSIBLE / "ansible.cfg"),
                 ANSIBLE_HOME=str(tmp_path / ".ansible"), ANSIBLE_NOCOLOR="1"),
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    return {p.name: p.read_text() for p in out.iterdir()}


def _directives(unit: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in unit.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out.setdefault(k, []).append(v)
    return out


def test_broker_units_keep_the_socket_and_the_outbox_reachable(tmp_path):
    files = _render(tmp_path, "broker", {**BROKER, "broker_runtime_release": "1234123412341234"})
    unit = _directives(files["hnx-broker.service"])
    # systemd resets an exec directory to User:Group for every command it starts: a chgrp in
    # ExecStartPre is undone, so the role makes the directories and the unit names none
    assert not {"RuntimeDirectory", "StateDirectory", "ExecStartPre"} & set(unit)
    # outbox files are opened 0640 for the relay's group: a stricter umask makes them unreadable
    assert unit["UMask"] == ["0027"]
    # the socket takes the clients' group from its setgid directory: serve chowns nothing, so the
    # whole of @privileged (@chown included) stays denied and the unit needs no extra group
    assert unit["SystemCallFilter"] == ["@system-service", "~@privileged @resources"]
    assert "--socket-group" not in unit["ExecStart"][0] and "SupplementaryGroups" not in unit
    # the broker runs no exec handler itself, and holds no capability to change user
    assert "--handler-sockets /run/hnx-broker-handlers" in unit["ExecStart"][0]
    assert unit["CapabilityBoundingSet"] == [""] and unit["NoNewPrivileges"] == ["yes"]
    assert unit["ProtectProc"] == ["invisible"] and unit["ProcSubset"] == ["pid"]
    assert unit["PrivateNetwork"] == ["yes"] and unit["RestrictAddressFamilies"] == ["AF_UNIX"]
    assert "/run/hnx-broker" in unit["ReadWritePaths"][0]
    assert "HNX_RUNTIME_RELEASE=1234123412341234" in unit["Environment"]
    relay = _directives(files["hnx-broker-relay.service"])
    assert relay["User"] == ["hnx-broker-relay"]
    assert relay["ReadOnlyPaths"] == ["/var/lib/hnx-broker/state/outbox"]
    assert relay["InaccessiblePaths"] == ["-/srv/agents -/run/hnx-broker"]
    target = yaml.safe_load(files["events-target.yml"])
    config = target["capabilities"]["events"]["config"]
    assert config["password_secret"] == "secret:events/broker" and "password" not in config


def test_broker_relay_names_the_bus_by_its_registry_id(tmp_path):
    """Role interface section 4: the relay's endpoint comes from the events row's port (on
    loopback, the bus having no TLS listener), not from a literal in the inventory."""
    extra = {k: v for k, v in BROKER.items() if k != "broker_relay_events_endpoint"}
    files = _render(tmp_path, "broker", extra)
    relay = _directives(files["hnx-broker-relay.service"])
    port = yaml.safe_load(REGISTRY.read_text())["services"]["events"]["port"]
    assert f"HNX_ENDPOINT_EVENTS=nats://{LOOP}:{port}" in relay["Environment"]


def test_broker_unit_gets_a_network_only_when_asked(tmp_path):
    files = _render(tmp_path, "broker", {**BROKER, "broker_network": True, "broker_relay": False})
    unit = _directives(files["hnx-broker.service"])
    assert "PrivateNetwork" not in unit
    assert unit["RestrictAddressFamilies"] == ["AF_UNIX AF_INET AF_INET6"]


@pytest.mark.parametrize("off", [False, "false", "False", "no"])
def test_broker_network_off_as_text_is_off(tmp_path, off):
    """`-e broker_network=false` arrives as text, and a text is true to a bare Jinja test."""
    files = _render(tmp_path, "broker", {**BROKER, "broker_network": off, "broker_relay": False})
    unit = _directives(files["hnx-broker.service"])
    assert unit["PrivateNetwork"] == ["yes"]
    assert unit["RestrictAddressFamilies"] == ["AF_UNIX"]


def test_status_hub_renders_agents_and_views_its_schemas_accept(tmp_path):

    files = _render(tmp_path, "status_hub", HUB)
    unit = _directives(files["hnx-hub.service"])
    argv = unit["ExecStart"][0].split()
    assert argv[argv.index("--bind") + 1] == HUB_ADDR and "--allow-remote" in argv
    assert argv[argv.index("--allowed-host") + 1] == "status.lab.example"
    assert unit["SupplementaryGroups"] == ["hnx-broker-clients"]
    agents = yaml.safe_load(files["agents.yml"])
    assert agents["approvals"]["csrf_key"] == "secret:status/approvals-csrf-secret"
    assert agents["private"] == {"service": "status-hub", "access_log": "access.jsonl",
                                 "trusted_proxies": ["edge-core"]}  # fmt: skip
    views = yaml.safe_load(files["views.yml"])
    assert {"id": "approvals", "title": "Approvals", "panel": "approvals", "group": "private",
            "tlp": "red"} in views["menu"]  # fmt: skip
    import jsonschema

    for name, schema in (("agents", "agents"), ("views", "views")):
        doc = yaml.safe_load(files[f"{name}.yml"])
        jsonschema.validate(
            doc, json.loads((ROOT / f"schemas/status/{schema}.schema.json").read_text())
        )


def test_status_hub_trusts_the_edge_proxy_hosts_by_default_and_the_set_hosts_otherwise(tmp_path):
    """The role writes private.trusted_proxies explicitly: by default the registry's edge-proxy
    hosts (the hub's own default before Stage 5), else status_hub_trusted_proxies resolved to
    host names (an address becomes its registry host)."""
    reg = yaml.safe_load((ROOT / "examples/services.yml").read_text())
    edges = sorted(
        {s["host"] for s in reg["services"].values() if s.get("capability") == "edge-proxy"}
    )
    files = _render(tmp_path / "default", "status_hub", HUB)
    assert yaml.safe_load(files["agents.yml"])["private"]["trusted_proxies"] == edges
    address = reg["hosts"]["mon-core"]["address"]
    files = _render(
        tmp_path / "set", "status_hub", {**HUB, "status_hub_trusted_proxies": [address]}
    )
    assert yaml.safe_load(files["agents.yml"])["private"]["trusted_proxies"] == ["mon-core"]


def test_status_hub_unit_serves_mtls_with_the_pin_or_plain_http_by_opt_in(tmp_path):
    files = _render(tmp_path / "tls", "status_hub", {
        **HUB_TLS, "status_hub_health_client_cert_ref": "secret:status/hub-probe-cert",
        "status_hub_health_client_key_ref": "secret:status/hub-probe-key",
        "status_hub_health_client_name": "hub-probe.example.internal"})  # fmt: skip
    argv = _directives(files["hnx-hub.service"])["ExecStart"][0].split()
    tls = "/etc/hnx-hub/tls"
    assert argv[argv.index("--tls-cert") + 1] == f"{tls}/server.crt"
    assert argv[argv.index("--tls-key") + 1] == f"{tls}/server.key"
    assert argv[argv.index("--client-ca") + 1] == f"{tls}/client-ca.crt"
    names = [argv[i + 1] for i, a in enumerate(argv) if a == "--client-name"]
    # the hooks' own certificate is bound to the hub's address (the edge's is not)
    assert names == ["edge.example.internal", f"hub-probe.example.internal@{HUB_ADDR}"]
    assert "--plain-http" not in argv
    plain = _directives(_render(tmp_path / "plain", "status_hub", HUB)["hnx-hub.service"])
    argv = plain["ExecStart"][0].split()
    assert "--plain-http" in argv and "--tls-cert" not in argv and "--client-name" not in argv


def test_status_hub_allowed_host_is_the_rows_public_hostname(tmp_path):
    extra = {k: v for k, v in HUB.items() if k != "status_hub_allowed_hosts"}
    files = _render(tmp_path, "status_hub", extra)
    argv = _directives(files["hnx-hub.service"])["ExecStart"][0].split()
    public = yaml.safe_load(REGISTRY.read_text())["services"]["status-hub"]["public_hostname"]
    assert argv[argv.index("--allowed-host") + 1] == public


def test_status_hub_on_loopback_needs_no_remote_flag(tmp_path):
    files = _render(tmp_path, "status_hub", {**HUB, "status_hub_bind_address": LOOP,
                                             "status_hub_approvals_socket": ""})  # fmt: skip
    unit = _directives(files["hnx-hub.service"])
    assert "--allow-remote" not in unit["ExecStart"][0] and "SupplementaryGroups" not in unit
    assert "approvals" not in yaml.safe_load(files["agents.yml"])


INGEST = {
    **HUB,
    "status_hub_secret_refs": [*HUB["status_hub_secret_refs"], "secret:status/agent-runs-token"],
    "status_hub_ingest_senders": [
        {
            "name": "agent-runs",
            "token_ref": "secret:status/agent-runs-token",
            "runtimes": ["hermes"],
        }
    ],
    "status_hub_ingest_plain_http": True,
    "status_hub_ingest_allowed_hosts": ["status-ingest.lab.example"],
}


SERVER_TLS_INGEST = {
    **HUB_TLS,
    **{
        k: v
        for k, v in INGEST.items()
        if k.startswith("status_hub_ingest") or k == "status_hub_secret_refs"
    },
    "status_hub_ingest_plain_http": False,
    "status_hub_ingest_tls": "server",
}


def test_status_hub_push_ingest_is_its_own_unit_with_summary_only_senders(tmp_path):
    """The live view of agent runs: a second listener, `hnx status ingest`, whose sender names a
    secret reference (never a token), reports the summary tier only and may only report the
    runtimes it names. Without senders there is no unit and no agents.yml section."""
    files = _render(tmp_path, "status_hub", INGEST)
    unit = _directives(files["hnx-hub-ingest.service"])
    argv = unit["ExecStart"][0].split()
    assert argv[:4] == ["/opt/hnx/bin/hnx", "status", "ingest", "--agents"]
    assert argv[argv.index("--bind") + 1] == HUB_ADDR and "--allow-remote" in argv
    assert argv[argv.index("--port") + 1] == "8098" and "--plain-http" in argv
    assert argv[argv.index("--allowed-host") + 1] == "status-ingest.lab.example"
    assert unit["User"] == ["hnx-hub"] and unit["NoNewPrivileges"] == ["yes"]
    assert unit["EnvironmentFile"] == ["-/etc/hnx-hub/ingest.env"]
    assert unit["PrivatePIDs"] == ["yes"]
    # over plain HTTP it needs no certificate; the collector's token files are never its own
    assert unit["InaccessiblePaths"] == ["-/etc/hnx-hub/issued -/etc/hnx-hub/tls"]
    agents = yaml.safe_load(files["agents.yml"])
    assert agents["ingest"] == {
        "rate_per_min": 120,
        "senders": [{"name": "agent-runs", "token": "secret:status/agent-runs-token",
                     "detail": False, "runtimes": ["hermes"]}],
    }  # fmt: skip
    import jsonschema

    jsonschema.validate(
        agents, json.loads((ROOT / "schemas/status/agents.schema.json").read_text())
    )
    tls = _render(tmp_path / "tls", "status_hub", {**INGEST, **{
        k: v for k, v in HUB_TLS.items() if k not in HUB or k.startswith("status_hub_tls")
        or k.startswith("status_hub_client")}, "status_hub_ingest_plain_http": False})  # fmt: skip
    tunit = _directives(tls["hnx-hub-ingest.service"])
    targv = tunit["ExecStart"][0].split()
    assert "--client-ca" in targv and "--plain-http" not in targv
    assert tunit["InaccessiblePaths"] == ["-/etc/hnx-hub/issued"]
    # the explicit plain-HTTP opt-in wins over the hub's certificates (a runner cannot present one)
    both = _render(tmp_path / "both", "status_hub", {**HUB_TLS, **{
        k: v for k, v in INGEST.items() if k.startswith("status_hub_ingest")
        or k == "status_hub_secret_refs"}})  # fmt: skip
    bargv = _directives(both["hnx-hub-ingest.service"])["ExecStart"][0].split()
    assert "--plain-http" in bargv and "--tls-cert" not in bargv
    none = yaml.safe_load(_render(tmp_path / "none", "status_hub", HUB)["agents.yml"])
    assert "ingest" not in none
    # "server": the hub's certificate, no client certificate asked, the client CA not named
    server = _render(tmp_path / "server", "status_hub", SERVER_TLS_INGEST)
    sunit = _directives(server["hnx-hub-ingest.service"])
    sargv = sunit["ExecStart"][0].split()
    assert "--server-tls-only" in sargv and "--tls-cert" in sargv and "--tls-key" in sargv
    assert not {"--client-ca", "--client-name", "--plain-http"} & set(sargv)
    assert sunit["InaccessiblePaths"] == ["-/etc/hnx-hub/issued"]


def test_status_hub_gives_each_unit_the_secrets_it_reads_and_no_others(tmp_path):
    """The role's own task: the pages have all, the collector its sources' logins, the push ingest
    its senders' tokens."""
    main = yaml.safe_load((ROLES / "status_hub/tasks/main.yml").read_text())
    task = next(t for t in main if t["name"].startswith("Write the secrets each unit reads"))
    copy = task["ansible.builtin.copy"]
    assert (copy["owner"], copy["group"], copy["mode"]) == ("root", "root", "0600")
    refs = [*INGEST["status_hub_secret_refs"], "secret:metrics/reader"]
    names = [f"HNX_SECRET_{r[7:].upper().replace('/', '_').replace('-', '_')}" for r in refs]
    vars_ = {
        **yaml.safe_load((ROLES / "status_hub/defaults/main.yml").read_text()),
        **yaml.safe_load((ROLES / "status_hub/vars/main.yml").read_text()),
        **INGEST,
        "status_hub_secret_refs": refs,
        "status_hub_config_dir": str(tmp_path),
        "ansible_python_interpreter": sys.executable,
        "hnx_registry_file": str(REGISTRY),
    }
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": [{
        "ansible.builtin.copy": {"dest": copy["dest"], "content": copy["content"]},
        "loop": task["loop"]}]}]  # fmt: skip
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play))
    (tmp_path / "vars.json").write_text(json.dumps(vars_))
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-e", f"@{tmp_path / 'vars.json'}", str(tmp_path / "play.yml")],
        capture_output=True, text=True, cwd=tmp_path,
        env=dict(os.environ, ANSIBLE_CONFIG=str(ANSIBLE / "ansible.cfg"), ANSIBLE_NOCOLOR="1",
                 ANSIBLE_HOME=str(tmp_path / ".ansible"), **dict.fromkeys(names, "synthetic")),
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    held = {
        f: {line.split("=")[0] for line in (tmp_path / f).read_text().splitlines()[1:]}
        for f in ("secrets.env", "collect.env", "ingest.env")
    }
    assert held == {
        "secrets.env": set(names),
        "collect.env": {"HNX_SECRET_METRICS_READER"},
        "ingest.env": {"HNX_SECRET_STATUS_AGENT_RUNS_TOKEN"},
    }


@pytest.mark.parametrize(("version", "ok"), [(257, True), (256, False)])
def test_status_hub_refuses_a_systemd_that_would_ignore_the_process_view(tmp_path, version, ok):
    """Through ``main``, before anything is read or written."""
    systemctl = fake(tmp_path / "systemctl", f'print("systemd {version} ({version}.1)")\n')
    r = run_role(tmp_path, "status_hub", "systemd" if ok else "main",
                 {**HUB, "status_hub_systemctl_cli": systemctl,
                  "status_hub_config_dir": str(tmp_path / "etc")})  # fmt: skip
    assert (r.returncode == 0) is ok, r.stdout + r.stderr
    assert ok or "systemd 257 or later" in r.stdout, r.stdout + r.stderr
    assert not (tmp_path / "etc").exists()


def test_status_hub_sender_may_be_limited_to_the_words_of_a_tool_call(tmp_path):
    one = INGEST["status_hub_ingest_senders"][0]
    words = {**INGEST, "status_hub_detail": True,
             "status_hub_ingest_senders": [{**one, "detail": "doing"}]}  # fmt: skip
    agents = yaml.safe_load(_render(tmp_path, "status_hub", words)["agents.yml"])
    assert agents["ingest"]["senders"][0]["detail"] == "doing" and agents["detail"] is True
    for bad in (
        {**words, "status_hub_detail": False},
        {**words, "status_hub_ingest_senders": [{**one, "detail": "all"}]},
    ):
        r = run_role(tmp_path, "status_hub", "validate", bad)
        assert r.returncode != 0, r.stdout


def test_status_hub_sender_may_stay_off_the_agent_pages(tmp_path):
    one = INGEST["status_hub_ingest_senders"][0]
    hidden = {**INGEST, "status_hub_ingest_senders": [{**one, "agents_pages": False}]}
    agents = yaml.safe_load(_render(tmp_path, "status_hub", hidden)["agents.yml"])
    assert agents["ingest"]["senders"][0]["agents_pages"] is False
    bad = {**INGEST, "status_hub_ingest_senders": [{**one, "agents_pages": "sometimes"}]}
    r = run_role(tmp_path, "status_hub", "validate", bad)
    assert r.returncode != 0, r.stdout


def test_status_hub_push_ingest_refuses_bad_inputs(tmp_path):
    ok = INGEST["status_hub_ingest_senders"][0]
    _refusals(tmp_path, "status_hub", INGEST, [
        {"status_hub_ingest_senders": [{**ok, "name": "Agent Runs"}]},
        {"status_hub_ingest_senders": [{**ok, "token_ref": "secret:status/not-delivered"}]},
        {"status_hub_ingest_senders": [{**ok, "token_ref": "plain"}]},
        {"status_hub_ingest_senders": [ok, {**ok, "name": "other"}]},  # one token, two senders
        {"status_hub_ingest_senders": [{**ok, "token": "inline-token-value"}]},
        {"status_hub_ingest_senders": [{**ok, "runtimes": ["Hermes"]}]},
        {"status_hub_ingest_bind_address": "0.0.0.0"},  # no-raw-endpoint: allow the refused wildcard
        {"status_hub_ingest_port": 80},
        {"status_hub_ingest_plain_http": False},  # off loopback: TLS or the explicit opt-in
        {"status_hub_ingest_allowed_hosts": []},  # off loopback: the names senders use
    ])  # fmt: skip
    # "server" never beside the plain-HTTP opt-in, never without the hub's certificate
    for bad in (
        {**SERVER_TLS_INGEST, "status_hub_ingest_plain_http": True},
        {**INGEST, "status_hub_ingest_plain_http": False, "status_hub_ingest_tls": "server"},
        {**SERVER_TLS_INGEST, "status_hub_ingest_tls": "yes"},
    ):
        r = run_role(tmp_path, "status_hub", "validate", bad)
        assert r.returncode != 0, bad["status_hub_ingest_tls"] + r.stdout


#: a client that publishes nothing (subscribe_only): refused (round 6) -- in an account of its
#: own it may subscribe to its own _INBOX alone, so it could receive nothing at all; a reader is a
#: client with a durable and that durable's MSG.NEXT (BRIDGE_USER)
READER = {"user": "hnx-reader", "password_ref": "secret:events/reader", "subscribe_only": True,
          "subscribe": ["_INBOX.hnx-reader.>"]}  # fmt: skip
#: the optional monitor user (events_bus_monitor_user), as main renders it
MONITOR = {"user": "hnx-watch", "password_hash": "$2a$11$" + "m" * 53}


def _rendered_users(users, password=None):
    return [{"user": u["user"], "password_hash": password or "$2a$11$" + "x" * 53,
             "publish": u.get("publish", []), "subscribe": u["subscribe"],
             "subscribe_only": u.get("subscribe_only", False)} for u in users]  # fmt: skip


def _nats_conf(files) -> dict:
    return json.loads("\n".join(
        line for line in files["nats.conf"].splitlines() if not line.lstrip().startswith("#")
    ))  # fmt: skip


def test_events_bus_config_grants_each_user_its_allow_lists_only(tmp_path):
    users = _rendered_users(BUS_USERS)
    files = _render(tmp_path, "events_bus", {**EVENTS, "events_bus_rendered_users": users,
                                             "events_bus_monitor_user": MONITOR["user"],
                                             "events_bus_rendered_monitor": MONITOR,
                                             "inventory_hostname": "bus-01.example.internal"})  # fmt: skip
    conf = _nats_conf(files)
    assert conf["listen"].startswith(LOOP + ":") and conf["http"].startswith(LOOP + ":")
    accounts = conf["accounts"]
    # the account split: the provisioner alone with the streams, each client in its own account
    assert list(accounts) == ["HNX", "HNX-hnx-broker", "HNX-hnx-watch"]
    assert accounts["HNX"]["jetstream"] == "enabled"
    assert [u["user"] for u in accounts["HNX"]["users"]] == ["hnx-events-admin"]
    got = [a["users"][0] for a in accounts.values()]
    assert [set(u) for u in got] == [{"user", "password", "permissions"}] * 3
    # the broker's calls under the client prefix, its stream subjects as they are; the bus
    # account exports exactly those, to that account alone
    broker = accounts["HNX-hnx-broker"]
    assert "jetstream" not in broker
    assert broker["users"][0]["permissions"] == {
        "publish": {"allow": ["lab.homelabnext.decision.>", "JS.HNX.API.STREAM.INFO.LAB"]},
        "subscribe": {"allow": BUS_USERS[0]["subscribe"]}}  # fmt: skip
    assert broker["imports"] == [
        {"service": {"account": "HNX", "subject": "lab.homelabnext.decision.>"}},
        {"service": {"account": "HNX", "subject": "$JS.API.STREAM.INFO.LAB"},
         "to": "JS.HNX.API.STREAM.INFO.LAB"}]  # fmt: skip
    advisories = ["$JS.EVENT.ADVISORY.STREAM.DELETED.>", "$JS.EVENT.ADVISORY.CONSUMER.DELETED.>",
                  "$JS.EVENT.ADVISORY.STREAM.UPDATED.>"]  # fmt: skip
    assert accounts["HNX"]["exports"] == [
        {"service": "$JS.API.STREAM.INFO.LAB", "accounts": ["HNX-hnx-broker"]},
        {"service": "lab.homelabnext.decision.>", "accounts": ["HNX-hnx-broker"]},
        *({"stream": a, "accounts": ["HNX-hnx-watch"]} for a in advisories)]  # fmt: skip
    # the monitor: deny-all publish (never {"allow": []}, which NATS reads as no restriction),
    # the three advisories imported as streams, nothing else
    assert got[2]["permissions"] == {"publish": {"deny": [">"]},
                                     "subscribe": {"allow": advisories}}  # fmt: skip
    assert accounts["HNX-hnx-watch"]["imports"] == [
        {"stream": {"account": "HNX", "subject": a}} for a in advisories]  # fmt: skip
    assert '"allow": []' not in files["nats.conf"]
    assert all(u["password"].startswith("$2a$") for u in got)
    unit = _directives(files["hnx-events.service"])
    assert unit["User"] == ["hnx-events"] and unit["ReadWritePaths"] == ["/var/lib/hnx-events"]


#: the events intake (docs/events.md "The intake"): its bus user publishes exactly its callers'
#: types under the stream's prefix and the two stream lookups
INTAKE_USER = {"user": "hnx-events-intake", "password_ref": "secret:events/intake",
               "publish": ["lab.homelabnext.agent.job.failed", "lab.homelabnext.agent.job.finished",
                           "lab.homelabnext.agent.job.started",
                           "lab.homelabnext.agent.job.accepted",
                           "lab.homelabnext.agent.job.rejected",
                           "$JS.API.STREAM.INFO.LAB", "$JS.API.STREAM.INFO.LAB_DLQ"],
               "subscribe": ["_INBOX.hnx-events-intake.>"]}  # fmt: skip
INTAKE_PUB = {"name": "agent-jobs", "token": "secret:orchestration/events-token",
              "types": ["homelabnext.agent.job.failed", "homelabnext.agent.job.finished",
                        "homelabnext.agent.job.started", "homelabnext.agent.job.accepted",
                        "homelabnext.agent.job.rejected"],
              "sources": ["svc:orchestrator"]}  # fmt: skip
INTAKE = {**EVENTS, "events_bus_users": [*BUS_USERS, INTAKE_USER],
          "events_bus_intake_enabled": True, "events_bus_intake_stream": "LAB",
          "events_bus_intake_publishers": [INTAKE_PUB]}  # fmt: skip
#: the guest's edge link address (a documentation address), where the intake may bind for the edge
INTAKE_LINK = str(ipaddress.IPv4Address(HUB_ADDR) + 2)


def test_events_bus_intake_accepts_its_exact_grants_and_an_edge_link_bind(tmp_path):
    results = run_cases(tmp_path, "events_bus", "validate", INTAKE, [
        {},
        {"events_bus_intake_bind": INTAKE_LINK, "events_bus_intake_edge_link_addresses": [INTAKE_LINK]},
        # off: nothing about the intake is required
        {"events_bus_intake_enabled": False, "events_bus_users": BUS_USERS},
    ])  # fmt: skip
    assert results == [(False, "")] * 3, results


def test_events_bus_intake_refuses_more_reach_than_its_callers_need(tmp_path):
    wider = dict(
        INTAKE_USER, publish=[*INTAKE_USER["publish"], "lab.homelabnext.decision.returned"]
    )
    narrower = dict(INTAKE_USER, publish=INTAKE_USER["publish"][1:])
    wildcard = dict(
        INTAKE_USER, publish=["lab.homelabnext.agent.job.>", *INTAKE_USER["publish"][3:]]
    )
    # the controller's caller allowed part of its set, its bus user matching (the first live
    # deploy): the controller's first agent.job.started is refused and holds its outbox
    partial_pub = dict(INTAKE_PUB, types=INTAKE_PUB["types"][:2])
    partial_user = dict(
        INTAKE_USER, publish=[x for x in INTAKE_USER["publish"] if not x.endswith(".started")]
    )
    _refusals(tmp_path, "events_bus", INTAKE, [
        {"events_bus_users": [*BUS_USERS, wider]},  # a type no caller may send
        {"events_bus_users": [*BUS_USERS, narrower]},  # a caller's type it cannot publish
        {"events_bus_users": [*BUS_USERS, wildcard]},
        {"events_bus_users": [*BUS_USERS, partial_user], "events_bus_intake_publishers": [partial_pub]},
        {"events_bus_users": BUS_USERS},  # no bus user for the intake
        {"events_bus_intake_stream": "OTHER"},
        {"events_bus_intake_publishers": []},
        {"events_bus_intake_publishers": [dict(INTAKE_PUB, token="c" * 40)]},  # a value, not a ref
        {"events_bus_intake_publishers": [dict(INTAKE_PUB, types=["homelabnext.agent.job.*"])]},
        {"events_bus_intake_publishers": [dict(INTAKE_PUB, sources=[])]},
        {"events_bus_intake_publishers": [dict(INTAKE_PUB, extra=1)]},
        {"events_bus_intake_publishers": [INTAKE_PUB, dict(INTAKE_PUB, name="other")]},  # one token twice
        {"events_bus_intake_bind": INTAKE_LINK},  # a LAN address not named as an edge link
        {"events_bus_intake_port": 4222},
        {"events_bus_intake_user": "hnx-events"},
    ])  # fmt: skip


def test_events_bus_intake_refuses_a_caller_allowed_part_of_the_controllers_set(tmp_path):
    """The first live deploy's shape: the caller and its bus user agree, but neither has
    agent.job.started, which the controller sends first: refused at validation."""
    pub = dict(INTAKE_PUB, types=["homelabnext.agent.job.failed", "homelabnext.agent.job.finished"])
    user = dict(
        INTAKE_USER, publish=[x for x in INTAKE_USER["publish"] if not x.endswith(".started")]
    )
    results = run_cases(tmp_path, "events_bus", "validate", INTAKE, [
        {"events_bus_users": [*BUS_USERS, user], "events_bus_intake_publishers": [pub]},
        {},  # the same caller and bus user with started: accepted
    ])  # fmt: skip
    assert [failed for failed, _ in results] == [True, False], results


def test_events_bus_intake_unit_and_binding(tmp_path):
    users = _rendered_users([*BUS_USERS, INTAKE_USER])
    files = _render(tmp_path, "events_bus", {**INTAKE, "events_bus_rendered_users": users,
                                             "inventory_hostname": "bus-01.example.internal"})  # fmt: skip
    unit = _directives(files["hnx-events-intake.service"])
    assert unit["User"] == ["hnx-events-intake"] and unit["Group"] == ["hnx-events-intake"]
    assert unit["ReadWritePaths"] == ["/var/lib/hnx-events-intake"]
    assert unit["EnvironmentFile"] == ["/etc/hnx-events-intake/intake.env"]
    assert unit["Environment"] == [f"HNX_ENDPOINT_EVENTS=nats://{LOOP}:4222"]
    argv = unit["ExecStart"][0].split()
    assert argv[:4] == ["/opt/hnx/current/bin/python", "-m", "homelabnext.events", "intake"]
    flags = argv[4:]
    opts = {flags[i]: flags[i + 1] for i in range(0, len(flags), 2)}
    assert opts == {"--config": "/etc/hnx-events-intake/intake.json",
                    "--events-target": "/etc/hnx-events-intake/events-target.yml",
                    "--stream": "LAB", "--subject-prefix": "lab", "--listen": LOOP,
                    "--port": "8470"}  # fmt: skip
    target = yaml.safe_load(files["intake-target.yml"])["capabilities"]["events"]["config"]
    assert target == {"user": "hnx-events-intake", "password_secret": "secret:events/intake",
                      "client_name": "hnx-events-intake", "api_prefix": "JS.HNX.API"}  # fmt: skip


def test_events_bus_listens_on_ipv6_loopback_in_brackets(tmp_path):
    files = _render(tmp_path, "events_bus", {**EVENTS, "events_bus_listen_address": "::1",
                                             "events_bus_rendered_users": _rendered_users(BUS_USERS),
                                             "inventory_hostname": "bus-01.example.internal"})  # fmt: skip
    assert _nats_conf(files)["listen"] == "[::1]:4222"


def _free_port() -> int:
    import socket

    with socket.socket() as s:
        s.bind((LOOP, 0))
        return s.getsockname()[1]


class _Nats:
    """A minimal NATS client over the text protocol (no client library in this job): connect
    as a user, publish, request, and read back the -ERR lines the server sends."""

    def __init__(self, port: int, user: str, password: str):
        import socket

        self.sock = socket.create_connection((LOOP, port), timeout=5)
        self.buf = b""
        self._line()  # INFO
        hello = {"user": user, "pass": password, "verbose": False, "pedantic": False,
                 "headers": True, "no_responders": True}  # fmt: skip
        self.sock.sendall(f"CONNECT {json.dumps(hello)}\r\nPING\r\n".encode())
        line = self._line()
        assert line == "PONG", line
        self._inbox = f"_INBOX.{user}.r"  # its own inbox: the replies to request()
        self.sock.sendall(f"SUB {self._inbox} 1\r\n".encode())

    def _line(self) -> str:
        while b"\r\n" not in self.buf:
            chunk = self.sock.recv(65536)
            assert chunk, "the server closed the connection"
            self.buf += chunk
        line, self.buf = self.buf.split(b"\r\n", 1)
        return line.decode()

    def _payload(self, n: int) -> bytes:
        while len(self.buf) < n + 2:
            self.buf += self.sock.recv(65536)
        data, self.buf = self.buf[:n], self.buf[n + 2 :]
        return data

    def publish(self, subject: str, data: bytes = b"x", reply: str = "") -> list[str]:
        """The -ERR lines the server answers this publish with (none: it was let through)."""
        self.sock.sendall(
            f"PUB {subject} {reply} {len(data)}\r\n".encode() + data + b"\r\nPING\r\n"
        )
        errs = []
        while (line := self._line()) != "PONG":
            if line.startswith("-ERR"):
                errs.append(line)
            elif line.startswith(("MSG", "HMSG")):
                self._payload(int(line.split()[-1]))
        return errs

    def request(self, subject: str, body: dict | None) -> dict:
        data = b"" if body is None else json.dumps(body).encode()
        self.sock.sendall(f"PUB {subject} {self._inbox} {len(data)}\r\n".encode() + data + b"\r\n")
        while True:
            line = self._line()
            if line.startswith("MSG"):
                return json.loads(self._payload(int(line.split()[-1])) or b"{}")
            if line.startswith("HMSG"):
                parts = line.split()
                raw = self._payload(int(parts[-1]))
                return json.loads(raw[int(parts[-2]) :] or b"{}")
            if line.startswith("-ERR"):
                raise AssertionError(line)
            if line == "PING":
                self.sock.sendall(b"PONG\r\n")

    def pull(self, subject: str, body: dict) -> tuple[str, bytes] | None:
        """One ``CONSUMER.MSG.NEXT``: the delivery's ack reply subject and data, or None when the
        server answers with a status (nothing to deliver)."""
        data = json.dumps(body).encode()
        self.sock.sendall(f"PUB {subject} {self._inbox} {len(data)}\r\n".encode() + data + b"\r\n")
        while True:
            line = self._line()
            if line.startswith("-ERR"):
                raise AssertionError(line)
            if line == "PING":
                self.sock.sendall(b"PONG\r\n")
                continue
            parts = line.split()
            if parts[0] == "MSG":
                return parts[3], self._payload(int(parts[-1]))
            if parts[0] == "HMSG":
                raw = self._payload(int(parts[-1]))
                if len(parts) == 5:  # no reply subject: a status (404 no messages, 408)
                    return None
                return parts[3], raw[int(parts[-2]) :]

    def pull_many(self, subject: str, body: dict) -> list[str]:
        """One ``CONSUMER.MSG.NEXT`` for a batch: the ack reply subject of every delivery, up to
        the first status message (the batch is over) or ``batch`` deliveries."""
        data = json.dumps(body).encode()
        self.sock.sendall(f"PUB {subject} {self._inbox} {len(data)}\r\n".encode() + data + b"\r\n")
        out: list[str] = []
        while len(out) < body["batch"]:
            line = self._line()
            if line.startswith("-ERR"):
                raise AssertionError(line)
            if line == "PING":
                self.sock.sendall(b"PONG\r\n")
                continue
            parts = line.split()
            self._payload(int(parts[-1]))
            if parts[0] == "HMSG" and len(parts) == 5:  # a status: nothing more to deliver
                break
            out.append(parts[3])
        return out

    def subscribe(self, subject: str, sid: int) -> list[str]:
        """SUB ``subject``: the -ERR lines the server answers it with (none: allowed)."""
        self.sock.sendall(f"SUB {subject} {sid}\r\nPING\r\n".encode())
        errs = []
        while (line := self._line()) != "PONG":
            if line.startswith("-ERR"):
                errs.append(line)
        return errs

    def next_subject(self) -> str:
        """The subject of the next message delivered to any of this client's subscriptions."""
        while True:
            line = self._line()
            if line == "PING":
                self.sock.sendall(b"PONG\r\n")
                continue
            if line.startswith(("MSG", "HMSG")):
                self._payload(int(line.split()[-1]))
                return line.split()[1]

    def close(self):
        self.sock.close()


API = "JS.HNX.API"  # a client account's JetStream calls (role var events_bus_api_prefix)


def _start(server, conf, port):
    import socket
    import time

    proc = subprocess.Popen([server, "-c", str(conf)], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)  # fmt: skip
    for _ in range(100):
        try:
            socket.create_connection((LOOP, port), timeout=0.2).close()
            break
        except OSError:
            time.sleep(0.05)
    return proc


def _hnx_bus():
    import importlib.util

    spec = importlib.util.spec_from_file_location("hnx_bus", ANSIBLE / "plugins/filter/hnx_bus.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _rendered_split_bus(tmp_path, server, users, port, monitor, watch=""):
    """The role's configuration for ``users`` (the account split; ``watch``: the monitor user),
    checked by the server."""
    files = _render(tmp_path, "events_bus", {
        **EVENTS, "events_bus_rendered_users": _rendered_users(users, password="pw"),
        "events_bus_monitor_user": watch,
        "events_bus_rendered_monitor": {"user": watch, "password_hash": "pw"} if watch else {},
        "events_bus_users": users, "events_bus_port": port, "events_bus_monitor_port": monitor,
        "events_bus_store_dir": str(tmp_path / "store"), "inventory_hostname": "bus-01.example.internal",
    })  # fmt: skip
    conf = tmp_path / "nats.conf"
    conf.write_text(files["nats.conf"])
    check = subprocess.run([server, "-c", str(conf), "-t"], capture_output=True, text=True)
    assert check.returncode == 0, check.stdout + check.stderr
    return conf


def _denied(errs) -> bool:
    return any("Permissions Violation" in e for e in errs)


def _server_version(server) -> tuple[int, ...]:
    """The running nats-server's version, e.g. (2, 15, 3): two behaviours the tests below pin
    (a republish or a reply subject naming the JetStream API) were closed in 2.15.3."""
    out = subprocess.run(
        [str(server), "--version"], capture_output=True, text=True, check=True
    ).stdout
    return tuple(int(p) for p in out.split()[-1].lstrip("v").split("."))


def test_events_bus_config_is_enforced_by_the_pinned_server(tmp_path):
    """The rendered configuration, run by the real nats-server (CI's external-tools job installs
    the pinned release): the provisioner alone in the bus account, every client in an account of
    its own that imports its few calls (round 5). A subscribe-only user is refused every publish,
    the relay's user what its list does not name; a stream provisioned the adapter's way can be
    neither purged nor have a message deleted, nor either flag cleared; the bridge pulls and acks
    its own durable across the import -- and no reply subject a client sets reaches the bus
    account's API or its streams: a pull, an ack and every JetStream call answered to
    ``$JS.API.STREAM.DELETE``, ``CONSUMER.DELETE`` or a stream subject deletes, changes and
    stores nothing (the same calls in one account delete the stream: the last block)."""
    import time

    from tests.suite_policy import require_tool

    server = require_tool("nats-server")
    port, monitor = _free_port(), _free_port()
    provisioner = dict(BUS_USERS[1], publish=[
        *(f"$JS.API.STREAM.{v}.{s}" for v in ("INFO", "CREATE") for s in ("LAB", "LAB_DLQ")),
        *PROVISIONER["publish"][1:], "$JS.API.CONSUMER.CREATE.LAB.e2e-scratch",
        "$JS.API.CONSUMER.DELETE.LAB.e2e-scratch"])  # fmt: skip
    # a second publisher whose stream subjects overlap the relay's (lab.homelabnext.> holds the
    # relay's lab.homelabnext.decision.>): each account imports its own grant, the bus account
    # exports both, and neither reaches further than its own list
    emitter = {"user": "hnx-emitter", "password_ref": "secret:events/emitter",
               "publish": ["lab.homelabnext.>"], "subscribe": ["_INBOX.hnx-emitter.>"]}  # fmt: skip
    users = [BUS_USERS[0], provisioner, emitter, BRIDGE_USER]
    # what the role validates: the ceiling, and the durable declared for the bridge alone
    hnx_bus = _hnx_bus()
    for u in users:
        subjects = u.get("publish", []) + u["subscribe"]
        assert hnx_bus.hnx_bus_subject_problems(
            subjects, u["user"], admin=u is provisioner, account="HNX",
            streams=EVENTS["events_bus_streams"]) == [], u  # fmt: skip
    assert hnx_bus.hnx_bus_durable_problems([DURABLE], users, provisioner["user"],
                                            EVENTS["events_bus_streams"], True) == []  # fmt: skip
    conf = _rendered_split_bus(tmp_path, server, users, port, monitor, watch="hnx-watch")
    accounts = _nats_conf({"nats.conf": conf.read_text()})["accounts"]
    assert sorted(accounts) == ["HNX", "HNX-hnx-broker", "HNX-hnx-bus-bridge", "HNX-hnx-emitter",
                                "HNX-hnx-watch"]  # fmt: skip
    assert [u["user"] for u in accounts["HNX"]["users"]] == ["hnx-events-admin"]
    assert all("jetstream" not in a for n, a in accounts.items() if n != "HNX")
    proc = _start(server, conf, port)
    clients = []
    try:
        watch = _Nats(port, "hnx-watch", "pw")
        relay = _Nats(port, "hnx-broker", "pw")
        admin = _Nats(port, "hnx-events-admin", "pw")
        emit = _Nats(port, "hnx-emitter", "pw")
        clients += [watch, relay, admin, emit]
        # the monitor publishes nothing and subscribes to the three advisories alone
        for subject in ("anything", "$JS.API.STREAM.DELETE.LAB", "lab.homelabnext.decision.x"):
            assert _denied(watch.publish(subject)), subject
        assert _denied(watch.subscribe("$JS.EVENT.ADVISORY.>", 7))
        for i, adv in enumerate(("STREAM.DELETED", "CONSUMER.DELETED", "STREAM.UPDATED")):
            assert watch.subscribe(f"$JS.EVENT.ADVISORY.{adv}.>", 10 + i) == [], adv
        assert relay.publish("lab.homelabnext.decision.returned") == []
        for subject in ("$JS.API.STREAM.DELETE.LAB", f"{API}.STREAM.DELETE.LAB",
                        "lab.homelabnext.agent.x"):  # fmt: skip
            assert _denied(relay.publish(subject)), subject

        # the standing stream as provision_streams creates it (the admin's grants: CREATE, INFO)
        from homelabnext.conform.adapters import nats_jetstream as nj

        class Raw:  # the adapter's Wire over this client
            def request(self, subject, payload, *, timeout, headers=None):
                return nj.WireMsg(subject, json.dumps(admin.request(subject, json.loads(payload)
                                  if payload else None)).encode(), {}, "")  # fmt: skip

        made = nj.provision_streams(Raw(), stream="LAB", subject_prefix="lab", max_bytes=1 << 20)
        assert made == ["LAB", "LAB_DLQ"]
        cfg = admin.request("$JS.API.STREAM.INFO.LAB", None)["config"]
        assert cfg["deny_delete"] is True and cfg["deny_purge"] is True
        # round 4, security F1: no user but the provisioner may create a consumer, in any form;
        # here the bridge tries a push durable delivering to the relay's own inbox
        bridge = _Nats(port, "hnx-bus-bridge", "pw")
        clients.append(bridge)
        push = json.dumps({"stream_name": "LAB", "config": {
            "durable_name": "evil", "deliver_subject": "_INBOX.hnx-broker.stolen",
            "ack_policy": "none", "deliver_policy": "all"}}).encode()  # fmt: skip
        for api in ("$JS.API", API):
            for create in (f"{api}.CONSUMER.CREATE.LAB.evil", f"{api}.CONSUMER.DURABLE.CREATE.LAB.evil",
                           f"{api}.CONSUMER.CREATE.LAB.bridge-x.lab.homelabnext.decision.returned"):  # fmt: skip
                assert _denied(bridge.publish(create, push, "_INBOX.hnx-bus-bridge.r")), create
        # round 4, security F2: STREAM.UPDATE is no one's, the provisioner's included
        for who in (admin, bridge, relay):
            for api in ("$JS.API", API):
                assert _denied(who.publish(f"{api}.STREAM.UPDATE.LAB", b"{}")), who
        # the provisioner pre-creates the bridge's pull durable (once), the way the role does
        assert nj.provision_consumers(Raw(), stream="LAB", durables=[DURABLE]) == ["bridge-x"]
        assert nj.provision_consumers(Raw(), stream="LAB", durables=[DURABLE]) == []
        info = admin.request("$JS.API.CONSUMER.INFO.LAB.bridge-x", None)
        assert (
            "deliver_subject" not in info["config"] and info["config"]["ack_policy"] == "explicit"
        )
        # the bridge binds across its account's imports: it pulls what the relay published (a
        # request, so the PubAck says it is stored first) and its v1 ack takes
        stored = relay.request("lab.homelabnext.decision.returned", {"one": 1})
        assert stored.get("stream") == "LAB" and stored.get("seq") == 1, stored
        nxt = f"{API}.CONSUMER.MSG.NEXT.LAB.bridge-x"
        # a message that must come is waited for: the server tells the consumer about a stored message
        # a moment after the PubAck, and "no_wait" in that moment answers "nothing here"
        wait = {"expires": 4_000_000_000}  # nanoseconds, below the socket's 5 s
        got = bridge.pull(nxt, {"batch": 1, **wait})
        assert got is not None and got[0].startswith("$JS.ACK.LAB.bridge-x."), got
        assert len(got[0].split(".")) == 9, got
        assert bridge.publish(got[0], b"+ACK") == []
        info = bridge.request(f"{API}.CONSUMER.INFO.LAB.bridge-x", None)
        assert info["num_ack_pending"] == 0 and info["ack_floor"]["stream_seq"] >= 1, info
        assert bridge.pull(nxt, {"batch": 1, "no_wait": True}) is None
        assert bridge.request(f"{API}.STREAM.INFO.LAB", None)["config"]["name"] == "LAB"
        # round 6: overlapping stream grants in two accounts: the emitter stores under its wider
        # prefix (the relay's subject included), the relay still under its own alone
        for subject in ("lab.homelabnext.decision.returned", "lab.homelabnext.agent.job.failed"):
            assert emit.request(subject, {"e": subject}).get("stream") == "LAB", subject
        assert _denied(relay.publish("lab.homelabnext.agent.job.failed"))
        assert _denied(emit.publish("lab.other.x"))
        # a batch of 2 across the import (response_type stream: several answers to one
        # request), both settled with the v2 ack form and the computed account hash
        relay.request("lab.homelabnext.decision.returned", {"b": 2})
        batch = bridge.pull_many(nxt, {"batch": 2, **wait})
        assert len(batch) == 2 and all(len(r.split(".")) == 9 for r in batch), batch
        account_hash = hnx_bus.hnx_bus_account_hash("HNX")
        assert account_hash == "hKkTAyOX"
        for reply in batch:  # $JS.ACK.<s>.<d>.<dc>.<sseq>.<dseq>.<ts>.<pending> -> v2 + a token
            v2 = ".".join(["$JS", "ACK", "_", account_hash, *reply.split(".")[2:], "r6"])
            assert bridge.publish(v2, b"+ACK") == [], v2
        info = bridge.request(f"{API}.CONSUMER.INFO.LAB.bridge-x", None)
        assert info["num_ack_pending"] == 0 and info["num_pending"] == 0, info
        # a v2 ack under another hash is not the bridge's grant
        assert _denied(bridge.publish(v2.replace(account_hash, "ABCDEFGH"), b"+ACK"))
        # its grants reach its own durable alone
        for other in (f"{API}.CONSUMER.MSG.NEXT.LAB.other", "$JS.ACK.LAB.other.1.1.1.1.0",
                      f"{API}.CONSUMER.DELETE.LAB.bridge-x", "$JS.API.CONSUMER.INFO.LAB.bridge-x",
                      "$JS.API.STREAM.MSG.GET.LAB", f"{API}.STREAM.MSG.GET.LAB"):  # fmt: skip
            assert _denied(bridge.publish(other)), other

        # round 5, the CRITICAL finding: a reply subject is not permission-checked, and JetStream
        # takes its own internal client's messages (a delivery, an ack's answer) as API requests.
        # One more message to hand out, then every reply a client can set: none may delete,
        # change or store anything in the bus account
        relay.request("lab.homelabnext.decision.returned", {"two": 2})
        held = bridge.pull(nxt, {"batch": 1, **wait})
        assert held is not None
        before = admin.request("$JS.API.STREAM.INFO.LAB", None)["state"]["messages"]
        targets = ("$JS.API.STREAM.DELETE.LAB", "$JS.API.CONSUMER.DELETE.LAB.bridge-x",
                   "$JS.API.STREAM.PURGE.LAB", "lab.homelabnext.agent.job.failed",
                   "lab.homelabnext.decision.returned")  # fmt: skip
        landed = 0  # the relay's own publishes the server accepted
        for reply in targets:
            sends = [(bridge, nxt, b'{"batch":1,"no_wait":true}'),  # a pull: the delivery or 404
                     (bridge, held[0], b"+WPI"),  # an ack's answer (in progress: still held)
                     (bridge, f"{API}.CONSUMER.INFO.LAB.bridge-x", b""),
                     (bridge, f"{API}.STREAM.INFO.LAB", b""),
                     (relay, f"{API}.STREAM.INFO.LAB", b""),
                     (relay, "lab.homelabnext.decision.returned", b"{}")]  # its PubAck  # fmt: skip
            for who, subject, body in sends:
                for _ in range(3):
                    errs = who.publish(subject, body, reply)
                    # a server before 2.15.3 takes the reply unchecked; from 2.15.3 it refuses the
                    # publish itself ("Permissions Violation for Publish with Reply of"): either
                    # way nothing the reply names may happen (asserted below)
                    assert all("Publish with Reply" in e for e in errs), (subject, reply, errs)
                    if not errs and who is relay and subject == "lab.homelabnext.decision.returned":
                        landed += 1
        time.sleep(0.5)  # anything the server would do with them, done
        after = admin.request("$JS.API.STREAM.INFO.LAB", None)
        assert "error" not in after, after  # the stream is there
        assert after["config"]["deny_delete"] and after["config"]["deny_purge"], after
        # only the relay's own publishes landed (its PubAck went nowhere): nothing injected
        assert after["state"]["messages"] == before + landed, (before, landed, after["state"])
        info = admin.request("$JS.API.CONSUMER.INFO.LAB.bridge-x", None)
        assert "error" not in info and "deliver_subject" not in info["config"], info
        dlq = admin.request("$JS.API.STREAM.INFO.LAB_DLQ", None)
        assert "error" not in dlq, dlq
        # the monitor lists the durable, and it is no push consumer
        import urllib.request

        jsz_url = (
            f"http://{LOOP}:{monitor}/jsz?accounts=true&streams=true&consumers=true&config=true"
        )
        with urllib.request.urlopen(jsz_url, timeout=5) as resp:
            jsz = json.load(resp)
        names = [c["name"] for a in jsz["account_details"] for st in a.get("stream_detail", [])
                 for c in st.get("consumer_detail", [])]  # fmt: skip
        assert names == ["bridge-x"] and hnx_bus.hnx_bus_push_consumers(jsz) == []
        # the durable as the server records it is its declaration (the health hook's read), and
        # one declared otherwise is named, field by field, by the hook and by the provisioner,
        # which neither recreates nor changes it (overlay #19 security finding 3)
        assert hnx_bus.hnx_bus_durable_drift(jsz, "HNX", [DURABLE]) == []
        other = dict(DURABLE, ack_wait=60, max_deliver=100, start_seq=2)
        assert hnx_bus.hnx_bus_durable_drift(jsz, "HNX", [other]) == [
            "LAB/bridge-x: ack_wait is 30s, declared 60s; max_deliver is 5, declared 100; "
            "deliver_policy is new, declared by_start_sequence; opt_start_seq is unset, declared 2"
        ]  # fmt: skip
        with pytest.raises(nj.NotProvisioned, match="ack_wait is 30s, declared 60s; max_deliver "
                           "is 5, declared 100; deliver_policy is new, declared by_start_sequence"):  # fmt: skip
            nj.provision_consumers(Raw(), stream="LAB", durables=[other])
        assert admin.request("$JS.API.CONSUMER.INFO.LAB.bridge-x", None)["config"] == info["config"]

        # the health hook's backstops, read the way it reads them: the account split as the
        # server runs it, and both streams with their deny flags
        def mon(path):
            with urllib.request.urlopen(f"http://{LOOP}:{monitor}{path}", timeout=5) as r:
                return json.load(r)

        want = hnx_bus.hnx_bus_expected_accounts(users, "hnx-events-admin", "HNX", "hnx-watch")
        details = [mon(f"/accountz?acc={name}") for name in want]
        assert hnx_bus.hnx_bus_account_problems(
            mon("/accountz"), details, users, "hnx-events-admin", "HNX", "hnx-watch",
            mon("/connz?auth=true")) == []  # fmt: skip
        # (and it is no rubber stamp: had the relay's user been the provisioner, it would be in HNX)
        assert hnx_bus.hnx_bus_account_problems(
            mon("/accountz"), details, users, "hnx-broker", "HNX", "hnx-watch",
            mon("/connz?auth=true"))  # fmt: skip
        # round 7: the import subjects too, as the server reports them (local names under
        # JS.HNX.API, the monitor's stream imports): exactly what the role renders
        imports = hnx_bus.hnx_bus_expected_imports(users, "hnx-events-admin", "HNX", API,
                                                   "hnx-watch")  # fmt: skip
        assert imports["HNX-hnx-broker"] and imports["HNX-hnx-watch"], imports
        # round 7 (design 2, security F3): a connection the server accepted that has not sent
        # its CONNECT (a client mid-handshake, a TCP probe) is listed without a user and skipped;
        # a /connz that returns fewer connections than its total cannot be checked, and fails
        import socket

        probe = socket.create_connection((LOOP, port), timeout=5)
        try:
            # connect() returning only means the kernel completed the handshake: the server
            # registers the connection when its accept loop gets to it. Poll /connz until the
            # unauthenticated probe is listed (bounded), instead of reading it once
            deadline = time.monotonic() + 10
            while True:
                raw = mon("/connz?auth=true")
                if [c for c in raw["connections"] if not c.get("authorized_user")]:
                    break
                assert time.monotonic() < deadline, raw
                time.sleep(0.05)
            assert hnx_bus.hnx_bus_account_problems(
                mon("/accountz"), details, users, "hnx-events-admin", "HNX", "hnx-watch", raw,
                API) == []  # fmt: skip
            short = mon("/connz?auth=true&limit=1")
            assert short["total"] > len(short["connections"]) == 1, short
            got = hnx_bus.hnx_bus_account_problems(
                mon("/accountz"), details, users, "hnx-events-admin", "HNX", "hnx-watch", short,
                API)  # fmt: skip
            assert got and all("cannot see every connection" in p for p in got), got
        finally:
            probe.close()
        assert hnx_bus.hnx_bus_unprotected_streams(jsz, "HNX") == []
        assert hnx_bus.hnx_bus_stream_redirects(jsz, "HNX") == []
        # and the monitor saw what a deletion leaves: the provisioner deletes a scratch durable
        made = admin.request("$JS.API.CONSUMER.CREATE.LAB.e2e-scratch", {"stream_name": "LAB",
            "config": {"durable_name": "e2e-scratch", "ack_policy": "explicit"}})  # fmt: skip
        assert "error" not in made, made
        assert admin.request("$JS.API.CONSUMER.DELETE.LAB.e2e-scratch", None)["success"] is True
        assert watch.next_subject() == "$JS.EVENT.ADVISORY.CONSUMER.DELETED.LAB.e2e-scratch"
    finally:
        for c in clients:
            c.close()
        proc.terminate()
        proc.wait(timeout=10)

    # round 7: the split check's negative cases on the real server's own answers. The same
    # configuration with the relay's account given JetStream and a STREAM.DELETE import (what a
    # hand edit or another tool would leave): /accountz shows both, and the check names both
    tampered = _nats_conf({"nats.conf": conf.read_text()})
    relay_acc = tampered["accounts"]["HNX-hnx-broker"]
    relay_acc["jetstream"] = "enabled"
    relay_acc["imports"].append({"service": {"account": "HNX", "subject": "$JS.API.STREAM.DELETE.LAB"},
                                 "to": f"{API}.STREAM.DELETE.LAB"})  # fmt: skip
    tampered["accounts"]["HNX"]["exports"].append(
        {"service": "$JS.API.STREAM.DELETE.LAB", "accounts": ["HNX-hnx-broker"]}
    )
    # round 7 follow-up (security N1): a STREAM import that mimics the emitter's rendered service
    # import (same account, subject and local subject) would hand it every event the others
    # publish under lab.homelabnext.>; only the import's type tells them apart
    tampered["accounts"]["HNX-hnx-emitter"]["imports"].append(
        {"stream": {"account": "HNX", "subject": "lab.homelabnext.>"}}
    )
    tampered["accounts"]["HNX"]["exports"].append(
        {"stream": "lab.homelabnext.>", "accounts": ["HNX-hnx-emitter"]}
    )
    bad_conf = tmp_path / "tampered.conf"
    bad_conf.write_text(json.dumps(tampered))
    proc = _start(server, bad_conf, port)
    try:

        def mon2(path):
            with urllib.request.urlopen(f"http://{LOOP}:{monitor}{path}", timeout=5) as r:
                return json.load(r)

        details = [mon2(f"/accountz?acc={name}") for name in want]
        got = hnx_bus.hnx_bus_account_problems(mon2("/accountz"), details, users,
                                               "hnx-events-admin", "HNX", "hnx-watch",
                                               mon2("/connz?auth=true"), API)  # fmt: skip
        assert got == [
            "account HNX-hnx-broker: JetStream on; it is on in HNX alone",
            "account HNX-hnx-broker: imports $JS.API.STREAM.DELETE.LAB from HNX as "
            f"{API}.STREAM.DELETE.LAB, which the role does not render",
            "account HNX-hnx-emitter: imports lab.homelabnext.> from HNX (a stream import), "
            "which the role does not render",
        ], got
        emitter_imports = [i for d in details if d["account_detail"]["account_name"] ==
                           "HNX-hnx-emitter" for i in d["account_detail"]["imports"]
                           if i["account"] == "HNX"]  # fmt: skip
        assert sorted(i["type"] for i in emitter_imports) == ["service", "stream"], emitter_imports
    finally:
        proc.terminate()
        proc.wait(timeout=10)

    # the flags hold against any user, and cannot be cleared: a server with no permissions at all
    open_conf = tmp_path / "open.conf"
    open_conf.write_text(json.dumps({"listen": f"{LOOP}:{port}", "http": f"{LOOP}:{monitor}",
        "jetstream": {"store_dir": str(tmp_path / "store")}, "accounts": {"HNX": {
        "jetstream": "enabled", "users": [{"user": "root-ish", "password": "pw"}]}}}))  # fmt: skip
    from homelabnext.conform.adapters import nats_jetstream as nj

    class Raw2:
        def __init__(self, c):
            self.c = c

        def request(self, subject, payload, *, timeout, headers=None):
            got = self.c.request(subject, json.loads(payload) if payload else None)
            return nj.WireMsg(subject, json.dumps(got).encode(), {}, "")

    proc = _start(server, open_conf, port)
    try:
        anyone = _Nats(port, "root-ish", "pw")
        try:
            purge = anyone.request("$JS.API.STREAM.PURGE.LAB", None)
            assert purge["error"]["description"] == "stream purge not permitted", purge
            delete = anyone.request("$JS.API.STREAM.MSG.DELETE.LAB", {"seq": 1})
            assert delete["error"]["description"] == "message delete not permitted", delete
            cfg = anyone.request("$JS.API.STREAM.INFO.LAB", None)["config"]
            for flag, why in (("deny_delete", "can not cancel deny message deletes"),
                              ("deny_purge", "can not cancel deny purge")):  # fmt: skip
                got = anyone.request("$JS.API.STREAM.UPDATE.LAB", {**cfg, flag: False})
                assert why in got["error"]["description"], got
            # what a create grant gives (why no user holds one): a push durable that delivers
            # the stream to another user's inbox; the role's check finds it in /jsz
            made = anyone.request("$JS.API.CONSUMER.CREATE.LAB.evil", {"stream_name": "LAB",
                "config": {"durable_name": "evil", "deliver_subject": "_INBOX.hnx-broker.stolen",
                           "ack_policy": "none", "deliver_policy": "all"}})  # fmt: skip
            assert "error" not in made, made
            import urllib.request

            jsz_url = (f"http://{LOOP}:{monitor}/jsz?accounts=true&streams=true&consumers=true"
                       "&config=true")  # fmt: skip
            with urllib.request.urlopen(jsz_url, timeout=5) as resp:
                jsz = json.load(resp)
            assert hnx_bus.hnx_bus_push_consumers(jsz) == [
                "HNX/LAB/evil -> _INBOX.hnx-broker.stolen"
            ]
            # round 7, security F1: a STREAM.CREATE body is not checked against any grant, and a
            # republish into $JS.API is taken as a request: the provisioner's credential can
            # delete a stream this way. The adapter never sends such a body (it checks its
            # own), and the health hook names any stream that carries a redirect
            from conformance.protocols.events import EventsError

            body = {
                "name": "TESTX",
                "subjects": ["tx.>"],
                "storage": "memory",
                "republish": {"src": "tx.a", "dest": "$JS.API.STREAM.DELETE.LAB_DLQ"},
            }
            with pytest.raises(EventsError):
                nj.check_stream_config(body)
            assert "error" not in anyone.request("$JS.API.STREAM.CREATE.TESTX", body)
            srcs = {"name": "TESTS", "storage": "memory", "sources": [{"name": "LAB"}]}
            assert "error" not in anyone.request("$JS.API.STREAM.CREATE.TESTS", srcs)
            with urllib.request.urlopen(jsz_url, timeout=5) as resp:
                jsz = json.load(resp)
            assert sorted(hnx_bus.hnx_bus_stream_redirects(jsz, "HNX")) == [
                "TESTS: sources LAB",
                "TESTX: republish tx.a -> $JS.API.STREAM.DELETE.LAB_DLQ",
            ]
            assert anyone.publish("tx.a", b"{}") == []
            time.sleep(0.3)
            gone = anyone.request("$JS.API.STREAM.INFO.LAB_DLQ", None)
            if _server_version(server) < (2, 15, 3):
                assert gone["error"]["description"] == "stream not found", gone
            else:  # 2.15.3 no longer takes a republish into $JS.API as a request
                assert "error" not in gone, gone
            # and why the clients live in accounts of their own: in the stream's account, a
            # pull whose reply is STREAM.DELETE deletes the stream, deny_delete notwithstanding
            # (here the 404 of a durable with nothing to deliver is the server's "request")
            probe = dict(DURABLE, durable="probe", deliver_policy="new")
            assert nj.provision_consumers(Raw2(anyone), stream="LAB", durables=[probe]) == ["probe"]
            errs = anyone.publish("$JS.API.CONSUMER.MSG.NEXT.LAB.probe",
                                  b'{"batch":1,"no_wait":true}', "$JS.API.STREAM.DELETE.LAB")  # fmt: skip
            time.sleep(0.3)
            gone = anyone.request("$JS.API.STREAM.INFO.LAB", None)
            if _server_version(server) < (2, 15, 3):
                assert errs == [], errs
                assert gone["error"]["description"] == "stream not found", gone
            else:  # 2.15.3 refuses the publish: the reply subject is permission-checked
                assert errs and all("Publish with Reply" in e for e in errs), errs
                assert "error" not in gone, gone
        finally:
            anyone.close()
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_broker_e2e_reply_attacks_change_nothing_on_the_pinned_server(tmp_path, monkeypatch,
                                                                     caplog):  # fmt: skip
    """The broker scenario's bus-acl checks (compose/lab-in-a-box/broker_e2e.py, what a real
    deployment runs) against the role's account split on the real server: the bridge's user binds
    to the provisioner's durable, pulls and acks across its imports, and every reply-subject
    attack (a pull, an ack, consumer and stream info, as the bridge and as the relay) leaves the
    stream, its flags, its last sequence and the durable as they were."""
    pytest.importorskip("nats")  # CI's external-tools job installs the nats extra
    import importlib.util

    from tests.suite_policy import require_tool

    server = require_tool("nats-server")
    port, monitor = _free_port(), _free_port()
    broker = dict(BUS_USERS[0], publish=[*BUS_USERS[0]["publish"], "$JS.API.STREAM.INFO.LAB_DLQ"])
    provisioner = dict(PROVISIONER, publish=[
        *(f"$JS.API.STREAM.{v}.{s}" for v in ("INFO", "CREATE") for s in ("LAB", "LAB_DLQ")),
        *PROVISIONER["publish"][1:], "$JS.API.STREAM.MSG.GET.LAB"])  # fmt: skip
    bridge = dict(BRIDGE_USER, publish=[*BRIDGE_USER["publish"], "$JS.API.STREAM.INFO.LAB_DLQ"])
    conf = _rendered_split_bus(tmp_path, server, [broker, provisioner, bridge], port, monitor)
    spec = importlib.util.spec_from_file_location(
        "broker_e2e_r", ROOT / "compose/lab-in-a-box/broker_e2e.py"
    )
    e2e = importlib.util.module_from_spec(spec)
    sys.modules["broker_e2e_r"] = e2e
    spec.loader.exec_module(e2e)
    users = {"hnx-broker": "HNX_SECRET_T_BROKER", "hnx-events-admin": "HNX_SECRET_T_ADMIN",
             "hnx-bus-bridge": "HNX_SECRET_T_BRIDGE"}  # fmt: skip
    for var in users.values():
        monkeypatch.setenv(var, "pw")
    monkeypatch.setenv("HNX_ENDPOINT_EVENTS", f"nats://{LOOP}:{port}")
    relay = e2e.Relay("", "", "LAB", "lab", admin="hnx-events-admin", not_broker="hnx-bus-bridge",
                      not_broker_durable="bridge-x", bus_users=users, api_prefix=API)  # fmt: skip
    proc = _start(server, conf, port)
    try:
        assert relay.provision() == ["LAB", "LAB_DLQ"]
        bus = relay.bus_as("hnx-broker")
        try:
            assert bus.publish("homelabnext.decision.returned", b"{}", msg_id="r5-1") == 1
        finally:
            bus.close()
        got = e2e.check_bridge_acks(relay)
        assert "acked 1 delivery(ies)" in got and "changed nothing" in got, got
        assert "reply attacks not sent" not in got
        # round 6: a client left at the default $JS.API is refused (its account has no
        # JetStream of its own), and the adapter's error names the prefix to pass
        from homelabnext.conform.adapters import nats_jetstream as nj

        with pytest.raises(nj.WireError) as refused:
            nj.make(scratch=False, provision=False, stream="LAB", subject_prefix="lab",
                    user="hnx-broker", password_secret="secret:t/broker")  # fmt: skip
        assert refused.value.permanent and "$JS.API.STREAM.INFO.LAB" in str(refused.value)
        assert "pass api_prefix JS.<account>.API" in str(refused.value), refused.value
        # round 7 (design B1): the relay at that prefix meets the refusal at connect: it logs
        # the subject and the prefix to pass, and holds its outbox (nothing undeliverable)
        import logging

        from homelabnext.broker.relay import BROKER_SOURCE, OutboxRelay, RelayStore
        from homelabnext.broker.state import StateDir
        from homelabnext.events.envelope import build_event

        state = StateDir(tmp_path / "broker-state")
        ev = build_event("homelabnext.decision.requested", BROKER_SOURCE, {
            "decision_id": "req-0001", "spec": "broker-approval", "subject": "requests/req-0001.json",
            "action": "service.restart", "actor": "profile:triage",
            "request_digest": "sha256:" + "0" * 64}, dedupe_key="r7", subject="req-0001")  # fmt: skip
        assert state.put_outbox(ev)

        def connect():
            return nj.make(scratch=False, provision=False, stream="LAB", subject_prefix="lab",
                           user="hnx-broker", password_secret="secret:t/broker")  # fmt: skip

        caplog.set_level(logging.INFO, logger="homelabnext.broker.relay")
        held = OutboxRelay(state, connect, max_attempts=1, max_undeliverable_run=1)
        try:
            assert held.pass_once() == 0
        finally:
            held.close()
        assert (
            "connect failed (WireError): permission denied: publish $JS.API.STREAM.INFO.LAB; "
            "on an events_bus-managed bus pass api_prefix JS.<account>.API"
        ) in caplog.text
        store = RelayStore(state.root)
        assert [e["id"] for _, e in store.entries()] == [ev["id"]]
        assert store.count("undeliverable") == 0 and not held.holding
    finally:
        sys.modules.pop("broker_e2e_r", None)
        proc.terminate()
        proc.wait(timeout=10)


def test_the_playbook_parses_and_targets_capability_groups():
    r = subprocess.run(
        ["ansible-playbook", "--syntax-check", "-i", str(ANSIBLE / "inventory/example/hosts.yml"),
         str(ANSIBLE / "playbooks/control_plane.yml")],
        capture_output=True, text=True, env=dict(os.environ, ANSIBLE_CONFIG=str(ANSIBLE / "ansible.cfg")),
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr


# ---------------------------------------------------------------- install paths run on localhost
def _me():
    return pwd.getpwuid(os.getuid()).pw_name, grp.getgrgid(os.getgid()).gr_name


def _first_broker_bad_manifest_never_replaces_the_live_one(tmp_path):
    user, group = _me()
    conf = tmp_path / "etc"
    (conf / "handlers").mkdir(parents=True)
    (conf / "manifest.yml").write_text("manifest_id: live\n")
    # the release's hnx: `broker validate PATH` refuses a manifest that says bad, or whose
    # handler (beside it, in handlers/) says bad
    hnx = fake(tmp_path / "hnx", "import os, sys\n"
               "assert sys.argv[1:3] == ['broker', 'validate'], sys.argv\n"
               "h = os.path.join(os.path.dirname(sys.argv[3]), 'handlers', 'run.sh')\n"
               "texts = [open(sys.argv[3]).read()] + ([open(h).read()] if os.path.exists(h) else [])\n"
               "sys.exit(1 if any('bad' in t for t in texts) else 0)\n")  # fmt: skip
    src = tmp_path / "src"
    src.mkdir()
    handler = src / "run.sh"
    base = {"broker_config_dir": str(conf), "broker_hnx_bin": hnx, "broker_group": group,
            "broker_config_owner": user, "broker_handlers": [str(handler)]}  # fmt: skip
    good, bad = tmp_path / "good.yml", tmp_path / "bad.yml"
    good.write_text("manifest_id: next\n")
    bad.write_text("manifest_id: bad\n")
    handler.write_text("#!/bin/sh\necho v1\n")
    return {
        "role": "broker",
        "tasks_from": "manifest",
        "extra_vars": {**base, "broker_manifest": str(good)},
        "setup": {"bad": bad, "base": base, "conf": conf, "good": good, "handler": handler},
    }


@first_run(_first_broker_bad_manifest_never_replaces_the_live_one)
def test_broker_bad_manifest_never_replaces_the_live_one(first):
    """The manifest and its handlers are staged together (``staged/``, so the manifest's
    ``handlers/`` resolve against the staged handlers) and validated by the release's own
    ``hnx broker validate`` before either is copied over the live ones: a set that fails
    validation stops the play and the running broker's manifest and handlers are untouched."""
    r, tmp_path = first
    bad = first.setup["bad"]
    base = first.setup["base"]
    conf = first.setup["conf"]
    good = first.setup["good"]
    handler = first.setup["handler"]
    assert r.returncode == 0, r.stdout + r.stderr
    assert (conf / "manifest.yml").read_text() == "manifest_id: next\n"
    assert (conf / "handlers" / "run.sh").read_text() == "#!/bin/sh\necho v1\n"
    again = run_role(tmp_path, "broker", "manifest", {**base, "broker_manifest": str(good)})
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    check = run_role(tmp_path, "broker", "manifest", {**base, "broker_manifest": str(good)},
                     check=True)  # fmt: skip
    assert check.returncode == 0 and "changed=0" in check.stdout, check.stdout

    r = run_role(tmp_path, "broker", "manifest", {**base, "broker_manifest": str(bad)})
    assert r.returncode != 0, r.stdout
    assert (conf / "manifest.yml").read_text() == "manifest_id: next\n"
    # a handler the new set fails on never reaches handlers/ either
    handler.write_text("#!/bin/sh\necho bad\n")
    r = run_role(tmp_path, "broker", "manifest", {**base, "broker_manifest": str(good)})
    assert r.returncode != 0, r.stdout
    assert (conf / "handlers" / "run.sh").read_text() == "#!/bin/sh\necho v1\n"
    assert (conf / "manifest.yml").read_text() == "manifest_id: next\n"


def test_broker_restore_keeps_the_relay_reaching_the_outbox(tmp_path):
    """``restore`` copies the backup over the state directory (giving what it writes the broker's
    user and group and the backup's modes, the directory itself included), then puts back what
    main sets: the state directory in the relay's group, 0710 (else the relay cannot reach
    outbox/), outbox/ and relay/ setgid 2750.  The copy is a merge: a consumed approval the
    backup does not have is not undone."""
    user, group = _me()
    # the relay's group: a second group of this user when it has one (CI's runner does), so the
    # test tells the relay's group from the broker's; otherwise the same, and the modes decide
    others = [grp.getgrgid(g).gr_name for g in os.getgroups() if g != os.getgid()]
    relay_group = others[0] if others else group
    root, data = tmp_path / "lib", tmp_path / "agents"
    state = root / "state"
    for d, mode in ((root, 0o710), (state, 0o710), (state / "outbox", 0o2750),
                    (state / "relay", 0o2750), (state / "consumed", 0o700), (data, 0o750)):  # fmt: skip
        d.mkdir(parents=True, exist_ok=True)
        os.chown(
            d,
            -1,
            grp.getgrnam(relay_group if d in (root, state, state / "outbox") else group).gr_gid,
        )
        d.chmod(mode)
    (state / "consumed" / "req-after-the-backup").write_text("{}")
    backup = tmp_path / "backup"
    for d in (backup / "state" / "outbox", backup / "state" / "consumed", backup / "agents"):
        d.mkdir(parents=True)
    (backup / "state").chmod(0o700)
    (backup / "state" / "outbox" / "0001.json").write_text("{}")
    (backup / "state" / "consumed" / "req-before").write_text("{}")
    (backup / "agents" / "note.md").write_text("x")
    r = run_role(tmp_path, "broker", "restore", {
        "broker_start": False, "broker_state_root": str(root), "broker_data_root": str(data),
        "broker_user": user, "broker_group": group, "broker_relay_user": user,
        "broker_relay_group": relay_group, "broker_restore_source": str(backup),
        "broker_systemd_dir": str(tmp_path / "no-units"),
    })  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr

    def mode_group(p):
        st = p.stat()
        return oct(st.st_mode & 0o7777), grp.getgrgid(st.st_gid).gr_name

    assert mode_group(state) == ("0o710", relay_group)
    assert mode_group(state / "outbox") == ("0o2750", relay_group)
    assert mode_group(state / "relay")[0] == "0o2750"
    assert mode_group(data) == ("0o750", group)
    assert (state / "outbox" / "0001.json").is_file() and (data / "note.md").is_file()
    # a merge, never a delete: what was consumed after the backup stays consumed
    assert {p.name for p in (state / "consumed").iterdir()} == {
        "req-before",
        "req-after-the-backup",
    }


@pytest.mark.parametrize("role", ["broker", "events_bus"])
def test_restore_stops_every_unit_that_exists_and_starts_only_when_asked(tmp_path, role):
    """Round 4: the units are stopped for the copy whenever they exist, ``*_start: false``
    included (main never started them; something else may have), and started again only when
    ``*_start`` is true.  systemctl is a stand-in that logs what it is asked."""
    user, group = _me()
    units = tmp_path / "units"
    units.mkdir()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = bindir / "calls.log"
    # active until it is asked to stop, then inactive until asked to start
    fake(
        bindir / "systemctl",
        f"""import os, sys
log = {str(log)!r}
open(log, "a").write("systemctl " + " ".join(sys.argv[1:]) + "\\n")
said = [l.split()[1] for l in open(log) if l.split()[1] in ("stop", "start")]
state = "inactive" if said and said[-1] == "stop" else "active"
if sys.argv[1] == "show":
    sys.stdout.write(f"Id={{sys.argv[-1]}}\\nLoadState=loaded\\nActiveState={{state}}\\n"
                     "SubState=x\\nUnitFileState=enabled\\n")
""",
    )
    backup = tmp_path / "backup"
    if role == "broker":
        (units / "hnx-broker.service").write_text("[Unit]\n")  # the relay's unit is absent
        for d in (backup / "state", backup / "agents"):
            d.mkdir(parents=True)
        extra = {"broker_state_root": str(tmp_path / "lib"), "broker_data_root": str(tmp_path / "a"),
                 "broker_user": user, "broker_group": group, "broker_relay_user": user,
                 "broker_relay_group": group, "broker_restore_source": str(backup),
                 "broker_systemd_dir": str(units)}  # fmt: skip
        (tmp_path / "lib" / "state").mkdir(parents=True)
        (tmp_path / "a").mkdir()
    else:
        (units / "hnx-events.service").write_text("[Unit]\n")
        backup.mkdir()
        (backup / "jetstream").mkdir()
        extra = {"events_bus_store_dir": str(tmp_path / "store"), "events_bus_user": user,
                 "events_bus_group": group, "events_bus_restore_source": str(backup),
                 "events_bus_systemd_dir": str(units)}  # fmt: skip
        (tmp_path / "store").mkdir()
    env = {"PATH": f"{bindir}:{os.environ['PATH']}"}
    calls = log
    # the broker both ways; the bus's hook has the same shape, so start=false alone there
    for start in (False, True) if role == "broker" else (False,):
        calls.unlink(missing_ok=True)
        flag = {"broker_start" if role == "broker" else "events_bus_start": start}
        r = run_role(tmp_path, role, "restore", {**extra, **flag}, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
        asked = [line.split()[1:] for line in calls.read_text().splitlines()
                 if line.split()[1] in ("stop", "start")]  # fmt: skip
        unit = "hnx-broker.service" if role == "broker" else "hnx-events.service"
        assert ["stop", unit] in asked, asked
        assert not any("relay" in " ".join(a) for a in asked if a[0] == "stop"), asked
        assert (["start", unit] in asked) is start, asked


def test_broker_prunes_handlers_no_longer_listed(tmp_path):
    """Round 4: a handler dropped from broker_handlers leaves staged/handlers/ before the
    validation, and (round 5) handlers/ only after the broker restarted onto the validated
    manifest; a re-run is changed=0."""
    user, group = _me()
    conf = tmp_path / "etc"
    (conf / "handlers").mkdir(parents=True)  # main's
    hnx = fake(tmp_path / "hnx", "import sys\nsys.exit(0)\n")
    src = tmp_path / "src"
    src.mkdir()
    keep, drop = src / "keep.sh", src / "drop.sh"
    for h in (keep, drop):
        h.write_text("#!/bin/sh\n")
    manifest = tmp_path / "m.yml"
    manifest.write_text("manifest_id: next\n")
    base = {"broker_config_dir": str(conf), "broker_hnx_bin": hnx, "broker_group": group,
            "broker_config_owner": user, "broker_manifest": str(manifest)}  # fmt: skip
    r = run_role(
        tmp_path, "broker", "manifest", {**base, "broker_handlers": [str(keep), str(drop)]}
    )
    assert r.returncode == 0, r.stdout + r.stderr
    assert {p.name for p in (conf / "handlers").iterdir()} == {"keep.sh", "drop.sh"}
    (conf / "handlers" / ".stray").write_text("x")  # anything else there goes too
    r = run_role(tmp_path, "broker", "manifest", {**base, "broker_handlers": [str(keep)]})
    assert r.returncode == 0, r.stdout + r.stderr
    assert {p.name for p in (conf / "staged/handlers").iterdir()} == {"keep.sh"}
    # round 5: the live one stays until the broker has restarted onto the new manifest (main
    # prunes after the restart: the running broker may still name it until then)
    assert {p.name for p in (conf / "handlers").iterdir()} == {"keep.sh", "drop.sh", ".stray"}
    r = run_role(tmp_path, "broker", "prune_handlers", {**base, "broker_handlers": [str(keep)]})
    assert r.returncode == 0, r.stdout + r.stderr
    assert {p.name for p in (conf / "handlers").iterdir()} == {"keep.sh"}
    for entry in ("manifest", "prune_handlers"):
        again = run_role(tmp_path, "broker", entry, {**base, "broker_handlers": [str(keep)]})
        assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    main = yaml.safe_load((ROLES / "broker/tasks/main.yml").read_text())
    names = [t.get("name", "") for t in main]
    start = names.index(next(n for n in names if n.startswith("Enable and start the broker,")))
    assert names.index("Remove the live handlers no longer listed") > start


def _runtime_vars(tmp_path, python):
    wheel = tmp_path / "homelabnext-0.1.0-py3-none-any.whl"
    wheel.write_bytes(b"not really a wheel")
    return {**RUNTIME, "hnx_runtime_wheel": str(wheel),
            "hnx_runtime_wheel_sha256": hashlib.sha256(wheel.read_bytes()).hexdigest(),
            "hnx_runtime_prefix": str(tmp_path / "opt"), "hnx_runtime_python": python,
            "hnx_runtime_os_packages": []}  # fmt: skip


def _release(stdout: str) -> str:
    """The release name the role chose, from ``-v`` output of its set_fact."""
    for line in stdout.splitlines():
        if '"hnx_runtime_release"' in line:
            return line.split('"hnx_runtime_release":')[1].split('"')[1]
    raise AssertionError(stdout)


def test_hnx_runtime_check_mode_on_a_fresh_host_and_the_interpreter_version(tmp_path):
    """``--check`` on a host without the release passes (no wheel there to hash yet), and the
    release is named by the interpreter's full version as well as its path: the same
    /usr/bin/python3 after a distribution upgrade is a new release, built again."""
    python = tmp_path / "python3"
    version = tmp_path / "version"
    fake(python, f"import sys\nprint(open({str(version)!r}).read())\n")
    names = []
    for v in ("3.13.5 (main) [GCC 14]", "3.13.7 (main) [GCC 14]"):
        version.write_text(v)
        r = run_role(tmp_path, "hnx_runtime", "main", _runtime_vars(tmp_path, str(python)),
                     verbose=True, check=True)  # fmt: skip
        assert r.returncode == 0, r.stdout + r.stderr
        assert not (tmp_path / "opt").exists()  # --check wrote nothing
        names.append(_release(r.stdout))
    assert names[0] != names[1]


def _hub_hooks(tmp_path, hook, *, probe_cert, fails=False):
    """The ``hook`` (health or readiness) of the TLS hub, run against a fake ``hnx`` that logs its
    argv; ``probe_cert``: give the hooks their own client certificate."""
    hnx = logging_fake(tmp_path, "hnx")
    if fails:
        (tmp_path / "hnx.fails").write_text("")
    extra = {
        **{k: v for k, v in HUB_TLS.items() if k.startswith("status_hub_") and k in {
            "status_hub_logical_id", "status_hub_bind_address", "status_hub_allowed_hosts",
            "status_hub_tls_cert_ref", "status_hub_tls_key_ref", "status_hub_client_ca_ref",
            "status_hub_tls_server_name"}},
        "status_hub_hnx_bin": hnx, "status_hub_config_dir": str(tmp_path / "etc"),
        "status_hub_approvals_socket": "",
        "status_hub_systemctl_cli": fake(tmp_path / "systemctl", 'print("systemd 257 (257.1)")\n'),
    }  # fmt: skip
    env = {}
    if probe_cert:
        extra |= {"status_hub_health_client_cert_ref": "secret:status/hub-probe-cert",
                  "status_hub_health_client_key_ref": "secret:status/hub-probe-key"}  # fmt: skip
        env = {"HNX_SECRET_STATUS_HUB_PROBE_CERT": "fake-probe-cert",
               "HNX_SECRET_STATUS_HUB_PROBE_KEY": "fake-probe-key"}  # fmt: skip
    if hook == "readiness":  # its views check runs the fake too; the socket is off
        (tmp_path / "etc").mkdir()
    return run_role(tmp_path, "status_hub", hook, extra, env=env), calls(tmp_path)


@pytest.mark.parametrize("hook", ["health", "readiness"])
def test_status_hub_hooks_probe_the_tls_listener(tmp_path, hook):
    """Over TLS the hooks run ``hnx status probe-tls``: once without a client certificate (it
    must be refused) and, with the hooks' own certificate, once with it, from a private temporary
    directory that is gone afterwards; a probe that fails fails the hook."""
    r, log = _hub_hooks(tmp_path, hook, probe_cert=True)
    assert r.returncode == 0, r.stdout + r.stderr
    probes = [line.split() for line in log if " probe-tls " in line]
    assert len(probes) == 2, log
    bare, mtls = probes
    for argv in probes:
        assert argv[argv.index("--address") + 1] == HUB_ADDR
        assert argv[argv.index("--server-cert") + 1] == str(tmp_path / "etc/tls/server.crt")
        assert argv[argv.index("--server-name") + 1] == "status-hub.svc.example.internal"
        assert argv[argv.index("--host-header") + 1] == "status.lab.example"
    assert "--client-cert" not in bare
    probe_dir = Path(mtls[mtls.index("--client-cert") + 1]).parent
    assert mtls[mtls.index("--client-key") + 1] == str(probe_dir / "probe.key")
    assert not probe_dir.exists()  # the hooks' key is removed after the probe
    assert "fake-probe" not in r.stdout  # no_log: the key never reaches the output

    tmp = tmp_path / "bare"
    tmp.mkdir()
    r, log = _hub_hooks(tmp, hook, probe_cert=False)
    assert r.returncode == 0, r.stdout + r.stderr
    assert len([line for line in log if " probe-tls " in line]) == 1

    tmp = tmp_path / "fails"
    tmp.mkdir()
    r, _ = _hub_hooks(tmp, hook, probe_cert=False, fails=True)
    assert r.returncode != 0


@pytest.mark.parametrize("hook", ["health", "readiness"])
def test_status_hub_hooks_report_changed_0_even_with_the_probe_directory(tmp_path, hook):
    """The probe's private directory (``tempfile``) and its removal are scaffolding, not state of
    the host: a hook run, and so a control-plane run that includes it, never reports changed.
    The first real deploy read changed=1 on every run (and 2 on a hook), so no second run could
    be the changed=0 the convergence gate asks for."""
    r, log = _hub_hooks(tmp_path, hook, probe_cert=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert len([line for line in log if " probe-tls " in line]) == 2, log  # the directory was made
    assert "changed=0" in r.stdout, r.stdout


# ---------------------------------------------------------------- the collector (ADR-0013)
_ROW = yaml.safe_load((ROOT / "examples/services.yml").read_text())["services"]["metrics"]
#: an endpoint the collector reaches by a name the certificate carries (the port from the registry)
BACKUP_URL = f"https://backup-01.example.internal:{_ROW['port']}"
HUB_COLLECT = {
    **HUB_TLS,
    "status_hub_collect": True,
    "status_hub_secret_refs": [*HUB["status_hub_secret_refs"], "secret:metrics/probe-reader"],
    "status_hub_extra_ca_refs": ["secret:backup/tls-cert"],
    "status_hub_logins": [{
        "name": "flow-reader", "service": "dataflow", "path": "/api/access/token",
        "username": "reader", "password_ref": "secret:flow/reader-password",
    }],
    "status_hub_registers_dir": "/var/lib/hnx-hub/registers",
    "status_hub_endpoints": {"backup": BACKUP_URL},
}  # fmt: skip


def test_status_hub_collector_renders_a_calendar_timer_and_a_hardened_oneshot(tmp_path):
    files = _render(tmp_path, "status_hub", HUB_COLLECT)
    svc = _directives(files["hnx-hub-collect.service"])
    assert svc["EnvironmentFile"] == ["-/etc/hnx-hub/collect.env"]
    assert svc["PrivatePIDs"] == ["yes"]
    argv = svc["ExecStart"][0].split()
    assert argv[1:3] == ["status", "collect"]
    state = argv[argv.index("--state") + 1]
    hub_argv = _directives(files["hnx-hub.service"])["ExecStart"][0].split()
    assert state == hub_argv[hub_argv.index("--state") + 1]  # the file the hub reads
    assert argv[argv.index("--root") + 1] == "/var/lib/hnx-hub/files"
    assert argv[argv.index("--secrets-dir") + 1] == "/etc/hnx-hub/issued"
    assert svc["Type"] == ["oneshot"] and svc["User"] == ["hnx-hub"]
    assert svc["ReadWritePaths"] == ["/var/lib/hnx-hub"] and svc["NoNewPrivileges"] == ["yes"]
    timer = _directives(files["hnx-hub-collect.timer"])
    assert timer["OnCalendar"] == ["*-*-* *:*:00 UTC"]
    assert not {"OnBootSec", "OnUnitActiveSec"} & set(timer)  # LL-041
    assert "--registers" in hub_argv  # the register pages are served from the delivered directory
    assert "--notify-topic" not in argv  # no paging unless a topic is set
    assert svc["Environment"] == [
        f"HNX_ENDPOINT_BACKUP={BACKUP_URL}",
        "SSL_CERT_FILE=/etc/hnx-hub/tls/ca-bundle.crt",
    ]  # the alias a product's certificate does not carry is overridden by a name it does


def test_status_hub_collector_takes_a_site_ca_file_and_a_plaintext_opt_in(tmp_path):
    """An edge endpoint signed by another CA: the collector's SSL_CERT_FILE is the site's file; a
    row the site cannot edit is opted into plain http by id, one flag per source."""
    extra = {**HUB_COLLECT, "status_hub_collector_ca_file": "/etc/ssl/certs/edge-ca.pem",
             "status_hub_plaintext_sources": ["automation-shadow", "queue-summary"]}  # fmt: skip
    svc = _directives(_render(tmp_path, "status_hub", extra)["hnx-hub-collect.service"])
    assert svc["Environment"][-1] == "SSL_CERT_FILE=/etc/ssl/certs/edge-ca.pem"
    assert "SSL_CERT_FILE=/etc/hnx-hub/tls/ca-bundle.crt" not in svc["Environment"]
    argv = svc["ExecStart"][0].split()
    flags = [argv[i + 1] for i, a in enumerate(argv) if a == "--allow-plaintext-source"]
    assert flags == ["automation-shadow", "queue-summary"]
    bare = _directives(
        _render(tmp_path / "b", "status_hub", HUB_COLLECT)["hnx-hub-collect.service"]
    )
    assert "--allow-plaintext-source" not in bare["ExecStart"][0]


@pytest.mark.parametrize("base", [HUB_TLS, HUB_COLLECT], ids=["no-collector", "collector"])
def test_status_hub_applies_dir_is_checked_with_or_without_the_collector(tmp_path, base):
    # the good case: a folder of its own; each bad one reaches the state folder or is not absolute
    _refusals(tmp_path, "status_hub", {**base, "status_hub_applies_dir": "/var/lib/hnx-applies"}, [
        {"status_hub_applies_dir": "/var/lib//hnx-hub/x"},
        {"status_hub_applies_dir": "//var/lib/hnx-hub/x"},
        {"status_hub_applies_dir": "/srv/../var/lib/hnx-hub/x"},
        {"status_hub_applies_dir": "/var/lib/./hnx-hub/x"},
        {"status_hub_applies_dir": "/var/lib/hnx-applies/.."},
        {"status_hub_applies_dir": "/var/lib/hnx-hub/x"},
        {"status_hub_applies_dir": "lab/applies"},
    ])  # fmt: skip


@pytest.mark.parametrize("base", [HUB_TLS, HUB_COLLECT], ids=["no-collector", "collector"])
def test_status_hub_approved_dir_is_checked_with_or_without_the_collector(tmp_path, base):
    # the good case lies below the state folder: the hub's own pull files the record there
    good = "/var/lib/hnx-hub/files/approved"
    _refusals(tmp_path, "status_hub", {**base, "status_hub_approved_dir": good}, [
        {"status_hub_approved_dir": "/var/lib//hnx-hub/x"},
        {"status_hub_approved_dir": "/var/lib/hnx-hub/files/../.."},
        {"status_hub_approved_dir": "/var/lib/./hnx-hub/x"},
        {"status_hub_approved_dir": "/var/lib/x --plain-http"},
        {"status_hub_approved_dir": "lab/approved"},
    ])  # fmt: skip


def test_status_hub_serves_the_guest_pages_from_the_delivered_directory_only_when_given(tmp_path):
    """The topology, dataflow and schedule views (and their JSON) need the guest directory and the
    site model on the hub host; the unit names the delivered copies, never the controller paths."""
    argv = _directives(_render(tmp_path / "bare", "status_hub", HUB_COLLECT)["hnx-hub.service"])
    assert "--guests" not in argv["ExecStart"][0].split()
    given = {**HUB_COLLECT, "status_hub_guests_src": "/srv/lab/guests",
             "status_hub_site_src": "/srv/lab/site.yml"}  # fmt: skip
    argv = _directives(_render(tmp_path / "given", "status_hub", given)["hnx-hub.service"])
    argv = argv["ExecStart"][0].split()
    assert argv[argv.index("--guests") + 1] == "/etc/hnx-hub/guests"
    assert argv[argv.index("--guests-site") + 1] == "/etc/hnx-hub/site.yml"
    assert "/srv/lab" not in " ".join(argv)


def test_status_hub_collector_pages_through_the_notify_channel_when_asked(tmp_path):
    extra = {**HUB_COLLECT, "status_hub_notify_topic": "hub-alerts"}
    argv = _directives(_render(tmp_path, "status_hub", extra)["hnx-hub-collect.service"])
    argv = argv["ExecStart"][0].split()
    assert argv[argv.index("--notify-topic") + 1] == "hub-alerts"
    assert argv[argv.index("--notify-ceiling") + 1] == "red"


def test_status_hub_login_refresh_runs_a_root_helper_on_a_calendar(tmp_path):
    files = _render(tmp_path, "status_hub", HUB_COLLECT)
    svc = _directives(files["hnx-hub-login-token.service"])
    assert svc["ExecStart"][0].startswith("/usr/bin/python3 -I /usr/local/libexec/hnx-hub/")
    assert "User" not in svc  # root: it reads the password files only root can
    assert svc["ReadWritePaths"] == ["/etc/hnx-hub/issued"]
    assert _directives(files["hnx-hub-login-token.timer"])["OnCalendar"] == ["*-*-* 00/4:15:00 UTC"]


def test_status_hub_collector_inputs_are_checked(tmp_path):
    _refusals(tmp_path, "status_hub", HUB_COLLECT, [
        {"status_hub_root_dir": "relative/files"},
        {"status_hub_collect_timeout_s": 0},
        {"status_hub_collect_oncalendar": "*-*-* *:*:00\nExecStart=/bin/sh"},
        {"status_hub_notify_ceiling": "orange"},
        {"status_hub_extra_ca_refs": ["-----BEGIN CERTIFICATE-----"]},
        {"status_hub_registers_dir": "../registers"},
        {"status_hub_guests_src": "/srv/lab/guests"},  # the guest pages need the site model too
        {"status_hub_site_src": "/srv/lab/site.yml"},
        {"status_hub_guests_src": "lab/guests", "status_hub_site_src": "/srv/lab/site.yml"},
        {"status_hub_guests_src": "/srv/lab/guests", "status_hub_site_src": "../site.yml"},
        {"status_hub_endpoints": {"backup": BACKUP_URL.rsplit(":", 1)[0]}},  # no explicit port
        {"status_hub_endpoints": {"Backup Up": BACKUP_URL}},
        {"status_hub_endpoints": ["backup"]},
        {"status_hub_collector_ca_file": "relative/ca.pem"},
        {"status_hub_plaintext_sources": ["Not A Slug"]},
        {"status_hub_plaintext_sources": "automation-shadow"},
        # a login's password is a file for the root helper, never also an environment value
        {"status_hub_secret_refs": [*HUB_COLLECT["status_hub_secret_refs"],
                                    "secret:flow/reader-password"]},
        {"status_hub_logins": [{**HUB_COLLECT["status_hub_logins"][0], "password_ref": "plain"}]},
        {"status_hub_logins": [{**HUB_COLLECT["status_hub_logins"][0], "path": "api/token"}]},
        {"status_hub_logins": [HUB_COLLECT["status_hub_logins"][0]] * 2},  # a name twice
        # the form carries a password: verified https only, so TLS must be on
        {**dict.fromkeys(("status_hub_tls_cert_ref", "status_hub_tls_key_ref",
                          "status_hub_client_ca_ref"), ""),
         "status_hub_client_names": [], "status_hub_extra_ca_refs": [], "status_hub_plain_http": True},
    ])  # fmt: skip
