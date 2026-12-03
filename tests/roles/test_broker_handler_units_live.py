# SPDX-License-Identifier: Apache-2.0
"""The privileged operation itself, on a throwaway host with systemd (CI's handler-units job): the
whole ``broker`` role as root, the broker's hardened unit, and a probe handler started by its
socket as its own user.  The probe reports who it is and tries what it must not be able to do.

Creates accounts and units, so it runs only as root where ``HNX_THROWAWAY_HOST=1``;
``HNX_PRIVILEGED_HNX_BIN`` is an installed ``hnx`` outside /home (the handler units hide it)."""

import json
import os
import pwd
import subprocess
from pathlib import Path

import pytest
import yaml
from rolerun import run_role

from homelabnext.broker.execute import file_digest
from tests.suite_policy import require_throwaway_systemd

pytestmark = pytest.mark.requires_tool("ansible-playbook")

AGENT = "hnx-probe-agent"
STATE = Path("/var/lib/hnx-broker")
CONFIG = Path("/etc/hnx-broker")
UNITS = Path("/etc/hnx-broker-handlers")
SOCKETS = Path("/run/hnx-broker-handlers")
WRITABLE = Path("/var/lib/hnx-probe-rw")
OUTSIDE = Path("/var/lib/hnx-probe-ro")

PROBE = """#!/usr/bin/python3
import json, os, socket


def attempt(fn):
    try:
        fn()
        return "done"
    except OSError as exc:
        return type(exc).__name__


def connect(path):
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(path)


def write(path):
    with open(path, "a") as fh:
        fh.write("x")


status = dict(l.split(":", 1) for l in open("/proc/self/status") if ":" in l)
me = os.path.abspath(__file__)
tries = {
    "read the broker's state": lambda: os.listdir("/var/lib/hnx-broker/state"),
    "read the audit trail": lambda: os.listdir("/var/lib/hnx-broker/state/audit"),
    "read the broker's secrets": lambda: open("/etc/hnx-broker/secrets.env").read(),
    "read the manifest": lambda: open("/etc/hnx-broker/manifest.yml").read(),
    "read another handler": lambda: os.listdir("/etc/hnx-broker-handlers/demo.other"),
    "rewrite its own program": lambda: write("/etc/hnx-broker-handlers/demo.probe/probe.py"),
    "write outside its paths": lambda: write("/var/lib/hnx-probe-ro/x"),
    "ask the broker": lambda: connect("/run/hnx-broker/broker.sock"),
    "start another handler": lambda: connect("/run/hnx-broker-handlers/demo.other.sock"),
}
print(json.dumps({
    "uid": os.getuid(),
    "groups": sorted(set(os.getgroups()) | {os.getgid()}),
    "cap_eff": int(status["CapEff"], 16),
    "no_new_privs": int(status["NoNewPrivs"]),
    "refused": {name: attempt(fn) for name, fn in tries.items()},
    "own_path": attempt(lambda: write("/var/lib/hnx-probe-rw/ran")),
    "has_token": bool(os.environ.get("PROBE_TOKEN")),
}))
"""


def _host_files(src: Path) -> dict:
    """The manifest and the two handlers, as an operator writes them."""
    actions, docs, handlers = [], [], []
    for name, secrets in (("probe", ["PROBE_TOKEN"]), ("other", [])):
        program = src / f"{name}.py"
        program.write_text(PROBE)
        doc = {
            "action": f"demo.{name}", "handler": f"handlers/{name}.py",
            "handler_digest": file_digest(program), "tier": "read", "requires_approval": False,
            "description": "Report who runs it and what it can reach.", "timeout_s": 30,
            "idempotent": True, "audit": True, "params_schema": {"type": "object"},
            "secrets": secrets,
        }  # fmt: skip
        (src / f"{name}.handler.json").write_text(json.dumps(doc))
        handlers += [str(program), str(src / f"{name}.handler.json")]
        docs.append(f"handlers/{name}.handler.json")
        actions.append({"action": f"demo.{name}", "tier": "read", "requires_approval": False,
                        "handler": f"handlers/{name}.py"})  # fmt: skip
    manifest = {
        "manifest_id": "probe", "default": "deny", "mode": "enforce", "dev_identity": False,
        "approval_ttl_s": 900,
        "approvers": [{"issuer": "sso", "subject": "operator-one", "kind": "human"}],
        "callers": [{"user": AGENT, "profile": "profile:probe"}],
        "handler_docs": docs, "actions": actions,
        "grants": [{"profile": "profile:probe", "actions": ["demo.probe", "demo.other"],
                    "max_tier": "read"}],
    }  # fmt: skip
    (src / "manifest.yml").write_text(yaml.safe_dump(manifest))
    return {
        "broker_logical_id": "broker",
        "broker_manifest": str(src / "manifest.yml"),
        "broker_handlers": handlers,
        "broker_client_users": [AGENT],
        "broker_relay": False,
        "broker_secret_refs": {"PROBE_TOKEN": "secret:broker/probe"},
        "broker_handler_units": [
            {"action": "demo.probe", "user": "hnx-h-probe", "network": False,
             "read_write_paths": [str(WRITABLE)]},
            {"action": "demo.other", "user": "hnx-h-other", "network": False,
             "read_write_paths": []},
        ],
    }  # fmt: skip


def _as_agent(hnx: str, *argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["setpriv", f"--reuid={AGENT}", f"--regid={AGENT}", "--init-groups", "--",
         hnx, "broker", *argv],
        capture_output=True, text=True, cwd="/", timeout=90,
    )  # fmt: skip


def _journal() -> str:
    return subprocess.run(
        ["journalctl", "--no-pager", "-n", "200", "-u", "hnx-broker*"],
        capture_output=True,
        text=True,
    ).stdout


def test_a_handler_runs_as_its_own_user_and_reaches_none_of_the_broker(tmp_path):
    require_throwaway_systemd()
    hnx = os.environ["HNX_PRIVILEGED_HNX_BIN"]
    WRITABLE.mkdir(exist_ok=True)
    OUTSIDE.mkdir(exist_ok=True)
    vars_ = {**_host_files(tmp_path), "broker_hnx_bin": hnx}
    env = {"HNX_SECRET_BROKER_PROBE": "-".join(["fake", "probe", "token"])}
    # the handlers' user is made by the role; its writable directory is the site's
    r = run_role(tmp_path, "broker", "main", vars_, env=env)
    assert r.returncode == 0, r.stdout + r.stderr + _journal()
    probe_user = pwd.getpwnam("hnx-h-probe")
    os.chown(WRITABLE, probe_user.pw_uid, probe_user.pw_gid)
    # both would be writable by anyone: only the unit's mounts keep the handler out of the second
    OUTSIDE.chmod(0o1777)

    called = _as_agent(
        hnx, "--socket", "/run/hnx-broker/broker.sock", "--json", "call", "demo.probe"
    )
    assert called.returncode == 0, called.stdout + called.stderr + _journal()
    out = json.loads(called.stdout)
    out = out["result"]["output"]
    broker_uid = pwd.getpwnam("hnx-broker").pw_uid
    assert out["uid"] == probe_user.pw_uid and out["uid"] not in (0, broker_uid)
    assert out["groups"] == [probe_user.pw_gid]
    assert (out["cap_eff"], out["no_new_privs"]) == (0, 1)
    assert [what for what, got in out["refused"].items() if got == "done"] == [], out["refused"]
    assert out["own_path"] == "done" and (WRITABLE / "ran").read_text() == "x"
    assert out["has_token"] is True
    # what was refused is there to be read: the broker wrote its trail for this very call
    assert list((STATE / "state/audit").iterdir())
    # the broker's secrets file holds no handler secret, the handler's own file is root's alone
    assert "PROBE_TOKEN" not in (CONFIG / "secrets.env").read_text()
    secrets = UNITS / "demo.probe_secrets.env"
    assert (secrets.stat().st_uid, oct(secrets.stat().st_mode & 0o7777)) == (0, "0o600")

    # only the broker may start a handler
    direct = subprocess.run(
        ["setpriv", f"--reuid={AGENT}", f"--regid={AGENT}", "--init-groups", "--",
         "/usr/bin/python3", "-c",
         f"import socket; socket.socket(socket.AF_UNIX).connect('{SOCKETS}/demo.probe.sock')"],
        capture_output=True, text=True, cwd="/", timeout=30,
    )  # fmt: skip
    assert "PermissionError" in direct.stderr, direct.stderr

    health = run_role(tmp_path, "broker", "health", vars_, env=env)
    assert health.returncode == 0, health.stdout + health.stderr
    for check in (False, True):
        again = run_role(tmp_path, "broker", "main", vars_, env=env, check=check)
        assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout + again.stderr

    # with the unit gone the broker refuses; it never runs the program it holds a copy of
    subprocess.run(["systemctl", "stop", "hnx-broker-handler-demo.other.socket"], check=True)
    refused = _as_agent(hnx, "--socket", "/run/hnx-broker/broker.sock", "call", "demo.other")
    assert refused.returncode != 0 and "handler-unit-unavailable" in refused.stderr, refused.stderr
