# SPDX-License-Identifier: Apache-2.0
"""The automation provider's role (``modules/<id>/roles/<id>``), run on localhost against fakes (CI
is unprivileged and has no container engine, so the stack is rendered and not started).

``main`` stages the rendered pack as an immutable release with every rule disabled, renders the
whole stack through compose_app (every image pinned, only the web front published, no secret in the
compose file) and a second run is ``changed=0``; every refusal (an unset secret by name, a live rule,
a pack that is not the rendered one, a wheel that is not the pinned one, a memory budget over the
footprint) happens before anything is written; the RBAC definitions bound who may do what; the
bridge's and the forward's units are rendered with the key pinned and no secret in them; restore
refuses a source that is not what its listing says, upgrade a target that is not pinned or mixes
releases.

The module is found by the slot it fills, never named: the tests state a behaviour, not a product.
"""

from __future__ import annotations

import copy
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml
from broker_step_fakes import EMPTY, Broker, queues
from rolerun import fake, first_run, run_cases, run_role

from homelabnext.registry.model import secret_env_name

ROOT = Path(__file__).resolve().parents[2]


def _module_id() -> str:
    for manifest in sorted((ROOT / "modules").glob("*/module.yml")):
        doc = yaml.safe_load(manifest.read_text())
        if "automation" in (doc.get("provides") or {}).get("slots", {}):
            return doc["id"]
    raise AssertionError("no module fills the automation slot")


ID = _module_id()
MODULE = ROOT / "modules" / ID
ROLE_DIR = MODULE / "roles" / ID
DEFAULTS_PACK_MOUNT = yaml.safe_load((ROLE_DIR / "vars" / "main.yml").read_text())[f"{ID}_c_packs"]
ROLE = str(ROLE_DIR)
DEFAULTS = yaml.safe_load((ROLE_DIR / "defaults" / "main.yml").read_text())
USER = pwd.getpwuid(os.getuid()).pw_name
GROUP = grp.getgrgid(os.getgid()).gr_name
BUS_HOST, BUS_PORT = "events.example.internal", 4222


def net(a, b, c, d, prefix=24):
    """A CIDR built from its octets, so no address literal sits in a test."""
    return f"{ipaddress.IPv4Address((a << 24) | (b << 16) | (c << 8) | d)}/{prefix}"


GUEST = yaml.safe_load((ROOT / "examples" / "services.yml").read_text())["hosts"]["edge-core"][
    "address"
]
PACK_SRC = next(p.parent for p in sorted((ROOT / "workflows").glob("*/provenance.json")))
SERVICES = sorted(DEFAULTS[f"{ID}_mem_limit"])
RELEASE_REPOSITORY = DEFAULTS[f"{ID}_release_repository"]
# the services by what they do: the front is the one published on the guest's address, the sign-in
# service the other published one, the runner the one that mounts the pack's virtualenvs
FRONT = next(n for n in SERVICES if n.endswith("web"))
API = next(n for n in SERVICES if n.endswith("api"))
RUNNER = next(n for n in SERVICES if n.endswith("actionrunner"))
# the exit copy's file name, as the role's restore hook names it (the role is the one place it is set)
_ARCHIVE = re.search(
    r"'mongo/([\w.]+\.archive\.gz)'", (ROLE_DIR / "tasks" / "restore.yml").read_text()
)
ARCHIVE = _ARCHIVE.group(1) if _ARCHIVE else ""


def v(name: str) -> str:
    """The role's variable ``name`` (its prefix is the module id)."""
    return f"{ID}_{name}"


def ref(name: str) -> str:
    return f"secret:{ID}/{name}"


KEY_JSON = json.dumps(
    {
        "hmacKey": {"hmacKeyString": "h" * 43, "size": 256},
        "aesKeyString": "a" * 43,
        "mode": "CBC",
        "size": 256,
    }
)


def _fake(name: str) -> str:
    """A plain, low-entropy stand-in that fits every value pattern and is unlike the others."""
    return "Fake-" + name + "-" + "z" * 40


SECRET_VALUES = {
    "admin-password": _fake("admin-password"),
    "mongo-root-password": _fake("mongo-root-password"),
    "mongo-password": _fake("mongo-password"),
    "rabbitmq-password": _fake("rabbitmq-password"),
    "redis-password": _fake("redis-password"),
    "datastore-key": KEY_JSON,
    "kv-key": _fake("kv-key"),
    "webhook-key": _fake("webhook-key"),
    "status-token": _fake("status-token"),
    "events-password": _fake("events-password"),
    "events-ssh-key": "\n".join(
        [
            f"{'-' * 5}BEGIN OPENSSH PRIVATE KEY{'-' * 5}",
            "ZXZlbnRz",
            f"{'-' * 5}END OPENSSH PRIVATE KEY{'-' * 5}",
            "",
        ]
    ),
    "broker-ssh-key": "\n".join(
        [
            f"{'-' * 5}BEGIN OPENSSH PRIVATE KEY{'-' * 5}",
            "ZmFrZQ==",
            f"{'-' * 5}END OPENSSH PRIVATE KEY{'-' * 5}",
            "",
        ]
    ),
}
SECRETS = {secret_env_name(ref(n)): val for n, val in SECRET_VALUES.items()}


def pv(tmp_path: Path, **kw) -> dict:
    wheel = tmp_path / "dist" / "homelabnext-0.0.0-py3-none-any.whl"
    wheel.parent.mkdir(exist_ok=True)
    wheel.write_bytes(b"not a real wheel")
    (tmp_path / "dist" / "ci.txt").write_text(
        "pyyaml==6.0.3 \\\n    --hash=sha256:" + "0" * 64 + "\n"
    )
    (tmp_path / "dist" / "bootstrap.txt").write_text(
        "pip==26.2.1 \\\n    --hash=sha256:" + "1" * 64 + "\n"
    )
    out = {
        v("logical_id"): "automation",
        "ansible_host": GUEST,
        v("network_subnet"): net(10, 213, 77, 0),
        v("pack_src"): str(PACK_SRC),
        v("hnx_wheel"): str(wheel),
        v("hnx_wheel_sha256"): hashlib.sha256(wheel.read_bytes()).hexdigest(),
        v("hnx_constraints"): str(tmp_path / "dist" / "ci.txt"),
        v("hnx_bootstrap"): str(tmp_path / "dist" / "bootstrap.txt"),
        v("bridge_enabled"): False,
        v("broker_tunnel_enabled"): False,
        v("dir"): str(tmp_path / "app"),
        v("data_root"): str(tmp_path / "data"),
        v("owner"): USER,
        v("group"): GROUP,
        v("uid"): os.getuid(),
        v("gid"): os.getgid(),
        v("mongo_uid"): os.getuid(),
        v("mongo_gid"): os.getgid(),
        v("rabbitmq_uid"): os.getuid(),
        v("rabbitmq_gid"): os.getgid(),
        v("redis_uid"): os.getuid(),
        v("redis_gid"): os.getgid(),
        v("start"): False,
        v("validate_with_docker"): False,
    }
    out.update(kw)
    return out


def compose(tmp_path: Path) -> dict:
    return yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())


def staged(tmp_path: Path) -> Path:
    return Path((tmp_path / "data" / "pack-release.current").read_text().strip())


# ----------------------------------------------------------------------------- render


def test_main_renders_the_stack_pinned_contained_and_without_a_secret_in_the_compose_file(tmp_path):
    r = run_role(tmp_path, ROLE, "main", pv(tmp_path), env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    text = (tmp_path / "app" / "docker-compose.yml").read_text()
    svc = yaml.safe_load(text)["services"]
    assert sorted(svc) == sorted(SERVICES)
    for name, s in svc.items():
        repo, _, digest = s["image"].partition("@sha256:")
        assert len(digest) == 64 and not repo.endswith(":latest"), name
        assert s["cap_drop"] == ["ALL"] and s["security_opt"] == ["no-new-privileges:true"], name
        assert s["mem_limit"] == DEFAULTS[v("mem_limit")][name], name
        assert s["healthcheck"]["test"], name
    ours = [
        n for n, s in svc.items() if s["image"].startswith(RELEASE_REPOSITORY + "/") and n != FRONT
    ]
    assert len(ours) == 10
    for name in ours:
        assert svc[name]["image"].split("@")[0].rsplit(":", 1)[1] == DEFAULTS[v("release_tag")]
        assert svc[name]["user"] == f"{os.getuid()}:{os.getgid()}"
    # only the web front is published (on the guest's address and on loopback), the sign-in
    # service on loopback only, and nothing else has a port at all
    assert svc[FRONT]["ports"] == ["127.0.0" + ".1:9101:80"]  # loopback: the edge serves the TLS
    assert [n for n, s in svc.items() if s.get("ports")] == [FRONT]  # nothing else has a port
    assert set(svc[FRONT]["cap_add"]) == {"CHOWN", "DAC_OVERRIDE", "SETGID", "SETUID"}
    assert not any(s.get("cap_add") for n, s in svc.items() if n != FRONT)
    assert svc["mongo"]["image"].split("@")[0].endswith(":7.0.50")  # a fresh install is on 7.0
    # nothing secret in the compose file: the databases get theirs from owner-only env files
    for value in SECRET_VALUES.values():
        assert value.strip() not in text
    mongo_env = (tmp_path / "app" / "secrets" / "mongo.env").read_text()
    assert (
        SECRET_VALUES["mongo-root-password"] in mongo_env
        and SECRET_VALUES["mongo-password"] in mongo_env
    )
    assert (tmp_path / "app" / "secrets" / "mongo.env").stat().st_mode & 0o777 == 0o600
    assert (
        SECRET_VALUES["rabbitmq-password"]
        in (tmp_path / "app" / "secrets" / "rabbitmq.env").read_text()
    )
    # the pack is read-only, the virtualenvs the runner's only writable mount
    runner = svc[RUNNER]["volumes"]
    assert [x for x in runner if x.startswith(f"{staged(tmp_path)}:")] == [
        f"{staged(tmp_path)}:{DEFAULTS_PACK_MOUNT}:ro"
    ]
    writable = [x for x in runner if not x.endswith(":ro")]
    assert len(writable) == 2 and sorted(
        "virtualenvs" if "/virtualenvs" in w else "state" if "/state:" in w else w for w in writable
    ) == ["state", "virtualenvs"]  # the pack's runtime and the runtime's own state: its only writes
    assert all(x.endswith(":ro") for x in svc[API]["volumes"])
    again = run_role(tmp_path, ROLE, "main", pv(tmp_path), env=SECRETS)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout


def _first_the_files_with_a_secret_in_them_are_owner_only_and_the_key_is_not_world_readable(
    tmp_path,
):
    return {"role": ROLE, "tasks_from": "main", "extra_vars": pv(tmp_path), "env": SECRETS}


@first_run(_first_the_files_with_a_secret_in_them_are_owner_only_and_the_key_is_not_world_readable)
def test_the_files_with_a_secret_in_them_are_owner_only_and_the_key_is_not_world_readable(first):
    first_result, tmp_path = first
    assert first_result.returncode == 0
    data = tmp_path / "data"
    conf = next((data / "config").glob("*.user.conf")).read_text()
    assert SECRET_VALUES["mongo-password"] in conf and SECRET_VALUES["rabbitmq-password"] in conf
    assert "python_binary = /opt/py311/cpython-" in conf and "enable = True" in conf
    for rel, mode in (
        (next((data / "config").glob("*.user.conf")).relative_to(data), 0o640),
        ("config/htpasswd", 0o640),
        ("keys/datastore_key.json", 0o440),
    ):
        assert (data / rel).stat().st_mode & 0o777 == mode, rel
    assert (
        (data / "config" / "htpasswd").read_text().startswith(f"{DEFAULTS[v('admin_user')]}:$apr1$")
    )
    assert SECRET_VALUES["admin-password"] not in (data / "config" / "htpasswd").read_text()
    assert json.loads((data / "keys" / "datastore_key.json").read_text())["aesKeyString"]
    # the database user lives in admin (the database the server authenticates against), one role
    js = next((data / "mongo-init").glob("*.js")).read_text()
    assert (
        'getSiblingDB("admin")' in js
        and "_getEnv" in js
        and SECRET_VALUES["mongo-password"] not in js
    )


def _first_every_rule_is_staged_disabled_and_only_a_named_one_is_enabled(tmp_path):
    return {"role": ROLE, "tasks_from": "main", "extra_vars": pv(tmp_path), "env": SECRETS}


@first_run(_first_every_rule_is_staged_disabled_and_only_a_named_one_is_enabled)
def test_every_rule_is_staged_disabled_and_only_a_named_one_is_enabled(first):
    first_result, tmp_path = first
    assert first_result.returncode == 0
    rules = sorted((staged(tmp_path) / "homelabnext" / "rules").glob("*.yaml"))
    assert len(rules) == len(list((PACK_SRC / "homelabnext" / "rules").glob("*.yaml"))) >= 3
    assert {yaml.safe_load(p.read_text())["enabled"] for p in rules} == {False}
    # the rendered tree itself ships them enabled: the role's release is the only thing that differs
    assert {
        yaml.safe_load(p.read_text())["enabled"]
        for p in (PACK_SRC / "homelabnext" / "rules").glob("*.yaml")
    } == {True}
    tmp2 = tmp_path / "second"
    tmp2.mkdir()
    r = run_role(
        tmp2, ROLE, "main", pv(tmp2, **{v("enabled_rules"): ["on_proposal_validate"]}), env=SECRETS
    )
    assert r.returncode == 0, r.stdout + r.stderr
    states = {
        p.stem: yaml.safe_load(p.read_text())["enabled"]
        for p in (staged(tmp2) / "homelabnext" / "rules").glob("*.yaml")
    }
    assert states["on_proposal_validate"] is True
    assert [n for n, on in states.items() if on] == ["on_proposal_validate"]
    # the mode is the pack's own and is not touched: every pinned pack stays in shadow
    for p in (staged(tmp2) / "homelabnext" / "pinned").glob("*.json"):
        assert json.loads(p.read_text())["mode"] == "shadow", p.name


def test_a_changed_file_of_the_pack_is_a_new_release_and_the_old_one_is_kept(tmp_path):
    src = tmp_path / "pack"
    shutil.copytree(PACK_SRC, src)
    kw = {v("pack_src"): str(src)}
    assert run_role(tmp_path, ROLE, "main", pv(tmp_path, **kw), env=SECRETS).returncode == 0
    first = staged(tmp_path)
    (src / "homelabnext" / "pack.yaml").write_text(
        (src / "homelabnext" / "pack.yaml").read_text() + "# edited\n"
    )
    assert run_role(tmp_path, ROLE, "main", pv(tmp_path, **kw), env=SECRETS).returncode == 0
    assert staged(tmp_path) != first and first.is_dir()
    mounted = compose(tmp_path)["services"][API]["volumes"]
    assert f"{staged(tmp_path)}:{DEFAULTS_PACK_MOUNT}:ro" in mounted


def _releases(tmp_path: Path) -> list[str]:
    return sorted(p.name for p in (tmp_path / "data" / "pack-releases").iterdir())


def test_check_mode_passes_for_an_unchanged_and_a_new_release_and_writes_neither(tmp_path):
    """--check creates no release directory, so it has no rule files to set or read back: it must
    say the release would be staged and pass, not fail on the files it only pretended to copy.
    The new release comes with a new wheel of the same name, which --check does not copy either."""
    src = tmp_path / "pack"
    shutil.copytree(PACK_SRC, src)
    kw = {v("pack_src"): str(src)}
    args = pv(tmp_path, **kw)
    assert run_role(tmp_path, ROLE, "main", args, env=SECRETS).returncode == 0
    before, releases = staged(tmp_path), _releases(tmp_path)
    same = run_role(tmp_path, ROLE, "main", args, env=SECRETS, check=True)
    assert same.returncode == 0, same.stdout + same.stderr
    assert "would be staged" not in same.stdout

    pack = src / "homelabnext" / "pack.yaml"
    pack.write_text(pack.read_text() + "# edited\n")
    wheel = Path(args[v("hnx_wheel")])
    wheel.write_bytes(b"not a real wheel either")
    args[v("hnx_wheel_sha256")] = hashlib.sha256(wheel.read_bytes()).hexdigest()
    new = run_role(tmp_path, ROLE, "main", args, env=SECRETS, check=True)
    assert new.returncode == 0, new.stdout + new.stderr
    assert "would be staged" in new.stdout
    assert staged(tmp_path) == before and _releases(tmp_path) == releases

    # the pin is still judged when the wheel is only pretended to be copied
    args[v("hnx_wheel_sha256")] = "0" * 64
    wrong = run_role(tmp_path, ROLE, "main", args, env=SECRETS, check=True)
    assert wrong.returncode != 0 and "the pin is" in wrong.stdout + wrong.stderr


@pytest.mark.parametrize(
    "change",
    [
        lambda text: text + "enabled: true\n",
        lambda text: text + "enabled : true\n",  # another form of the key: the last one counts
        lambda text: text.replace(
            "\nenabled: true\n", "\nenabled: true \n"
        ),  # the switch misses it
    ],
    ids=["twice", "twice-another-form", "trailing-space"],
)
def test_a_rule_that_does_not_read_back_as_set_fails_the_run(tmp_path, change):
    src = tmp_path / "pack"
    shutil.copytree(PACK_SRC, src)
    rule = sorted((src / "homelabnext" / "rules").glob("*.yaml"))[0]
    changed = change(rule.read_text())
    assert changed != rule.read_text() and yaml.safe_load(changed)["enabled"] is True
    rule.write_text(changed)
    r = run_role(tmp_path, ROLE, "main", pv(tmp_path, **{v("pack_src"): str(src)}), env=SECRETS)
    assert r.returncode != 0 and "Read the rules back" in r.stdout
    assert not list((tmp_path / "data" / "pack-releases").glob("*/.complete"))
    assert not (tmp_path / "data" / "pack-release.current").exists()


def test_a_rules_folder_with_anything_but_plain_yaml_files_is_refused(tmp_path):
    # the application loads these too, and the role would not have switched them off
    src = tmp_path / "pack"
    shutil.copytree(PACK_SRC, src)
    rules = src / "homelabnext" / "rules"
    text = sorted(rules.glob("*.yaml"))[0].read_text()
    (tmp_path / "elsewhere.yaml").write_text(text)
    (rules / "linked.yaml").symlink_to(tmp_path / "elsewhere.yaml")
    (rules / "other.yml").write_text(text)
    (rules / ".hidden.yaml").write_text(text)
    r = run_role(tmp_path, ROLE, "main", pv(tmp_path, **{v("pack_src"): str(src)}), env=SECRETS)
    assert r.returncode != 0 and "(.hidden.yaml, linked.yaml, other.yml)" in r.stdout + r.stderr
    assert not list((tmp_path / "data" / "pack-releases").glob("*"))  # nothing staged


def _first_the_rbac_definitions_bound_who_may_do_what(tmp_path):
    kw = {v("operator_users"): ["pete"]}
    return {"role": ROLE, "tasks_from": "main", "extra_vars": pv(tmp_path, **kw), "env": SECRETS}


@first_run(_first_the_rbac_definitions_bound_who_may_do_what)
def test_the_rbac_definitions_bound_who_may_do_what(first):
    first_result, tmp_path = first
    assert first_result.returncode == 0
    rbac = tmp_path / "data" / "rbac"
    roles = {p.stem: yaml.safe_load(p.read_text()) for p in (rbac / "roles").glob("*.yaml")}
    assert sorted(roles) == ["hnx_bridge", "hnx_operator", "hnx_runner", "hnx_status"]
    grants = {
        n: {t for g in r["permission_grants"] for t in g["permission_types"]}
        for n, r in roles.items()
    }
    assert grants["hnx_bridge"] == {"webhook_send"}
    # stanley (what rule-run executions are checked as): view of the one datastore key the pack
    # config reads, nothing else; never a system role (the 3.9 stack: the config loader checks
    # key_value_pair_view per key; the runtime's own state is a file on the runner's volume)
    [only_grant] = roles["hnx_runner"]["permission_grants"]
    assert only_grant["permission_types"] == ["key_value_pair_view"]
    assert only_grant["resource_uid"].startswith("key_value_pair:")
    assert only_grant["resource_uid"].endswith(":homelabnext.kv_key")  # one key, never a type
    for n in ("hnx_status", "hnx_operator"):  # readers: nothing that runs or writes
        assert not {
            t
            for t in grants[n]
            if t.endswith(("_execute", "_set", "_delete", "_create", "_modify"))
        }
    users = {p.stem: yaml.safe_load(p.read_text()) for p in (rbac / "assignments").glob("*.yaml")}
    admin, status, bridge = (DEFAULTS[v(n)] for n in ("admin_user", "status_user", "webhook_user"))
    assert {n: u["roles"] for n, u in users.items()} == {
        admin: ["system_admin"], "stanley": ["hnx_runner"], status: ["hnx_status"],
        bridge: ["hnx_bridge"], "pete": ["hnx_operator"],
    }  # fmt: skip
    assert all(u["username"] == n for n, u in users.items())  # the loader's key is username
    assert [n for n, u in users.items() if "system_admin" in u["roles"]] == [admin]
    state = f"{tmp_path / 'data' / 'state'}:"
    services = compose(tmp_path)["services"]
    holders = [
        n for n, svc in services.items() if any(m.startswith(state) for m in svc.get("volumes", []))
    ]
    assert holders == [RUNNER]  # the runtime's state is mounted into the runner only


# ----------------------------------------------------------------------------- refusals


def _optional_on(tmp_path: Path) -> dict:
    return pv(
        tmp_path,
        **{
            v("bridge_enabled"): True, v("broker_tunnel_enabled"): True,
            v("events_endpoint"): f"tls://{BUS_HOST}:{BUS_PORT}", v("broker_host"): "broker.example.internal",
            v("broker_host_key"): f"broker.example.internal ssh-ed25519 {'A' * 40}",
        },
    )  # fmt: skip


def _first_main_refuses_an_unset_secret_naming_every_missing_reference_and_writes_nothing(tmp_path):
    unset = ("admin-password", "datastore-key", "events-password", "broker-ssh-key")
    env = {
        k: val for k, val in SECRETS.items() if k not in {secret_env_name(ref(n)) for n in unset}
    }
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": _optional_on(tmp_path),
        "env": env,
        "setup": {"unset": unset},
    }


@first_run(_first_main_refuses_an_unset_secret_naming_every_missing_reference_and_writes_nothing)
def test_main_refuses_an_unset_secret_naming_every_missing_reference_and_writes_nothing(first):
    """Review Focus 3: a module deployed before its secret exists is refused, by name (the bridge's
    and the forward's included when they are on); nothing is rendered or started."""
    r, tmp_path = first
    unset = first.setup["unset"]
    assert r.returncode != 0, r.stdout
    out = r.stdout + r.stderr
    assert all(ref(n) in out for n in unset), out
    assert not (tmp_path / "app" / "docker-compose.yml").exists()
    assert not (tmp_path / "data" / "config").exists()
    # and with everything set the same inputs go through (the bridge and the forward have no host here)
    full = run_role(tmp_path, ROLE, "credentials", _optional_on(tmp_path), env=SECRETS)
    assert full.returncode == 0, full.stdout + full.stderr


BAD_INPUTS = [
    {v("release_tag"): "latest"},
    {v("mongo_data_line"): "four"},
    {v("mongo_image"): "docker.io/library/mongo:4.4.30"},  # a tag without a digest
    {v("python_version"): "3.10.12"},  # homelabnext needs 3.11
    {v("bind"): "automation.example.internal"},
    {v("bind"): "0.0.0.0"},
    {v("bind"): GUEST},  # a plain LAN address: the front is plain HTTP (F52)
    {v("uid"): 1},
    {v("port"): 0},
    {v("enabled_rules"): ["on_no_such_rule"]},
    {v("enabled_rules"): ["../x"]},
    {v("mem_limit"): {**DEFAULTS[v("mem_limit")], "mongo": "64g"}},  # over the footprint
    {v("retention_days"): 3},  # the server refuses under 7
    {v("data_root"): "/srv"},
    {v("admin_login_ref"): ref("mongo-password")},  # two secrets in one place
    {v("network_subnet"): net(10, 0, 0, 0, 8)},
    {v("hnx_wheel_sha256"): "0" * 64},  # not the pinned wheel
    {v("pack_src"): "relative/pack"},
]


def test_main_refuses_bad_inputs_and_writes_nothing(tmp_path):
    results = run_cases(
        tmp_path, ROLE, "main", pv(tmp_path), BAD_INPUTS, env=SECRETS, parallel=True
    )
    assert [i for i, (failed, _) in enumerate(results) if not failed] == []  # every one refused
    assert not (tmp_path / "app" / "docker-compose.yml").exists()
    assert not list((tmp_path / "data" / "config").glob("*.user.conf"))


def _first_a_pack_with_a_live_rule_is_refused_unless_the_site_says_so(tmp_path):
    src = tmp_path / "pack"
    shutil.copytree(PACK_SRC, src)
    prov = json.loads((src / "provenance.json").read_text())
    next(iter(prov["packs"].values()))["mode"] = "live"
    (src / "provenance.json").write_text(json.dumps(prov))
    kw = {v("pack_src"): str(src)}
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": pv(tmp_path, **kw),
        "env": SECRETS,
        "setup": {"kw": kw},
    }


@first_run(_first_a_pack_with_a_live_rule_is_refused_unless_the_site_says_so)
def test_a_pack_with_a_live_rule_is_refused_unless_the_site_says_so(first):
    r, tmp_path = first
    kw = first.setup["kw"]
    assert r.returncode != 0 and "shadow" in r.stdout + r.stderr
    assert not (tmp_path / "data" / "pack-releases").exists() or not any(
        (tmp_path / "data" / "pack-releases").iterdir()
    )
    ok = run_role(
        tmp_path, ROLE, "main", pv(tmp_path, **kw, **{v("allow_live_rules"): True}), env=SECRETS
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr


def test_a_pin_set_to_live_under_a_provenance_saying_shadow_is_refused(tmp_path):
    """The runtime obeys pinned/<name>.json, not provenance.json: the gate reads the pins."""
    src = tmp_path / "pack"
    shutil.copytree(PACK_SRC, src)
    pin = src / "homelabnext" / "pinned" / "agent_job_retry.json"
    doc = json.loads(pin.read_text())
    doc["mode"] = "live"
    pin.write_text(json.dumps(doc))
    prov = json.loads((src / "provenance.json").read_text())
    assert {p["mode"] for p in prov["packs"].values()} == {"shadow"}  # provenance still says shadow
    kw = {v("pack_src"): str(src)}
    r = run_role(tmp_path, ROLE, "main", pv(tmp_path, **kw), env=SECRETS)
    assert r.returncode != 0 and "pinned" in r.stdout + r.stderr
    # allowing live rules is not enough: that rule must also be turned on by name
    r = run_role(
        tmp_path, ROLE, "main", pv(tmp_path, **kw, **{v("allow_live_rules"): True}), env=SECRETS
    )
    assert r.returncode != 0 and "pinned" in r.stdout + r.stderr
    r = run_role(
        tmp_path,
        ROLE,
        "main",
        pv(tmp_path, **kw, **{v("enabled_rules"): ["on_agent_job_retry"]}),
        env=SECRETS,
    )
    assert r.returncode != 0 and "pinned" in r.stdout + r.stderr  # a rule on without the allowance
    ok = run_role(
        tmp_path,
        ROLE,
        "main",
        pv(
            tmp_path,
            **kw,
            **{v("allow_live_rules"): True, v("enabled_rules"): ["on_agent_job_retry"]},
        ),
        env=SECRETS,
    )
    assert ok.returncode == 0, ok.stdout + ok.stderr


def _first_a_pack_whose_config_names_another_broker_socket_is_refused(tmp_path):
    src = tmp_path / "pack"
    shutil.copytree(PACK_SRC, src)
    cfg = src / "configs" / "homelabnext.yaml"
    cfg.write_text(cfg.read_text().replace("/run/hnx-broker/broker.sock", "/tmp/other.sock"))
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": pv(tmp_path, **{v("pack_src"): str(src)}),
        "env": SECRETS,
    }


@first_run(_first_a_pack_whose_config_names_another_broker_socket_is_refused)
def test_a_pack_whose_config_names_another_broker_socket_is_refused(first):
    r, _ = first
    assert r.returncode != 0 and "broker socket" in r.stdout + r.stderr


def _first_a_datastore_key_that_is_not_the_generated_json_is_refused(tmp_path):
    env = {**SECRETS, secret_env_name(ref("datastore-key")): '{"aesKey": "x"}'}
    return {"role": ROLE, "tasks_from": "main", "extra_vars": pv(tmp_path), "env": env}


@first_run(_first_a_datastore_key_that_is_not_the_generated_json_is_refused)
def test_a_datastore_key_that_is_not_the_generated_json_is_refused(first):
    r, tmp_path = first
    assert r.returncode != 0 and not (tmp_path / "data" / "keys").exists()


@pytest.mark.static
def test_the_memory_budget_fits_the_footprint_the_manifest_declares():
    limits = DEFAULTS[v("mem_limit")]
    assert sorted(limits) == sorted(SERVICES)
    total = sum(int(x[:-1]) * (1024 if x.endswith("g") else 1) for x in limits.values())
    footprint = yaml.safe_load((MODULE / "module.yml").read_text())["requires"]["hosts"][0][
        "footprint"
    ]
    # the role's copy is the manifest's number only as the fallback of the placed footprint
    assert total <= footprint["memory_mb"]
    assert DEFAULTS[v("footprint_memory_mb")].endswith(f"default({footprint['memory_mb']}) }}}}")
    assert "hnx_module_footprint" in DEFAULTS[v("footprint_memory_mb")]


def _first_the_memory_budget_follows_a_raised_placed_footprint(tmp_path):
    big = {**DEFAULTS[v("mem_limit")], "mongo": "16g"}  # over the manifest's 6144, under a raise
    kw = {v("mem_limit"): big}
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": pv(tmp_path, **kw),
        "env": SECRETS,
        "setup": {"kw": kw},
    }


@first_run(_first_the_memory_budget_follows_a_raised_placed_footprint)
def test_the_memory_budget_follows_a_raised_placed_footprint(first):
    refused, tmp_path = first
    kw = first.setup["kw"]
    assert refused.returncode != 0 and not (tmp_path / "data" / "keys").exists()
    raised = {"hnx_module_footprint": {"cpu": 8, "memory_mb": 24576, "disk_gb": 30}}
    ok = run_role(tmp_path, ROLE, "main", pv(tmp_path, **kw, **raised), env=SECRETS)
    assert ok.returncode == 0, ok.stdout + ok.stderr
    # a raise too small for the limits still refuses, and an explicit variable beats the placed one
    small = {"hnx_module_footprint": {"memory_mb": 8192}}
    assert (
        run_role(tmp_path, ROLE, "main", pv(tmp_path, **kw, **small), env=SECRETS).returncode != 0
    )
    both = {**raised, v("footprint_memory_mb"): 8192}
    assert run_role(tmp_path, ROLE, "main", pv(tmp_path, **kw, **both), env=SECRETS).returncode != 0


# ----------------------------------------------------------------------------- the slice


def _first_the_containers_join_the_role_slice_the_module_play_names(tmp_path):
    kw = {"hnx_module_slice": f"hnx-{ID}-server.slice"}
    return {"role": ROLE, "tasks_from": "main", "extra_vars": pv(tmp_path, **kw), "env": SECRETS}


@first_run(_first_the_containers_join_the_role_slice_the_module_play_names)
def test_the_containers_join_the_role_slice_the_module_play_names(first):
    first_result, tmp_path = first
    assert first_result.returncode == 0
    parents = {s["cgroup_parent"] for s in compose(tmp_path)["services"].values()}
    assert parents == {f"hnx-{ID}-server.slice"}


# ----------------------------------------------------------------------------- the units


def _render(template: str, **vars_) -> str:
    jinja2 = pytest.importorskip("jinja2", reason="jinja2 is not installed")
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True)
    return env.from_string((ROLE_DIR / "templates" / template).read_text()).render(**vars_)


def _tasks(name: str) -> list[dict]:
    return yaml.safe_load((ROLE_DIR / "tasks" / name).read_text())


@pytest.mark.static
def test_the_broker_link_is_a_socket_whose_connections_are_stdio_ssh_logins():
    fixed = yaml.safe_load((ROLE_DIR / "vars" / "main.yml").read_text())
    common = {
        v("broker_tunnel_user"): "hnx-fwd", v("broker_group"): fixed[v("broker_group")],
        v("broker_socket_dir"): "/run/hnx-fwd", v("broker_socket_mode"): "0660",
        v("broker_max_connections"): 8, v("broker_ssh_port"): 22, v("broker_ssh_user"): "agent-fwd",
        v("broker_host"): "broker.example.internal", v("broker_state_dir"): fixed[v("broker_state_dir")],
    }  # fmt: skip
    sock = _render("broker.socket.j2", **common)
    for must in ("ListenStream=/run/hnx-fwd/broker.sock", "SocketUser=hnx-fwd", f"SocketGroup={fixed[v('broker_group')]}",
                 "SocketMode=0660", "Accept=yes", "MaxConnections=8"):  # fmt: skip
        assert must in sock, must
    unit = _render("broker@.service.j2", **common)
    for must in ("StandardInput=socket", "StandardOutput=socket", "-o StrictHostKeyChecking=yes",
                 "-o IdentitiesOnly=yes", "-o BatchMode=yes", "-o GlobalKnownHostsFile=/dev/null",
                 "-o ClearAllForwardings=yes", "agent-fwd@broker.example.internal",
                 "NoNewPrivileges=yes", "ProtectSystem=strict"):  # fmt: skip
        assert must in unit, must
    exec_line = next(x for x in unit.splitlines() if x.startswith("ExecStart="))
    # a stdio login: no -N, no -L, no remote command (the broker host's key forces the relay)
    assert " -T " in exec_line and " -N" not in unit and " -L " not in unit and "ssh-" not in unit
    assert "password" not in unit.lower()
    assert unit.rstrip().endswith("ProtectSystem=strict") or "Restart=always" not in unit
    assert not (ROLE_DIR / "templates" / "broker-tunnel.service.j2").exists()
    assert v("broker_remote_socket") not in yaml.safe_load(
        (ROLE_DIR / "defaults" / "main.yml").read_text()
    )


@pytest.mark.static
def test_the_socket_group_is_system_allocated_and_given_to_the_runner_by_number():
    for name in ("tunnel.yml", "tunnel_group.yml"):
        text = (ROLE_DIR / "tasks" / name).read_text()
        assert "gid:" not in text, f"{name}: the socket's group must not take a fixed number"
    group = _tasks("tunnel_group.yml")[0]["ansible.builtin.group"]
    assert group["system"] is True and "gid" not in group
    main = (ROLE_DIR / "tasks" / "main.yml").read_text()
    assert main.index("tunnel_group.yml") < main.index("- name: Build the application spec")
    app = (ROLE_DIR / "tasks" / "app.yml").read_text()
    assert f'group_add: "{{{{ {ID}_table_gids + {ID}_broker_gids }}}}"' in app
    assert (
        f"{ID}_broker_gid" in app and "own group" in app
    )  # refused when it has the services' own number
    assert not any("104" in str(x) for x in _tasks("tunnel.yml"))


@pytest.mark.static
def test_health_asks_the_broker_through_the_link_from_inside_the_action_runner():
    tasks = _tasks("health.yml")[0]["block"]
    names = [t["name"] for t in tasks]
    assert "The broker link's socket unit is active" in names
    ask = next(t for t in tasks if t["name"].startswith("Ask the broker, through the link"))
    argv = ask["ansible.builtin.command"]["argv"]
    assert "exec" in argv and any(a.endswith("actionrunner") for a in argv)
    code = argv[-1]
    assert ".actions()" in code and ".call(" not in code and f"{ID}_c_broker_socket" in code
    assert ask["when"] == f"{ID}_broker_tunnel_enabled | bool"
    assert names.index(ask["name"]) < names.index("Every action a live pin calls is among them")


def test_the_bridge_unit_posts_to_loopback_and_carries_no_secret():
    unit = _render(
        "bridge.service.j2",
        **{
            v("bridge_user"): "hnx-bridge", v("events_endpoint"): f"tls://{BUS_HOST}:{BUS_PORT}",
            v("bridge_conf_dir"): "/etc/hnx-bridge", v("hnx_cli"): "/opt/hnx/bin/hnx", v("port"): 9101, v("bind"): GUEST,
            v("events_stream"): "STREAM", v("events_subject_prefix"): "lab", v("events_user"): "bridge-user",
            v("events_login_ref"): ref("events-password"), v("events_ca_file"): "/etc/ca.pem",
            v("events_api_prefix"): "JS.X.API", v("bridge_state_dir"): "/var/lib/hnx-bridge",
        },
    )  # fmt: skip
    # The service is on the guest itself: the webhook is posted to its own address, in plain http,
    # which the bridge accepts only with its explicit opt-in (the key never leaves the host)
    assert f"http://{GUEST}:9101 --allow-plaintext" in unit
    assert f"--events-password-secret {ref('events-password')}" in unit  # a name, never a value
    assert "--events-ca-file /etc/ca.pem" in unit and "--events-api-prefix JS.X.API" in unit
    assert "EnvironmentFile=/etc/hnx-bridge/secrets.env" in unit
    assert "NoNewPrivileges=yes" in unit and "Restart=on-failure" in unit
    plain = _render("bridge.service.j2", **{
        v("bridge_user"): "b", v("events_endpoint"): f"nats://{GUEST}:{BUS_PORT}", v("bridge_conf_dir"): "/e",
        v("hnx_cli"): "/opt/hnx/bin/hnx", v("port"): 9101, v("bind"): GUEST, v("events_stream"): "S", v("events_subject_prefix"): "lab",
        v("events_user"): "u", v("events_login_ref"): ref("events-password"), v("events_ca_file"): "",
        v("events_api_prefix"): "", v("bridge_state_dir"): "/v",
    })  # fmt: skip
    assert "--events-ca-file" not in plain and "--events-api-prefix" not in plain


#: the bus forward's ends, built rather than written: this guest's loopback end and the bus as its
#: own host sees it (role events_bus listens on loopback)
LOOPBACK = str(ipaddress.IPv4Address((127 << 24) | 1))
#: the bus forward's unit, as the role names it (the one place it is set)
TUNNEL_UNIT = re.search(
    r"name: (hnx-[a-z0-9]+-events-tunnel\.service)",
    (ROLE_DIR / "tasks" / "events_tunnel.yml").read_text(),
).group(1)
BUS_FORWARD = {
    v("events_forward_enabled"): True, v("events_forward_host"): BUS_HOST,
    v("events_forward_host_key"): f"{BUS_HOST} ssh-ed25519 {'B' * 40}",
    v("events_forward_remote"): f"{LOOPBACK}:{BUS_PORT}",
    v("events_endpoint"): f"nats://{LOOPBACK}:{BUS_PORT + 10000}",
}  # fmt: skip


def test_the_bus_forward_pins_the_host_key_and_binds_loopback_only():
    unit = _render(
        "events-tunnel.service.j2",
        **{
            v("events_forward_user"): "hnx-ev", v("events_forward_ssh_port"): 22,
            v("events_forward_ssh_user"): "bus-fwd", v("events_forward_host"): BUS_HOST,
            v("events_forward_remote"): f"{LOOPBACK}:{BUS_PORT}",
            v("events_forward_local"): f"{LOOPBACK}:{BUS_PORT + 10000}",
            v("events_forward_state_dir"): "/etc/hnx-ev",
        },
    )  # fmt: skip
    for must in ("-o StrictHostKeyChecking=yes", "-o IdentitiesOnly=yes", "-o BatchMode=yes",
                 "-o ExitOnForwardFailure=yes", "-o GlobalKnownHostsFile=/dev/null",
                 "-o UserKnownHostsFile=/etc/hnx-ev/known_hosts", "-i /etc/hnx-ev/events.key",
                 f"-L {LOOPBACK}:{BUS_PORT + 10000}:{LOOPBACK}:{BUS_PORT}", f"bus-fwd@{BUS_HOST}",
                 "User=hnx-ev", "NoNewPrivileges=yes", "ProtectSystem=strict", "Restart=always"):  # fmt: skip
        assert must in unit, must
    assert "-N -T" in unit and "password" not in unit.lower() and "ssh-ed25519" not in unit
    # the bridge starts after the forward when the forward is on, and does not wait on it otherwise
    common = {
        v("bridge_user"): "b", v("events_endpoint"): f"nats://{LOOPBACK}:{BUS_PORT + 10000}",
        v("bridge_conf_dir"): "/e", v("hnx_cli"): "/opt/hnx/bin/hnx", v("port"): 9101, v("bind"): GUEST,
        v("events_stream"): "S", v("events_subject_prefix"): "lab", v("events_user"): "u",
        v("events_login_ref"): ref("events-password"), v("events_ca_file"): "",
        v("events_api_prefix"): "", v("bridge_state_dir"): "/v",
    }  # fmt: skip
    after = _render("bridge.service.j2", **common, **{v("events_forward_enabled"): True})
    assert TUNNEL_UNIT in after.split("[Service]")[0]
    assert TUNNEL_UNIT not in _render("bridge.service.j2", **common)


def test_the_bus_forward_needs_its_inputs_and_a_loopback_bridge_endpoint(tmp_path):
    base = pv(tmp_path, **{v("bridge_enabled"): True}, **BUS_FORWARD)
    results = run_cases(tmp_path, ROLE, "validate", base, [
        {},
        {v("events_endpoint"): f"tls://{BUS_HOST}:{BUS_PORT}"},  # the forward is the bridge's way
        {v("events_endpoint"): f"nats://{LOOPBACK}"},  # no port to bind
        {v("bridge_enabled"): False},
        {v("events_forward_host_key"): "no key line"},
        {v("events_forward_host"): ""},
        {v("events_forward_remote"): f"{BUS_HOST}:{BUS_PORT}"},  # the bus host's loopback only
        {v("events_forward_remote"): ""},
        {v("events_forward_key_ref"): ref("broker-ssh-key")},  # a key of its own
        {v("events_forward_user"): DEFAULTS[v("bridge_user")]},  # the bridge never reads the key
        {v("events_ca_file"): "/etc/ca.pem"},
    ], env=SECRETS, parallel=True)  # fmt: skip
    assert results[0] == (False, ""), results[0]
    assert [i for i, (failed, _) in enumerate(results[1:], 1) if not failed] == []
    # the forward's key is one more reference the run needs, by name
    env = {k: val for k, val in SECRETS.items() if k != secret_env_name(ref("events-ssh-key"))}
    r = run_role(tmp_path, ROLE, "credentials", base, env=env)
    assert r.returncode != 0 and ref("events-ssh-key") in r.stdout + r.stderr
    assert run_role(tmp_path, ROLE, "credentials", base, env=SECRETS).returncode == 0


def _first_the_bridge_and_forward_inputs_are_required_when_they_are_on(tmp_path):
    return {
        "role": ROLE,
        "tasks_from": "main",
        "extra_vars": pv(tmp_path, **{v("bridge_enabled"): True}),
        "env": SECRETS,
    }


@first_run(_first_the_bridge_and_forward_inputs_are_required_when_they_are_on)
def test_the_bridge_and_forward_inputs_are_required_when_they_are_on(first):
    r, tmp_path = first
    assert r.returncode != 0 and "bridge" in r.stdout + r.stderr
    r = run_role(
        tmp_path, ROLE, "main", pv(tmp_path, **{v("broker_tunnel_enabled"): True}), env=SECRETS
    )
    assert r.returncode != 0 and "broker link" in r.stdout + r.stderr
    bad_key = {v("broker_tunnel_enabled"): True, v("broker_host"): "broker.example.internal",
               v("broker_host_key"): "no key line"}  # fmt: skip
    assert run_role(tmp_path, ROLE, "main", pv(tmp_path, **bad_key), env=SECRETS).returncode != 0


# ----------------------------------------------------------------------------- restore and upgrade


def _export(tmp_path: Path, **tamper) -> Path:
    src = tmp_path / "export"
    (src / "mongo").mkdir(parents=True, exist_ok=True)
    body = b"x" * 1024
    (src / "mongo" / "db.archive.gz").write_bytes(body)
    row = {
        "key": "mongo/db.archive.gz",
        "size": len(body),
        "sha256": hashlib.sha256(body).hexdigest(),
    }
    row.update(tamper)
    (src / "listing.jsonl").write_text(json.dumps(row) + "\n")
    return src


def test_restore_refuses_a_source_that_is_not_what_its_listing_says_before_touching_anything(
    tmp_path,
):
    for tamper in ({"sha256": "0" * 64}, {"size": 5}, {"key": "mongo/other.gz"}):
        src = _export(tmp_path, **tamper)
        r = run_role(
            tmp_path, ROLE, "restore", pv(tmp_path, **{v("restore_source"): str(src)}), env=SECRETS
        )
        assert r.returncode != 0 and "not an intact export" in r.stdout + r.stderr, tamper
    live = tmp_path / "data" / "mongo"
    live.mkdir(parents=True, exist_ok=True)
    r = run_role(
        tmp_path, ROLE, "restore", pv(tmp_path, **{v("restore_source"): str(live)}), env=SECRETS
    )
    assert r.returncode != 0  # the database's own files are never a source


# the notifier's service, by what it is
NOTIFIER = next(n for n in SERVICES if n.endswith("notifier"))

FAKE_DOCKER = r"""
import os, sys
import json
args = sys.argv[1:]
log = LOG
open(log, "a").write(" ".join(args) + "\n")
text = " ".join(args)
# a stopped database answers no dump
down = os.path.exists(STACK) and json.load(open(STACK))["state"] != "running"
if "mongodump" in text and not down:
    n = sum(1 for l in open(log) if "mongodump" in l)
    open(PARTIAL, "wb").write((b"gen%d" % n).ljust(1024, b"."))
if "mongorestore" in text and os.path.exists(FAILS):
    sys.stderr.write("mongorestore: simulated failure\n")
    sys.exit(1)
if not os.path.exists(STACK):
    sys.exit(0)
# A stack is played: which image the database runs and what its featureCompatibilityVersion is, with
# the server's own rules (one line at a time, `confirm` from 7.0, no older binary on newer data).
import re, yaml
st = json.load(open(STACK))
ORDER = ["4.4", "5.0", "6.0", "7.0"]
def tag(image):
    return image.split("@")[0].rsplit(":", 1)[1]
def line(image):
    return ".".join(tag(image).split(".")[:2])
def end(code, event=None):
    if event:
        open(EVENTS, "a").write(event + "\n")
    json.dump(st, open(STACK, "w"))
    sys.exit(code)
if args[0] == "pull":
    end(0, "pull " + tag(args[1]))
if args[0] != "compose":
    end(0)
sub, rest = args[3], args[4:]  # compose -f <file> <subcommand>
doc = yaml.safe_load(open(args[2]))
image = doc["services"]["mongo"]["image"]
if sub == "up":
    named = [a for a in rest if not a.startswith("-") and not a.isdigit()]
    if named and "mongo" not in named:
        end(0)
    if named != ["mongo"]:
        st["down"] = False
    if st["state"] == "running" and st["running"] == image:
        end(0)
    if st.get("fail_up") == line(image):
        st["state"] = "exited"
        end(1, "up-failed " + tag(image))
    if ORDER.index(line(image)) < ORDER.index(st["opened"]):
        end(1, "OLDER-BINARY " + tag(image))
    if st["fcv"] in ORDER and ORDER.index(line(image)) - ORDER.index(st["fcv"]) > 1:
        end(62, "UPGRADE-PROBLEM " + tag(image))
    st.update(running=image, state="running", opened=line(image))
    end(0, "up " + tag(image))
if sub in ("up", "stop"):  # as docker compose does
    for name in [a for a in rest if not a.startswith("-") and not a.isdigit()]:
        if name not in doc["services"]:
            sys.stderr.write("no such service: " + name)
            sys.exit(1)
if sub == "stop":
    if "mongo" in rest:
        st["state"] = "exited"
        end(0, "stop mongo")
    if rest[-1] == "rabbitmq":
        end(0, "stop rabbitmq")
    st["down"] = True
    end(0, "stop services")
if sub == "ps":
    if "--services" in rest:
        print("\n".join(["mongo", "rabbitmq", "redis"] if st.get("down") else doc["services"]))
    elif rest[-1] == "mongo":
        print(json.dumps({"Service": "mongo", "State": st["state"], "ExitCode": st.get("stop_exit", 0)}))
    else:
        for name in doc["services"]:
            print(json.dumps({"Service": name, "State": "running", "Health": "healthy"}))
    end(0)
if "list_queues" in rest:
    print(st.get("queues", "[]"))
    end(0, "read queues")
if sub == "exec" and rest[1] == "mongo":
    if st["state"] != "running":
        end(1)
    if "mongodump" in text:
        end(0, "dump " + tag(st["running"]))
    asked = re.search(r'setFeatureCompatibilityVersion: "([0-9.]+)"', text)
    if asked:
        want, confirm = asked.group(1), "confirm: true" in text
        if confirm != (want >= "7.0") or line(st["running"]) != want:
            end(1, "fcv-refused " + want)
        st["fcv"] = want
        end(0, "fcv " + want + (" confirm" if confirm else ""))
    print(json.dumps({"version": tag(st["running"]), "fcv": st["fcv"], "target": ""}))
end(0)
"""


def _fake_body(tmp_path: Path, body: str = FAKE_DOCKER) -> str:
    return (
        body.replace("LOG", repr(str(tmp_path / "docker.log")))
        .replace("PARTIAL", repr(str(tmp_path / "data/export/mongo" / f".{ARCHIVE}.partial")))
        .replace("FAILS", repr(str(tmp_path / "restore.fails")))
        .replace("STACK", repr(str(tmp_path / "stack.json")))
        .replace("EVENTS", repr(str(tmp_path / "events.log")))
    )


def _fake_docker(tmp_path: Path) -> dict:
    """A ``docker`` on PATH that logs its argv to ``docker.log``, writes the dump's archive where
    mongodump would and fails mongorestore while ``restore.fails`` exists."""
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir(exist_ok=True)
    fake(bin_dir / "docker", _fake_body(tmp_path))
    return {"PATH": f"{bin_dir}:{os.environ['PATH']}"}


def _installed(tmp_path: Path) -> None:
    """A compose file from before the last service of the list was added."""
    (tmp_path / "app").mkdir(exist_ok=True)
    services = [s for s in SERVICES if s != NOTIFIER]
    doc = {"services": {name: {"image": name} for name in services}}
    (tmp_path / "app" / "docker-compose.yml").write_text(yaml.safe_dump(doc))


def _real_export(tmp_path: Path) -> Path:
    src = tmp_path / "exp"
    (src / "mongo").mkdir(parents=True, exist_ok=True)
    body = b"s" * 2048
    (src / "mongo" / ARCHIVE).write_bytes(body)
    row = {"key": f"mongo/{ARCHIVE}", "size": len(body), "sha256": hashlib.sha256(body).hexdigest()}
    (src / "listing.jsonl").write_text(json.dumps(row) + "\n")
    return src


def _docker_calls(tmp_path: Path) -> list[str]:
    log = tmp_path / "docker.log"
    return log.read_text().splitlines() if log.exists() else []


def _first_a_failed_restore_leaves_the_services_stopped_and_names_the_archive(tmp_path):
    _installed(tmp_path)
    env = SECRETS | _fake_docker(tmp_path)
    src = _real_export(tmp_path)
    (tmp_path / "restore.fails").write_text("")
    return {
        "role": ROLE,
        "tasks_from": "restore",
        "extra_vars": pv(tmp_path, **{v("restore_source"): str(src)}),
        "env": env,
        "setup": {"src": src},
    }


@first_run(_first_a_failed_restore_leaves_the_services_stopped_and_names_the_archive)
def test_a_failed_restore_leaves_the_services_stopped_and_names_the_archive(first):
    r, tmp_path = first
    src = first.setup["src"]
    out = r.stdout + r.stderr
    assert r.returncode != 0 and "NOT started" in out and str(src) in out
    calls_ = _docker_calls(tmp_path)
    assert any(" stop " in c for c in calls_) and any("mongorestore" in c for c in calls_)
    # nothing started the stack again after the failed restore (only the database's own `up ... mongo`)
    after = calls_[next(i for i, c in enumerate(calls_) if "mongorestore" in c) + 1 :]
    assert not [c for c in after if " up " in f" {c} "], after
    assert not (tmp_path / "data/export/mongo/.restore.gz").exists()  # the staged copy is gone


def _first_a_successful_restore_starts_the_services_only_after_it(tmp_path):
    _installed(tmp_path)
    env = SECRETS | _fake_docker(tmp_path)
    src = _real_export(tmp_path)
    return {
        "role": ROLE,
        "tasks_from": "restore",
        "extra_vars": pv(tmp_path, **{v("restore_source"): str(src)}),
        "env": env,
    }


@first_run(_first_a_successful_restore_starts_the_services_only_after_it)
def test_a_successful_restore_starts_the_services_only_after_it(first):
    _result, tmp_path = first
    calls_ = _docker_calls(tmp_path)
    restored = [i for i, c in enumerate(calls_) if "mongorestore" in c]
    ups = [i for i, c in enumerate(calls_) if " up " in f" {c} " and "--remove-orphans" in c]
    assert restored and ups and min(ups) > restored[0]  # health may fail on the fake: not the point


def test_the_export_keeps_the_previous_archive_and_refuses_an_empty_new_one(tmp_path):
    env = SECRETS | _fake_docker(tmp_path)
    kw = pv(tmp_path)
    mongo = tmp_path / "data/export/mongo"
    for _ in range(2):
        r = run_role(tmp_path, ROLE, "export", kw, env=env)
        assert r.returncode == 0, r.stdout + r.stderr
    assert (mongo / ARCHIVE).read_bytes().startswith(b"gen2")
    assert (mongo / f"{ARCHIVE}.prev").read_bytes().startswith(b"gen1")
    # a dump that wrote nothing replaces nothing
    (tmp_path / "docker.log").write_text("mongodump\n" * 5)
    short = FAKE_DOCKER.replace('(b"gen%d" % n).ljust(1024, b".")', 'b"x"')
    assert short != FAKE_DOCKER
    fake(tmp_path / "fakebin" / "docker", _fake_body(tmp_path, short))
    r = run_role(tmp_path, ROLE, "export", kw, env=env)
    assert r.returncode != 0 and "untouched" in r.stdout + r.stderr
    assert (mongo / ARCHIVE).read_bytes().startswith(b"gen2")


def _first_upgrade_refuses_what_is_not_one_pinned_bump(tmp_path, case):
    return {
        "role": ROLE,
        "tasks_from": "upgrade",
        "extra_vars": pv(tmp_path, **case),
        "env": SECRETS,
    }


@pytest.mark.parametrize(
    "case",
    [
        {},  # nothing named
        {v("target_release_tag"): "3.10.0", v("target_release_digests"): "x"},  # another minor line
        {v("target_release_tag"): "3.9.1"},  # no digests
        {
            v("target_service"): "redis",
            v("target_image"): "docker.io/library/redis:7.2.17",
        },  # not pinned
        {
            v("target_service"): "redis",
            v("target_image"): "docker.io/library/redis:8.0.0@sha256:" + "a" * 64,
        },  # a new minor line
        {
            v("target_service"): "rabbitmq",
            v("target_image"): "docker.io/library/redis:7.2.17@sha256:" + "a" * 64,
        },  # another repository
        {
            v("target_service"): "postgres",
            v("target_image"): "docker.io/library/redis:7.2.17@sha256:" + "a" * 64,
        },
    ],
    ids=lambda c: ",".join(k.split("_", 1)[1] for k in c) or "nothing",
)
@first_run(_first_upgrade_refuses_what_is_not_one_pinned_bump)
def test_upgrade_refuses_what_is_not_one_pinned_bump(first, case):
    r, tmp_path = first
    assert r.returncode != 0 and not (tmp_path / "app" / "pending-upgrade.json").exists()


def _first_upgrade_records_a_patch_bump_of_the_whole_stack_and_a_pinned_data_store_bump(tmp_path):
    digests = dict.fromkeys(DEFAULTS[v("release_digests")], "sha256:" + "b" * 64)
    (tmp_path / "app").mkdir()
    return {
        "role": ROLE,
        "tasks_from": "upgrade",
        "extra_vars": pv(
            tmp_path, **{v("target_release_tag"): "3.9.1", v("target_release_digests"): digests}
        ),
        "env": SECRETS,
    }


@first_run(_first_upgrade_records_a_patch_bump_of_the_whole_stack_and_a_pinned_data_store_bump)
def test_upgrade_records_a_patch_bump_of_the_whole_stack_and_a_pinned_data_store_bump(first):
    r, tmp_path = first
    assert r.returncode == 0, r.stdout + r.stderr
    redis = DEFAULTS[v("redis_image")].split("@")[0].rsplit(":", 1)[0]
    r = run_role(
        tmp_path, ROLE, "upgrade",
        pv(tmp_path, **{v("target_service"): "redis", v("target_image"): f"{redis}:7.2.99@sha256:{'c' * 64}"}),
        env=SECRETS,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads((tmp_path / "app" / "pending-upgrade.json").read_text())["service"] == "redis"


# ----------------------------------------------------------------------------- the broker's step

# the broker's service, by what it is: the one message queue
MQ = next(n for n in SERVICES if n.endswith("mq"))
FIXED = yaml.safe_load((ROLE_DIR / "vars" / "main.yml").read_text())
MQ_IMAGE = DEFAULTS[v(f"{MQ}_image")]


def _broker(tmp_path: Path) -> Broker:
    return Broker(
        tmp_path,
        MQ_IMAGE,
        MQ,
        MQ,
        FIXED[v(f"{MQ}_producers")],
        FIXED[v(f"{MQ}_consumers")],
        {
            "mongo": {"image": NEW_IMAGE},
            "redis": {"image": "redis"},
        },  # on its pin: another line is refused before the broker
    )


def _fast(**kw) -> dict:
    return {v(f"{MQ}_drain_retries"): 1, v(f"{MQ}_drain_delay"): 0, v("start"): True, **kw}


def _step(tmp_path: Path, broker: Broker, answer: str = EMPTY, **fakes):
    env = SECRETS | {"PATH": broker.path_with_fakes(answer, **fakes)}
    return run_role(tmp_path, ROLE, f"{MQ}_step", pv(tmp_path, **_fast()), env=env)


def test_the_broker_step_covers_every_service_that_uses_the_broker():
    named = [*FIXED[v(f"{MQ}_producers")], *FIXED[v(f"{MQ}_consumers")]]
    assert sorted(named) == sorted(FIXED[v("services")])


UNREAD = FIXED[v(f"{MQ}_unread_queues")]


def test_queues_that_no_service_of_the_stack_reads_do_not_hold_up_the_step(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    r = _step(tmp_path, broker, queues(*[(name, 7, True) for name in UNREAD]))
    assert r.returncode == 0, r.stdout + r.stderr
    broker.assert_stepped("3.12.14")


def test_a_refusal_names_only_the_queues_that_some_service_reads(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    r = _step(tmp_path, broker, queues((UNREAD[0], 7, True), ("tasks", 2, True)))
    assert r.returncode != 0 and "2 messages still wait" in r.stdout, r.stdout
    # the raw listing is in the task output too, so only the refusal's own list is read
    named = r.stdout.split("still wait in durable queues (")[1].split(")")[0]
    assert named == "tasks: 2", r.stdout
    broker.assert_kept()


def test_the_notifiers_queue_is_counted_once_its_service_runs():
    runs = any(name.endswith("notifier") for name in FIXED[v("services")])
    assert not (runs and any(".notifiers." in name for name in UNREAD))


def test_main_steps_a_running_broker_before_it_renders_the_new_image(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    env = SECRETS | {"PATH": broker.path_with_fakes(queues(("work", 2, True)))}
    before = (tmp_path / "app" / "docker-compose.yml").read_text()
    r = run_role(tmp_path, ROLE, "main", pv(tmp_path, **_fast()), env=env)
    assert r.returncode != 0 and "2 messages still wait" in r.stdout, r.stdout
    assert (tmp_path / "app" / "docker-compose.yml").read_text() == before
    broker.assert_kept()


def test_an_empty_broker_is_copied_and_stopped_and_the_next_run_leaves_it_alone(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    r = _step(tmp_path, broker)
    assert r.returncode == 0, r.stdout + r.stderr
    broker.assert_stepped("3.12.14")
    broker.rendered(broker.tag, MQ)  # as compose_app renders it next
    (tmp_path / "docker.log").write_text("")
    again = _step(tmp_path, broker)
    assert again.returncode == 0 and "changed=0" in again.stdout, again.stdout
    assert broker.calls() == []


@pytest.mark.parametrize(
    "answer, tries",
    [("not a list", 1), (queues(("work", 1, True)), 2)],
    ids=["unparsable", "waiting"],
)
def test_a_broker_that_does_not_show_empty_queues_is_started_again(tmp_path, answer, tries):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    r = _step(tmp_path, broker, answer)
    assert r.returncode != 0 and "the broker's data are unchanged" in r.stdout, r.stdout
    assert len([c for c in broker.calls() if "list_queues" in c]) == tries
    if tries == 2:
        assert "(work: 1)" in r.stdout and FIXED[v(f"{MQ}_consumers")][0] in r.stdout
    assert not [c for c in broker.calls() if c.startswith("tar ")]
    broker.assert_kept()


def test_a_message_published_while_the_consumers_finished_stops_the_step(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    r = _step(tmp_path, broker, later=queues(("results", 1, True)))
    assert r.returncode != 0 and "(results: 1)" in r.stdout, r.stdout
    assert broker.services_of("stop") == [broker.producers, broker.consumers]
    assert not [c for c in broker.calls() if c.startswith("tar ")]
    broker.assert_kept()


def test_removed_containers_do_not_hold_up_the_step(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "removed").write_text("")
    r = _step(tmp_path, broker)
    assert r.returncode == 0, r.stdout + r.stderr
    broker.assert_stepped("3.12.14")


def test_a_failing_pull_of_the_new_image_stops_nothing(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "image.absent").write_text("")
    (tmp_path / "pull.fails").write_text("")
    r = _step(tmp_path, broker)
    assert r.returncode != 0 and f"pull {broker.pin}" in broker.calls(), broker.calls()
    assert not [c for c in broker.calls() if " compose " in f" {c} "]


def test_stopped_services_are_brought_up_so_the_queues_can_drain(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "running").write_text("")
    r = _step(tmp_path, broker, stuck=queues(("tasks", 2, True)))
    assert r.returncode == 0, r.stdout + r.stderr
    broker.assert_stepped("3.12.14")
    assert {"--no-deps", "--no-recreate"} <= set(broker.first_up())


def test_a_refused_step_leaves_a_stopped_stack_stopped(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "running").write_text("")
    r = _step(tmp_path, broker, queues(("tasks", 1, True)))
    assert r.returncode != 0 and "are stopped again" in r.stdout, r.stdout
    started = [*broker.consumers, MQ, "mongo", "redis"]
    broker.assert_left_stopped(started)


def test_a_copy_that_does_not_compare_starts_the_old_broker_again(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "tar.differs").write_text("")
    r = _step(tmp_path, broker)
    assert r.returncode != 0 and "Check the copy" in r.stdout, r.stdout
    broker.assert_kept()


@pytest.mark.parametrize("running", ["4.0.1", "3.11.28"], ids=["downgrade", "skipped-line"])
def test_an_unsupported_broker_step_is_refused_naming_both_versions(tmp_path, running):
    broker = _broker(tmp_path)
    broker.rendered(running, MQ)
    r = _step(tmp_path, broker)
    assert r.returncode != 0 and running in r.stdout and broker.tag in r.stdout, r.stdout
    assert broker.calls() == []


@pytest.mark.parametrize(
    "target, admitted", [("3.13.7", True), ("3.14.0", False), ("4.0.1", False)]
)
def test_upgrade_admits_the_brokers_next_supported_line_only(tmp_path, target, admitted):
    (tmp_path / "app").mkdir()
    broker = _broker(tmp_path)
    over = {
        v(f"{MQ}_image"): broker.image("3.12.14"),
        v("target_service"): MQ,
        v("target_image"): broker.image(target),
    }
    r = run_role(tmp_path, ROLE, "upgrade", pv(tmp_path, **over), env=SECRETS)
    assert (r.returncode == 0) is admitted, r.stdout
    assert (tmp_path / "app" / "pending-upgrade.json").exists() is admitted


def test_upgrade_refuses_an_older_patch_of_the_broker(tmp_path):
    (tmp_path / "app").mkdir()
    broker = _broker(tmp_path)
    over = {v("target_service"): MQ, v("target_image"): broker.image("3.13.1")}
    r = run_role(tmp_path, ROLE, "upgrade", pv(tmp_path, **over), env=SECRETS)
    assert r.returncode != 0 and "never older" in r.stdout, r.stdout
    assert not (tmp_path / "app" / "pending-upgrade.json").exists()


def test_services_that_could_not_be_put_back_are_said_to_be_down(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    (tmp_path / "up.fails").write_text("")
    r = _step(tmp_path, broker, queues(("tasks", 1, True)))
    assert r.returncode != 0 and "THE SERVICES WERE NOT PUT BACK" in r.stdout, r.stdout


@pytest.mark.parametrize("left", ["", "0123abcd\n"], ids=["no-container", "container-left"])
def test_a_removed_env_file_skips_the_step_only_without_containers(tmp_path, left):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14", env_file=str(tmp_path / "app" / "gone.env"))
    (tmp_path / "containers").write_text(left)
    r = _step(tmp_path, broker)
    assert (r.returncode != 0) is bool(left), r.stdout + r.stderr
    # the path is in the task output either way, so the refusal's own words are read
    assert ("lists are missing" in r.stdout) is bool(left), r.stdout
    assert [c.split()[0] for c in broker.calls()] == ["ps"], broker.calls()


@pytest.mark.parametrize(
    "start, check, with_node",
    # check mode holds even when data on disk would otherwise ask the broker; a run that only renders
    # is refused when data is present (test_a_run_that_only_renders_is_refused_over_a_backlog)
    [(False, False, False), (True, True, True)],
    ids=["not-started", "check"],
)
def test_main_does_not_step_a_broker_it_will_not_start(tmp_path, start, check, with_node):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    if with_node:
        _node(tmp_path)  # a broker ran here: check mode still does not ask it
    env = SECRETS | {"PATH": broker.path_with_fakes(queues(("work", 1, True)))}
    r = run_role(
        tmp_path, ROLE, "main", pv(tmp_path, **_fast(**{v("start"): start})), env=env, check=check
    )
    assert "Get a running broker ready" in r.stdout and "Refuse a broker step" not in r.stdout, (
        r.stdout
    )
    assert not [c for c in broker.calls() if "list_queues" in c or " stop " in c]
    assert not (tmp_path / "data" / "notifier-started").exists()


# ----------------------------------------------------------------------------- moving the database a line

NEW_IMAGE = DEFAULTS[v("mongo_image")]
REPO = NEW_IMAGE.split("@")[0].rsplit(":", 1)[0]
OLD_IMAGE = f"{REPO}:4.4.30@sha256:{'4' * 64}"
PASSING = {line: FIXED[v(f"mongo_passing_{line[0]}_image")] for line in ("5.0", "6.0")}
T5, T6, T7 = (
    x.split("@")[0].rsplit(":", 1)[-1] for x in (PASSING["5.0"], PASSING["6.0"], NEW_IMAGE)
)
OLD_TEST = """test: ["CMD", "mongo", "--quiet", "--eval", "db.adminCommand('ping').ok"]"""

# a stand-in tar that records the copy and its check, and can fail the check
FAKE_TAR = r"""
import os, sys
args = sys.argv[1:]
if "-cf" in args:
    open(EVENTS, "a").write("copy\n")
if "--compare" in args:
    open(EVENTS, "a").write("compare\n")
    if os.path.exists(FAILS):
        sys.stderr.write("tar: simulated difference\n")
        sys.exit(1)
os.execv(REAL, [REAL, *args])
"""


# records which folder is written to disk
FAKE_SYNC = r"""
import os, sys
open(EVENTS, "a").write("sync " + os.path.basename(sys.argv[-1]) + "\n")
os.execv(REAL, [REAL, *sys.argv[1:]])
"""


class _Api(BaseHTTPRequestHandler):
    """What the install and the health hook ask the service over HTTP."""

    noop = "succeeded"

    def log_message(self, *args):
        pass

    def _send(self, code, doc=None):
        body = json.dumps(doc if doc is not None else {}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _api_key(self):
        return next((x for k, x in self.headers.items() if k.lower().endswith("-api-key")), None)

    def do_GET(self):
        key = self._api_key()
        if key:
            allowed = key == SECRET_VALUES["status-token"] and "executions" in self.path
            return self._send(200 if allowed else 403, [])
        if "/packs/" in self.path:
            meta = yaml.safe_load((PACK_SRC / "homelabnext" / "pack.yaml").read_text())
            return self._send(200, {"version": meta["version"]})
        if "/rules?" in self.path:
            names = [p.stem for p in (PACK_SRC / "homelabnext" / "rules").glob("*.yaml")]
            pack = "homelabnext"
            rules = [{"id": n, "pack": pack, "name": n, "enabled": False} for n in names]
            return self._send(200, rules)
        if "/executions/" in self.path:
            return self._send(200, {"status": self.server.noop})
        if "/keys/" in self.path:
            return self._send(404)
        return self._send(200, [])

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self._api_key():
            return self._send(403)
        return self._send(201, {"token": "t", "id": "1"})

    do_PUT = do_POST


@contextmanager
def site_on(tmp_path: Path, image: str = OLD_IMAGE, pins: dict | None = None, **stack):
    """A site installed on ``image`` with data in its database folder, the stand-in stack running it
    and the service's HTTP answers: yields ``(vars for a bump to the default pin, env, server)``."""
    first = pv(tmp_path, **{v("mongo_image"): image, **(pins or {})})
    r = run_role(tmp_path, ROLE, "main", first, env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    rendered = tmp_path / "app" / "docker-compose.yml"
    if image == OLD_IMAGE:  # as the previous release of the role rendered it
        text = re.sub(r"(?m)test: .*adminCommand.*$", OLD_TEST, rendered.read_text())
        assert OLD_TEST in text
        rendered.write_text(text)
    data = tmp_path / "data"
    (data / "mongo" / "WiredTiger").write_text("x" * 4096)
    (data / "python").mkdir(exist_ok=True)
    (data / "python" / f".installed-{DEFAULTS[v('python_version')]}").write_text("x")
    (data / "virtualenvs" / "homelabnext").mkdir()
    env = SECRETS | _fake_docker(tmp_path)
    body = FAKE_TAR.replace("EVENTS", repr(str(tmp_path / "events.log")))
    body = body.replace("FAILS", repr(str(tmp_path / "compare.fails")))
    fake(tmp_path / "fakebin" / "tar", body.replace("REAL", repr(shutil.which("tar"))))
    body = FAKE_SYNC.replace("EVENTS", repr(str(tmp_path / "events.log")))
    fake(tmp_path / "fakebin" / "sync", body.replace("REAL", repr(shutil.which("sync"))))
    line = ".".join(image.split("@")[0].rsplit(":", 1)[1].split(".")[:2])
    state = {"running": image, "state": "running", "opened": line, "fcv": line, **stack}
    (tmp_path / "stack.json").write_text(json.dumps(state))
    (tmp_path / "cpuinfo").write_text("flags\t\t: fpu sse4_2 avx avx2\n")
    server = ThreadingHTTPServer(("127.0.0" + ".1", 0), _Api)
    server.noop = "succeeded"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    bump = pv(tmp_path, **{
        v("start"): True, v("port"): server.server_address[1],
        v("cpuinfo_path"): str(tmp_path / "cpuinfo"),
        v("target_service"): "mongo", v("target_image"): NEW_IMAGE,
    })  # fmt: skip
    try:
        yield bump, env, server
    finally:
        server.shutdown()
        server.server_close()


def events(tmp_path: Path) -> list[str]:
    log = tmp_path / "events.log"
    return log.read_text().splitlines() if log.exists() else []


def state(tmp_path: Path, **change) -> dict:
    path = tmp_path / "stack.json"
    doc = json.loads(path.read_text()) | change
    path.write_text(json.dumps(doc))
    return doc


def bump_database(tmp_path: Path, bump: dict, env: dict):
    """The playbook's database step on its own (it checks its inputs itself), with a fresh event log."""
    (tmp_path / "events.log").unlink(missing_ok=True)
    return run_role(tmp_path, ROLE, "mongo_lines", bump, env=env)


def _said(r) -> str:
    return r.stdout + r.stderr


def _tree(tmp_path: Path) -> dict:
    return {
        str(p): (p.stat().st_mtime_ns, p.stat().st_size)
        for root in ("app", "data")
        for p in (tmp_path / root).rglob("*")
    }


WALK = [
    f"pull {T5}", f"pull {T6}", f"pull {T7}",
    "stop services", "stop mongo", "copy", "compare", "sync mongo-before-7.0.partial", "sync export",
    f"up {T5}", "fcv 5.0", "stop mongo",
    f"up {T6}", "fcv 6.0", "stop mongo",
    f"up {T7}", "read queues", "fcv 7.0 confirm", f"dump {T7}",  # health reads the queues
]  # fmt: skip


def test_the_walk_copies_before_the_first_new_binary_and_goes_one_line_at_a_time(tmp_path):
    with site_on(tmp_path) as (bump, env, _):
        marker = tmp_path / "data" / "notifier-started"
        assert not marker.exists()  # the install did not start anything
        r = bump_database(tmp_path, bump, env)
        assert r.returncode == 0, _said(r)
    got = events(tmp_path)
    assert got == WALK
    assert "was started here" in marker.read_text() and oct(marker.stat().st_mode)[-3:] == "640"
    order = ["stop services", "stop mongo", "copy", "compare", f"up {T5}", "fcv 5.0"]
    assert [got.index(x) for x in order] == sorted(got.index(x) for x in order)
    svc = compose(tmp_path)["services"]["mongo"]
    assert svc["image"] == NEW_IMAGE and svc["healthcheck"]["test"][:2] == ["CMD", "sh"]
    stops = [c for c in _docker_calls(tmp_path) if c.endswith(" stop --timeout 120 mongo")]
    assert len(stops) == 3
    copy = tmp_path / "data" / "export" / "mongo-before-7.0"
    row = json.loads((copy / "listing.jsonl").read_text())
    tar = (copy / row["key"]).read_bytes()
    assert row["image"] == OLD_IMAGE
    assert row["size"] == len(tar) and row["sha256"] == hashlib.sha256(tar).hexdigest()
    assert copy.stat().st_mode & 0o777 == 0o700
    assert (copy / row["key"]).stat().st_mode & 0o777 == 0o600
    assert OLD_IMAGE in (copy / "docker-compose.yml").read_text()
    # the walk left what a normal install renders
    again = run_role(
        tmp_path, ROLE, "main", pv(tmp_path, **{v("port"): bump[v("port")]}), env=SECRETS
    )
    assert again.returncode == 0 and "changed=0" in again.stdout, _said(again)
    # included on its own, the step never goes down a line
    down = run_role(
        tmp_path, ROLE, "mongo_lines", bump | {v("target_image"): OLD_IMAGE}, env=SECRETS
    )
    assert down.returncode != 0 and "up through" in " ".join(_said(down).split()), _said(down)


def test_an_install_refuses_the_old_data_names_the_next_step_and_writes_nothing(tmp_path):
    assert run_role(
        tmp_path, ROLE, "main", pv(tmp_path, **{v("mongo_image"): OLD_IMAGE}), env=SECRETS
    ).returncode == 0  # fmt: skip
    before = _tree(tmp_path)
    r = run_role(tmp_path, ROLE, "main", pv(tmp_path), env=SECRETS | _fake_docker(tmp_path))
    out = " ".join(_said(r).split())
    assert r.returncode != 0
    for part in (
        "data is on MongoDB 4.4",
        "7.0 was asked for",
        "next step is 5.0",
        f"-e {v('target_service')}=mongo -e {v('target_image')}={NEW_IMAGE}",
    ):
        assert part in out, part
    assert _tree(tmp_path) == before and not (tmp_path / "docker.log").exists()
    # the upgrade hook alike: a bump of something else would converge on the new pin, and a database
    # target that is not the site's pin would leave a jump behind it
    redis = DEFAULTS[v("redis_image")].split("@")[0].rsplit(":", 1)[0]
    six = PASSING["6.0"]
    results = run_cases(tmp_path, ROLE, "upgrade", pv(tmp_path), [
        {v("target_service"): "redis", v("target_image"): f"{redis}:7.2.99@sha256:{'c' * 64}"},
        {v("target_service"): "mongo", v("target_image"): six},
        {v("target_service"): "mongo", v("target_image"): NEW_IMAGE, v("mongo_image"): OLD_IMAGE},
    ], env=SECRETS | _fake_docker(tmp_path))  # fmt: skip
    assert [failed for failed, _ in results] == [True, True, True]
    assert "next step is 5.0" in " ".join(results[0][1].split())
    assert _tree(tmp_path) == before and not (tmp_path / "docker.log").exists()


def test_data_without_a_compose_file_needs_its_line_and_no_jump_passes(tmp_path):
    (tmp_path / "data" / "mongo").mkdir(parents=True)
    (tmp_path / "data" / "mongo" / "WiredTiger").write_text("x")
    five, four = PASSING["5.0"], OLD_IMAGE
    line = v("mongo_data_line")
    cases = [
        ({}, "to say which MongoDB line"),
        ({line: "4.4"}, "First install"),
        ({line: "5.0"}, "next step is 6.0"),
        ({line: "4.4", v("mongo_image"): five}, "next step is 5.0"),
        ({line: "7.0", v("mongo_image"): four}, "older binary"),
        ({line: "4.2"}, "by hand"),
        ({line: "7.0"}, ""),
    ]
    results = run_cases(tmp_path, ROLE, "mongo_guard", pv(tmp_path), [c for c, _ in cases])
    for (case, part), (failed, msg) in zip(cases, results, strict=True):
        assert failed is bool(part) and part in " ".join(msg.split()), (case, msg)


@pytest.mark.parametrize(
    ("broken", "says"),
    [
        ("avx", "no avx flag"),
        ("fcv", "featureCompatibilityVersion 4.2"),
        ("space", "2.5 times"),
        ("partial", "a copy that was cut off"),
        ("start", f"leave {v('start')} on"),
    ],
)
def test_a_walk_that_cannot_succeed_is_refused_before_anything_stops(tmp_path, broken, says):
    with site_on(tmp_path, **({"fcv": "4.2"} if broken == "fcv" else {})) as (bump, env, _):
        if broken == "avx":
            (tmp_path / "cpuinfo").write_text("flags\t\t: fpu sse4_2\n")
        if broken == "space":
            fake(tmp_path / "fakebin" / "df", "print('h')\nprint('fs 10 9 1 90% /')\n")
        if broken == "partial":
            (tmp_path / "data" / "export" / "mongo-before-7.0.partial").mkdir(parents=True)
        if broken == "start":
            bump = bump | {v("start"): False}
        r = bump_database(tmp_path, bump, env)
    assert r.returncode != 0 and says in " ".join(_said(r).split()), _said(r)
    assert events(tmp_path) == []
    assert compose(tmp_path)["services"]["mongo"]["image"] == OLD_IMAGE


@pytest.mark.parametrize("broken", ["stop", "compare"])
def test_a_failed_stop_or_copy_starts_the_old_stack_again(tmp_path, broken):
    with site_on(tmp_path, **({"stop_exit": 137} if broken == "stop" else {})) as (bump, env, _):
        if broken == "compare":
            (tmp_path / "compare.fails").write_text("")
        r = bump_database(tmp_path, bump, env)
    assert r.returncode != 0 and "was not upgraded" in " ".join(_said(r).split()), _said(r)
    got = events(tmp_path)
    assert got[-1] == "up 4.4.30"
    # nothing is left under a copy's name, finished or not
    assert not list((tmp_path / "data" / "export").glob("mongo-before-*"))
    if broken == "compare":
        # the closing message carries what tar said
        assert "simulated difference" in _said(r).split("was not upgraded:", 1)[1]
    assert not [e for e in got if e.startswith(("up 5", "up 6", "up 7", "fcv"))]
    assert compose(tmp_path)["services"]["mongo"]["image"] == OLD_IMAGE


@pytest.mark.parametrize("line_", ["image", "health check"])
def test_a_compose_file_the_walk_cannot_rewrite_starts_no_new_binary(tmp_path, line_):
    with site_on(tmp_path) as (bump, env, _):
        rendered = tmp_path / "app" / "docker-compose.yml"
        text = rendered.read_text()
        if line_ == "image":  # the same value to YAML, another text
            edited = text.replace("4.4.30@sha256", "4.4.30\\x40sha256")
        else:  # the same list, written over several lines
            test = yaml.safe_load(text)["services"]["mongo"]["healthcheck"]["test"]
            edited = text.replace(OLD_TEST, f"test: [{json.dumps(test)[1:-1]}\n        ]")
        assert edited != text
        rendered.write_text(edited)
        r = bump_database(tmp_path, bump, env)
    out = " ".join(_said(r).split())
    assert r.returncode != 0 and "it was not started" in out, _said(r)
    assert "started again on MongoDB 4.4" in out
    got = events(tmp_path)
    assert got[-1] == "up 4.4.30"
    assert not [e for e in got if e.startswith(("up 5", "up 6", "up 7", "fcv"))]
    assert rendered.read_text() == edited


def test_a_walk_broken_at_a_line_never_goes_back_and_goes_on_when_started_again(tmp_path):
    with site_on(tmp_path, fail_up="6.0") as (bump, env, _):
        r = bump_database(tmp_path, bump, env)
        out = " ".join(_said(r).split())
        assert r.returncode != 0 and "compose file now names MongoDB 6.0" in out, _said(r)
        got = events(tmp_path)
        assert got[got.index(f"up-failed {T6}") + 1 :] == ["stop services"]
        assert compose(tmp_path)["services"]["mongo"]["image"].startswith(f"{REPO}:{T6}@")
        state(tmp_path, fail_up=None)
        r = bump_database(tmp_path, bump, env)
        assert r.returncode == 0, _said(r)
    assert events(tmp_path) == [
        f"up {T6}", f"pull {T7}", "stop services", "stop mongo", "copy", "compare",
        "sync mongo-before-7.0.partial", "sync export", f"up {T6}", "fcv 6.0", "stop mongo", f"up {T7}", "read queues", "fcv 7.0 confirm", f"dump {T7}",
    ]  # fmt: skip
    export = tmp_path / "data" / "export"
    images = {p.name: json.loads((p / "listing.jsonl").read_text())["image"].split("@")[0]
              for p in export.glob("mongo-before-*")}  # fmt: skip
    assert images == {"mongo-before-7.0": f"{REPO}:4.4.30", "mongo-before-7.0.2": f"{REPO}:{T6}"}


@pytest.mark.parametrize("hook", ["export", "backup"])
def test_export_and_backup_start_a_stopped_database(tmp_path, hook):
    with site_on(tmp_path) as (bump, env, _):
        state(tmp_path, state="exited")
        r = run_role(tmp_path, ROLE, hook, bump, env=env)
        assert r.returncode == 0, _said(r)
    assert events(tmp_path) == ["up 4.4.30", "dump 4.4.30"]


def test_the_last_step_waits_for_health(tmp_path):
    with site_on(tmp_path) as (bump, env, server):
        server.noop = "failed"
        r = bump_database(tmp_path, bump, env)
        assert r.returncode != 0 and "The data is on MongoDB 7.0" in " ".join(_said(r).split())
        assert state(tmp_path)["fcv"] == "6.0" and events(tmp_path)[-1] == "stop services"
        server.noop = "succeeded"
        # a normal health run shows the half finished upgrade
        health = run_role(tmp_path, ROLE, "health", bump, env=env)
        assert health.returncode != 0 and "the pin is 7.0" in " ".join(_said(health).split())
        r = bump_database(tmp_path, bump, env)
        assert r.returncode == 0, _said(r)
    assert state(tmp_path)["fcv"] == "7.0" and events(tmp_path)[-2:] == [
        "fcv 7.0 confirm",
        f"dump {T7}",
    ]
    assert not [e for e in events(tmp_path) if e.startswith("pull")]


def test_a_site_whose_broker_is_old_too_moves_both_and_a_full_queue_only_holds_it_up(tmp_path):
    broker = _broker(tmp_path)
    old = {v(f"{MQ}_image"): broker.image("3.12.14")}
    with site_on(tmp_path, pins=old, queues=queues(("tasks", 2, True))) as (bump, env, _):
        rendered = tmp_path / "app" / "docker-compose.yml"
        # the previous release gave the broker no hostname
        text, dropped = re.subn(rf'(?m)^ *hostname: "?{MQ}"?\n', "", rendered.read_text())
        assert dropped == 1
        rendered.write_text(text)
        bump = bump | _fast()
        # neither an install nor a bump of the broker gets past the database, and nothing is stopped
        target = {v("target_service"): MQ, v("target_image"): broker.pin}
        for hook, over in (("main", {}), ("upgrade", target)):
            r = run_role(tmp_path, ROLE, hook, bump | over, env=env)
            assert r.returncode != 0 and "next step is 5.0" in " ".join(_said(r).split()), _said(r)
        assert events(tmp_path) == [] and broker.calls() == []

        r = bump_database(tmp_path, bump, env)
        out = " ".join(_said(r).split())
        assert r.returncode != 0 and "(tasks: 2)" in out, _said(r)
        assert "The data is on MongoDB 7.0" in out and "To go on:" in out
        assert events(tmp_path)[-1] == "stop services" and state(tmp_path)["fcv"] == "6.0"
        services = compose(tmp_path)["services"]
        assert services["mongo"]["image"] == NEW_IMAGE
        assert services[MQ]["image"] == broker.image("3.12.14")
        assert not list(broker.copies.glob("*"))

        state(tmp_path, queues=EMPTY)
        r = bump_database(tmp_path, bump, env)
        assert r.returncode == 0, _said(r)
    got = events(tmp_path)
    assert got.index("read queues") < got.index("stop rabbitmq") < got.index("fcv 7.0 confirm")
    assert state(tmp_path)["fcv"] == "7.0"
    assert compose(tmp_path)["services"][MQ]["image"] == broker.pin
    assert (broker.copies / f"{MQ}-3.12.14.tar").stat().st_size > 0


# ----------------------------------------------------------------------------- the notifier

QUEUE = FIXED[v(f"{MQ}_notifier_queue")]


def test_the_step_on_an_earlier_compose_file_names_only_its_services(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14", without=NOTIFIER)
    r = _step(tmp_path, broker, queues((QUEUE, 7, True)))
    assert r.returncode == 0, r.stdout + r.stderr
    assert not [c for c in broker.calls() if NOTIFIER in c], broker.calls()


def test_the_step_waits_for_the_notifiers_queue_once_the_service_is_there(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.12.14")
    r = _step(tmp_path, broker, queues((QUEUE, 7, True)))
    assert r.returncode != 0 and f"({QUEUE}: 7)" in r.stdout, r.stdout


MARKER = "notifier-started"


def _node(tmp_path: Path) -> Path:
    """The data folder of the broker node with the fixed hostname."""
    node = tmp_path / "data" / MQ / "mnesia" / f"rabbit@{FIXED[v(f'{MQ}_hostname')]}"
    node.mkdir(parents=True, exist_ok=True)
    return node


def _first_start(tmp_path: Path, broker: Broker, answer: str = EMPTY, rc: int = 0):
    env = SECRETS | {"PATH": broker.path_with_fakes(answer, rc)}
    return run_role(tmp_path, ROLE, "notifier_backlog", pv(tmp_path, **_fast()), env=env)


@pytest.mark.parametrize(
    "answer, rc, said",
    [
        (queues((QUEUE, 12, True)), 0, "12 messages wait"),
        ("not a list", 0, "could not read"),
        ('[{"name": "x"}]', 0, "could not read"),
        (f'[{{"name": "{QUEUE}", "messages": 12}}]', 0, "could not read"),
        (EMPTY, 69, "could not read"),
    ],
    ids=["backlog", "unreadable", "no-count", "no-consumers", "down"],
)
def test_the_notifiers_first_start_is_refused(tmp_path, answer, rc, said):
    broker = _broker(tmp_path)
    broker.rendered(broker.tag, MQ, without=NOTIFIER)
    _node(tmp_path)
    r = _first_start(tmp_path, broker, answer, rc)
    assert r.returncode != 0 and said in r.stdout, r.stdout
    assert not [c for c in broker.calls() if " stop " in c or "purge" in c], broker.calls()
    if "messages wait" in said:
        assert f"purge_queue {QUEUE}" in r.stdout
        named = r.stdout.split("docker compose stop ")[1].split(")")[0].split()
        every = next(val for name, val in FIXED.items() if name.endswith("_stop_order"))
        assert named == [n for n in every if n != NOTIFIER], r.stdout
    else:
        assert "missing env file" in r.stdout


# a run that only rendered the file, or whose `up` failed, leaves it naming a service that never ran
@pytest.mark.parametrize(
    "without, marker",
    [("", False), (NOTIFIER, True)],
    ids=["rendered-never-started", "older-release-since"],
)
def test_a_rendered_file_or_an_old_marker_alone_does_not_pass_a_backlog(tmp_path, without, marker):
    broker = _broker(tmp_path)
    broker.rendered(broker.tag, MQ, without=without)
    _node(tmp_path)
    if marker:
        (tmp_path / "data" / MARKER).write_text("x")
    r = _first_start(tmp_path, broker, queues((QUEUE, 12, True)))
    assert r.returncode != 0 and "12 messages wait" in r.stdout, r.stdout
    named = r.stdout.split("docker compose stop ")[1].split(")")[0].split()
    assert (NOTIFIER in named) is (not without) and FRONT in named and API in named, r.stdout


@pytest.mark.parametrize(
    "answer, without, marker, node, asked",
    [
        (queues(("other", 4, True)), NOTIFIER, False, True, True),
        (queues((QUEUE, 12, True, 1)), "", False, True, True),
        (queues((QUEUE, 12, True)), "", True, True, False),
        (queues((QUEUE, 12, True)), NOTIFIER, False, False, False),
    ],
    ids=["no-queue", "already-read", "started-before", "no-data-of-that-node"],
)
def test_the_notifiers_first_start_passes(tmp_path, answer, without, marker, node, asked):
    broker = _broker(tmp_path)
    broker.rendered(broker.tag, MQ, without=without)
    if node:
        _node(tmp_path)
    if marker:
        (tmp_path / "data" / MARKER).write_text("x")
    r = _first_start(tmp_path, broker, answer)
    assert r.returncode == 0, r.stdout + r.stderr
    assert bool(broker.readings()) is asked


@pytest.mark.parametrize("hostname", [None, ""], ids=["no-compose-file", "another-hostname"])
def test_broker_data_that_no_compose_file_can_ask_about_is_refused(tmp_path, hostname):
    broker = _broker(tmp_path)
    if hostname is not None:
        broker.rendered(broker.tag, hostname, without=NOTIFIER)
    node = _node(tmp_path)
    r = _first_start(tmp_path, broker)
    assert r.returncode != 0 and f"{node} holds a broker's data" in r.stdout, r.stdout
    assert ("there is no " if hostname is None else "another hostname or none") in r.stdout
    assert broker.calls() == []


def test_a_marker_covers_the_run_when_no_compose_file_can_say_the_notifier_went(tmp_path):
    """The marker is proof the notifier ran against this data: a missing file is no reason to ask."""
    broker = _broker(tmp_path)
    _node(tmp_path)
    (tmp_path / "data" / MARKER).write_text("x")
    r = _first_start(tmp_path, broker)
    assert r.returncode == 0, r.stdout + r.stderr
    assert broker.calls() == []


def test_a_run_that_only_renders_is_refused_over_a_backlog(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered(broker.tag, MQ, without=NOTIFIER)
    _node(tmp_path)
    before = (tmp_path / "app" / "docker-compose.yml").read_text()
    env = SECRETS | {"PATH": broker.path_with_fakes(queues((QUEUE, 3, True)))}
    r = run_role(tmp_path, ROLE, "main", pv(tmp_path, **_fast(**{v("start"): False})), env=env)
    assert r.returncode != 0 and "3 messages wait" in r.stdout, r.stdout
    assert (tmp_path / "app" / "docker-compose.yml").read_text() == before


def test_a_failed_start_leaves_no_marker(tmp_path):
    bin_dir = tmp_path / "failbin"
    bin_dir.mkdir()
    fake(bin_dir / "docker", "import sys\nsys.exit('port is taken' if 'up' in sys.argv else 0)\n")
    python = tmp_path / "data" / "python"
    python.mkdir(parents=True)
    (python / f".installed-{DEFAULTS[v('python_version')]}").write_text("x")
    env = SECRETS | {"PATH": f"{bin_dir}:{os.environ['PATH']}"}
    r = run_role(tmp_path, ROLE, "main", pv(tmp_path, **{v("start"): True}), env=env)
    assert r.returncode != 0 and "Start the application" in r.stdout, r.stdout
    assert (tmp_path / "app" / "docker-compose.yml").exists()
    assert not (tmp_path / "data" / MARKER).exists()


def test_main_refuses_a_backlog_at_a_patch_of_the_broker_before_anything_changes(tmp_path):
    broker = _broker(tmp_path)
    broker.rendered("3.13.1", MQ, without=NOTIFIER)
    _node(tmp_path)
    before = (tmp_path / "app" / "docker-compose.yml").read_text()
    env = SECRETS | {"PATH": broker.path_with_fakes(queues((QUEUE, 3, True)))}
    r = run_role(tmp_path, ROLE, "main", pv(tmp_path, **_fast()), env=env)
    assert r.returncode != 0 and "3 messages wait" in r.stdout, r.stdout
    assert (tmp_path / "app" / "docker-compose.yml").read_text() == before
    assert not [c for c in broker.calls() if " stop " in c or " up " in c], broker.calls()
    assert not (tmp_path / "data" / "virtualenvs").exists()


@pytest.mark.parametrize("backlog", [False, True], ids=["empty", "backlog"])
def test_the_walk_looks_at_the_notifiers_queue_before_it_stops_anything(tmp_path, backlog):
    answer = queues((QUEUE, 5, True)) if backlog else EMPTY
    hosted = {"queues": answer}
    with site_on(tmp_path, **hosted) as (bump, env, _):
        rendered = tmp_path / "app" / "docker-compose.yml"
        # cut as text: the walk rewrites the file as the role rendered it
        block = rf'(?m)^  "?{NOTIFIER}"?:\n(?:    .*\n)+'
        text, cut = re.subn(block, "", rendered.read_text())
        assert cut == 1
        rendered.write_text(text)
        _node(tmp_path)
        r = bump_database(tmp_path, bump, env)
    got = events(tmp_path)
    assert (tmp_path / "data" / MARKER).exists() is not backlog
    if backlog:
        assert r.returncode != 0 and "5 messages wait" in _said(r), _said(r)
        assert got == ["read queues"]
        assert compose(tmp_path)["services"]["mongo"]["image"] == OLD_IMAGE
    else:
        assert r.returncode == 0, _said(r)
        assert got.index("read queues") < got.index("stop services")
        # the walk's backlog check reads once and the post-install health reads once;
        # the install that follows asks no second time (a third would fail this count)
        assert got.count("read queues") == 2


def _queue_health(tmp_path: Path, answer: str, rc: int = 0):
    broker = _broker(tmp_path)
    broker.rendered(broker.tag, MQ)
    env = SECRETS | {"PATH": broker.path_with_fakes(answer, rc)}
    over = {v("health_queue_retries"): 1, v("health_queue_delay"): 0}
    r = run_role(tmp_path, ROLE, "health_queues", pv(tmp_path, **over), env=env)
    return r, broker


@pytest.mark.parametrize(
    "answer",
    [queues(("work", 4, True, 1)), queues(("work", 0, True, 0)), EMPTY],
    ids=["read", "empty-unread", "none"],
)
def test_health_passes_queues_that_are_read_or_empty(tmp_path, answer):
    r, broker = _queue_health(tmp_path, answer)
    assert r.returncode == 0, r.stdout + r.stderr
    assert broker.readings() == 1


def test_health_is_red_for_messages_that_nothing_reads(tmp_path):
    r, broker = _queue_health(tmp_path, queues(("work", 4, True, 0), ("jobs", 2, True, 1)))
    assert r.returncode != 0 and "(work: 4)" in r.stdout, r.stdout
    assert "jobs:" not in r.stdout.split("have no consumer (")[1].split(")")[0]
    assert broker.readings() == 2  # a consumer gets a second try to attach
    assert not [c for c in broker.calls() if "purge" in c]


@pytest.mark.parametrize(
    "answer, rc",
    [("not a list", 0), ('[{"name": "work", "messages": 1}]', 0), (EMPTY, 69)],
    ids=["unparsable", "no-fields", "failed"],
)
def test_health_does_not_pass_queues_it_cannot_read(tmp_path, answer, rc):
    r, _ = _queue_health(tmp_path, answer, rc)
    assert r.returncode != 0 and "could not read" in r.stdout, r.stdout


def test_health_reads_the_queues_after_the_containers():
    block = _tasks("health.yml")[0]["block"]
    files = [t.get("ansible.builtin.include_tasks") for t in block]
    roles = [(t.get("ansible.builtin.include_role") or {}).get("tasks_from") for t in block]
    assert roles.index("health") < files.index("health_queues.yml")


@pytest.mark.parametrize("on, said", [(False, "enable = False"), (True, "enable = True")])
def test_the_action_trigger_is_off_unless_asked_for(tmp_path, on, said):
    over = {v("action_trigger_enabled"): on}
    r = run_role(tmp_path, ROLE, "main", pv(tmp_path, **over), env=SECRETS)
    assert r.returncode == 0, r.stdout + r.stderr
    conf = next(tmp_path.rglob("*.user.conf")).read_text()
    assert f"[action_sensor]\n{said}\n" in conf


# ----------------------------------------------------------------------------- lint and shape


def test_role_lint_passes_the_role():
    r = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "role_lint.py"), ROLE], capture_output=True, text=True
    )
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.static
def test_the_runner_compat_lock_pins_every_package_by_hash():
    lines = (ROLE_DIR / "files" / "runtime-compat.txt").read_text().splitlines()
    pins = [ln for ln in lines if ln and not ln.startswith(("#", " "))]
    assert len(pins) >= 15 and all("==" in p for p in pins)
    hashes = [ln for ln in lines if ln.strip().startswith("--hash=sha256:")]
    assert len(hashes) >= len(pins) and all(
        len(h.strip().split(":")[1].split()[0]) == 64 for h in hashes
    )
    assert "orjson" in "".join(pins)  # the one the python runner's wrapper dies without


@pytest.mark.static
def test_the_arg_specs_cover_every_default():
    spec = yaml.safe_load((ROLE_DIR / "meta" / "argument_specs.yml").read_text())["argument_specs"]
    for hook in ("main", "health", "readiness", "backup", "export", "restore", "upgrade"):
        assert set(DEFAULTS) <= set(spec[hook]["options"]), (
            hook,
            set(DEFAULTS) - set(spec[hook]["options"]),
        )
        for name, opt in spec[hook]["options"].items():
            if name in DEFAULTS and not isinstance(DEFAULTS[name], dict):
                assert opt.get("default") == copy.deepcopy(DEFAULTS[name]), (hook, name)


# compose_app's dump timer knows PostgreSQL and MariaDB only: the module's own file job runs mongodump first (LL-722)
def _nightly_dump(tmp_path: Path, mongodump: str) -> tuple[subprocess.CompletedProcess, Path]:
    """The job's pre_exec script as the dump timer runs it, against a fake mongodump in a folder standing for /export."""
    spec = yaml.safe_load((ROLE_DIR / "tasks" / "app.yml").read_text())
    facts = next(
        t["ansible.builtin.set_fact"]
        for t in spec
        if f"{ID}_app" in t.get("ansible.builtin.set_fact", {})
    )
    (job,) = facts[f"{ID}_app"]["compose_app_export_files"]
    assert job["kind"] == "tree" and job["path"].endswith("/export/nightly")
    assert job["pre_exec"]["service"] == "mongo" and job["pre_exec"]["argv"][:2] == ["sh", "-c"]
    out = tmp_path / "export" / "nightly"
    out.mkdir(parents=True, exist_ok=True)
    script = job["pre_exec"]["argv"][2].replace(
        f"{{{{ {ID}_c_export }}}}", str(tmp_path / "export")
    )
    script = script.replace("/tmp/nightly.cfg", str(tmp_path / "nightly.cfg"))
    assert "{{" not in script
    tool = tmp_path / "bin" / "mongodump"  # a shell script: rolerun's fake() writes Python
    tool.parent.mkdir(exist_ok=True)
    tool.write_text(
        '#!/bin/sh\nfor a in "$@"; do case $a in --archive=*) f=${a#--archive=};; esac; done\n'
        + mongodump
    )
    tool.chmod(0o755)
    env = {
        "PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}",
        "MONGO_INITDB_ROOT_PASSWORD": "example-value",
    }
    return subprocess.run(["sh", "-c", script], env=env, capture_output=True, text=True), out


def test_the_nightly_dump_replaces_the_archive_only_with_a_complete_one(tmp_path):
    result, out = _nightly_dump(tmp_path, 'head -c 2048 /dev/zero > "$f"\n')
    assert result.returncode == 0, result.stderr
    assert (out / ARCHIVE).stat().st_size == 2048
    for broken in ('head -c 4096 /dev/zero > "$f"; exit 1\n', 'echo short > "$f"\n'):
        result, out = _nightly_dump(tmp_path, broken)
        assert result.returncode != 0
        assert (out / ARCHIVE).stat().st_size == 2048  # the last good one is untouched
        assert sorted(p.name for p in out.iterdir()) == [ARCHIVE]
    assert not (tmp_path / "nightly.cfg").exists()  # the password file never outlives the run


def test_the_export_folder_lets_the_database_user_reach_its_own_folders():
    """The dumps are written by mongo's container user, without capabilities: a root-only export/ hides its folders from it."""
    tasks = yaml.safe_load((ROLE_DIR / "tasks" / "dirs.yml").read_text())
    rows = {r["path"]: r for r in tasks[0]["loop"]}
    top = rows[f"{{{{ {ID}_data_root }}}}/export"]
    assert (top["group"], top["mode"]) == (f"{{{{ {ID}_mongo_gid | int }}}}", "0710")


#: the upgrade playbook converges on the site's pin, so tests/modules/test_upgrade_playbooks.py does not list it:
#: it runs here with the real role against the stand-in stack, once for each kind of database bump
DATABASE_BUMPS = {
    "a newer line": (OLD_IMAGE, NEW_IMAGE),
    "a patch of the line": (
        NEW_IMAGE,
        f"{REPO}:7.0.99@sha256:{'9' * 64}",
    ),
}


def _upgrade_playbook(tmp_path: Path, bump: dict, env: dict, target: str):
    given = bump | {
        v("mongo_image"): target,
        v("target_image"): target,
        "hnx_registry_file": str(ROOT / "ansible/inventory/example/registry.yml"),
        "ansible_become": False,
        "ansible_python_interpreter": sys.executable,
    }
    (tmp_path / "inv.ini").write_text(f"[mod_{ID}_server]\nlocalhost ansible_connection=local\n")
    (tmp_path / "vars.json").write_text(json.dumps(given))
    run_env = dict(
        os.environ,
        ANSIBLE_CONFIG=str(ROOT / "ansible" / "ansible.cfg"),
        ANSIBLE_ROLES_PATH=f"{ROLE_DIR.parent}:{ROOT / 'ansible' / 'roles'}",
        ANSIBLE_HOME=str(tmp_path / ".ansible"),
        ANSIBLE_NOCOLOR="1",
        **env,
    )
    playbook = MODULE / "playbooks" / "upgrade.yml"
    return subprocess.run(
        ["ansible-playbook", "-i", "inv.ini", "-e", "@vars.json", str(playbook)],
        capture_output=True, text=True, env=run_env, cwd=tmp_path,
    )  # fmt: skip


@pytest.mark.parametrize("kind", DATABASE_BUMPS)
def test_the_upgrade_playbook_runs_to_the_end_for_the_database(tmp_path, kind):
    have, target = DATABASE_BUMPS[kind]
    with site_on(tmp_path, have) as (bump, env, _):
        r = _upgrade_playbook(tmp_path, bump, env, target)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-1000:]
    assert compose(tmp_path)["services"]["mongo"]["image"] == target
    seen = events(tmp_path)
    if kind == "a newer line":
        assert seen == ["dump 4.4.30", *WALK]  # the playbook's own export comes first
    else:  # no copy and no featureCompatibilityVersion step: the install recreates the container
        assert seen == ["dump 7.0.50", "up 7.0.99"]
    assert state(tmp_path)["fcv"] == "7.0"


def test_the_upgrade_playbook_refuses_a_backlog_before_its_export(tmp_path):
    with site_on(tmp_path, NEW_IMAGE, queues=queues((QUEUE, 5, True))) as (bump, env, _):
        _node(tmp_path)
        mongo = tmp_path / "data" / "export" / "mongo"
        mongo.mkdir(parents=True, exist_ok=True)
        (mongo / ARCHIVE).write_bytes(b"the last export")
        (mongo / f"{ARCHIVE}.prev").write_bytes(b"the one before")
        r = _upgrade_playbook(tmp_path, bump, env, f"{REPO}:7.0.99@sha256:{'9' * 64}")
    assert r.returncode != 0 and "5 messages wait" in r.stdout, r.stdout[-3000:]
    assert events(tmp_path) == ["read queues"]
    assert (mongo / ARCHIVE).read_bytes() == b"the last export"
    assert (mongo / f"{ARCHIVE}.prev").read_bytes() == b"the one before"
