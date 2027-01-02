# SPDX-License-Identifier: Apache-2.0
"""The file-triage feature module, ``modules/assemblyline`` (its README).

* The manifest: a feature (no product, no credentials, no slot), one isolated host role, install-time
  internet egress declared optional, one dataset (the results summaries) exported before a removal,
  no registry row, no public route.
* The defaults hold no lab value: every image pinned by tag and digest, every secret a ``secret:``
  reference, the CAPE backend and the ghidra handoff off, the front published on the guest's own
  address only.
* The role's own ``app`` and ``config`` tasks and the real ``compose_app`` render the project with
  ansible (a stand-in secret store in the environment): every service pinned by digest, the
  CAPE service not installed unless a backend is set, no credential in a rendered file but the
  0600 env files, only the front published and only on the guest's address.
* The validation refuses an https CAPE backend, an unpinned image, all-interface binds, CAPE in the
  service list and an incomplete handoff.
* A fictional overlay that places it on an isolated guest checks clean and renders ``modules.yml``
  and ``checks/assemblyline.yml``; a guest that is not isolated is refused.
* role_lint passes the role and the lifecycle playbooks.
"""

from __future__ import annotations

import grp
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from homelabnext.registry.model import secret_env_name

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
MODULE = ROOT / "modules" / "assemblyline"
ROLE = MODULE / "roles" / "assemblyline"
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]
SLOTS = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
REQUIRED = sorted(s for s, d in SLOTS.items() if d.get("required_in_core"))
MANIFEST = ld.load_yaml(MODULE / "module.yml")
DEFAULTS = ld.load_yaml(ROLE / "defaults" / "main.yml")
SPECS = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text())["argument_specs"]
VARS = ld.load_yaml(ROLE / "vars" / "main.yml")
IMAGES = [k for k in {**DEFAULTS, **VARS} if k.endswith("_image")]
COMPONENTS = {
    "elasticsearch", "filestore", "redis", "service_server", "ui", "socketio", "frontend", "nginx",
    "scaler", "updater", "alerter", "heartbeat", "statistics", "expiry", "workflow",
    "dispatcher", "ingester", "plumber",
}  # fmt: skip


def test_the_manifest_is_a_feature_on_one_isolated_role_with_bounded_install_egress():
    m = MANIFEST
    assert m["kind"] == "feature" and m["id"] == "assemblyline"
    assert not {"product", "licence", "credentials", "provides", "bundle"} & set(m)
    assert m["identifiers"] == [
        {"kind": "secret-name", "name": "assemblyline", "on_remove": "keep"}
    ]
    assert [r["cap"] for r in m["requires"]["capabilities"]] == ["cap:secrets"]
    hosts = m["requires"]["hosts"]
    assert [h["role"] for h in hosts] == ["server"]
    assert hosts[0]["exposure"] == "isolated" and hosts[0]["roles"] == ["role:assemblyline"]
    assert hosts[0]["kind"] == "vm"
    assert hosts[0]["footprint"] == {"cpu": 4, "memory_mb": 16384, "disk_gb": 100}
    egress = m["egress"]
    assert len(egress) == 1 and egress[0]["host"] == "server"
    assert egress[0]["to"] == ["internet"] and egress[0]["optional"] is True
    assert "install" in egress[0]["purpose"]
    assert [d["id"] for d in m["data"]] == ["results"]
    assert m["data"][0]["retention"] == {"keep": "forever"}
    assert m["lifecycle"]["remove"]["export_first"] is True
    assert "services" not in m["contributes"] and not (MODULE / "registry").exists()
    assert not (MODULE / "conformance").exists() and "provides" not in m
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == ["assemblyline"]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))


def test_the_config_keys_match_the_role_defaults():
    cfg = MANIFEST["config"]
    assert cfg["assemblyline_release"]["default"] == DEFAULTS["assemblyline_release"]
    pairs = {
        "assemblyline_admin_password_ref": "assemblyline_admin_login_ref",
        "assemblyline_elastic_password_ref": "assemblyline_elastic_login_ref",
        "assemblyline_filestore_password_ref": "assemblyline_filestore_login_ref",
        "assemblyline_service_api_key_ref": "assemblyline_service_api_ref",
    }
    for key, var in pairs.items():
        assert cfg[key]["type"] == "secret" and cfg[key]["default"] == DEFAULTS[var]


def test_every_image_is_pinned_by_tag_and_digest_and_the_release_tag_is_shared():
    assert len(IMAGES) == 9
    allv = {**DEFAULTS, **VARS}
    for key in IMAGES:
        ref, digest = allv[key].split("@")
        assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest), key
        name, tag = ref.rsplit(":", 1)
        assert "/" in name and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", tag), key
        assert ":latest@" not in allv[key], key
    release = DEFAULTS["assemblyline_release"]
    for key in ("core", "rust", "ui", "socketio", "frontend"):
        assert DEFAULTS[f"assemblyline_{key}_image"].split("@")[0].endswith(f":{release}"), key


def test_every_secret_default_is_a_reference_and_none_is_a_value():
    refs = {k: v for k, v in DEFAULTS.items() if k.endswith("_ref")}
    assert len(refs) == 4
    assert all(re.fullmatch("secret" + r":assemblyline/[a-z-]+", v) for v in refs.values())
    secretish = [k for k in DEFAULTS if re.search(r"pass|token|key|salt", k) and k not in refs]
    assert secretish == [], secretish


def test_the_defaults_hold_no_address_no_lab_name_and_the_optional_stages_are_off():
    text = (ROLE / "defaults" / "main.yml").read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", code):
        assert ip == "0.0.0.0", ip
    assert not re.search(r"\.(casa|local|lan)\b", code)
    assert DEFAULTS["assemblyline_bind"] == "{{ ansible_host }}"
    assert DEFAULTS["assemblyline_domain"] == "{{ inventory_hostname }}"
    assert DEFAULTS["assemblyline_cape_backend"] == {}
    assert DEFAULTS["assemblyline_ghidra_handoff"] == {}
    names = [s["name"] for s in DEFAULTS["assemblyline_services"]]
    assert names and "CAPE" not in names and len(names) == len(set(names))
    assert DEFAULTS["assemblyline_ghidra_handoff_min_score"] >= 500  # the conservative default
    assert SPECS["main"]["options"]["assemblyline_logical_id"]["required"] is True
    for hook in ("main", "readiness", "health", "export", "backup", "restore", "upgrade"):
        assert hook in SPECS


def test_the_argument_specs_default_to_the_role_defaults():
    opts = SPECS["main"]["options"]
    for key, spec in opts.items():
        if "default" in spec:
            assert key in DEFAULTS and DEFAULTS[key] == spec["default"], key
    assert {k for k in DEFAULTS if k.startswith("assemblyline_")} == set(opts) - {
        "assemblyline_logical_id"
    }
    for hook in ("readiness", "health", "export", "backup"):
        assert SPECS[hook]["options"] == opts
    for hook in ("restore", "upgrade"):
        assert set(opts) < set(SPECS[hook]["options"])


def test_the_compose_never_mounts_more_than_it_must():
    app = (ROLE / "tasks" / "app.yml").read_text()
    assert app.count("/var/run/docker.sock:/var/run/docker.sock") == 2  # scaler and updater only
    assert "privileged" not in app.replace("without `privileged`", "")
    main = (ROLE / "tasks" / "main.yml").read_text()
    assert "compose_app_allow_privileged" not in main


def _dump(doc) -> str:
    class NoAliases(yaml.SafeDumper):
        def ignore_aliases(self, data):
            return True

    return yaml.dump(doc, Dumper=NoAliases, sort_keys=False)


def _args(ov: Path) -> list[str]:
    return [
        "--root", str(ROOT), "--overlay", str(ov),
        "--keyring", str(ROOT / "examples" / "keyring" / "keyring.json"),
        "--mcp-catalog", str(ROOT / "examples" / "mcp"),
    ]  # fmt: skip


def overlay(tmp: Path, isolated: bool = True, grant: bool = True) -> Path:
    lab = tmp / "lab"
    (lab / "guests").mkdir(parents=True)
    reg = ld.load_yaml(ROOT / "examples" / "services.yml")
    reg["hosts"]["range-1"] = {"address": GUEST, "zone": "mgmt", "role": "range"}
    hosts = {"agent-runtime": "runtime-core", "backup": "secrets-core", "broker": "idp-core",
             "edge": "edge-core", "records": "lake-core"}  # fmt: skip
    for i, (slot, host) in enumerate(sorted(hosts.items())):
        reg["services"][f"{slot}-incumbent"] = {
            "capability": slot, "impl": "example", "host": host, "protocol": "tcp",
            "port": 7001 + i, "health": {"kind": "none"}, "owner": "platform-team",
            "version": "1.0", "tls": "none",
        }  # fmt: skip
    (lab / "services.yml").write_text(_dump(reg))
    shutil.copy(FIXTURES / "guests" / "_baselines.yml", lab / "guests" / "_baselines.yml")
    (lab / "guests" / "range-1.yml").write_text(
        "# SPDX-License-Identifier: Apache-2.0\n"
        "id: guest:range-1\nkind: vm\nprovisioning: terraform\nstatus: planned\n"
        "placement: {node: hv-01, vmid: 243, vmid_scheme: freeform}\n"
        "resources:\n  cpu: {cores: 8}\n  memory: {size_mb: 16384}\n"
        "  disks: [{name: rootfs, size_gb: 120, pool: fast}]\n"
        "image: {logical: debian-13-cloudinit, kind: template-clone, os_type: linux-6}\n"
        "cloudinit: {user: ansible, ssh_authorized_keys: [operator]}\n"
        f"network: {{zone: mgmt, ip: {GUEST}}}\n"
        "firewall_rules: {policy_out: DROP}\n"
        "capability: cap:cti-pipeline\nbackup: {policy: none}\n"
        "owners: {primary: platform-team}\nbaseline: {names: [base]}\n"
    )
    rows = {n: r["capability"] for n, r in reg["services"].items()}
    incumbents = {
        slot: {"service": next(n for n, c in rows.items() if c == slot), "why": "fictional"}
        for slot in REQUIRED
    }
    host = {"guest": "guest:range-1"}
    if isolated:
        host["isolated"] = True
    sel = {
        "profile": "intel-pilot",
        "hosts": {"range": host},
        "slots": {},
        "features": {"assemblyline": {"placement": {"server": "range"}}},
        "incumbents": incumbents,
    }
    if grant:
        sel["grants"] = {"egress": {"assemblyline": {"server": ["internet"]}}}
    (lab / "modules.yml").write_text(_dump(sel))
    return tmp


def test_an_overlay_placing_it_on_an_isolated_guest_checks_clean_and_renders_its_checks(
    tmp_path, capsys
):
    ov = overlay(tmp_path / "ov", grant=False)  # the install-time egress is optional: no grant owed
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code == 0, out
    dest = tmp_path / "out"
    code = mcli.main(["render", *_args(ov), "--out", str(dest)])
    out = capsys.readouterr().out
    assert code == 0, out
    plays = [
        p
        for p in yaml.safe_load((dest / "modules.yml").read_text())
        if p["hosts"] == "mod_assemblyline_server"
    ]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith("modules/assemblyline/roles/assemblyline")
    assert plays[0]["vars"]["hnx_module_slice"] == "hnx-assemblyline-server.slice"
    checks = yaml.safe_load((dest / "checks" / "assemblyline.yml").read_text())
    hooks = [
        t["name"].split(":")[0]
        for p in checks
        if p["hosts"] == "mod_assemblyline_server"
        for t in p["tasks"]
    ]
    assert hooks == ["readiness", "health"]


def test_a_guest_that_is_not_isolated_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path / "ov", isolated=False, grant=False)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code != 0
    assert "assemblyline/server" in out and "isolated" in out, out
    code = mcli.main(["render", *_args(ov), "--out", str(tmp_path / "out")])
    assert code != 0, capsys.readouterr().out


def test_a_grant_of_the_internet_to_the_role_is_listed_not_implied(tmp_path, capsys):
    ov = overlay(tmp_path / "ov", grant=True)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code == 0, out


# ------------------------------------------------------------------ the role, run with ansible

ansible = pytest.mark.requires_tool("ansible-playbook")
SECRETS = {
    "assemblyline/admin-password": "AdminPasswordExample01",
    "assemblyline/elastic-password": "ElasticPasswordExample02",
    "assemblyline/filestore-password": "FilestorePasswordExample03",
    "assemblyline/service-api-key": "ServiceApiKeyExample04",
    "cape/api-token": "capetokenexample05",
}
BACKEND = {"url": "http://cape.example.org", "api_token_secret_name": "secret:cape/api-token"}
# what the certificate's tasks take from the role's defaults, which an included task list does not load
DEFAULTS_FOR_TLS = {"assemblyline_domain": "triage.example.org"}


def _ansible(
    tmp: Path, tasks: list[dict], extra: dict, *flags: str, path: str = ""
) -> subprocess.CompletedProcess:
    me = pwd.getpwuid(os.getuid()).pw_name
    vars_ = {
        "assemblyline_logical_id": "triage",
        "assemblyline_bind": GUEST,
        "assemblyline_dir": str(tmp / "app"),
        "assemblyline_data_root": str(tmp / "data"),
        "assemblyline_owner": me,
        "assemblyline_group": grp.getgrgid(os.getgid()).gr_name,
        "assemblyline_es_uid": os.getuid(),
        "assemblyline_redis_uid": os.getuid(),
        "assemblyline_scripts_dir": str(tmp / "libexec"),
        "assemblyline_install_last_run": False,
        "assemblyline_root_owner": me,
        "assemblyline_root_group": grp.getgrgid(os.getgid()).gr_name,
        "ansible_python_interpreter": sys.executable,
        **extra,
    }
    (tmp / "vars.json").write_text(json.dumps(vars_))
    (tmp / "play.yml").write_text(
        yaml.safe_dump(
            [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": tasks}]
        )
    )
    env = dict(
        os.environ,
        ANSIBLE_CONFIG=str(ROOT / "ansible" / "ansible.cfg"),
        ANSIBLE_HOME=str(tmp / ".ansible"),
        ANSIBLE_NOCOLOR="1",
        ANSIBLE_LOCALHOST_WARNING="False",
        **{secret_env_name(f"secret:{k}"): v for k, v in SECRETS.items()},
    )
    if path:
        env["PATH"] = f"{path}{os.pathsep}{env['PATH']}"
    return subprocess.run(
        [
            "ansible-playbook",
            "-i",
            "localhost,",
            "-e",
            f"@{tmp / 'vars.json'}",
            str(tmp / "play.yml"),
            *flags,
        ],
        capture_output=True, text=True, env=env, cwd=tmp,
    )  # fmt: skip


def _include(tasks_from: str, public: bool = False, **vars_) -> dict:
    task = {
        "ansible.builtin.include_role": {
            "name": str(ROLE),
            "tasks_from": tasks_from,
            "public": public,
        }
    }
    return {**task, "vars": vars_} if vars_ else task


def _render(tmp: Path, **extra) -> subprocess.CompletedProcess:
    """The role's own dirs, config and app tasks, then the real compose_app, never started."""
    owner = "{{ assemblyline_app.compose_app_owner }}"
    tasks = [
        _include("dirs"),
        _include("config"),
        _include("app"),
        {
            "ansible.builtin.include_role": {
                "name": str(ROOT / "ansible" / "roles" / "compose_app")
            },
            "vars": {
                "compose_app_name": "{{ assemblyline_app.compose_app_name }}",
                "compose_app_dir": "{{ assemblyline_app.compose_app_dir }}",
                "compose_app_data_dir": "{{ assemblyline_app.compose_app_data_dir }}",
                "compose_app_export_dir": "{{ assemblyline_app.compose_app_export_dir }}",
                "compose_app_owner": owner,
                "compose_app_group": "{{ assemblyline_app.compose_app_group }}",
                "compose_app_start": False,
                "compose_app_validate_with_docker": False,
                "compose_app_cgroup_parent": "",
                "compose_app_spec": "{{ assemblyline_app.compose_app_spec }}",
                "compose_app_secret_env": "{{ assemblyline_secret_env }}",
                "compose_app_bind_roots": [
                    "{{ assemblyline_dir }}",
                    "{{ assemblyline_data_root }}",
                ],
                "compose_app_allow_docker_socket": True,
                "compose_app_allow_root": True,
            },
            "no_log": True,
        },
    ]
    return _ansible(tmp, tasks, {"assemblyline_start": False, **extra})


@ansible
def test_the_default_project_pins_every_service_and_publishes_only_the_front(tmp_path):
    r = _render(tmp_path)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    compose = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())
    services = compose["services"]
    assert set(services) == COMPONENTS
    for name, svc in services.items():
        assert re.fullmatch(r".+:[A-Za-z0-9_.-]+@sha256:[0-9a-f]{64}", svc["image"]), name
        assert svc["security_opt"] == ["no-new-privileges:true"] and svc["cap_drop"] == ["ALL"]
        assert not svc.get("privileged"), name
    published = {n: s["ports"] for n, s in services.items() if s.get("ports")}
    assert published == {"nginx": [f"{GUEST}:443:443"]}
    # the front reads its key, which only its owner may open, as the container's root: no other user
    assert "user" not in services["nginx"] and "DAC_OVERRIDE" in services["nginx"]["cap_add"]
    sockets = sorted(
        n for n, s in services.items() if any("docker.sock" in v for v in s.get("volumes", []))
    )
    assert sockets == ["scaler", "updater"]
    # the images are the defaults' digests, nothing else
    digests = {({**DEFAULTS, **VARS})[k].split("@")[1] for k in IMAGES}
    assert {s["image"].split("@")[1] for s in services.values()} == digests


@ansible
def test_what_the_first_run_on_a_guest_found(tmp_path):
    """2026-12-17: each of these stopped the appliance, or left it healthy and not working."""
    proxy = f"http://{GUEST}:{3128}"
    r = _render(tmp_path, assemblyline_update_proxy=proxy)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    config = tmp_path / "data" / "config"
    text = (config / "config.yml").read_text()
    # the rust components substitute variables in comments too, and stop on an unknown one
    assert set(re.findall(r"\$\{([A-Z_]+)\}", text)) == {
        "REGISTRY",
        "ELASTIC_PASSWORD",
        "FILESTORE_PASSWORD",
    }
    assert "unrestricted" in yaml.safe_load((config / "classification.yml").read_text())
    services = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"]
    stores = {"elasticsearch", "filestore", "redis", "frontend", "nginx"}
    for name in COMPONENTS - stores:
        assert any("classification.yml" in v for v in services[name]["volumes"]), name
        assert len(services[name]["environment"]["HNX_CONFIG_SHA256"]) == 64, name
    for name in ("dispatcher", "ingester", "plumber"):
        assert "python" not in " ".join(services[name]["healthcheck"]["test"]), name
    for name in ("scaler", "updater"):
        assert services[name]["user"] == "0:1000", name
        env = services[name]["environment"]
        assert env["https_proxy"] == proxy
        skipped = env["no_proxy"].split(",")
        assert {"al_yara_updates", "service-server", "service_server"} <= set(skipped)
        assert not [n for n in skipped if not re.fullmatch(r"[a-z0-9._-]+", n)]
    assert services["scaler"]["environment"]["SERVICE_API_HOST"] == VARS[
        "assemblyline_service_api_scaled_url"
    ].replace("{{ assemblyline_service_api_port }}", str(VARS["assemblyline_service_api_port"]))
    assert (
        services["updater"]["environment"]["AL_REGISTRATION_NETWORK"]
        == VARS["assemblyline_core_network"]
    )


@ansible
def test_a_changed_configuration_changes_every_reader(tmp_path):
    seen = []
    for n in (0, 1):
        d = tmp_path / str(n)
        d.mkdir()
        assert _render(d, assemblyline_service_min_instances=n).returncode == 0
        services = yaml.safe_load((d / "app" / "docker-compose.yml").read_text())["services"]
        seen.append(services["ui"]["environment"])
    assert seen[0]["HNX_CONFIG_SHA256"] != seen[1]["HNX_CONFIG_SHA256"]
    assert "https_proxy" not in seen[0]


@ansible
def test_the_fronts_private_key_is_readable_by_its_owner_only(tmp_path):
    config = tmp_path / "data" / "config"
    config.mkdir(parents=True)
    host = yaml.safe_load((ROLE / "tasks" / "host.yml").read_text())
    tasks = [t for t in host if "certificate" in t["name"].lower()]
    assert len(tasks) == 3, [t["name"] for t in tasks]  # look for one, create it, set its modes
    for wider in (None, 0o644):  # a first install, then a guest that holds the key too open
        if wider:
            (config / "nginx.key").chmod(wider)
        r = _ansible(tmp_path, tasks, {**DEFAULTS_FOR_TLS, "assemblyline_tls_self_signed": True})
        assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
        assert oct((config / "nginx.key").stat().st_mode & 0o777) == "0o400"
        assert oct((config / "nginx.crt").stat().st_mode & 0o777) == "0o644"


@ansible
def test_cape_is_off_unless_a_backend_is_set_and_no_credential_is_in_a_rendered_file(tmp_path):
    off = tmp_path / "off"
    off.mkdir()
    r = _render(off)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    cfg = yaml.safe_load((off / "data" / "config" / "config.yml").read_text())
    names = [s["name"] for s in cfg["core"]["updater"]["auto_install"]]
    assert names == [s["name"] for s in DEFAULTS["assemblyline_services"]] and "CAPE" not in names
    assert (
        cfg["core"]["updater"]["auto_install"][0]["image"]
        == "${REGISTRY}cccs/assemblyline-service-extract"
    )
    assert not (off / "app" / "secrets" / "ui.env").read_text().count("HNX_CAPE_TOKEN")

    on = tmp_path / "on"
    on.mkdir()
    r = _render(on, assemblyline_cape_backend=BACKEND)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    cfg = yaml.safe_load((on / "data" / "config" / "config.yml").read_text())
    assert [s["name"] for s in cfg["core"]["updater"]["auto_install"]][-1] == "CAPE"
    ui_env = (on / "app" / "secrets" / "ui.env").read_text()
    assert "HNX_CAPE_TOKEN='capetokenexample05'" in ui_env
    assert oct((on / "app" / "secrets" / "ui.env").stat().st_mode & 0o777) == "0o600"
    # a credential reaches only the 0600 env files: never the compose file or the configuration
    for tree in (off, on):
        for rendered in (
            tree / "app" / "docker-compose.yml",
            tree / "data" / "config" / "config.yml",
        ):
            text = rendered.read_text()
            assert not [v for v in SECRETS.values() if v in text], rendered
    assert (
        "ELASTIC_PASSWORD='ElasticPasswordExample02'"
        in (on / "app" / "secrets" / "elasticsearch.env").read_text()
    )
    assert not (on / "app" / "secrets" / "frontend.env").exists()


REFUSALS = {
    "https backend": {"assemblyline_cape_backend": {**BACKEND, "url": "https://cape.example.org"}},
    "backend with a TLS option": {"assemblyline_cape_backend": {**BACKEND, "verify_tls": False}},
    "backend without a token": {"assemblyline_cape_backend": {"url": BACKEND["url"]}},
    "all interfaces": {"assemblyline_bind": "0.0.0.0"},
    "a hostname as the bind": {"assemblyline_bind": "triage.example.org"},
    "unpinned image": {"assemblyline_core_image": "docker.io/cccs/assemblyline-core:4.8.0.stable4"},
    "release tag mismatch": {"assemblyline_release": "4.8.0.stable3"},
    "a service repository that is not an assemblyline one": {
        "assemblyline_services": [{"name": "X", "repository": "evil/x"}]
    },
    "cape in the service list": {
        "assemblyline_services": [{"name": "CAPE", "repository": "cccs/assemblyline-service-cape"}]
    },
    "handoff missing its host key": {
        "assemblyline_ghidra_handoff": {
            "host": "ghidra.example.org",
            "user": "inbox",
            "inbox_path": "/srv/inbox",
            "ssh_key_secret_name": "secret:assemblyline/handoff-key",
        }
    },
    "a proxy with credentials in it": {
        "assemblyline_update_proxy": "http://user:pass@proxy.example.org:3128"
    },
    "two credentials the same": {
        "assemblyline_elastic_login_ref": "secret:assemblyline/admin-password"
    },
}


@ansible
@pytest.mark.parametrize("case", sorted(REFUSALS))
def test_the_validation_refuses(tmp_path, case):
    r = _ansible(tmp_path, [_include("validate")], REFUSALS[case])
    assert r.returncode != 0, case
    assert "assemblyline:" in r.stdout + r.stderr, r.stdout[-1500:]


@ansible
@pytest.mark.parametrize(
    "url, host, port",
    [
        ("http://cape.example.org", "cape.example.org", 80),
        ("http://cape.example.org:{p}/", "cape.example.org", 8000),
        ("http://cape-2.example.org:{p}", "cape-2.example.org", 8001),
    ],
)
def test_the_backend_url_gives_the_services_host_and_port(tmp_path, url, host, port):
    url = url.format(p=port)
    out = tmp_path / "out.json"
    task = {
        "ansible.builtin.copy": {
            "dest": str(out),
            "content": "{{ {'host': assemblyline_cape_host, 'port': assemblyline_cape_port | int} | to_json }}",
        }
    }
    backend = {**BACKEND, "url": url}
    r = _ansible(
        tmp_path, [_include("validate", public=True), task], {"assemblyline_cape_backend": backend}
    )
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-1000:]
    assert json.loads(out.read_text()) == {"host": host, "port": port}


@ansible
def test_the_validation_accepts_a_complete_backend_and_handoff(tmp_path):
    handoff = {
        "host": "ghidra.example.org", "user": "inbox", "inbox_path": "/srv/ghidra/inbox",
        "ssh_key_secret_name": "secret:assemblyline/handoff-key",
        "host_key": "ghidra.example.org ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample",
    }  # fmt: skip
    r = _ansible(
        tmp_path,
        [_include("validate")],
        {"assemblyline_cape_backend": BACKEND, "assemblyline_ghidra_handoff": handoff},
    )
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-1000:]


@ansible
def test_the_handoff_units_and_key_exist_only_when_configured(tmp_path):
    units = tmp_path / "units"
    units.mkdir()
    r = _ansible(
        tmp_path,
        [
            _include("dirs"),
            _include("scripts"),
        ],
        {
            "assemblyline_unit_dir": str(units),
            "assemblyline_ghidra_handoff": {
                "host": "ghidra.example.org", "user": "inbox", "inbox_path": "/srv/ghidra/inbox",
                "ssh_key_secret_name": "secret:assemblyline/handoff-key", "host_key": "ghidra.example.org ssh-ed25519 AAAAexample",
            },
        },
    )  # fmt: skip
    # the script's configuration holds paths and numbers only, never a key or a token
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-1000:]
    cfg = json.loads((tmp_path / "data" / "export.json").read_text())
    assert (
        cfg["host"] == "ghidra.example.org"
        and cfg["inbox"] == "/srv/ghidra/inbox"
        and cfg["port"] == 22
    )
    assert "BEGIN" not in json.dumps(cfg) and "secret:" not in json.dumps(cfg)
    assert cfg["min_score"] == 500 and "executable/windows/pe32" in cfg["file_types"]


@ansible
def test_the_triage_log_and_its_rotation_exist_only_with_a_path(tmp_path):
    units, rotate, log = tmp_path / "units", tmp_path / "logrotate.d", tmp_path / "log" / "t.log"
    units.mkdir()
    rotate.mkdir()
    extra = {"assemblyline_unit_dir": str(units), "assemblyline_logrotate_dir": str(rotate)}
    tasks = [_include("validate"), _include("dirs"), _include("scripts")]
    on = {
        **extra,
        "assemblyline_triage_log_path": str(log),
        "assemblyline_triage_log_accounts": ["a"],
        "assemblyline_triage_log_skip_accounts": ["b"],
    }
    rule = rotate / "hnx-assemblyline-triage-log"
    r = _ansible(tmp_path, tasks, on)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-1000:]
    assert log.stat().st_mode & 0o777 == 0o640
    text = rule.read_text()
    assert f"{log} {{" in text and "rotate 7" in text and "copytruncate" in text
    cfg = json.loads((tmp_path / "data" / "export.json").read_text())["triage_log"]
    assert cfg == {
        "path": str(log),
        "state_file": str(tmp_path / "data" / "triage-log-state.json"),
        "accounts": ["a"],
        "skip_accounts": ["b"],
    }
    again = _ansible(tmp_path, tasks, on)
    assert again.returncode == 0 and "changed=0 " in again.stdout, again.stdout[-2000:]
    r = _ansible(tmp_path, tasks, extra)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-1000:]
    assert not rule.exists() and log.exists()


@ansible
@pytest.mark.parametrize(
    "bad",
    [
        {"assemblyline_triage_log_path": "relative/t.log"},
        {"assemblyline_triage_log_accounts": "alice"},
        {"assemblyline_triage_log_accounts": ["Alice"]},
        {"assemblyline_triage_log_skip_accounts": "alice"},
        {"assemblyline_triage_log_skip_accounts": ["Alice"]},
    ],
)
def test_the_validation_refuses_a_bad_triage_setting(tmp_path, bad):
    r = _ansible(tmp_path, [_include("validate")], bad)
    assert r.returncode != 0 and "a triage log path" in r.stdout, r.stdout[-2000:]


# ----------------------------------------------------------------------------- lint


def test_role_lint_passes_the_role_and_the_lifecycle_playbooks():
    lint = [sys.executable, str(ROOT / "tools" / "role_lint.py")]
    r = subprocess.run([*lint, str(ROLE)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    books = sorted(str(p) for p in (MODULE / "playbooks").glob("*.yml"))
    inv = str(ROOT / "ansible" / "inventory" / "example" / "hosts.yml")
    r = subprocess.run(
        [*lint, "--playbook", *books, "--inventory", inv], capture_output=True, text=True
    )
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize(
    ("installed", "line", "queued"),
    [
        (["Extract"], "HNX-WANTED queued CAPE", ["CAPE"]),
        (["CAPE", "Extract"], "HNX-WANTED nothing to queue", []),
        ([], "HNX-WANTED nothing to queue", []),  # an empty appliance: the updater's own start
    ],
)
def test_a_service_added_later_is_queued_for_the_updater(
    monkeypatch, capsys, installed, line, queued
):
    import runpy
    import sys
    import types

    seen = []

    def module(name, **attrs):
        m = types.ModuleType(name)
        for key, value in attrs.items():
            setattr(m, key, value)
        monkeypatch.setitem(sys.modules, name, m)

    ns = types.SimpleNamespace
    wanted = [ns(name=n, image=f"registry.example.org/{n.lower()}") for n in ("Extract", "CAPE")]
    persistent = ns(host="redis", port=6379)
    config = ns(core=ns(updater=ns(auto_install=wanted), redis=ns(persistent=persistent)))
    store = ns(service_delta=ns(keys=lambda: iter(installed)))
    forge = ns(get_config=lambda: config, get_datastore=lambda: store)

    class Queue:
        def __init__(self, name, client):
            assert name == "container-install" and client == ("redis", 6379, False)

        def add(self, name, value):
            seen.append(name)
            assert value == {"image": f"registry.example.org/{name.lower()}"}

    module("assemblyline")
    module("assemblyline.common", forge=forge)
    module("assemblyline.remote")
    module("assemblyline.remote.datatypes", get_client=lambda *a: a)
    module("assemblyline.remote.datatypes.hash", Hash=Queue)
    monkeypatch.setenv("HNX_MODE", "wanted")
    runpy.run_path(str(ROLE / "files" / "hnx-al-configure.py"))
    assert capsys.readouterr().out.strip() == line
    assert seen == queued


@ansible
def test_the_cape_backend_is_reached_directly_not_through_the_update_proxy(tmp_path):
    """2026-12-17: the CAPE service took the update proxy, which answers only in a window: every analysis failed."""
    r = _render(
        tmp_path,
        assemblyline_update_proxy=f"http://{GUEST}:{3128}",
        assemblyline_cape_backend={"url": "http://" + "cape.example.org" + ":8000", "api_token_secret_name": "secret:cape/api-token"},
    )  # fmt: skip
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    services = yaml.safe_load((tmp_path / "app" / "docker-compose.yml").read_text())["services"]
    for name in ("scaler", "updater"):
        assert {"cape.example.org"} <= set(services[name]["environment"]["no_proxy"].split(",")), (
            name
        )


@pytest.mark.parametrize(("images", "allowed"), [(["cape-win1"], ["cape-win1"]), ([], None)])
def test_the_backend_names_the_machines_the_service_may_pick(monkeypatch, capsys, images, allowed):
    """2026-12-17: with an empty allowed list every file came back "Requested Image Does Not Exist"."""
    import runpy
    import sys
    import types

    saved = {}

    class Delta(dict):
        pass

    def save(name, obj):
        saved[name] = obj

    ns = types.SimpleNamespace
    store = ns(
        service_delta=ns(
            get_if_exists=lambda name, as_obj=False: {
                "name": "CAPE",
                "enabled": False,
                "config": {},
            },
            save=save,
            model_class=Delta,
        )
    )
    mod = types.ModuleType("assemblyline.common")
    mod.forge = ns(get_datastore=lambda: store)
    monkeypatch.setitem(sys.modules, "assemblyline", types.ModuleType("assemblyline"))
    mod.forge.get_config = lambda: ns(core=ns(redis=ns(nonpersistent=ns(host="redis", port=6379))))
    monkeypatch.setitem(sys.modules, "assemblyline.common", mod)
    sent = []

    class Sender:
        def __init__(self, channel, host, port):
            assert (channel, host, port) == ("changes.services", "redis", 6379)

        def send(self, name, data):
            sent.append((name, data["operation"], data["name"]))

    for name, attrs in {
        "assemblyline.odm": {},
        "assemblyline.odm.messages": {},
        "assemblyline.odm.messages.changes": {"Operation": ns(Modified="modified")},
        "assemblyline.remote": {},
        "assemblyline.remote.datatypes": {},
        "assemblyline.remote.datatypes.events": {"EventSender": Sender},
    }.items():
        m = types.ModuleType(name)
        for k, v in attrs.items():
            setattr(m, k, v)
        monkeypatch.setitem(sys.modules, name, m)
    monkeypatch.setenv("HNX_MODE", "cape")
    monkeypatch.setenv("HNX_CAPE_TOKEN", "capetokenexample05")
    monkeypatch.setenv(
        "HNX_CAPE_BACKEND", json.dumps({"host": "cape.example.org", "port": 8000, "images": images})
    )
    runpy.run_path(str(ROLE / "files" / "hnx-al-configure.py"))
    assert capsys.readouterr().out.strip() == "HNX-CAPE enabled"
    config = saved["CAPE"]["config"]
    assert config.get("allowed_images") == allowed
    if allowed:
        assert config["auto_architecture"]["win"]["x64"] == allowed
    assert config["remote_host_details"]["hosts"][0]["port"] == 8000
    assert sent == [("CAPE", "modified", "CAPE")]  # the running service is told, so it restarts


@ansible
def test_a_dry_run_of_the_whole_role_ends(tmp_path):
    """Under --check the CAPE command is skipped: its wait must pass, not run to the ready timeout
    (it did, 2026-12-22)."""
    fake = tmp_path / "bin"
    fake.mkdir()
    for name, body in (
        ("docker", "exit 0"),
        ("systemctl", "printf 'LoadState=loaded\\nActiveState=inactive\\n'"),
    ):
        (fake / name).write_text(f"#!/bin/sh\n{body}\n")
        (fake / name).chmod(0o755)
    r = _ansible(
        tmp_path,
        [{"ansible.builtin.include_role": {"name": str(ROLE)}}],
        {
            "assemblyline_start": True,
            "assemblyline_ready_timeout": 20,  # without the guard: one short retry, then red
            "assemblyline_unit_dir": str(tmp_path / "units"),
            "assemblyline_sysctl_file": str(tmp_path / "sysctl.conf"),
        },
        "--check",
        path=str(fake),
    )
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    assert "Configure the CAPE service" in r.stdout
    assert "Install the timers" in r.stdout and "FAILED - RETRYING" not in r.stdout


@ansible
def test_a_dry_run_of_the_export_says_what_it_did_not_do(tmp_path):
    r = _ansible(
        tmp_path,
        [{"ansible.builtin.include_role": {"name": str(ROLE), "tasks_from": "export"}}],
        {},
        "--check",
    )
    assert r.returncode == 0, r.stdout[-4000:] + r.stderr[-2000:]
    assert "no results pass ran and no exit copy was written" in r.stdout
    assert not (tmp_path / "data").exists()
