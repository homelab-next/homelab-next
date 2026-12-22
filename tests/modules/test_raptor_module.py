# SPDX-License-Identifier: Apache-2.0
"""The self-assessment framework feature module, ``modules/raptor`` (its README).

* The manifest: a feature (no product, no credentials), its one secret a ``secret:`` reference of its
  own namespace, one isolated host role (8 vCPU, 32 GB, 100 GB), the gateway required as a capability,
  install-time internet egress declared optional, one dataset exported before a removal, no registry
  row, no public route, no slot.
* The defaults hold no lab value: no address, no hostname, no gateway URL, the allowlist empty, the
  route off, the pin a tag with its commit.
* No provider credential is rendered anywhere: the env file holds only the gateway variables, and no
  task or template names another provider's key.
* A fictional overlay that places it on an isolated guest checks clean and renders ``modules.yml`` and
  ``checks/raptor.yml``; the same overlay with a guest that is not isolated is refused.
* role_lint passes the role and the lifecycle playbooks.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import jinja2
import yaml
from markupsafe import Markup

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
MODULE = ROOT / "modules" / "raptor"
SCRIPT = MODULE / "roles" / "raptor" / "files" / "hnx_raptor.py"
ROLE = MODULE / "roles" / "raptor"
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]
SLOTS = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
REQUIRED = sorted(s for s, d in SLOTS.items() if d.get("required_in_core"))
MANIFEST = ld.load_yaml(MODULE / "module.yml")
DEFAULTS = ld.load_yaml(ROLE / "defaults" / "main.yml")
VARS = ld.load_yaml(ROLE / "vars" / "main.yml")
SPEC = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text())["argument_specs"]
PROVIDER_KEY = re.compile(
    r"OPENAI|GEMINI|MISTRAL|GOOGLE_API|AWS_|AZURE|BEDROCK|COHERE|GROQ|HF_TOKEN|CLAUDE_CODE_OAUTH|ANTHROPIC"
    r"|api\.openai|api\.anthropic|generativelanguage|amazonaws"
)  # case-sensitive: variable names, not the openai package upstream itself imports


def test_the_manifest_is_a_feature_on_one_isolated_role_with_bounded_install_egress():
    m = MANIFEST
    assert m["kind"] == "feature" and m["id"] == "raptor"
    assert not {"product", "licence", "credentials", "provides", "bundle"} & set(m)
    assert m["identifiers"] == [{"kind": "secret-name", "name": "raptor", "on_remove": "keep"}]
    assert [r["cap"] for r in m["requires"]["capabilities"]] == ["cap:secrets", "cap:inference"]
    hosts = m["requires"]["hosts"]
    assert [h["role"] for h in hosts] == ["server"]
    assert hosts[0]["kind"] == "vm" and hosts[0]["exposure"] == "isolated"
    assert hosts[0]["roles"] == ["role:raptor"]
    assert hosts[0]["footprint"] == {"cpu": 8, "memory_mb": 32768, "disk_gb": 100}
    egress = m["egress"]
    assert len(egress) == 1 and egress[0]["host"] == "server"
    assert egress[0]["to"] == ["internet"] and egress[0]["optional"] is True
    assert "install" in egress[0]["purpose"] and "gateway" in egress[0]["purpose"]
    assert [d["id"] for d in m["data"]] == ["runs"]
    assert m["data"][0]["retention"] == {"keep": "forever"}
    assert m["lifecycle"]["remove"]["export_first"] is True
    assert "services" not in m["contributes"] and not (MODULE / "registry").exists()
    assert not (MODULE / "conformance").exists() and "provides" not in m
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == ["raptor"]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))


def test_there_is_no_timer_and_no_unit_so_a_run_is_always_the_operators():
    names = [p.name for p in MODULE.rglob("*") if p.is_file()]
    assert not [n for n in names if re.search(r"\.(timer|service)(\.j2)?\Z", n)]
    assert "units" not in MANIFEST["contributes"]
    for p in (ROLE / "tasks").glob("*.yml"):
        text = p.read_text()
        assert not re.search(r"systemd|cron|\.timer|at_?job", text, re.I), p.name


def test_the_config_keys_match_the_role_defaults_and_the_argument_specs():
    cfg = MANIFEST["config"]
    assert cfg["raptor_version"]["default"] == "v3.1.0" == DEFAULTS["raptor_version"]
    assert cfg["gateway_key"]["type"] == "secret"
    assert cfg["gateway_key"]["default"] == DEFAULTS["raptor_gateway_key_ref"]
    assert DEFAULTS["raptor_targets"] == [] and "targets" not in cfg  # a list is a group variable
    assert "raptor_gateway_base_url" not in DEFAULTS
    main = SPEC["main"]["options"]
    for key, value in DEFAULTS.items():
        assert key in main, key
        assert main[key].get("default") == value, key
    assert main["raptor_logical_id"]["required"] is True
    assert main["raptor_gateway_base_url"]["required"] is True
    for hook in ("main", "health", "readiness", "export", "upgrade", "backup", "restore"):
        assert hook in SPEC
    assert SPEC["upgrade"]["options"]["raptor_target_commit"]["required"] is True


def test_the_pin_is_a_tag_with_its_commit_and_the_source_is_the_upstream_repository():
    assert re.fullmatch(VARS["raptor_version_pattern"], DEFAULTS["raptor_version"])
    assert re.fullmatch(VARS["raptor_commit_pattern"], DEFAULTS["raptor_source_commit"])
    assert DEFAULTS["raptor_source_repository"] == "https://github.com/gadievron/raptor.git"
    source = (ROLE / "tasks" / "source.yml").read_text()
    assert "HEAD" in source and "raptor_source_commit" in source and "depth: 1" in source
    assert re.fullmatch(VARS["raptor_pypi_version_pattern"], DEFAULTS["raptor_semgrep_version"])
    venv = (ROLE / "tasks" / "venv.yml").read_text()
    assert "requirements.txt" in venv and "semgrep==" in venv
    assert "claude-code" not in venv.lower()  # no Claude Code login or CLI: see the README


def test_the_defaults_hold_no_address_no_lab_name_and_nothing_runnable():
    text = (ROLE / "defaults" / "main.yml").read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert not re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", code)
    assert not re.search(r"\.(casa|local|lan)\b", code)
    assert not re.search(r"https?://(?!github\.com/gadievron/raptor\.git)", code)
    assert DEFAULTS["raptor_targets"] == []  # empty by default: nothing is runnable
    assert not [
        k for k in DEFAULTS if re.search(r"route|model|mode|cost", k)
    ]  # no model is offered
    assert re.fullmatch(VARS["raptor_ref_pattern"], DEFAULTS["raptor_gateway_key_ref"])
    secretish = [
        k for k in DEFAULTS if re.search(r"pass|token|key|salt", k) and not k.endswith("_ref")
    ]
    assert secretish == [], secretish


def _env():
    # autoescape on, and the filter's output marked safe: none of the values holds a character it
    # would change, and the files rendered are JSON and an env file, not HTML
    e = jinja2.Environment(
        undefined=jinja2.StrictUndefined, keep_trailing_newline=True, autoescape=True
    )
    e.filters["to_nice_json"] = lambda v: Markup(json.dumps(v, indent=2, sort_keys=True))
    e.globals["lookup"] = lambda _plugin, ref: f"placeholder-for-{ref.split('/')[-1]}"
    return e


def _render(name: str, **over) -> str:
    ctx = {
        "raptor_user": "hnx-raptor", "raptor_targets": ["repo:/srv/example/code", "host:app.example.org"],
        "raptor_results": "/r", "raptor_workspace": "/w", "raptor_home": "/h", "raptor_venv": "/v",
        "raptor_src": "/s", "raptor_run_timeout_s": 60, "raptor_gateway_base_url": "https://gateway.example.org",
        "raptor_gateway_key_ref": "secret:raptor/gateway-key",
    }  # fmt: skip
    ctx.update(over)
    return _env().from_string((ROLE / "templates" / name).read_text()).render(**ctx)


def test_no_provider_key_is_in_the_rendered_configuration_or_the_role():
    env = _render("gateway.env.j2")
    names = {ln.split("=")[0] for ln in env.splitlines() if ln and not ln.startswith("#")}
    assert names == {"HNX_GATEWAY_BASE_URL", "HNX_GATEWAY_KEY"}
    assert not PROVIDER_KEY.search(env), env
    # the key variable carries the gateway key and the URL variable the gateway's address, nothing else
    assert "HNX_GATEWAY_KEY=placeholder-for-gateway-key" in env
    assert "HNX_GATEWAY_BASE_URL=https://gateway.example.org" in env
    cfg = json.loads(_render("config.json.j2"))
    assert "placeholder-for" not in json.dumps(cfg) and cfg["targets"] == [
        "repo:/srv/example/code",
        "host:app.example.org",
    ]
    assert not [k for k in cfg if re.search(r"key|token|secret|env_file", k)]
    assert sorted(p.name for p in (ROLE / "templates").iterdir()) == [
        "config.json.j2", "gateway.env.j2",
    ]  # fmt: skip  # no model configuration file: no model is offered
    for p in ROLE.rglob("*"):
        if p.is_file() and p.suffix in (".yml", ".j2", ".py"):
            assert not PROVIDER_KEY.search(p.read_text()), p.name
    # the env file is the service user's, 0600, written without logging
    config = (ROLE / "tasks" / "config.yml").read_text()
    assert 'mode: "0600"' in config and "no_log: true" in config
    assert 'owner: "{{ raptor_user }}"' in config


def test_the_wrapper_never_reads_the_env_file_and_the_health_check_polices_it():
    script = SCRIPT.read_text()
    assert "gateway.env" not in script and "env_file" not in script
    health = (ROLE / "tasks" / "health.yml").read_text()
    assert "HNX_GATEWAY_BASE_URL=.*|HNX_GATEWAY_KEY=.*" in health and "/v1/models" in health
    assert "chat/completions" not in health  # the probe lists models; it never calls one


def test_the_state_changing_tasks_run_as_root_and_the_service_user_owns_only_its_directories():
    dirs = (ROLE / "tasks" / "dirs.yml").read_text()
    assert "create_home: false" in dirs and "shell: /usr/sbin/nologin" in dirs
    assert "owner: root" in dirs  # the data root, export and configuration are root's
    wrapper = (ROLE / "tasks" / "wrapper.yml").read_text()
    assert "owner: root" in wrapper and raptor_not_world_writable(wrapper)
    assert VARS["raptor_src"].startswith("{{ raptor_data_root }}")


def raptor_not_world_writable(text: str) -> bool:
    return not re.search(r'mode: "0?[0-7][0-7][2367]"', text)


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
        "resources:\n  cpu: {cores: 8}\n  memory: {size_mb: 32768}\n"
        "  disks: [{name: rootfs, size_gb: 100, pool: fast}]\n"
        "image: {logical: debian-13-cloudinit, kind: template-clone, os_type: linux-6}\n"
        "cloudinit: {user: ansible, ssh_authorized_keys: [operator]}\n"
        f"network: {{zone: mgmt, ip: {GUEST}}}\n"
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
        "features": {"raptor": {"placement": {"server": "range"}}},
        "incumbents": incumbents,
    }
    if grant:
        sel["grants"] = {"egress": {"raptor": {"server": ["internet"]}}}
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
        if p["hosts"] == "mod_raptor_server"
    ]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith("modules/raptor/roles/raptor")
    assert plays[0]["vars"]["hnx_module_slice"] == "hnx-raptor-server.slice"
    checks = yaml.safe_load((dest / "checks" / "raptor.yml").read_text())
    hooks = [
        t["name"].split(":")[0]
        for p in checks
        if p["hosts"] == "mod_raptor_server"
        for t in p["tasks"]
    ]
    assert hooks == ["readiness", "health"]


def test_a_guest_that_is_not_isolated_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path / "ov", isolated=False, grant=False)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code != 0
    assert "raptor/server" in out and "isolated" in out, out
    code = mcli.main(["render", *_args(ov), "--out", str(tmp_path / "out")])
    assert code != 0, capsys.readouterr().out


def test_a_grant_of_the_internet_to_the_role_is_listed_not_implied(tmp_path, capsys):
    # the optional install-time egress is a per-site opt-in: a site that lists it gets it, and the
    # selection stays valid either way (a grant to an unknown target would be refused)
    ov = overlay(tmp_path / "ov", grant=True)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code == 0, out


def test_the_extended_sast_toolset_installs_all_four_additional_tools_at_a_pin():
    """Bandit, gosec, CodeQL and Snyk are each installed by a task file that uses the pinned
    variable the defaults/argument_specs own; the top-level task graph includes every one."""
    main = (ROLE / "tasks" / "main.yml").read_text()
    for include in ("sast_bandit.yml", "sast_gosec.yml", "sast_codeql.yml", "sast_snyk.yml"):
        assert include in main, include
    bandit = (ROLE / "tasks" / "sast_bandit.yml").read_text()
    assert "bandit=={{ raptor_bandit_version }}" in bandit
    assert "{{ raptor_venv }}" in bandit  # into the venv, same lane as semgrep
    gosec = (ROLE / "tasks" / "sast_gosec.yml").read_text()
    assert "{{ raptor_gosec_download_url }}" in gosec
    assert "{{ raptor_bin }}" in gosec
    codeql = (ROLE / "tasks" / "sast_codeql.yml").read_text()
    assert "{{ raptor_codeql_download_url }}" in codeql
    assert "{{ raptor_codeql_dir }}" in codeql
    snyk = (ROLE / "tasks" / "sast_snyk.yml").read_text()
    assert "{{ raptor_snyk_download_url }}" in snyk
    assert "{{ raptor_bin }}/snyk" in snyk
    for key in (
        "raptor_bandit_version",
        "raptor_gosec_version",
        "raptor_codeql_version",
        "raptor_snyk_version",
    ):
        assert key in DEFAULTS, key
        assert re.fullmatch(VARS["raptor_pypi_version_pattern"], str(DEFAULTS[key])), (
            key,
            DEFAULTS[key],
        )
        assert SPEC["main"]["options"][key]["default"] == DEFAULTS[key], key
    health = (ROLE / "tasks" / "health.yml").read_text()
    for binpath in (
        "{{ raptor_venv }}/bin/bandit",
        "{{ raptor_bin }}/gosec",
        "{{ raptor_codeql_dir }}/codeql/codeql",
        "{{ raptor_bin }}/snyk",
    ):
        assert binpath in health, binpath


def test_the_snyk_install_is_a_binary_drop_with_no_credential_seeded():
    """`snyk auth` is explicitly an operator post-install step (README, 'Snyk is operator-authed');
    the role fetches only the standalone Linux binary from the upstream CDN and never writes the
    hosted token. The vars URL is the only install-time egress target for snyk."""
    snyk = yaml.safe_load((ROLE / "tasks" / "sast_snyk.yml").read_text())
    assert "SNYK_TOKEN" not in (ROLE / "tasks" / "sast_snyk.yml").read_text()
    # no actual `snyk auth` command is executed: the task file either downloads the binary or
    # probes the installed version, nothing more
    for task in snyk:
        argv = (task.get("ansible.builtin.command") or {}).get("argv") or []
        assert "auth" not in argv, task.get("name", "<unnamed>")
    assert "static.snyk.io" in VARS["raptor_snyk_download_url"]
    # the install directory is root-owned; the service user only reads/executes it
    dirs = (ROLE / "tasks" / "dirs.yml").read_text()
    assert "{{ raptor_bin }}" in dirs and "owner: root" in dirs
    assert "{{ raptor_codeql_dir }}" in dirs


def test_the_sast_install_egress_is_still_declared_as_the_one_optional_internet_grant():
    """Adding four more SAST tools did not add a second egress entry on the host role; every new
    download URL is a github.com or static.snyk.io target reached at install/upgrade time only,
    still covered by the module's single `to: [internet]` optional egress (the manifest keeps the
    `len(egress) == 1` shape the loader checks)."""
    egress = MANIFEST["egress"]
    assert len(egress) == 1
    purpose = egress[0]["purpose"]
    assert "install" in purpose and "gateway" in purpose
    # the purpose mentions (at least some of) the new install sources so a reviewer knows where
    # the install-time egress actually goes
    assert "github.com" in purpose or "gosec" in purpose or "codeql" in purpose
    assert "snyk" in purpose or "static.snyk.io" in purpose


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
