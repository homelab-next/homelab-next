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
import urllib.parse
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
    assert "HEAD" in source and "raptor_source_commit" in source and "else 1" in source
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
        "raptor_src": "/s", "raptor_run_timeout_s": 60, "raptor_bandit_venv": "/b", "raptor_bin": "/x",
        "raptor_bandit_timeout_s": 60, "raptor_gosec_timeout_s": 60, "raptor_gateway_base_url": "https://gateway.example.org",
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


def _tasks(name):
    return yaml.safe_load((ROLE / "tasks" / name).read_text())


def _flat(tasks):
    for t in tasks:
        yield t
        for key in ("block", "always"):
            yield from _flat(t.get(key, []))


def test_the_tree_stays_roots_except_the_log_directory_upstream_insists_on():
    (task,) = _tasks("writable.yml")
    made = {i["path"]: (i["owner"], i["mode"]) for i in task["loop"]}
    assert made == {
        "out": ("{{ raptor_user }}", "0750"),
        "codeql_dbs": ("root", "0750"),
        "engine/schemas": ("root", "0750"),
    }
    assert task["ansible.builtin.file"]["path"] == "{{ raptor_src }}/{{ item.path }}"
    order = [t["ansible.builtin.include_tasks"] for t in _tasks("main.yml")]
    assert order.index("writable.yml") == order.index("source.yml") + 1  # a clone needs no dest yet


def test_the_health_hook_starts_the_framework_as_the_service_user():
    (task,) = [t for t in _flat(_tasks("health.yml")) if "framework starts" in t.get("name", "")]
    assert task["ansible.builtin.command"]["argv"] == [
        "sudo", "-n", "-u", "{{ raptor_user }}", "{{ raptor_wrapper_path }}", "probe",
    ]  # fmt: skip


def test_every_tool_download_is_checked_against_a_pinned_sha256():
    for tool in ("gosec", "codeql", "snyk"):
        tasks = list(_flat(_tasks(f"sast_{tool}.yml")))
        fetches = [t["ansible.builtin.get_url"] for t in tasks if "ansible.builtin.get_url" in t]
        assert [f["checksum"] for f in fetches] == [f"sha256:{{{{ raptor_{tool}_sha256 }}}}"]
        assert re.fullmatch(VARS["raptor_sha256_pattern"], DEFAULTS[f"raptor_{tool}_sha256"])
        # nothing is unpacked straight from a URL, which would skip the check
        for t in tasks:
            if "ansible.builtin.unarchive" in t:
                assert "url" not in t["ansible.builtin.unarchive"]["src"]
    lock = (ROLE / "files" / "bandit-requirements.txt").read_text()
    blocks = re.split(r"^(?=[A-Za-z])", lock, flags=re.M)[1:]
    assert f"bandit=={VARS['raptor_bandit_version']}" in lock
    assert all("--hash=sha256:" in b for b in blocks)
    assert "--require-hashes" in (ROLE / "tasks" / "sast_bandit.yml").read_text()


def test_the_download_sources_are_the_releases_own_hosts():
    for tool, host in (
        ("gosec", "github.com"),
        ("codeql", "github.com"),
        ("snyk", "static.snyk.io"),
    ):
        url = urllib.parse.urlsplit(VARS[f"raptor_{tool}_download_url"])
        assert (url.scheme, url.hostname) == ("https", host), tool


def test_codeql_and_snyk_are_off_unless_the_site_switches_them_on():
    assert DEFAULTS["raptor_codeql_enabled"] is False
    assert DEFAULTS["raptor_snyk_enabled"] is False
    for tool in ("codeql", "snyk"):
        for t in _tasks(f"sast_{tool}.yml"):
            when = " ".join(map(str, [t.get("when", "")]))
            assert f"raptor_{tool}_enabled" in when, t["name"]
        health = [
            t for t in _flat(_tasks("health.yml")) if t.get("name", "").lower().startswith(tool)
        ]
        assert [t["when"] for t in health] == [f"raptor_{tool}_enabled | bool"]
    text = (MODULE / "README.md").read_text()
    assert "uploads **source code**" in text and "OSI-approved" in text


def test_no_task_runs_a_downloaded_tool_as_root_or_signs_snyk_in():
    for name in ("health.yml", "sast_gosec.yml", "sast_codeql.yml", "sast_snyk.yml"):
        for t in _flat(_tasks(name)):
            argv = (t.get("ansible.builtin.command") or {}).get("argv") or []
            if any(str(a).endswith(("/gosec", "/codeql", "/snyk", "/bandit")) for a in argv):
                assert argv[:4] == ["sudo", "-n", "-u", "{{ raptor_user }}"], t["name"]
            assert "auth" not in argv
    assert "SNYK_TOKEN" not in "".join(p.read_text() for p in (ROLE / "tasks").glob("*.yml"))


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


def test_every_yaml_file_of_the_module_parses():
    """The linter and ansible's syntax check do not read an included task file."""
    for path in MODULE.rglob("*.yml"):
        list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
