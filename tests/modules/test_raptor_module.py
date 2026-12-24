# SPDX-License-Identifier: Apache-2.0
"""The self-assessment framework feature module, ``modules/raptor`` (its README).

* The manifest: a feature (no product, no credentials), its one secret a ``secret:`` reference of its
  own namespace, one isolated host role (8 vCPU, 32 GB, 100 GB), the gateway preferred and off,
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

import ast
import json
import re
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path

import jinja2
import pytest
import yaml
from markupsafe import Markup

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from tests.modules.test_raptor_script import NOT_ONE_FILE
from tests.roles.rolerun import run_role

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
    assert [r["cap"] for r in m["requires"]["capabilities"]] == ["cap:secrets"]
    assert [r["cap"] for r in m["prefers"]["capabilities"]] == ["cap:inference"]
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
    for key in ("raptor_install_proxy", "raptor_gateway_enabled"):
        assert cfg[key]["default"] == DEFAULTS[key]
    assert DEFAULTS["raptor_gateway_enabled"] is False and DEFAULTS["raptor_gateway_base_url"] == ""
    main = SPEC["main"]["options"]
    for key, value in DEFAULTS.items():
        assert key in main, key
        assert main[key].get("default") == value, key
    assert main["raptor_logical_id"]["required"] is True
    assert [k for k, o in main.items() if o.get("required")] == ["raptor_logical_id"]
    for hook in ("main", "health", "readiness", "export", "upgrade", "backup", "restore"):
        assert set(main) <= set(SPEC[hook]["options"]), hook
    assert SPEC["upgrade"]["options"]["raptor_target_commit"]["required"] is True


@pytest.mark.requires_tool("ansible-playbook")
def test_the_role_refuses_a_known_gap_the_wrapper_would_and_names_it(tmp_path):
    good = {"target": "bundle:project", "tool": "bandit", "not_read": "lib/a b.py", "why": "Old."}
    known = [
        good,
        good | {"tool": "gosec", "not_read": "svc/x_windows.go"},
        good | {"tool": "gosec", "not_read": "module dependencies"},
    ]
    bad = [
        *(good | {"not_read": path} for path in NOT_ONE_FILE),
        good | {"target": f"bundle:project@{'a' * 40}"},
        good | {"target": "host:app.example.org"},
        good | {"why": " "},
    ]
    extra = {
        "raptor_logical_id": "self-assessment",
        "raptor_targets": ["bundle:project", "host:app.example.org"],
        "raptor_known_gaps": known,
    }
    r = run_role(tmp_path, str(ROLE), "validate", extra)
    assert r.returncode == 0, r.stdout + r.stderr
    r = run_role(tmp_path, str(ROLE), "validate", extra | {"raptor_known_gaps": known + bad})
    said = " ".join(r.stdout.split())
    refused = re.findall(r"raptor: known gap (\d+) \(", said)
    assert r.returncode != 0 and sorted(set(map(int, refused))) == list(range(4, 4 + len(bad))), (
        said
    )
    assert "raptor: known gap 4 (bundle:project, bandit, *.py): " in said


def _packages(release: str) -> list[str]:
    (task,) = _tasks("packages.yml")
    name = task["ansible.builtin.package"]["name"]
    return ast.literal_eval(jinja2.Template(name).render(raptor_golang_apt_release=release))


def test_go_is_the_distributions_own_unless_the_site_names_a_release_and_nothing_else_moves():
    own = ["git", "python3", "python3-venv", "python3-packaging", "ca-certificates", "golang-go"]
    assert DEFAULTS["raptor_golang_apt_release"] == "" and _packages("") == own
    assert _packages("trixie-backports") == own[:-1]  # named there, git would move with it
    block = _tasks("sast_gosec.yml")[0]
    assert block["when"] == "raptor_golang_apt_release | length > 0"
    install, _, check = block["block"]
    assert install["ansible.builtin.apt"] == {
        "name": "golang-go",
        "state": "latest",  # present would leave an older one
        "default_release": "{{ raptor_golang_apt_release }}",
        "install_recommends": False,
    }
    for p in (ROLE / "tasks").glob("*.yml"):
        assert p.name == "sast_gosec.yml" or "default_release" not in p.read_text(), p.name
    # apt says nothing where that release offers no golang-go: the installed version's own lines count
    pattern = check["ansible.builtin.assert"]["that"].split("'")[1] + "trixie-backports/"
    new, old = "2:1.27~1~bpo13+1 100\n", "2:1.24~2 500\n"
    lists = "        100 mirror://a trixie-backports/main amd64 Packages\n"
    main = "        500 mirror://a trixie/main amd64 Packages\n"
    here = "        100 /var/lib/dpkg/status\n"
    assert re.search(pattern, f" *** {new}{lists}{here}     {old}{main}")
    assert re.search(pattern, f" *** {new}{here}{lists}")
    assert not re.search(pattern, f"     {new}{lists} *** {old}{main}{here}")
    assert not re.search(pattern, f" *** {old}{main}{here}     {new}{lists}")
    (said,) = [
        t["ansible.builtin.debug"]["msg"]
        for t in _flat(_tasks("health.yml"))
        if t.get("name") == "Say which Go that is"
    ]
    assert "raptor_health_go.stdout" in said and "raptor_golang_apt_release" in said


@pytest.mark.requires_tool("ansible-playbook")
def test_only_a_backports_release_is_accepted_for_go(tmp_path):
    pattern = VARS["raptor_apt_release_pattern"]
    for good in ("", "trixie-backports", "forky-backports"):
        assert re.match(pattern, good), good
    for odd in (
        "sid",
        "trixie",
        "trixie-backports\n",
        "a=x-backports",
        "trixie-backports' -y",
        "*",
    ):
        assert not re.match(pattern, odd), odd
    extra = {
        "raptor_logical_id": "self-assessment",
        "raptor_golang_apt_release": "trixie-backports",
    }
    r = run_role(tmp_path, str(ROLE), "validate", extra)
    assert r.returncode == 0, r.stdout + r.stderr
    r = run_role(tmp_path, str(ROLE), "validate", extra | {"raptor_golang_apt_release": "sid"})
    assert r.returncode != 0 and "backports one (raptor_golang_apt_release)" in r.stdout, r.stdout


def test_the_pin_is_a_tag_with_its_commit_and_the_source_is_the_upstream_repository():
    assert re.fullmatch(VARS["raptor_version_pattern"], DEFAULTS["raptor_version"])
    assert re.fullmatch(VARS["raptor_commit_pattern"], DEFAULTS["raptor_source_commit"])
    for length in (39, 40, 41, 63, 64, 65):  # a SHA-1 or a SHA-256 id, nothing between
        found = re.search(VARS["raptor_commit_pattern"], "a" * length)
        assert bool(found) == (length in (40, 64)), length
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
    # the model is a role alias of the site's gateway, never a provider, a path or an address
    assert not [k for k in DEFAULTS if re.search(r"route|cost|provider", k)]
    assert DEFAULTS["raptor_model_role"] == "main-reasoner"
    pattern = VARS["raptor_model_role_pattern"]
    assert re.match(pattern, DEFAULTS["raptor_model_role"])
    for bad in ("vendor/model", "https://models.example.org", "a b", ""):
        assert not re.match(pattern, bad), bad
    assert re.fullmatch(VARS["raptor_ref_pattern"], DEFAULTS["raptor_gateway_key_ref"])
    secretish = [
        k
        for k in DEFAULTS
        if re.search(r"pass|token|key|salt", k)
        and not k.endswith("_ref")
        and k != "raptor_max_model_tokens"  # a count, not a credential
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
        "raptor_gateway_key_ref": "secret:raptor/gateway-key", "raptor_selftest_timeout_s": 60,
        "raptor_bundles": "/bundles", "raptor_admin_user": "", "raptor_rule_cache": "/cache",
        "raptor_rule_packs": VARS["raptor_rule_packs"], "raptor_rules_record": "/rules.json",
        "raptor_installing_marker": "/etc/installing", "raptor_known_gaps": [],
        "raptor_analyse_path": "/lib/analyse.py", "raptor_env_file": "/etc/gateway.env",
        "raptor_model_role": "main-reasoner", "raptor_max_findings": 10, "raptor_max_files": 12,
        "raptor_max_model_tokens": 100000, "raptor_analysis_timeout_s": 60,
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
    # the env file is root's (the user a scan runs as cannot read it), 0600, written without logging
    (write,) = _tasks("config.yml")
    file = write["ansible.builtin.template"]
    assert (file["owner"], file["mode"], write["no_log"]) == ("root", "0600", True)
    # and there only where the gateway is on; the key is looked up nowhere else without it
    for name in ("main.yml", "readiness.yml", "health.yml"):
        for t in _flat(_tasks(name)):
            named = re.search(r"credentials\.yml|config\.yml|raptor_gateway_key_ref", str(t))
            if named and "block" not in t:
                assert "raptor_gateway_enabled | bool" in str(t["when"]), t["name"]


def test_only_the_model_steps_read_the_env_file_and_the_health_check_polices_it():
    script = SCRIPT.read_text()  # the scans: they never read it
    assert "gateway.env" not in script and "env_file" not in script
    assert "HNX_GATEWAY_KEY" not in script
    # the steps after a scan read it as root only, then become the service user for good
    analyse = SCRIPT.with_name("hnx_raptor_analyse.py").read_text()
    main = analyse[analyse.index("def main(w") :]
    assert main.index("os.geteuid() != 0") < main.index("gateway_settings(") < main.index("become(")
    cfg = json.loads(_render("config.json.j2"))
    assert cfg["analysis"]["gateway_env"] == "/etc/gateway.env"
    assert cfg["analysis"]["model"] == "main-reasoner"
    (copy,) = [
        t["ansible.builtin.copy"]
        for t in _tasks("wrapper.yml")
        if t.get("ansible.builtin.copy", {}).get("src") == "hnx_raptor_analyse.py"
    ]
    assert (copy["owner"], copy["mode"]) == ("root", "0644")
    assert cfg["analyse"] == "/lib/analyse.py"
    assert "raptor_analyse_path" in (MODULE / "playbooks" / "remove.yml").read_text()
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


def test_the_install_and_the_health_hook_scan_the_sample_as_the_service_user():
    (task,) = _tasks("selftest.yml")
    assert task["ansible.builtin.command"]["argv"] == [
        "sudo", "-n", "-u", "{{ raptor_user }}", "{{ raptor_wrapper_path }}", "selftest",
    ]  # fmt: skip
    assert not {"when", "failed_when", "ignore_errors", "environment"} & set(task)
    order = [t["ansible.builtin.include_tasks"] for t in _tasks("main.yml")]
    assert order[-3:-1] == ["rules.yml", "selftest.yml"]
    health = list(_flat(_tasks("health.yml")))
    assert "selftest.yml" in [t.get("ansible.builtin.include_tasks") for t in health]
    (check,) = [t for t in health if "check" in str(t.get("ansible.builtin.command"))]
    assert check["ansible.builtin.command"]["argv"][1:] == ["rules", "check"]


def test_the_proxy_reaches_every_download_and_nothing_else():
    """git, pip, the releases and the rules; never a task that starts the wrapper's scan."""
    proxied, downloads = set(), set()
    for p in (ROLE / "tasks").glob("*.yml"):
        for t in _flat(_tasks(p.name)):
            where = (p.name, t.get("name"))
            if "environment" in t:
                assert t["environment"] == "{{ raptor_install_environment }}"
                proxied.add(where)
            argv = (t.get("ansible.builtin.command") or {}).get("argv", [])
            modules = {"ansible.builtin.git", "ansible.builtin.pip", "ansible.builtin.get_url"}
            if modules & set(t) or argv[1:] == ["rules", "fetch"] or argv[1:2] == ["ls-remote"]:
                downloads.add(where)
    assert proxied == downloads and len(downloads) == 9
    render = _env().from_string(VARS["raptor_install_environment"]).render
    assert render(raptor_install_proxy="") == "{}"
    assert render(raptor_install_proxy="http://proxy.example.org").count("proxy.example") == 2
    pattern = VARS["raptor_proxy_pattern"]
    for good in ("", "http://proxy.example.org", "https://proxy.example.org/"):
        assert re.match(pattern, good), good
    assert re.match(pattern, f"http://proxy.example.org:{3128}")
    for bad in ("proxy.example.org", "http://user:word@proxy.example.org", "ftp://a", "http://a b"):
        assert not re.match(pattern, bad), bad
    assert "proxy" not in _render("config.json.j2")


def test_the_configuration_names_the_bundles_and_every_rule_pack_as_text():
    cfg = json.loads(_render("config.json.j2"))
    assert cfg["bundles"] == "/bundles" and cfg["bundle_owners"] == ["root"]
    admin = json.loads(_render("config.json.j2", raptor_admin_user="operator"))
    assert admin["bundle_owners"] == ["root", "operator"]
    packs = cfg["rules"]["packs"]
    # YAML reads a bare 0xdea as a number
    assert all(isinstance(x, str) for kv in packs.items() for x in kv) and "0xdea" in packs
    assert packs["python-flask"] == "flask" and packs["security-audit"] == "security-audit"
    (folder,) = [i for i in _tasks("dirs.yml")[2]["loop"] if i["path"] == "{{ raptor_bundles }}"]
    assert folder["mode"] == "2750" and "raptor_admin_user or 'root'" in folder["owner"]


def test_the_allowlist_pattern_takes_a_bundle_name_and_no_commit():
    pattern = VARS["raptor_target_pattern"]
    for good in ("bundle:demo", "bundle:lab-code.v2", "repo:/srv/x", "host:app.example.org"):
        assert re.match(pattern, good), good
    for bad in ("bundle:", "bundle:../demo", "bundle:a..b", "bundle:Demo", "bundle:a/b",
                "bundle:demo@" + 40 * "a", "bundle:.demo", "bundle:demo\n"):  # fmt: skip
        assert not re.match(pattern, bad), bad


@pytest.mark.requires_tool("ansible-playbook", "git")
def test_only_a_complete_install_holds_back_an_older_release(tmp_path):
    """The record of the last complete install decides, not the checkout, which here is the one a
    broken-off upgrade to v3.2.0 left behind."""
    src, record = tmp_path / "src", tmp_path / "installed.json"
    git = ["git", "-C", str(src), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    subprocess.run(["git", "init", "-q", str(src)], check=True)
    subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "one"], check=True)
    subprocess.run([*git, "tag", "v3.2.0"], check=True)
    head = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    write, _ = _tasks("installed.yml")
    content = _env().from_string(write["ansible.builtin.copy"]["content"])

    def converge(version: str, installed: str | None) -> tuple[int, str]:
        record.unlink(missing_ok=True)
        if installed:
            record.write_text(
                content.render(raptor_version=installed, raptor_source_commit="c" * 40)
            )
        extra = {
            "raptor_src": str(src),
            "raptor_version": version,
            "raptor_config_dir": str(tmp_path),
        }
        r = run_role(tmp_path, str(ROLE), "release", extra)
        return r.returncode, r.stdout + r.stderr

    for version, installed in (
        ("v3.1.0", None),  # installed by 0.2.0, which kept no record: the settings decide
        ("v3.1.0", "v3.1.0"),  # back from the upgrade that broke off
        ("v3.2.0", "v3.1.0"),  # or on with it
        ("v3.10.0", "v3.2.0"),
    ):
        rc, out = converge(version, installed)
        assert rc == 0, out
    rc, out = converge("v3.1.0", "v3.2.0")
    assert rc != 0
    # it names what was checked and installed, never what the checkout happens to be at
    assert "raptor_version: v3.2.0 and raptor_source_commit: " + "c" * 40 in " ".join(out.split())
    assert head.stdout.strip() not in out
    shutil.rmtree(src)  # the way back on purpose; a record without a source holds nothing back
    rc, out = converge("v3.1.0", "v3.2.0")
    assert rc == 0 and not record.exists(), out


def test_the_install_is_recorded_last_and_an_old_key_goes_first():
    tasks = _tasks("main.yml")
    order = [t["ansible.builtin.include_tasks"] for t in tasks]
    assert order[:2] == ["validate.yml", "gateway_off.yml"]  # before any download can fail
    assert tasks[1]["when"] == "not raptor_gateway_enabled | bool"
    (off,) = _tasks("gateway_off.yml")
    assert off["ansible.builtin.file"] == {"path": "{{ raptor_env_file }}", "state": "absent"}
    assert order[-1] == "installed.yml" and "when" not in tasks[-1]
    assert order.index("release.yml") < order.index("source.yml")
    remove = (MODULE / "playbooks" / "remove.yml").read_text()
    assert "/installed.json" in remove


def test_an_install_is_marked_unfinished_from_its_first_change_to_its_last_step():
    source = _tasks("source.yml")
    names = [t["name"] for t in source]
    (at,) = [n for n, t in enumerate(source) if "installing.yml" in str(t)]
    assert "when" not in source[at]  # also where only the tools or the rules change
    # a refusal before it leaves a working install without a mark; every change to the source is after
    assert names.index("Refuse a tag that does not name the pinned commit") == at - 1
    assert "ansible.builtin.git" in source[at + 1]
    order = [t["ansible.builtin.include_tasks"] for t in _tasks("main.yml")]
    # the wrapper first: one from before the mark would start a run beside it
    assert order.index("release.yml") < order.index("wrapper.yml") < order.index("source.yml")
    changes = ("source.yml", "writable.yml", "venv.yml", "{{ item }}", "rules.yml", "selftest.yml")
    assert min(map(order.index, changes)) == order.index("source.yml")
    (mark,) = _tasks("installing.yml")
    *_, unmark = _tasks("installed.yml")
    marker = "{{ raptor_installing_marker }}"
    assert mark["ansible.builtin.copy"]["dest"] == marker
    assert unmark["ansible.builtin.file"] == {"path": marker, "state": "absent"}
    assert (
        mark["changed_when"] is unmark["changed_when"] is False
    )  # a second converge changes nothing
    assert "/installing" in (MODULE / "playbooks" / "remove.yml").read_text()
    assert any(
        t.get("ansible.builtin.stat", {}).get("path") == marker for t in _flat(_tasks("health.yml"))
    )


@pytest.mark.requires_tool("ansible-playbook")
def test_an_altered_rule_pack_is_named_before_it_is_fetched_again(tmp_path):
    """A stand-in wrapper with the real one's words (test_raptor_sealed.py holds those)."""
    wrapper = tmp_path / "hnx-raptor"
    wrapper.write_text(
        "#!/bin/sh\n"
        '[ "$2" = check ] || { echo fetched; exit 0; }\n'
        'cat "$(dirname "$0")/says" >&2; [ ! -s "$(dirname "$0")/says" ]\n'
    )
    wrapper.chmod(0o755)
    changed, missing = "jwt differs from the content installed", "xss is not in the rule cache"
    for lines, named in (([changed, missing], True), ([missing], False), ([], False)):
        (tmp_path / "says").write_text("".join(f"hnx-raptor: {x}\n" for x in lines))
        r = run_role(tmp_path, str(ROLE), "rules", {"raptor_wrapper_path": str(wrapper)})
        assert r.returncode == 0, r.stdout + r.stderr
        # a full disk in an earlier fetch leaves the same difference as somebody's edit
        said = f"ALTERED since the install, or an earlier fetch broke off: {changed}."
        assert (said in r.stdout) == named, r.stdout
        assert len(re.findall(r"^changed:", r.stdout, re.M)) == bool(lines)
        if named:
            assert r.stdout.index("ALTERED") < r.stdout.index("changed:")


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
