# SPDX-License-Identifier: Apache-2.0
"""The contained sample-analysis feature module, ``modules/cape`` (its README).

* The manifest: a feature (no product, no slot), one isolated host role of 16 vCPU / 64 GB / 500 GB,
  install-time internet egress declared optional and bounded, one dataset exported before a removal,
  no registry row, no public route; the secrets are ``secret:`` references of its own namespace.
* The defaults hold no lab value: no address, no hostname, the commit pinned, the web UI on the
  guest's own address, the analysis network with no route out.
* The nested-virtualization pre-check refuses without a /dev/kvm (and without the CPU flag) using
  fakes, and passes with them; it never touches a hypervisor.
* The rendered network has no ``<forward>`` unless the site chose nat; the rendered configuration
  binds to the guest address; the analysis guest uses the site's image.
* A fictional overlay that places it on an isolated guest checks clean and renders ``modules.yml``
  and ``checks/cape.yml``; a guest that is not isolated is refused.
* role_lint passes the role and the lifecycle playbooks.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import types
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from tests.roles.rolerun import run_role

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
MODULE = ROOT / "modules" / "cape"
ROLE = MODULE / "roles" / "cape"
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]
SLOTS = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
REQUIRED = sorted(s for s, d in SLOTS.items() if d.get("required_in_core"))
MANIFEST = ld.load_yaml(MODULE / "module.yml")
DEFAULTS = ld.load_yaml(ROLE / "defaults" / "main.yml")
SPEC = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text())["argument_specs"]
GW = ".".join(["198", "51", "100", "1"])  # a documentation-range address
PIN = "c99e12b0e9ceaf7297bf1038c310b410bc2ffad6"


def test_the_manifest_is_a_feature_on_one_isolated_role_with_bounded_install_egress():
    m = MANIFEST
    assert m["kind"] == "feature" and m["id"] == "cape"
    assert not {"product", "licence", "credentials", "provides", "bundle"} & set(m)
    assert m["identifiers"] == [{"kind": "secret-name", "name": "cape", "on_remove": "keep"}]
    assert [r["cap"] for r in m["requires"]["capabilities"]] == ["cap:secrets"]
    hosts = m["requires"]["hosts"]
    assert [h["role"] for h in hosts] == ["server"]
    assert hosts[0]["kind"] == "vm" and hosts[0]["exposure"] == "isolated"
    assert hosts[0]["footprint"] == {"cpu": 16, "memory_mb": 65536, "disk_gb": 500}
    assert hosts[0]["roles"] == ["role:cape"]
    assert "nested virtualization" in hosts[0]["purpose"]
    egress = m["egress"]
    assert len(egress) == 1 and egress[0]["host"] == "server"
    assert egress[0]["to"] == ["internet"] and egress[0]["optional"] is True
    assert "install" in egress[0]["purpose"] and "none" in egress[0]["purpose"]
    assert [d["id"] for d in m["data"]] == ["results"]
    assert m["lifecycle"]["remove"]["export_first"] is True
    assert "services" not in m["contributes"] and not (MODULE / "registry").exists()
    assert not (MODULE / "conformance").exists()
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == ["cape"]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))


def test_the_config_keys_match_the_role_defaults():
    cfg = MANIFEST["config"]
    assert cfg["cape_source_ref"]["default"] == PIN == DEFAULTS["cape_source_ref"]
    assert cfg["cape_admin_login_ref"]["default"] == DEFAULTS["cape_admin_login_ref"]
    assert cfg["cape_db_login_ref"]["default"] == DEFAULTS["cape_db_login_ref"]
    assert cfg["cape_admin_login_ref"]["type"] == cfg["cape_db_login_ref"]["type"] == "secret"
    assert cfg["cape_analysis_egress"]["default"] == "none" == DEFAULTS["cape_analysis_egress"]
    for key in ("cape_analysis_disk_path", "cape_analysis_gateway", "cape_analysis_guest_ip"):
        assert cfg[key]["overlay"] == "required" and key not in DEFAULTS
        assert SPEC["main"]["options"][key]["required"] is True


def test_every_secret_default_is_a_reference_and_none_is_a_value():
    refs = {k: v for k, v in DEFAULTS.items() if k.endswith("_login_ref")}
    assert len(refs) == 3
    assert all(re.fullmatch("secret" + r":cape/[a-z-]+", v) for v in refs.values())
    secretish = [k for k in DEFAULTS if re.search(r"pass|token|key|salt", k) and k not in refs]
    assert secretish == [], secretish


def test_the_defaults_hold_no_address_and_no_lab_name_and_contain_the_analysis_network():
    text = (ROLE / "defaults" / "main.yml").read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", code):
        assert ip == "0.0.0.0", ip
    assert not re.search(r"\.(casa|local|lan)\b", code)
    assert DEFAULTS["cape_bind"] == "{{ ansible_host }}"
    assert DEFAULTS["cape_analysis_egress"] == "none"
    assert DEFAULTS["cape_analysis_create_snapshot"] is True
    assert SPEC["main"]["options"]["cape_logical_id"]["required"] is True
    assert SPEC["main"]["options"]["cape_analysis_egress"]["choices"] == ["none", "nat"]
    for hook in ("main", "health", "readiness", "backup", "restore", "upgrade", "export"):
        assert hook in SPEC
    assert SPEC["upgrade"]["options"]["cape_target_ref"]["required"] is True


def test_the_commit_pin_is_forty_hex_and_the_checkout_is_verified_against_it():
    assert re.fullmatch("[0-9a-f]{40}", DEFAULTS["cape_source_ref"])
    install = (ROLE / "tasks" / "install.yml").read_text()
    assert "rev-parse" in install and "cape_head.stdout | trim == cape_source_ref" in install
    assert DEFAULTS["cape_source_repository"] == "https://github.com/kevoreilly/CAPEv2.git"


def test_upstreams_installers_run_with_the_database_password_only_in_a_removed_file():
    install = (ROLE / "tasks" / "install.yml").read_text()
    assert "installer/kvm-qemu.sh" in install and "installer/cape2.sh" in install
    assert "cape-config.j2" in install and "state: absent" in install
    assert (ROLE / "templates" / "cape-config.j2").read_text().count("hnx_secret") == 1


def _text(rel: str) -> str:
    return (ROLE / rel).read_text()


def test_the_web_ui_and_api_bind_to_the_guest_address_only():
    env = _text("templates/cape-web.env.j2")
    assert "GRANIAN_HOST={{ cape_bind }}" in env and "0.0.0.0" not in env
    validate = _text("tasks/validate.yml")
    assert "cape_bind != '0.0.0.0'" in validate
    assert "http://{{ cape_bind }}:{{ cape_web_port }}" in _text("templates/api.conf.j2")
    web = _text("templates/web.conf.j2")
    assert "anon_viewable = no" in web and "[registration]\nenabled = no" in web


def test_the_rendered_analysis_network_has_no_route_out_unless_the_site_chose_nat():
    jinja2 = pytest.importorskip("jinja2")
    tpl = jinja2.Template(_text("templates/libvirt-network.xml.j2"))
    base = {
        "cape_analysis_network_name": "n",
        "cape_analysis_bridge": "virbr1",
        "cape_analysis_gateway": GW,
        "cape_analysis_prefix": 24,
    }
    none = tpl.render(cape_analysis_egress="none", **base)
    assert "<forward" not in none and f"address='{GW}' prefix='24'" in none
    assert "<dhcp" not in none
    assert "<forward mode='nat'/>" in tpl.render(cape_analysis_egress="nat", **base)
    assert "net-dumpxml" in _text("tasks/network_reach.yml")
    routing = _text("templates/routing.conf.j2")
    assert "route = none" in routing and "internet = none" in routing


def test_the_rendered_guest_uses_the_sites_image_in_place_on_the_analysis_network():
    jinja2 = pytest.importorskip("jinja2")
    xml = jinja2.Template(_text("templates/libvirt-domain.xml.j2")).render(
        cape_analysis_domain="g", cape_analysis_memory_mb=4096, cape_analysis_vcpus=2,
        cape_analysis_disk_path="/srv/images/analysis.qcow2", cape_analysis_disk_bus="sata",
        cape_analysis_network_name="n", cape_analysis_nic_model="e1000",
    )  # fmt: skip
    assert "<source file='/srv/images/analysis.qcow2'/>" in xml
    assert xml.count("<interface") == 1 and "<source network='n'/>" in xml
    assert "listen='localhost'" in xml  # the console is on the loopback of the guest only
    text = "\n".join(p.read_text() for p in ROLE.rglob("*.yml"))
    # never downloads an OS: its one download is the installer's source archives, at their checksums
    assert not re.search(r"https?://\S*\.(qcow2|iso|vhd|img)\b|\bcurl\b.*\.(qcow2|iso|vhd)", text)
    assert text.count("ansible.builtin.get_url:") == 1 == text.count('checksum: "sha256:')


# ----------------------------------------------------------------------------- libvirt's own network

VIRSH = """#!/bin/sh
# a stand-in for virsh with one network, `default`; its two states are two files
cd "$NET_STATE"
shift 2
case "$1 $2 $3" in
  "net-list --all ")
    [ -e up ] && a=active || a=inactive
    [ -e boot ] && b=yes || b=no
    printf ' Name            State      Autostart   Persistent\n%s\n' -----------------------------
    printf ' %-15s %-10s %-11s yes\n' cape-analysis active yes
    [ -e gone ] || printf ' %-15s %-10s %-11s yes\n' default "$a" "$b" ;;
  "net-destroy default ") [ -e stuck ] || rm up ;;
  "net-autostart default --disable") rm boot ;;
  *) echo "unexpected: $*" >&2; exit 9 ;;
esac
echo "$*" >>calls
"""


def _default_network(tmp_path, *state, fix):
    (tmp_path / "bin").mkdir(exist_ok=True)
    (tmp_path / "bin" / "virsh").write_text(VIRSH)
    (tmp_path / "bin" / "virsh").chmod(0o755)
    for name in state:
        (tmp_path / name).write_text("")
    env = {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "NET_STATE": str(tmp_path)}
    work = tmp_path / "run"
    work.mkdir()
    out = run_role(work, str(ROLE), "default_network", {"cape_default_network_fix": fix}, env=env)
    calls = (tmp_path / "calls").read_text().splitlines()
    return out, [c for c in calls if not c.startswith("net-list")]


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "state, calls",
    [
        (["up", "boot"], ["net-destroy default", "net-autostart default --disable"]),
        (["boot"], ["net-autostart default --disable"]),
        ([], []),
        (["gone"], []),
    ],
)
def test_the_install_takes_libvirts_own_network_down_and_touches_no_other(tmp_path, state, calls):
    out, did = _default_network(tmp_path, *state, fix=True)
    assert out.returncode == 0, out.stdout + out.stderr
    assert did == calls and not (tmp_path / "up").exists() and not (tmp_path / "boot").exists()


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "state, fix", [(["up"], False), (["boot"], False), (["up", "stuck"], True)]
)
def test_a_default_network_that_is_up_fails_the_check_and_the_check_changes_nothing(
    tmp_path, state, fix
):
    out, did = _default_network(tmp_path, *state, fix=fix)
    assert out.returncode != 0 and "it routes out of this guest" in " ".join(out.stdout.split())
    assert bool(did) == fix and (tmp_path / state[0]).exists()


def test_the_default_network_is_judged_unless_the_site_keeps_it():
    assert DEFAULTS["cape_default_network_off"] is True
    for tasks in ("tasks/libvirt.yml", "tasks/health.yml"):
        after = _text(tasks).split("include_tasks: default_network.yml", 1)[1]
        assert "when: cape_default_network_off | bool" in after[:200]
    assert "fix: true" not in _text("tasks/health.yml")


# ----------------------------------------------------------------------------- a guest the site defined

GUEST_VIRSH = """#!/bin/sh
# a stand-in for virsh with one guest; whether it is defined and has its snapshot are two files
cd "$GUEST_STATE"
shift 2
echo "$*" >>calls
case "$1" in
  dominfo) [ -e defined ] ;;
  snapshot-list) [ ! -e snapshot ] || echo hnx-clean ;;
  *) exit 0 ;;
esac
"""


def _guest(tmp_path, *state, managed, check=False):
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "virsh").write_text(GUEST_VIRSH)
    (tmp_path / "bin" / "virsh").chmod(0o755)
    for name in state:
        (tmp_path / name).write_text("")
    env = {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}", "GUEST_STATE": str(tmp_path)}
    work = tmp_path / "run"
    work.mkdir()
    values = {**DEFAULTS, "cape_data_root": str(work), "cape_analysis_disk_path": "/srv/a.qcow2"}
    values["cape_analysis_domain_managed"] = managed
    out = run_role(work, str(ROLE), "guest", values, env=env, check=check)
    calls = (tmp_path / "calls").read_text().splitlines()
    return out, {c.split()[0] for c in calls}, work / "analysis-domain.xml"


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "state, refusal",
    [
        (["defined", "snapshot"], None),
        ([], "is not defined on this host"),
        (["defined"], "has no snapshot named hnx-clean"),
    ],
)
def test_a_guest_the_site_defined_is_only_read(tmp_path, state, refusal):
    out, verbs, xml = _guest(tmp_path, *state, managed=False)
    said = " ".join(out.stdout.split())
    assert (out.returncode == 0) is (refusal is None), out.stdout + out.stderr
    assert refusal is None or refusal in said
    assert verbs <= {"dominfo", "snapshot-list"} and not xml.exists()


@pytest.mark.requires_tool("ansible-playbook")
def test_check_mode_says_that_an_existing_guest_would_be_redefined(tmp_path):
    out, verbs, _ = _guest(tmp_path, "defined", "snapshot", managed=True, check=True)
    assert out.returncode == 0, out.stdout + out.stderr
    assert "would run virsh define over it" in " ".join(out.stdout.split())
    assert verbs == {"dominfo", "snapshot-list"}


def test_removal_leaves_a_guest_the_site_defined():
    tasks = yaml.safe_load((MODULE / "playbooks" / "remove.yml").read_text())[0]["tasks"]
    mine = [t for t in tasks if "cape_analysis_domain" in str(t.get("ansible.builtin.command"))]
    assert len(mine) == 2
    assert {t["when"] for t in mine} == {"cape_analysis_domain_managed | default(true) | bool"}


# ----------------------------------------------------------------------------- nested virtualization


def _kvm_vars(tmp: Path, device: bool, flags: str | None) -> dict:
    dev = tmp / "kvm"
    if device:
        dev.write_text("")
    info = tmp / "cpuinfo"
    info.write_text(f"processor\t: 0\nflags\t\t: {flags}\n" if flags is not None else "")
    return {"cape_kvm_device": str(dev), "cape_cpuinfo_path": str(info)}


def _kvm(tmp_path, **kw):
    work = tmp_path / "run"
    work.mkdir()
    return run_role(work, str(ROLE), "kvm_check", _kvm_vars(tmp_path, **kw))


@pytest.mark.requires_tool("ansible-playbook")
def test_the_kvm_precheck_refuses_without_the_device_and_says_who_to_ask(tmp_path):
    out = _kvm(tmp_path, device=False, flags="fpu vmx sse")
    text = out.stdout + out.stderr
    assert out.returncode != 0
    assert "cannot run a KVM analysis guest" in text and "ADR-0012" in text
    assert "ask the host's owner" in text.replace("\n", " ")


@pytest.mark.requires_tool("ansible-playbook")
def test_the_kvm_precheck_refuses_without_the_cpu_flag(tmp_path):
    out = _kvm(tmp_path, device=True, flags="fpu sse avx")
    assert out.returncode != 0
    assert "cannot run a KVM analysis guest" in out.stdout + out.stderr


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("flag", ["vmx", "svm"])
def test_the_kvm_precheck_passes_with_the_device_and_either_flag(tmp_path, flag):
    out = _kvm(tmp_path, device=True, flags=f"fpu {flag} sse")
    assert out.returncode == 0, out.stdout + out.stderr


def test_the_precheck_only_reads_and_the_role_touches_no_hypervisor_setting():
    check = _text("tasks/kvm_check.yml")
    assert "ansible.builtin.stat" in check and "ansible.builtin.slurp" in check
    assert "modprobe" not in check and "kvm_intel" not in check.replace("(vmx|svm)", "")
    text = "\n".join(p.read_text() for p in (ROLE / "tasks").glob("*.yml"))
    assert not re.search(r"\b(qm|pct|pvesh|modprobe)\b", text)
    # readiness and main both run it before anything is installed
    assert "kvm_check.yml" in _text("tasks/readiness.yml")
    main = _text("tasks/main.yml")
    assert main.index("kvm_check.yml") < main.index("install.yml")


# ----------------------------------------------------------------------------- the AssemblyLine interface


def test_the_api_is_open_to_the_listed_clients_only_and_to_the_guest_by_default():
    assert DEFAULTS["cape_api_allowed_sources"] == []
    opt = SPEC["main"]["options"]["cape_api_allowed_sources"]
    assert opt["type"] == "list" and opt["elements"] == "str" and opt["default"] == []
    jinja2 = pytest.importorskip("jinja2")
    tpl = jinja2.Template(_text("templates/cape-api-filter.nft.j2"))
    base = {"cape_web_port": 8000, "cape_bind": GW}
    alone = tpl.render(cape_api_allowed_sources=[], **base)
    assert f"ip saddr != {{ {GW} }} drop" in alone and "tcp dport 8000" in alone
    other = ".".join(["198", "51", "100", "7"])
    both = tpl.render(cape_api_allowed_sources=[other], **base)
    assert f"{GW}, {other}" in both
    assert "cape_api_allowed_sources | reject('match', cape_ipv4_pattern)" in _text(
        "tasks/validate.yml"
    )
    assert "cape-api-filter" in _text("tasks/health.yml")
    assert _text("tasks/services.yml").index("cape-api-filter") < _text("tasks/services.yml").index(
        "Enable the sandbox"
    )


def test_the_api_client_token_comes_from_the_secret_store_and_is_never_printed():
    assert DEFAULTS["cape_api_client_login_ref"] == "secret:cape/api-token"
    assert MANIFEST["config"]["cape_api_client_login_ref"]["type"] == "secret"
    assert "token_auth_enabled = yes" in _text("templates/api.conf.j2")
    # AssemblyLine asks CAPE for the machine by a tag: its own name
    assert "tags = {{ cape_analysis_domain }}" in _text("templates/kvm.conf.j2")
    # the lite report is what AssemblyLine downloads
    assert "[litereport]\nenabled = yes" in _text("templates/reporting.conf.j2")
    assert "behavior_keys_to_copy = processes processtree summary" in _text(
        "templates/reporting.conf.j2"
    )
    # the throttle a token meets is its user's own profile value, set from the same variable
    web = _text("tasks/web.yml")
    assert 'profile.subscription = os.environ["CAPE_API_RATELIMIT"]' in web
    assert 'CAPE_API_RATELIMIT: "{{ cape_api_ratelimit }}"' in web
    # the subscription limit is the one a token meets: both are raised
    for limit in ("default_user_ratelimit", "default_subscription_ratelimit"):
        assert f"{limit} = {{{{ cape_api_ratelimit }}}}" in _text("templates/api.conf.j2")
    # what AssemblyLine's CAPE service calls (upstream ships them off): on, behind the token
    import configparser

    api = configparser.ConfigParser()
    api.read_string(
        _text("templates/api.conf.j2").split("\n", 2)[2].replace("{{", "").replace("}}", "")
    )
    for section in ("machinelist", "cuckoostatus", "taskdelete"):
        assert api[section]["enabled"] == "yes" and api[section]["auth_only"] == "yes", section
    web = _text("tasks/web.yml")
    block = web[web.index("REST API client's token") : web.index("API access filter")]
    assert "hnx_secret" in block and "no_log: true" in block
    assert "AssemblyLine" in MANIFEST["description"] and "alone" in MANIFEST["description"]
    readme = (MODULE / "README.md").read_text()
    assert "## Used by AssemblyLine" in readme and "/apiv2/tasks/create/file/" in readme
    assert "Authorization: Token" in readme
    assert not any("assemblyline" in str(r) for r in MANIFEST["requires"].get("capabilities", []))


# ----------------------------------------------------------------------------- overlay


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
        "resources:\n  cpu: {cores: 16}\n  memory: {size_mb: 65536}\n"
        "  disks: [{name: rootfs, size_gb: 500, pool: fast}]\n"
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
        "features": {"cape": {"placement": {"server": "range"}}},
        "incumbents": incumbents,
    }
    if grant:
        sel["grants"] = {"egress": {"cape": {"server": ["internet"]}}}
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
        if p["hosts"] == "mod_cape_server"
    ]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith("modules/cape/roles/cape")
    assert plays[0]["vars"]["hnx_module_slice"] == "hnx-cape-server.slice"
    checks = yaml.safe_load((dest / "checks" / "cape.yml").read_text())
    hooks = [
        t["name"].split(":")[0]
        for p in checks
        if p["hosts"] == "mod_cape_server"
        for t in p["tasks"]
    ]
    assert hooks == ["readiness", "health"]


def test_a_guest_that_is_not_isolated_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path / "ov", isolated=False, grant=False)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code != 0
    assert "cape/server" in out and "isolated" in out, out
    code = mcli.main(["render", *_args(ov), "--out", str(tmp_path / "out")])
    assert code != 0, capsys.readouterr().out


def test_a_grant_of_the_internet_to_the_role_is_listed_not_implied(tmp_path, capsys):
    # the optional install-time egress is a per-site opt-in: a site that lists it gets it, and the
    # selection stays valid either way (a grant to an unknown target would be refused)
    ov = overlay(tmp_path / "ov", grant=True)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code == 0, out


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


def test_what_the_installer_builds_is_checked_before_it_runs():
    install = _text("tasks/install.yml")
    assert install.index("cape_source_archives") < install.index('installer/kvm-qemu.sh"')
    assert 'checksum: "sha256:{{ item.sha256 }}"' in install
    for a in DEFAULTS["cape_source_archives"]:
        assert re.fullmatch("[0-9a-f]{64}", a["sha256"]) and a["url"].startswith("https://")
        # the installer uses an archive that is already in /tmp only under its own name for it
        assert re.fullmatch(r"(qemu|libvirt)-\d+\.\d+\.\d+\.tar\.xz", a["url"].rsplit("/", 1)[1])
    assert (
        SPEC["main"]["options"]["cape_source_archives"]["default"]
        == DEFAULTS["cape_source_archives"]
    )


def test_the_signature_set_is_one_commit_and_an_empty_one_is_refused():
    assert re.fullmatch("[0-9a-f]{40}", DEFAULTS["cape_community_ref"])
    assert DEFAULTS["cape_update_proxy"] == ""
    tasks = yaml.safe_load(_text("tasks/community.yml"))
    block = tasks[1]["block"]
    names = [t["name"] for t in block]
    assert names.index("Refuse an empty signature set") < names.index(
        "Record the signature set that is installed"
    )
    argv = block[0]["ansible.builtin.command"]["argv"]
    assert "cape_community_ref" in argv and "--proxy" in argv
    main = _text("tasks/main.yml")
    assert main.index("install.yml") < main.index("community.yml") < main.index("services.yml")


def test_documents_that_deadlock_the_monitor_have_their_own_settings_and_upstream_is_the_default():
    jinja2 = pytest.importorskip("jinja2")
    assert DEFAULTS["cape_analysis_office_exclude_apis"] == ""
    assert DEFAULTS["cape_analysis_pdf_unmonitored"] is False
    tasks = (ROLE / "tasks" / "config.yml").read_text()
    # off means removed, not left behind
    assert "when: cape_analysis_office_exclude_apis | length == 0" in tasks
    assert "when: not (cape_analysis_pdf_unmonitored | bool)" in tasks
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(ROLE / "templates")))
    env.filters["to_json"] = __import__("json").dumps
    office = env.get_template("package-office.py.j2").render(
        cape_analysis_office_exclude_apis="A,B"
    )
    pdf = env.get_template("package-pdf.py.j2").render()
    # the hooks only call into the guest, so here they are compiled and read; their counting is run below
    for source in (office, pdf):
        compile(source, "hook", "exec")
        assert (
            "keep_events(package, target)" in source
            and 'upload_to_host(out, "aux/hnx-events.xml")' in source
        )
    assert 'package.options.setdefault("exclude-apis", "A,B")' in office
    # Office dies some seconds in when sleeps are fast-forwarded, which clients ask for on every task: overruled
    assert 'package.options["force-sleepskip"] = "0"' in office and "force-sleepskip" not in pdf
    assert "    stop_simulated_user()\n" in office and "stop_simulated_user" not in pdf
    assert "    open_whatever_the_extension()\n" in office
    assert (
        'package.options["free"] = "yes"' in pdf and "free" not in office.split("def configure")[1]
    )


def _hook(monkeypatch, template="package-events.j2", **values):
    """A package's hook (by default the part both share), loaded outside a guest."""
    jinja2 = pytest.importorskip("jinja2")
    results = types.ModuleType("lib.common.results")
    results.upload_to_host = lambda *a: None
    for name in ("lib", "lib.common"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    monkeypatch.setitem(sys.modules, "lib.common.results", results)
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(ROLE / "templates")))
    env.filters["to_json"] = json.dumps
    space = {}
    exec(compile(env.get_template(template).render(**values), "hook", "exec"), space)
    return space


def test_a_document_counts_as_opened_only_when_a_reader_names_it_in_a_window(monkeypatch):
    shows = _hook(monkeypatch)["shows"]
    target = r"C:\Temp\Invoice-77.docx"
    assert shows(target, [("winword.exe", "invoice-77 - Word")])
    assert shows(target, [("acrobat.exe", "Invoice-77.pdf - Adobe Acrobat Reader (64-bit)")])
    # the program alone, its error box, or the folder that holds the file are not the document
    assert not shows(target, [("winword.exe", "Word"), ("explorer.exe", "invoice-77")])


def test_the_kept_events_say_what_the_reader_started_and_where_it_connected(monkeypatch):
    summary = _hook(monkeypatch)["summary"]

    def event(number, **data):
        fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
        return f"<Event x><System><EventID>{number}</EventID></System>{fields}</Event>"

    def start(program, pid, parent):
        path = "C:\\x\\" + program
        return event(4688, NewProcessName=path, NewProcessId=hex(pid), ProcessId=hex(parent))

    xml = "".join(
        [
            start("Acrobat.exe", 10, 1),
            start("cmd.exe", 11, 10),
            start("powershell.exe", 12, 11),
            start("notepad.exe", 13, 1),
            event(5156, ProcessID=12, DestAddress="elsewhere"),
            event(5157, ProcessID=10, DestAddress="::1"),
            event(5156, ProcessID=13, DestAddress="elsewhere"),
            event(1116),
        ]
    )
    assert summary(xml) == "started=cmd.exe:1,powershell.exe:1 connections=1 defender=1"
    assert summary("") == "started=none connections=0 defender=0"


def test_the_simulated_user_is_stopped_for_office_and_nothing_else(monkeypatch):
    hook = _hook(monkeypatch, "package-office.py.j2", cape_analysis_office_exclude_apis="A")

    class Human(threading.Thread):
        do_run = True

    class Screenshots(Human):
        pass

    threads = [Human(), Screenshots()]
    monkeypatch.setattr(threading, "enumerate", lambda: threads)
    hook["stop_simulated_user"]()
    assert [thread.do_run for thread in threads] == [False, True]
