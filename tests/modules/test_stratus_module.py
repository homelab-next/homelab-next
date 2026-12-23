# SPDX-License-Identifier: Apache-2.0
"""The self-validation feature module, ``modules/stratus`` (its README).

* The manifest: a feature (no product block, no slot, no registry row, no conformance), its secret in
  its own namespace, one isolated host role of about 1 vCPU / 2 GB / 10 GB, internet egress from
  that role only, one dataset exported before a removal.
* The defaults hold no lab value: no address, no hostname, no account id, one secret reference and no
  value, a pinned release with a sha256 for each architecture, an empty allowlist, a dedicated
  (non-default) profile.
* The credential reaches the host only through a file written by a task that never logs it, 0600 and
  the service user's; no unit and no timer exist (a run is the operator's).
* A fictional overlay that places it on an isolated guest and grants its egress checks clean and
  renders ``modules.yml`` and ``checks/stratus.yml`` (readiness then health); a guest that is not
  isolated, or no egress grant, is refused.
* The remove playbook refuses while a technique is not cleaned up and keeps the secret.
* role_lint passes the role and the lifecycle playbooks.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
MODULE = ROOT / "modules" / "stratus"
ROLE = MODULE / "roles" / "stratus"
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]
SLOTS = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
REQUIRED = sorted(s for s, d in SLOTS.items() if d.get("required_in_core"))
MANIFEST = ld.load_yaml(MODULE / "module.yml")
DEFAULTS = ld.load_yaml(ROLE / "defaults" / "main.yml")


def test_the_manifest_is_a_feature_on_one_isolated_role_with_internet_egress():
    m = MANIFEST
    assert m["kind"] == "feature" and m["id"] == "stratus"
    assert not {"product", "licence", "credentials", "provides", "slot"} & set(m)
    assert m["identifiers"] == [{"kind": "secret-name", "name": "stratus", "on_remove": "keep"}]
    assert [r["cap"] for r in m["requires"]["capabilities"]] == ["cap:secrets"]
    (host,) = m["requires"]["hosts"]
    assert host["role"] == "server" and host["kind"] == "vm" and host["exposure"] == "isolated"
    assert host["roles"] == ["role:stratus"]
    assert host["footprint"] == {"cpu": 1, "memory_mb": 2048, "disk_gb": 10}
    (egress,) = m["egress"]
    assert egress["host"] == "server" and egress["to"] == ["internet"]
    assert "amazonaws" in egress["purpose"] and "install" in egress["purpose"]
    assert [d["id"] for d in m["data"]] == ["results"]
    assert m["lifecycle"]["remove"]["export_first"] is True
    assert "services" not in m["contributes"] and not (MODULE / "registry").exists()
    assert not (MODULE / "conformance").exists()
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == ["stratus"]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))
    cfg = m["config"]
    assert cfg["aws_credentials"]["type"] == "secret"
    assert cfg["aws_credentials"]["default"] == DEFAULTS["stratus_login_ref"]
    assert cfg["stratus_version"]["default"] == DEFAULTS["stratus_version"]
    assert cfg["allowed_account_id"]["overlay"] == "required"


def test_there_is_no_timer_and_no_unit_a_run_is_the_operators():
    names = sorted(p.name for p in ROLE.rglob("*") if p.is_file())
    assert not [n for n in names if re.search(r"\.(timer|service)(\.j2)?$", n)]
    text = "\n".join(p.read_text() for p in ROLE.rglob("*.yml"))
    assert "systemd" not in text and "OnCalendar" not in text
    assert "timer" not in " ".join(p.name for p in (MODULE / "playbooks").iterdir())


def test_every_secret_default_is_a_reference_and_none_is_a_value():
    assert re.fullmatch(r"secret:[A-Za-z0-9._/-]+", DEFAULTS["stratus_login_ref"])
    text = (ROLE / "defaults" / "main.yml").read_text()
    assert not re.search(r"AKIA|ASIA|vault_", text)


def test_the_defaults_hold_no_address_no_account_and_no_lab_name():
    text = (ROLE / "defaults" / "main.yml").read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert not re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", code)
    assert not re.search(r"\.(casa|local|lan)\b", code)
    assert not re.search(r"\b\d{12}\b", code)  # no AWS account id
    assert DEFAULTS["stratus_allowed_account_id"] == ""  # the site names it
    assert DEFAULTS["stratus_allowed_techniques"] == []  # nothing runnable by default
    assert DEFAULTS["stratus_aws_profile"] != "default"
    assert re.fullmatch(r"\d+\.\d+\.\d+", DEFAULTS["stratus_version"])  # pinned, not latest
    assert set(DEFAULTS["stratus_sha256"]) == {"x86_64", "arm64"}
    assert all(re.fullmatch(r"[0-9a-f]{64}", v) for v in DEFAULTS["stratus_sha256"].values())
    assert len(DEFAULTS["stratus_resource_prefix"]) <= 17


def test_the_argument_specs_cover_every_hook_and_the_pin():
    spec = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text())["argument_specs"]
    for hook in ("main", "health", "readiness", "backup", "restore", "upgrade", "export"):
        assert hook in spec
    opts = spec["main"]["options"]
    assert opts["stratus_logical_id"]["required"] is True
    assert opts["stratus_version"]["default"] == DEFAULTS["stratus_version"]
    assert opts["stratus_sha256"]["default"] == DEFAULTS["stratus_sha256"]
    assert opts["stratus_allowed_techniques"]["default"] == []
    assert opts["stratus_allowed_account_id"]["default"] == ""
    # every default variable has a spec entry and the reverse
    assert set(DEFAULTS) == set(opts) - {"stratus_logical_id"}


def test_the_release_is_fetched_with_its_pinned_sha256_before_it_is_unpacked():
    tasks = yaml.safe_load((ROLE / "tasks" / "install.yml").read_text())
    names = [next(iter(set(t) - {"name", "when", "loop", "loop_control"})) for t in tasks]
    fetch = names.index("ansible.builtin.get_url")
    assert fetch < names.index("ansible.builtin.unarchive")
    body = tasks[fetch]["ansible.builtin.get_url"]
    assert body["checksum"] == "sha256:{{ stratus_sha256[stratus_arch] }}"
    assert "v{{ stratus_version }}" in body["url"]
    validate = (ROLE / "tasks" / "validate.yml").read_text()
    assert "stratus_version is match" in validate and "[0-9a-f]{64}" in validate


def test_the_credential_is_written_only_by_a_task_that_never_logs_it_0600_for_the_service_user():
    tasks = yaml.safe_load((ROLE / "tasks" / "config.yml").read_text())
    writers = [t for t in tasks if "stratus_login_ref" in yaml.dump(t)]
    assert len(writers) == 1
    (w,) = writers
    assert w["no_log"] is True
    body = w["ansible.builtin.template"]
    assert body["mode"] == "0600" and body["owner"] == "{{ stratus_user }}"
    tpl = (ROLE / "templates" / "aws-credentials.j2").read_text()
    assert "[{{ stratus_aws_profile }}]" in tpl and "vault_" not in tpl
    settings = (ROLE / "templates" / "stratus.json.j2").read_text()
    assert "login" not in settings and "secret" not in settings


def test_the_settings_carry_the_guard_inputs_and_the_wrapper_is_installed():
    settings = (ROLE / "templates" / "stratus.json.j2").read_text()
    for key in ("account", "region", "profile", "allowlist", "results_dir", "credentials_file"):
        assert f"'{key}'" in settings
    assert "stratus_allowed_account_id" in settings and "stratus_allowed_techniques" in settings


def test_remove_refuses_while_standing_and_keeps_the_secret():
    text = (MODULE / "playbooks" / "remove.yml").read_text()
    tasks = yaml.safe_load(text)[0]["tasks"]
    names = [t["name"] for t in tasks]
    refuse = next(i for i, n in enumerate(names) if n.startswith("Refuse while"))
    export = next(i for i, n in enumerate(names) if n.startswith("Export"))
    delete = next(i for i, n in enumerate(names) if n.startswith("Remove the wrapper"))
    assert refuse < export < delete
    assert "--check-clean" in text
    assert "state: absent" in text
    assert "hnx_secret" not in text and "secret" in text.lower()  # kept, and says so
    paths = tasks[delete]["loop"]
    assert not any("results" in p or "data_root" in p for p in paths)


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
    reg["hosts"]["validation-1"] = {"address": GUEST, "zone": "mgmt", "role": "validation"}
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
    (lab / "guests" / "validation-1.yml").write_text(
        "# SPDX-License-Identifier: Apache-2.0\n"
        "id: guest:validation-1\nkind: vm\nprovisioning: terraform\nstatus: planned\n"
        "placement: {node: hv-01, vmid: 244, vmid_scheme: freeform}\n"
        "resources:\n  cpu: {cores: 1}\n  memory: {size_mb: 2048}\n"
        "  disks: [{name: rootfs, size_gb: 10, pool: fast}]\n"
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
    host = {"guest": "guest:validation-1"}
    if isolated:
        host["isolated"] = True
    sel = {
        "profile": "intel-pilot",
        "hosts": {"validation": host},
        "slots": {},
        "features": {"stratus": {"placement": {"server": "validation"}}},
        "incumbents": incumbents,
    }
    if grant:
        sel["grants"] = {"egress": {"stratus": {"server": ["internet"]}}}
    (lab / "modules.yml").write_text(_dump(sel))
    return tmp


def test_an_overlay_placing_it_on_an_isolated_guest_checks_clean_and_renders_its_checks(
    tmp_path, capsys
):
    ov = overlay(tmp_path / "ov")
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
        if p["hosts"] == "mod_stratus_server"
    ]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith("modules/stratus/roles/stratus")
    checks = yaml.safe_load((dest / "checks" / "stratus.yml").read_text())
    hooks = [
        t["name"].split(":")[0]
        for p in checks
        if p["hosts"] == "mod_stratus_server"
        for t in p["tasks"]
    ]
    assert hooks == ["readiness", "health"]


def test_a_guest_that_is_not_isolated_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path / "ov", isolated=False)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code != 0
    assert "stratus/server" in out and "isolated" in out, out


def test_without_the_egress_grant_the_overlay_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path / "ov", grant=False)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code != 0 and "egress" in out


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
