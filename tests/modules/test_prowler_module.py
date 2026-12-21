# SPDX-License-Identifier: Apache-2.0
"""The prowler feature module, ``modules/prowler`` (its README).

* The manifest: a feature (no product block, no slot, no registry row, no conformance), its secret in
  its own namespace, the log pipeline preferred (the findings file spools if it is away), internet
  egress only from its scanner role, one stateful dataset exported before a removal.
* The defaults hold no lab value: no address, no hostname, no account id, one secret reference and no
  value, a pinned scanner version, the weekly calendar (never an interval) and every region scanned.
* The credential reaches the host only through a root-only file written by a task that never logs it.
* A fictional overlay that places it on a guest and grants its egress checks clean and renders
  ``modules.yml`` and ``checks/prowler.yml`` (readiness then health); without the grant it is refused.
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
MODULE = ROOT / "modules" / "prowler"
ROLE = MODULE / "roles" / "prowler"
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]
SLOTS = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
REQUIRED = sorted(s for s, d in SLOTS.items() if d.get("required_in_core"))
MANIFEST = ld.load_yaml(MODULE / "module.yml")
DEFAULTS = ld.load_yaml(ROLE / "defaults" / "main.yml")


def test_the_manifest_is_a_feature_with_its_own_secret_and_internet_egress_only():
    m = MANIFEST
    assert m["kind"] == "feature" and m["id"] == "prowler"
    assert not {"product", "licence", "credentials", "provides"} & set(m)
    assert m["bundle"] == {"id": "soc", "group": "cloud-posture"}
    assert m["identifiers"] == [{"kind": "secret-name", "name": "prowler", "on_remove": "keep"}]
    assert [r["cap"] for r in m["requires"]["capabilities"]] == ["cap:secrets"]
    assert [r["cap"] for r in m["prefers"]["capabilities"]] == ["cap:log-pipeline"]
    assert m["prefers"]["capabilities"][0]["fallback"]["behaviour"]
    assert m["egress"] == [
        {"host": "scanner", "to": ["internet"], "purpose": m["egress"][0]["purpose"]}
    ]
    assert "amazonaws" in m["egress"][0]["purpose"]
    assert [d["id"] for d in m["data"]] == ["state"]
    assert m["lifecycle"]["remove"]["export_first"] is True
    assert "services" not in m["contributes"] and not (MODULE / "registry").exists()
    assert not (MODULE / "conformance").exists()
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == ["prowler"]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))
    assert DEFAULTS["prowler_login_ref"] == m["config"]["aws_credentials"]["default"]
    assert m["config"]["aws_credentials"]["type"] == "secret"
    assert m["config"]["aws_credentials"]["default"] == "secret:prowler/aws-credentials"


def test_every_secret_default_is_a_reference_and_none_is_a_value():
    refs = {k: v for k, v in DEFAULTS.items() if k.endswith("_ref") and v != ""}
    assert refs and all(re.fullmatch(r"secret:[A-Za-z0-9._/-]+", v) for v in refs.values())
    text = (ROLE / "defaults" / "main.yml").read_text()
    assert not re.search(r"AKIA|ASIA|vault_", text)


def test_the_scan_is_weekly_on_the_calendar_never_an_interval():
    assert re.fullmatch(r"Tue .*03:00(:00)? UTC", DEFAULTS["prowler_oncalendar"])
    lines = (ROLE / "templates" / "scan.timer.j2").read_text().splitlines()
    assert any(ln.startswith("OnCalendar=") for ln in lines)
    assert not any(ln.startswith(("OnUnitActiveSec=", "OnBootSec=")) for ln in lines)
    assert any(ln.startswith("Persistent=true") for ln in lines)


def test_the_scan_unit_memory_cap_is_a_variable_that_fits_the_footprint_slice():
    """An all-regions scan peaks past 2 GiB (OOM-killed live at a fixed 2G): the unit's MemoryMax is a
    variable, and its default equals the module's footprint (the slice cap generated from it), so the
    unit cap never exceeds the slice that contains it."""
    unit = (ROLE / "templates" / "scan.service.j2").read_text()
    assert "MemoryMax={{ prowler_memory_max }}" in unit
    (host,) = [h for h in MANIFEST["requires"]["hosts"] if h["role"] == "scanner"]
    assert DEFAULTS["prowler_memory_max"] == f"{host['footprint']['memory_mb'] // 1024}G"
    assert host["footprint"]["memory_mb"] >= 4096


def test_the_defaults_hold_no_address_no_account_and_no_lab_name():
    text = (ROLE / "defaults" / "main.yml").read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert not re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", code)
    assert not re.search(r"\.(casa|local|lan)\b", code)
    assert not re.search(r"\b\d{12}\b", code)  # no AWS account id
    assert re.fullmatch(r"\d+\.\d+\.\d+", DEFAULTS["prowler_version"])  # pinned, not latest
    assert (
        DEFAULTS["prowler_regions"] == []
    )  # all regions: a scanner that skips one is a blind spot
    assert DEFAULTS["prowler_mutelist"] == []  # an exposure is muted by the site, with a reason
    spec = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text())["argument_specs"][
        "main"
    ]["options"]
    assert spec["prowler_logical_id"]["required"] is True


def test_the_credential_is_written_only_by_a_task_that_never_logs_it_and_is_root_only():
    tasks = yaml.safe_load((ROLE / "tasks" / "config.yml").read_text())
    writers = [t for t in tasks if "prowler_login_ref" in yaml.dump(t)]
    assert len(writers) == 1
    (w,) = writers
    assert w["no_log"] is True
    body = w.get("ansible.builtin.template") or w.get("ansible.builtin.copy")
    assert body["mode"] == "0600" and body["owner"] == "root"
    env = (ROLE / "templates" / "prowler.env.j2").read_text()
    assert "no_log" not in env and "vault_" not in env
    assert "AWS_ACCESS_KEY_ID=" in env and "AWS_SECRET_ACCESS_KEY=" in env


def test_the_findings_get_their_own_directory_the_scan_user_owns_and_the_unit_may_write():
    path = DEFAULTS["prowler_findings_path"]
    directory = path.rsplit("/", 1)[0]
    assert directory not in ("", "/var", "/var/log")  # /var/log is root-only: the .tmp rename fails
    spec = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text())["argument_specs"][
        "main"
    ]["options"]
    assert spec["prowler_findings_path"]["default"] == path
    unit = (ROLE / "templates" / "scan.service.j2").read_text()
    rw = [ln for ln in unit.splitlines() if ln.startswith("ReadWritePaths=")]
    assert len(rw) == 1 and "prowler_findings_path | dirname" in rw[0]
    assert "/var/log " not in rw[0] + " " and "prowler_findings_path }}" not in rw[0]
    tasks = yaml.safe_load((ROLE / "tasks" / "config.yml").read_text())
    dirs = [
        t["ansible.builtin.file"]
        for t in tasks
        if "ansible.builtin.file" in t
        and t["ansible.builtin.file"].get("state") == "directory"
        and "prowler_findings_path | dirname" in t["ansible.builtin.file"]["path"]
    ]
    assert len(dirs) == 1
    assert dirs[0]["owner"] == "{{ prowler_user }}"
    assert dirs[0]["mode"] in ("0700", "0750")


def test_the_mutelist_demands_a_reason_and_a_resource_for_every_entry():
    validate = (ROLE / "tasks" / "validate.yml").read_text()
    assert "prowler_mutelist" in validate and "description" in validate
    tpl = (ROLE / "templates" / "mutelist.yaml.j2").read_text()
    assert "Mutelist:" in tpl and "Resources" in tpl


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


def overlay(tmp: Path, grant: bool = True) -> Path:
    lab = tmp / "lab"
    (lab / "guests").mkdir(parents=True)
    reg = ld.load_yaml(ROOT / "examples" / "services.yml")
    reg["hosts"]["agents-1"] = {"address": GUEST, "zone": "mgmt", "role": "agents"}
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
    (lab / "guests" / "agents-1.yml").write_text(
        "# SPDX-License-Identifier: Apache-2.0\n"
        "id: guest:agents-1\nkind: vm\nprovisioning: terraform\nstatus: planned\n"
        "placement: {node: hv-01, vmid: 242, vmid_scheme: freeform}\n"
        "resources:\n  cpu: {cores: 4}\n  memory: {size_mb: 8192}\n"
        "  disks: [{name: rootfs, size_gb: 60, pool: fast}]\n"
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
    sel = {
        "profile": "intel-pilot",
        "hosts": {"agents": {"guest": "guest:agents-1"}},
        "slots": {},
        "features": {"prowler": {"placement": {"scanner": "agents"}}},
        "incumbents": incumbents,
    }
    if grant:
        sel["grants"] = {"egress": {"prowler": {"scanner": ["internet"]}}}
    (lab / "modules.yml").write_text(_dump(sel))
    return tmp


def test_an_overlay_placing_it_on_a_guest_checks_clean_and_renders_its_checks(tmp_path, capsys):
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
        if p["hosts"] == "mod_prowler_scanner"
    ]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith("modules/prowler/roles/prowler")
    assert plays[0]["vars"]["hnx_module_slice"] == "hnx-prowler-scanner.slice"
    checks = yaml.safe_load((dest / "checks" / "prowler.yml").read_text())
    hooks = [
        t["name"].split(":")[0]
        for p in checks
        if p["hosts"] == "mod_prowler_scanner"
        for t in p["tasks"]
    ]
    assert hooks == ["readiness", "health"]


def test_without_the_egress_grant_the_overlay_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path / "ov", grant=False)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code != 0 and "egress" in out


def test_an_owner_hold_stops_the_timer_and_removes_the_shared_record():
    tasks = yaml.safe_load((ROLE / "tasks" / "timer.yml").read_text())
    by_name = {task["name"]: task for task in tasks}
    stop = by_name["Stop and disable the scan timer for the hold"]
    unit = stop["ansible.builtin.systemd_service"]
    assert unit["name"] == "{{ prowler_scan_timer }}"
    assert unit["enabled"] is False and unit["state"] == "stopped"
    assert "prowler_held_reason | length > 0" in stop["when"]
    assert "changed_when" not in stop  # a stop is reported as the change it is
    remove = by_name["Remove the held scan's shared last-run record"]
    assert remove["ansible.builtin.file"]["state"] == "absent"
    assert "prowler_scan_job_record" in remove["ansible.builtin.file"]["path"]
    record_path = (ROLE / "vars" / "main.yml").read_text()
    assert "replace(':', '%3A')" in record_path and "replace('/', '%2F')" in record_path


def test_a_hold_is_lifted_by_normal_timer_convergence_and_health_reports_the_hold():
    config = yaml.safe_load((ROLE / "tasks" / "config.yml").read_text())
    enable = next(
        t["ansible.builtin.systemd_service"]
        for t in config
        if "Enable the timer" in t.get("name", "")
    )
    assert enable["enabled"] is True
    assert enable["state"] == "{{ 'restarted' if prowler_units.changed else 'started' }}"
    enable_task = next(t for t in config if "Enable the timer" in t.get("name", ""))
    assert "prowler_held_reason == ''" in enable_task["when"]
    health = yaml.safe_load((ROLE / "tasks" / "health.yml").read_text())[0]["block"]
    hold = next(t for t in health if "Report the owner hold" in t.get("name", ""))
    assert hold["ansible.builtin.debug"]["msg"] == "prowler held: {{ prowler_held_reason }}"
    assert hold["when"] == "prowler_held_reason | length > 0"
    age = next(t for t in health if "last scan succeeded" in t.get("name", ""))
    assert "prowler_held_reason == ''" in age["when"]


def test_validation_refuses_a_held_reason_with_a_newline():
    text = (ROLE / "tasks" / "validate.yml").read_text()
    assert "prowler_held_reason" in text and "[ -~]{1,200}" in text
    assert "prowler_held_reason == ''" in text
    reason_pattern = re.compile(r"^[ -~]{1,200}\Z")
    assert reason_pattern.fullmatch("owner review")
    assert not reason_pattern.fullmatch("owner hold\nsecond line")
    assert not reason_pattern.fullmatch("x" * 201)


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
