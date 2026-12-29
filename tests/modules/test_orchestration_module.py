# SPDX-License-Identifier: Apache-2.0
"""The orchestration provider module, ``modules/orchestration`` (README.md beside the manifest).

* The public tree loads clean, and the module's ``roles/`` holds only its one contributed role.
* The manifest declares only an optional egress to the status hub and the row an example public name (no route without the grant); the row's metrics credential, the
  credentials the manifest lists and the role's default references are one set; the row's port is
  the role's default.
* A fictional overlay that places it on a guest (every other required core slot an incumbent)
  passes ``hnx modules check --overlay`` and renders ``modules.yml`` and its checks on
  ``mod_orchestration_server``; a registry row that differs from the module's, a guest without the
  ``base`` baseline and an orchestration slot answered by both the module and an incumbent are
  refused.
* The conformance target binds the shared adapter exactly as the repository's own controller target
  does (which CI runs strict, with fault injection, on the same binary), the slot's declared
  features are the adapter's, and the orchestration suite's checks that need no fault hook pass on
  the repository's controller through the module's target file.
* Nothing in the module names a private address or an operator's workstation.
* role_lint passes the role and the lifecycle playbooks.
"""

from __future__ import annotations

import copy
import dataclasses
import grp
import json
import os
import pwd
import re
import shutil
import subprocess
import sys
from pathlib import Path

import jinja2
import pytest
import yaml

from conformance.suites import orchestration as orch_suite
from homelabnext.conform.runner import claimed_checks
from homelabnext.conform.target import load_target, make_factory
from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from tests.conform.controller_rig import controller_binary, harness, live_controller
from tests.modules.play_vars import without_footprint

__all__ = ["controller_binary"]  # the session fixture, imported for its test

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "orchestration"
ROLE = MODULE / "roles" / "orchestration"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
LOOP = ".".join(["127", "0", "0", "1"])
GUEST = ".".join(["192", "0", "2", "40"])  # a documentation-range guest address
REQUIRED = sorted(
    s for s, d in ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"].items()
    if d.get("required_in_core")
)  # fmt: skip


class _NoAliases(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def _dump(doc) -> str:
    return yaml.dump(doc, Dumper=_NoAliases, sort_keys=False)


def bound_row() -> dict:
    """The module's row as the overlay copies it: the instance's name, the guest as host and the
    product's version."""
    row = ld.load_yaml(MODULE / "registry" / "services.yml")["services"]["orchestration"]
    version = str(ld.load_yaml(MODULE / "module.yml")["product"]["version"])
    return {**copy.deepcopy(row), "host": "agents-1", "version": version}


def overlay(tmp: Path) -> Path:
    """A fictional overlay adopting the module: the example registry with the example's own
    orchestration row replaced by the bound one (and a row for each required core slot it has none
    for), one guest, and a selection placing the module on it with every other required core slot
    an incumbent."""
    lab = tmp / "lab"
    (lab / "guests").mkdir(parents=True)
    reg = ld.load_yaml(ROOT / "examples" / "services.yml")
    reg["hosts"]["agents-1"] = {"address": GUEST, "zone": "mgmt", "role": "apps"}
    reg["services"].pop("orchestrator")
    reg["services"]["agent-jobs"] = bound_row()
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
        "placement: {node: hv-01, vmid: 241, vmid_scheme: freeform}\n"
        "resources:\n  cpu: {cores: 2}\n  memory: {size_mb: 4096}\n"
        "  disks: [{name: rootfs, size_gb: 32, pool: fast}]\n"
        "image: {logical: debian-13-cloudinit, kind: template-clone, os_type: linux-6}\n"
        "cloudinit: {user: ansible, ssh_authorized_keys: [operator]}\n"
        f"network: {{zone: mgmt, ip: {GUEST}}}\n"
        "capability: cap:orchestration\nbackup: {policy: none}\n"
        "owners: {primary: platform-team}\nbaseline: {names: [base]}\n"
    )
    rows = {n: r["capability"] for n, r in reg["services"].items()}
    incumbents = {
        slot: {"service": next(n for n, c in rows.items() if c == slot), "why": "fictional"}
        for slot in REQUIRED
        if slot != "orchestration"
    }
    sel = {
        "profile": "orchestration-pilot",
        "hosts": {"agents": {"guest": "guest:agents-1"}},
        "slots": {"orchestration": [{"provider": "orchestration", "instance": "agent-jobs",
                                     "placement": {"server": "agents"}}]},
        "incumbents": incumbents,
        "grants": {"public_routes": {"orchestration": ["orchestration"]}},
    }  # fmt: skip
    (lab / "modules.yml").write_text(_dump(sel))
    return tmp


def _args(ov: Path) -> list[str]:
    return ["--root", str(ROOT), "--overlay", str(ov),
            "--keyring", str(ROOT / "examples" / "keyring" / "keyring.json"),
            "--mcp-catalog", str(ROOT / "examples" / "mcp")]  # fmt: skip


def _check(ov: Path, capsys) -> tuple[int, str]:
    code = mcli.main(["check", *_args(ov)])
    return code, capsys.readouterr().out


# ----------------------------------------------------------------------------- the public tree


@pytest.mark.static
def test_the_public_tree_loads_clean(capsys):
    code = mcli.main(["check", "--root", str(ROOT)])
    out = capsys.readouterr().out
    assert code == 0, out
    public = sum(1 for p in (ROOT / "modules").iterdir() if (p / "module.yml").is_file())
    assert out.rstrip().endswith(f"{public} module(s), 0 problem(s)")


@pytest.mark.static
def test_roles_holds_only_the_contributed_role():
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == ["orchestration"]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))
    manifest = ld.load_yaml(MODULE / "module.yml")
    assert [c["file"] for c in manifest["contributes"]["roles"]] == ["roles/orchestration"]


def test_the_manifest_has_only_optional_egress_and_the_row_no_public_route():
    manifest = ld.load_yaml(MODULE / "module.yml")
    # no route is owed: each entry is a per-site option, the live agent view (status hub) and the
    # memory passes' timer's page (notify)
    assert manifest["egress"] == [
        {"host": "server", "to": [to], "optional": True, "purpose": entry["purpose"]}
        for to, entry in zip(("svc:status-hub", "svc:notify"), manifest["egress"], strict=True)
    ]
    row = ld.load_yaml(MODULE / "registry" / "services.yml")["services"]["orchestration"]
    assert row["public_hostname"].endswith(".example.internal") and row["auth"] == "own"
    assert "version" not in row  # a provider's row takes product.version
    assert row["health"] == {"kind": "http", "path": "/healthz", "expect_status": 200}


def test_the_row_port_credentials_and_references_are_one_set():
    defaults = ld.load_yaml(ROLE / "defaults" / "main.yml")
    row = ld.load_yaml(MODULE / "registry" / "services.yml")["services"]["orchestration"]
    assert row["port"] == defaults["orchestration_port"]
    assert row["metrics"]["auth"] == {
        "kind": "bearer",
        "secret": defaults["orchestration_metrics_ref"],
    }
    listed = {c["secret"] for c in ld.load_yaml(MODULE / "module.yml")["credentials"]}
    # an optional reference defaults to "" (orchestration_activity_token_ref: the site names it)
    refs = {v for k, v in defaults.items() if k.endswith("_ref") and isinstance(v, str) and v}
    assert refs == listed, refs ^ listed
    # the three a caller outside the module holds are granted, never the provider's alone
    holders = {c["secret"]: c["holder"] for c in ld.load_yaml(MODULE / "module.yml")["credentials"]}
    for ref in ("jobs", "status", "metrics"):
        assert holders[defaults[f"orchestration_{ref}_ref"]] == "granted"
    assert holders[defaults["orchestration_admin_ref"]] == "provider"


def test_the_slot_features_are_the_adapters_and_the_store_has_a_jsonl_export():
    manifest = ld.load_yaml(MODULE / "module.yml")
    slot = manifest["provides"]["slots"]["orchestration"]
    assert slot["adapter"] == "homelabnext.conform.adapters.orchestrator:make"
    assert slot["migration"] == {"formats": ["jsonl"], "export": "role:orchestration",
                                 "import": "role:orchestration"}  # fmt: skip
    (store,) = manifest["data"]
    assert (
        store["export"]["formats"] == ["jsonl"] and store["import"]["via"] == "role:orchestration"
    )


# ----------------------------------------------------------------------------- an overlay


def test_an_overlay_placing_the_module_on_a_guest_checks_clean_and_renders(tmp_path, capsys):
    ov = overlay(tmp_path / "ov")
    code, out = _check(ov, capsys)
    assert code == 0, out
    assert out.rstrip().endswith("0 problem(s), 0 warning(s)") or "0 problem(s)" in out
    dest = tmp_path / "out"
    code = mcli.main(["render", *_args(ov), "--out", str(dest)])
    out = capsys.readouterr().out
    assert code == 0, out
    books = yaml.safe_load((dest / "modules.yml").read_text())
    plays = [p for p in books if p["hosts"] == "mod_orchestration_server"]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith("modules/orchestration/roles/orchestration")
    assert plays[0]["pre_tasks"][0]["ansible.builtin.include_role"]["tasks_from"] == "readiness"
    # the unit joins the role's slice (the template reads the play variable)
    assert without_footprint(plays[0]["vars"]) == {
        "hnx_module_slice": "hnx-orchestration-server.slice"
    }
    assert (dest / "limits" / "agents" / "hnx-orchestration-server.slice").is_file()


def test_a_registry_row_that_differs_is_named(tmp_path, capsys):
    ov = overlay(tmp_path)
    reg = ld.load_yaml(ov / "lab" / "services.yml")
    reg["services"]["agent-jobs"]["port"] = 9000
    (ov / "lab" / "services.yml").write_text(_dump(reg))
    code, out = _check(ov, capsys)
    assert code == 1
    assert "registry: services.agent-jobs.port" in out and "contributes 8088" in out


def test_a_sites_own_public_name_is_accepted_and_an_ungranted_route_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path)
    reg = ld.load_yaml(ov / "lab" / "services.yml")
    reg["services"]["agent-jobs"]["public_hostname"] = "site-name.example.org"
    (ov / "lab" / "services.yml").write_text(_dump(reg))
    code, out = _check(ov, capsys)
    assert code == 0, out  # the site's value replaces the example, as for the media module
    sel = ld.load_yaml(ov / "lab" / "modules.yml")
    del sel["grants"]["public_routes"]
    (ov / "lab" / "modules.yml").write_text(_dump(sel))
    code, out = _check(ov, capsys)
    assert code == 1 and "public_routes" in out, out


def test_a_guest_without_the_base_baseline_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path)
    g = ov / "lab" / "guests" / "agents-1.yml"
    g.write_text(g.read_text().replace("names: [base]", "names: []"))
    code, out = _check(ov, capsys)
    assert code == 1 and "base" in out, out


def test_orchestration_cannot_be_both_the_module_and_an_incumbent(tmp_path, capsys):
    ov = overlay(tmp_path)
    sel = ld.load_yaml(ov / "lab" / "modules.yml")
    sel["incumbents"]["orchestration"] = {"service": "agent-jobs", "why": "both"}
    (ov / "lab" / "modules.yml").write_text(_dump(sel))
    code, out = _check(ov, capsys)
    assert code == 1 and "incumbents.orchestration: the slot is also selected under slots" in out, (
        out
    )


# ----------------------------------------------------------------------------- conformance


@pytest.mark.static
def test_the_target_binds_the_adapter_as_the_repositorys_own_controller_target_does():
    mine = load_target(str(MODULE / "conformance" / "target.yml"), root=ROOT)
    ref = load_target(
        str(ROOT / "conformance" / "targets" / "orchestration-orchestrator.yml"), root=ROOT
    )
    a, b = mine.binding("orchestration"), ref.binding("orchestration")
    assert (a.adapter, a.config) == (b.adapter, b.config)
    assert a.adapter == "homelabnext.conform.adapters.orchestrator:make"


def test_the_suite_passes_through_the_modules_target_on_the_repositorys_controller(
    controller_binary, tmp_path, monkeypatch
):
    """Every check that needs no fault hook (the kill and restart checks are CI's strict run with
    process fault injection, tools/orchestration_conformance.py) passes through the module's own
    target file on a live controller."""
    target = load_target(str(MODULE / "conformance" / "target.yml"), root=ROOT)
    binding = target.binding("orchestration")
    config = {k: v for k, v in binding.config.items() if k != "fault_injection"}
    with live_controller(controller_binary, tmp_path / "work") as live:
        monkeypatch.setenv("HNX_ENDPOINT_ORCHESTRATION", live._url)  # the live subject's own URL
        monkeypatch.setenv("HNX_ORCHESTRATION_PROFILES_DIR", str(tmp_path / "work" / "profiles"))
        monkeypatch.setenv("HNX_ORCHESTRATION_TOKEN", live._token())
        for name, env in harness.AUTH_ENVS.items():
            monkeypatch.setenv(env, harness.derived_token(tmp_path / "work", name))
        binding = dataclasses.replace(binding, config=config)
        make_subject = make_factory(binding, root=ROOT)

        def factory():
            # a cancel against this local controller is a process kill: three seconds is ample,
            # and the suite's watch that a hold outlives two graces shrinks with it (10 s default)
            subject = make_subject()
            subject.cancel_grace_s = 3.0
            return subject

        wanted = [  # at the version the manifest claims: newer checks are not among them
            s.id
            for s in orch_suite.SUITE.specs_at("1.1")
            if "fault-injection" not in (s.requires or ())
        ]
        results = claimed_checks(
            MODULE / "conformance" / "target.yml", "orchestration", factory, only=wanted
        )
    failed = {r.check: r.evidence for r in results if r.status not in ("pass", "skip", "waived")}
    assert failed == {}, failed
    assert any(r.status == "pass" for r in results)


# ----------------------------------------------------------------------------- nothing on a workstation


PRIVATE = re.compile(
    r"(?<![0-9.])(10|127|169\.254|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]{1,3}\.[0-9]{1,3}(?![0-9])"
)


@pytest.mark.static
def test_nothing_in_the_module_names_a_private_address_or_a_workstation():
    hits = []
    for p in sorted(MODULE.rglob("*")):
        if not p.is_file():
            continue
        text = p.read_text()
        for n, line in enumerate(text.splitlines(), 1):
            if (PRIVATE.search(line) and LOOP not in line) or re.search(
                r"(?i)\bwsl\b|/mnt/[a-z]/", line
            ):
                hits.append(f"{p.relative_to(MODULE)}:{n}: {line.strip()[:100]}")
    # the role's own refusal patterns name them in order to refuse them; nothing else may
    assert [
        h
        for h in hits
        if "orchestration_forbidden_value_pattern" not in h
        and "vars/main.yml" not in h
        and "README.md" not in h
        and "tasks/validate.yml" not in h
    ] == [], hits


# ----------------------------------------------------------------------------- lint


def test_role_lint_passes_the_role_and_the_lifecycle_playbooks():
    lint = [sys.executable, str(ROOT / "tools" / "role_lint.py")]
    r = subprocess.run([*lint, str(ROLE)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    books = sorted(str(p) for p in (MODULE / "playbooks").glob("*.yml"))
    inv = str(ROOT / "ansible" / "inventory" / "example" / "hosts.yml")
    r = subprocess.run([*lint, "--playbook", *books, "--inventory", inv],
                       capture_output=True, text=True)  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr


def test_the_telemetry_reader_key_is_off_by_default_and_the_controller_only_reads_it_when_set():
    role = ROOT / "modules" / "orchestration" / "roles" / "orchestration"
    defaults = yaml.safe_load((role / "defaults" / "main.yml").read_text("utf-8"))
    assert defaults["orchestration_gateway_usage_key_ref"] == ""
    template = (role / "templates" / "controller.yaml.j2").read_text("utf-8")
    start = template.index("{% if orchestration_gateway_usage_key_ref != '' %}")
    block = template[start : template.index("{% endif %}", start) + len("{% endif %}")]
    env = jinja2.Environment(autoescape=jinja2.select_autoescape(default_for_string=False))
    env.filters["to_json"] = json.dumps
    render = env.from_string(block).render
    assert (
        render(orchestration_gateway_usage_key_ref="", orchestration_config_dir="/etc/x").strip()
        == ""
    )
    on = render(
        orchestration_gateway_usage_key_ref="secret:gateway/r", orchestration_config_dir="/etc/x"
    )
    assert yaml.safe_load(on) == {"gateway_usage_key_file": "/etc/x/gateway-usage-key"}
    top = yaml.safe_load((role / "tasks" / "config.yml").read_text("utf-8"))
    tasks = {t["name"]: t for top_task in top for t in top_task.get("block", [top_task])}
    write = tasks[
        "Write the gateway's telemetry reader key (the controller's read of usage records)"
    ]
    assert write["no_log"] is True and write["diff"] is False
    assert write["ansible.builtin.copy"]["mode"] == "0640"
    absent = tasks["No telemetry reader key without its reference"]
    assert absent["ansible.builtin.file"]["state"] == "absent"


def _dry_run(tmp_path: Path, tasks: list, variables: dict, check: bool) -> str:
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False,
             "vars": variables, "tasks": tasks}]  # fmt: skip
    (tmp_path / "play.yml").write_text(yaml.safe_dump(play, sort_keys=False))
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", str(tmp_path / "play.yml"), "--diff"]
        + (["--check"] if check else []),
        capture_output=True, text=True, cwd=tmp_path,
        env=dict(os.environ, ANSIBLE_HOME=str(tmp_path / ".ansible"), ANSIBLE_NOCOLOR="1",
                 ANSIBLE_LOCALHOST_WARNING="False"),
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout


def _role_tasks(file: str, *names: str) -> list:
    tasks = ld.load_yaml(ROOT / "modules/orchestration/roles/orchestration/tasks" / file)
    found = [t for t in tasks if t["name"] in names]
    assert [t["name"] for t in found] == list(names)
    return found


@pytest.mark.requires_tool("ansible-playbook")
def test_a_dry_run_goes_on_for_a_new_job_log_and_still_shows_a_wrong_mode(tmp_path):
    (tmp_path / "logs" / "set-a").mkdir(parents=True)
    old = tmp_path / "logs" / "set-a" / "old.log"
    old.write_text("kept\n")
    old.chmod(0o600)
    variables = {
        "orchestration_job_logs_dir": str(tmp_path / "logs"),
        "orchestration_owner": pwd.getpwuid(os.getuid()).pw_name,
        "orchestration_group": grp.getgrgid(os.getgid()).gr_name,
        "orchestration_job_instances": [
            {"set": "set-a", "instance": "old"},
            {"set": "set-a", "instance": "new"},
        ],
    }
    tasks = _role_tasks(
        "dispatch.yml",
        "Create each job unit's log file",
        "Hold each job unit's log file to its owner and mode",
    )
    out = _dry_run(tmp_path, tasks, variables, check=True)
    hold = out.split("TASK [Hold each job unit")[1]
    assert "changed: [localhost] => (item=set-a/old.log)" in hold, out  # the drift is shown
    assert "skipping: [localhost] => (item=set-a/new.log)" in hold, out
    assert old.stat().st_mode & 0o777 == 0o600 and not (old.parent / "new.log").exists()
    _dry_run(tmp_path, tasks, variables, check=False)
    assert old.stat().st_mode & 0o777 == 0o640 and old.read_text() == "kept\n"
    assert (old.parent / "new.log").stat().st_mode & 0o777 == 0o640
    assert "changed=0" in _dry_run(tmp_path, tasks, variables, check=False)


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("exists", [True, False])
def test_a_dry_run_holds_a_sealed_key_only_where_there_is_one(tmp_path, exists):
    key = tmp_path / "hnx-agent-a.gateway-key"
    if exists:
        key.write_text("sealed")
        key.chmod(0o644)
    variables = {
        "orchestration_agent_credstore": str(tmp_path),
        "orchestration_agent_profile": {"key": "a"},
        "orchestration_seal_label": "gateway-key",
        "orchestration_owner": pwd.getpwuid(os.getuid()).pw_name,
        "orchestration_owner_group": grp.getgrgid(os.getgid()).gr_name,
    }
    tasks = _role_tasks(
        "seal.yml", "Look for the profile's sealed key", "Hold the sealed key to its owner and mode"
    )
    out = _dry_run(tmp_path, tasks, variables, check=True)
    assert ("changed=1" if exists else "skipped=1") in out, out


@pytest.mark.requires_tool("ansible-playbook")
def test_an_emptied_sources_setting_removes_the_sources_file_once(tmp_path):
    [task] = _role_tasks("agents.yml", "Remove the memory passes' sources file")
    assert task["ansible.builtin.file"]["path"] == "/etc/hnx-run-pack/sources.json"
    path, other = tmp_path / "sources.json", tmp_path / "other.json"
    path.write_text("{}")
    other.write_text("{}")
    task["ansible.builtin.file"]["path"] = str(path)
    kept = _dry_run(tmp_path, [task], {"orchestration_run_pack_sources": {"a": "b"}}, check=False)
    assert path.exists() and "changed=0" in kept
    empty = {"orchestration_run_pack_sources": {}}
    assert "changed=1" in _dry_run(tmp_path, [task], empty, check=False)
    assert not path.exists() and other.exists()
    assert "changed=0" in _dry_run(tmp_path, [task], empty, check=False)


@pytest.mark.requires_tool("ansible-playbook")
def test_the_pack_commands_file_options_are_two_words_each(tmp_path):
    top = ld.load_yaml(ROOT / "modules/orchestration/roles/orchestration/tasks/validate.yml")
    tasks = [t for one in top for t in one.get("block", [one])]
    [rule] = [
        line
        for t in tasks
        for line in t.get("ansible.builtin.assert", {}).get("that", [])
        if "(sources|agents)=" in line
    ]
    check = [
        {
            "name": "rule",
            "ansible.builtin.debug": {"msg": "{{ 'kept' if (" + rule + ") else 'refused' }}"},
        }
    ]
    for command, said in (
        (["hnx", "--agents", "a", "--sources", "b"], "kept"),
        (["hnx", "--sources=b"], "refused"),
        (["hnx", "--agents=a"], "refused"),
    ):
        out = _dry_run(tmp_path, check, {"orchestration_run_pack_command": command}, check=False)
        assert f'"msg": "{said}"' in out, out


@pytest.mark.requires_tool("ansible-playbook")
def test_an_empty_source_is_written_as_null(tmp_path):
    [task] = _role_tasks("agents.yml", "Write the memory passes' sources file")
    path = tmp_path / "sources.json"
    me = {"owner": pwd.getpwuid(os.getuid()).pw_name, "group": grp.getgrgid(os.getgid()).gr_name}
    task["ansible.builtin.copy"].update(dest=str(path), **me)
    sources = {"profile:a": "spool-a", "profile:b": "", "profile:c": None}
    _dry_run(tmp_path, [task], {"orchestration_run_pack_sources": sources}, check=False)
    assert json.loads(path.read_text()) == {**sources, "profile:b": None}
