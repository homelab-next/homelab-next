# SPDX-License-Identifier: Apache-2.0
"""The ``cti-research`` feature module (modules/cti-research, its README).

* The manifest validates with the repo's own loader; it names slots, never a product; it requires the
  research slot (provisional), secrets and orchestration, reaches the research service only, owns one
  exportable dataset and ships no timer and no registry row.
* A fictional overlay that places it checks clean, renders ``modules.yml`` and
  ``checks/cti-research.yml`` (readiness then health), and is refused without its egress grant.
* The role interface, the hooks, the unit template's hardening and its instance contract, the lane
  drop-ins, and the health hook's reading of stale, missing, failed and alert-failed records.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import cli as mcli
from homelabnext.modules import limits
from homelabnext.modules import loader as ld

jinja2 = pytest.importorskip("jinja2")

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
MODULE = ROOT / "modules" / "cti-research"
ROLE = MODULE / "roles" / "cti_research"
MANIFEST = ld.load_yaml(MODULE / "module.yml")
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]
SLOTS = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
REQUIRED = sorted(s for s, d in SLOTS.items() if d.get("required_in_core"))
DEFAULTS = ld.load_yaml(ROLE / "defaults" / "main.yml")
VARS = ld.load_yaml(ROLE / "vars" / "main.yml")


def _text(path: Path) -> str:
    return path.read_text()


def _tree_text() -> str:
    """Every text file of the module (a compiled cache from importing the driver is not one)."""
    return "".join(
        _text(p) for p in MODULE.rglob("*") if p.is_file() and "__pycache__" not in p.parts
    )


# ----------------------------------------------------------------------------- the manifest


@pytest.mark.static
def test_the_manifest_is_a_feature_that_names_slots_and_reaches_the_research_service_only():
    m = MANIFEST
    assert m["kind"] == "feature" and m["id"] == "cti-research"
    assert not {"product", "licence", "credentials", "provides"} & set(m)
    assert [c["cap"] for c in m["requires"]["capabilities"]] == [
        "cap:secrets",
        "cap:research",
        "cap:orchestration",
    ]
    assert next(c for c in m["requires"]["capabilities"] if c["cap"] == "cap:research")[
        "provisional"
    ]
    assert [c["cap"] for c in m["prefers"]["capabilities"]] == ["cap:notify"]
    assert "cap:inference" not in _text(MODULE / "module.yml").replace("cap:inference only", "")
    # the job units (host role worker) have no internet; the page reader's role has it, as an option
    assert {e["host"]: e["to"] for e in m["egress"]} == {
        "worker": ["svc:research"],
        "reader": ["internet"],
    }
    assert next(e for e in m["egress"] if e["host"] == "reader")["optional"] is True
    assert [h["role"] for h in m["requires"]["hosts"]] == ["worker", "reader"]
    assert [d["id"] for d in m["data"]] == ["records"]
    assert m["lifecycle"]["remove"]["export_first"] is True
    assert "services" not in m["contributes"] and not (MODULE / "registry").exists()
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == ["cti_research"]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))


@pytest.mark.static
def test_every_secret_default_is_a_reference_the_role_defaults_share():
    for cfg in MANIFEST["config"].values():
        assert cfg["type"] == "secret" and cfg["default"].removeprefix("secret" + ":").startswith(
            "cti-research/"
        )
    refs = {v for k, v in DEFAULTS.items() if k.endswith("_ref") and v}
    assert refs == {c["default"] for c in MANIFEST["config"].values()}


@pytest.mark.static
def test_the_module_ships_no_timer_and_no_lab_value():
    assert not list(MODULE.rglob("*.timer*"))
    text = _tree_text()
    assert "OnCalendar" not in text
    for needle in ("192." + "168", "/ho" + "me/", "glu" + "ck", "@g" + "mail", "hnx-agents"):
        assert needle not in text, needle


@pytest.mark.static
def test_the_shipped_lists_and_prompts_are_in_the_documented_schema():
    files = ROLE / "files"
    for name in VARS["cti_research_shipped_lists"]:
        doc = yaml.safe_load(_text(files / "sources" / f"{name}.yml"))
        assert doc["id"] == name and doc["entries"]
        for e in doc["entries"]:
            assert (
                e["name"]
                and e["kind"]
                and (e.get("url", "").startswith("https://") or e.get("domain"))
            )
            if doc.get("scheme") == "dimefil":
                assert e["instruments"] and set(e["instruments"]) <= {
                    "diplomatic", "information", "military", "economic", "financial",
                    "intelligence", "law-enforcement",
                }  # fmt: skip
    for name in VARS["cti_research_shipped_prompts"]:
        t = _text(files / "prompts" / f"{name}.md")
        assert {"{subject}", "{since}", "{sources}"} <= set(re.findall(r"\{\w+\}", t))
        assert "not found" in t and "cite" in t.lower()
    country = _text(files / "prompts" / "country-brief.md")
    for inst in (
        "Diplomatic",
        "Information",
        "Military",
        "Economic",
        "Financial",
        "Intelligence",
        "Law enforcement",
    ):
        assert f"## {inst}" in country


@pytest.mark.static
def test_the_default_jobs_are_two_examples_that_name_shipped_lists_and_prompts():
    jobs = DEFAULTS["cti_research_jobs"]
    assert len(jobs) == 2 and {j["report_type"] for j in jobs.values()} == {"brief"}
    assert {j["list"] for j in jobs.values()} <= set(VARS["cti_research_shipped_lists"])
    assert {j["template"] for j in jobs.values()} <= set(VARS["cti_research_shipped_prompts"])
    assert "Example Country" in {j["subject"] for j in jobs.values()}


@pytest.mark.static
def test_no_product_name_and_no_raw_endpoint_in_the_module():
    for tool in ("product_name_lint.py", "no_raw_endpoints.py"):
        r = subprocess.run(
            [sys.executable, str(ROOT / "tools" / tool)], capture_output=True, text=True, cwd=ROOT
        )
        assert r.returncode == 0, r.stdout + r.stderr
        assert "cti-research" not in r.stdout + r.stderr


# ----------------------------------------------------------------------------- the role


@pytest.mark.static
def test_the_role_has_every_hook_and_each_is_tagged():
    for hook in ("readiness", "health", "backup", "export", "restore", "upgrade"):
        tasks = ld.load_yaml(ROLE / "tasks" / f"{hook}.yml")
        assert tasks and tasks[0]["tags"] == [hook]
    spec = yaml.safe_load(_text(ROLE / "meta" / "argument_specs.yml"))["argument_specs"]
    assert {"main", "readiness", "health", "backup", "export", "restore", "upgrade"} <= set(spec)
    assert {k for k, v in spec["main"]["options"].items() if v.get("required")} == {
        "cti_research_logical_id",
        "cti_research_research_id",
    }


@pytest.mark.static
def test_the_health_hook_never_signs_in_and_judges_each_lane_as_its_own_user():
    health = ld.load_yaml(ROLE / "tasks" / "health.yml")[0]["block"]
    text = "\n".join(
        x
        for x in _text(ROLE / "tasks" / "health.yml").splitlines()
        if not x.lstrip().startswith("#")
    )
    assert "sign" not in text.lower()
    assert "uri" not in text and "wait_for" not in text  # no service is called
    judge = next(t for t in health if "Judge each placed lane" in t["name"])
    assert judge["become_user"] == "{{ cti_research_lane_user[item] }}"
    argv = judge["ansible.builtin.command"]["argv"]
    assert "'status'" in argv and "'--check'" in argv and "cti_research_health_allow_no_run" in argv
    assert DEFAULTS["cti_research_health_allow_no_run"] is False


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


# ----------------------------------------------------------------------------- the units


def _env():
    env = jinja2.Environment(
        undefined=jinja2.StrictUndefined, trim_blocks=True, keep_trailing_newline=True
    )
    env.filters["int"] = int
    return env


def _ctx(**over):
    ctx = {
        **DEFAULTS,
        **VARS,
        "cti_research_logical_id": "cti-research",
        "hnx_module_slice": "hnx-cti_research-worker.slice",
    }
    env = _env()

    def resolve(v):
        if isinstance(v, dict):
            return {k: resolve(x) for k, x in v.items()}
        if isinstance(v, str) and "{{" in v:
            return env.from_string(v).render(**ctx)
        return v

    for _ in range(6):
        ctx = {k: resolve(v) for k, v in ctx.items()}
    return {**ctx, **over}


def _render(name, ctx, item=None):
    return _env().from_string(_text(ROLE / "templates" / name)).render(**ctx, item=item)


def test_the_template_unit_is_the_dispatchers_interface_and_hardened():
    ctx = _ctx()
    unit = _render("job.service.j2", ctx)
    lines = set(unit.splitlines())
    assert "SupplementaryGroups=hnx-orchestrator_cti-research" in lines
    assert "StandardOutput=append:/var/log/hnx-jobs/cti-research/%i.log" in lines
    exec_line = next(x for x in lines if x.startswith("ExecStart="))
    assert "run --instance %i" in exec_line and "/hnx-dispatch-read" in exec_line
    assert "--dispatch-dir /var/lib/hnx-dispatch/orchestrator/cti-research" in exec_line
    assert {
        "Type=oneshot",
        "User=hnx-cti-research-shadow",
        "Slice=hnx-cti_research-worker.slice",
    } <= lines
    assert {"NoNewPrivileges=yes", "ProtectSystem=strict", "ProtectHome=yes", "CapabilityBoundingSet=",
            "SystemCallFilter=@system-service", "PrivateTmp=yes", "UMask=0077", "LockPersonality=yes",
            "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6", "PrivateDevices=yes"} <= lines  # fmt: skip
    assert "[Install]" not in unit and not any(
        x.startswith(("ReadWritePaths=", "LoadCredential=")) for x in lines
    )
    assert ctx["cti_research_unit_template"] == "hnx-cti-research@.service"


def test_each_instance_drop_in_names_its_lane_user_root_and_credentials_only():
    ctx = _ctx()
    real = _render("job-lane.conf.j2", ctx, ("threat-weekly", "real"))
    shadow = _render("job-lane.conf.j2", ctx, ("threat-weekly", "shadow"))
    assert "User=hnx-cti-research-real" in real and "User=hnx-cti-research-shadow" in shadow
    assert "ReadWritePaths=/var/lib/hnx-modules/cti-research/real" in real
    assert "ReadWritePaths=/var/lib/hnx-modules/cti-research/shadow" in shadow
    assert "/shadow" not in real.split("ReadWritePaths=")[1].splitlines()[0]
    assert "TimeoutStartSec=3300" in real  # 2700 s + the margin
    assert real.count("LoadCredential=") == 2 and "notify-token" not in real
    with_token = _render(
        "job-lane.conf.j2",
        _ctx(cti_research_notify_token_ref="secret:cti-research/notify"),
        ("threat-weekly", "real"),
    )
    assert "LoadCredential=notify-token:" in with_token
    for text in (real, shadow, with_token):
        assert "password" in text and "secret:" not in text  # a credential file name, never a value


def test_the_lanes_have_users_of_their_own_and_a_data_root_the_lane_users_cannot_share():
    ctx = _ctx()
    assert ctx["cti_research_lane_user"]["real"] != ctx["cti_research_lane_user"]["shadow"]
    dirs = _text(ROLE / "tasks" / "dirs.yml")
    assert 'mode: "0700"' in dirs and "follow: false" in dirs
    assert len(ctx["cti_research_dispatch_group"]) <= 32


# ----------------------------------------------------------------------------- an overlay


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


def _slot_provider(slot: str) -> tuple[str, Path]:
    """The one in-tree module that provides ``slot`` (its id and directory)."""
    found = [
        (m["id"], d)
        for d in sorted((ROOT / "modules").iterdir())
        if (d / "module.yml").is_file()
        for m in [ld.load_yaml(d / "module.yml")]
        if slot in (m.get("provides") or {}).get("slots", {})
    ]
    assert len(found) == 1, found
    return found[0]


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
        "capability: cap:cti-research\nbackup: {policy: none}\n"
        "owners: {primary: platform-team}\nbaseline: {names: [base]}\n"
    )
    rows = {n: r["capability"] for n, r in reg["services"].items()}
    incumbents = {
        slot: {"service": next(n for n, c in rows.items() if c == slot), "why": "fictional"}
        for slot in REQUIRED
    }
    sel = {
        "profile": "research-pilot",
        "hosts": {"agents": {"guest": "guest:agents-1"}},
        "slots": {},
        "features": {"cti-research": {"placement": {"worker": "agents", "reader": "agents"}}},
        "incumbents": incumbents,
    }
    # the research slot is filled by its provider module, placed on the same guest with the metasearch
    # provider it requires (the same two moves as modules/cti-pipeline's overlay test)
    for slot, inst, row_name in (
        ("research", "research-lab", "research"),
        ("web-search", "web-search", "web-search"),
    ):
        pid, pdir = _slot_provider(slot)
        row = ld.load_yaml(pdir / "registry" / "services.yml")["services"][row_name]
        version = ld.load_yaml(pdir / "module.yml")["product"]["version"]
        reg["services"][inst] = dict(row, host="agents-1", version=version)
        sel["slots"][slot] = [
            {"provider": pid, "instance": inst, "placement": {"server": "agents"}}
        ]
    (lab / "services.yml").write_text(_dump(reg))
    if grant:
        sel["grants"] = {
            "egress": {
                "cti-research": {"worker": ["svc:research"]},
                "research": {"server": ["internet"]},
                _slot_provider("web-search")[0]: {"server": ["internet"]},
            }
        }
    (lab / "modules.yml").write_text(_dump(sel))
    return tmp


def test_an_overlay_placing_it_checks_clean_and_renders_its_checks(tmp_path, capsys):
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
        if p["hosts"] == "mod_cti_research_worker"
    ]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith("modules/cti-research/roles/cti_research")
    assert plays[0]["vars"]["hnx_module_slice"] == "hnx-cti_research-worker.slice"
    checks = yaml.safe_load((dest / "checks" / "cti-research.yml").read_text())
    hooks = [
        t["name"].split(":")[0]
        for p in checks
        if p["hosts"] == "mod_cti_research_worker"
        for t in p["tasks"]
    ]
    assert hooks == ["readiness", "health"]


def test_its_egress_to_the_research_service_needs_the_sites_grant(tmp_path, capsys):
    code = mcli.main(["check", *_args(overlay(tmp_path, grant=False))])
    out = capsys.readouterr().out
    assert code == 1 and "egress" in out, out


# ----------------------------------------------------------------------------- health, end to end on the driver

SCRIPT = ROLE / "files" / "hnx_cti_research.py"


def _lane(tmp_path, record: dict | None, **last):
    cfg = tmp_path / "cfg"
    cfg.mkdir()
    jobs = {"schema": "hnx-cti-research-jobs/1", "jobs": {"j": {"max_age_s": 3600}}}
    (cfg / "jobs.json").write_text(json.dumps(jobs))
    state = tmp_path / "data" / "real" / "state"
    state.mkdir(parents=True)
    if record is not None:
        rec = tmp_path / "rec.json"
        rec.write_text(json.dumps(record))
        import hashlib
        from datetime import UTC, datetime

        base = {
            "job": "j", "lane": "real", "run_id": "r", "status": "ok", "alerts_failed": 0,
            "finished": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),  # hermetic: allow health judges age against the real clock the driver reads
            "record": str(rec), "record_sha256": hashlib.sha256(rec.read_bytes()).hexdigest(),
        }  # fmt: skip
        (state / "j.last.json").write_text(json.dumps({**base, **last}))
    return cfg, tmp_path / "data"


def _status(cfg, data, *extra):
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "status", "--config-dir", str(cfg), "--data-root", str(data), "--lane", "real", "--check", *extra],
        capture_output=True, text=True,
    )  # fmt: skip


@pytest.mark.parametrize(
    ("record", "last", "bad"),
    [
        ({"x": 1}, {}, False),
        (None, {}, True),  # no run yet
        ({"x": 1}, {"status": "empty"}, True),
        ({"x": 1}, {"status": "failed", "alerts_failed": 1}, True),
        ({"x": 1}, {"alerts_failed": 2}, True),
        ({"x": 1}, {"finished": "2020-01-01T00:00:00Z"}, True),
    ],
)
def test_the_health_judgment_refuses_missing_stale_failed_and_alert_failed_records(
    tmp_path, record, last, bad
):
    cfg, data = _lane(tmp_path, record, **last)
    assert (_status(cfg, data).returncode == 1) is bad


def test_a_missing_first_run_is_tolerated_only_when_the_site_says_so(tmp_path):
    cfg, data = _lane(tmp_path, None)
    assert _status(cfg, data).returncode == 1
    assert _status(cfg, data, "--allow-no-run").returncode == 0


# ----------------------------------------------------------------------------- the health hook, run


def _run_health(tmp_path, *, allow_no_run: bool, extra_byte: bool = False):
    """Install the driver with the role's own copy task, then run the role's own health tasks."""
    cfg, bin_dir = tmp_path / "etc" / "cfg", tmp_path / "libexec"
    for d in (cfg / "sources", cfg / "prompts", bin_dir, tmp_path / "data"):
        d.mkdir(parents=True, exist_ok=True)
    jobs = {"schema": "hnx-cti-research-jobs/1", "jobs": {"j": {"max_age_s": 600}}}
    (cfg / "jobs.json").write_text(json.dumps(jobs))
    (cfg / "settings.json").write_text("{}")
    for name in VARS["cti_research_shipped_lists"]:
        (cfg / "sources" / f"{name}.json").write_text("{}")
    for name in VARS["cti_research_shipped_prompts"]:
        (cfg / "prompts" / f"{name}.md").write_text("x\n")
    install = next(
        t for t in ld.load_yaml(ROLE / "tasks" / "config.yml") if t["name"] == "Install the driver"
    )
    install = {**install, "ansible.builtin.copy": dict(install["ansible.builtin.copy"])}
    for key in ("owner", "group"):
        del install["ansible.builtin.copy"][key]  # the test runs unprivileged
    install["ansible.builtin.copy"]["src"] = str(ROLE / "files" / "hnx_cti_research.py")
    tasks = [install]
    if extra_byte:
        tasks.append(
            {"ansible.builtin.shell": "echo >> '{{ cti_research_script }}'", "changed_when": True}
        )
    tasks.append({"ansible.builtin.include_role": {"name": "cti_research", "tasks_from": "health"}})
    # the role's defaults are not loaded before the first include, so the install gets them here
    given = {
        "cti_research_logical_id": "cti-research",
        "cti_research_research_id": "research",
        "cti_research_config_dir": str(cfg),
        "cti_research_bin_dir": str(bin_dir),
        "cti_research_script": str(bin_dir / "hnx-cti-research"),
        "cti_research_data_root": str(tmp_path / "data"),
        "cti_research_jobs": {
            "j": {"report_type": "brief", "list": "cti", "template": "brief", "subject": "x",
                  "max_age_s": 600}
        },
        "cti_research_health_allow_no_run": allow_no_run,
        "ansible_python_interpreter": sys.executable,
    }  # fmt: skip
    book = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "tasks": tasks}]
    (tmp_path / "book.yml").write_text(yaml.safe_dump(book))
    (tmp_path / "vars.json").write_text(json.dumps(given))
    env = dict(
        os.environ,
        ANSIBLE_ROLES_PATH=str(MODULE / "roles"),
        ANSIBLE_HOME=str(tmp_path / ".ansible"),
        ANSIBLE_NOCOLOR="1",
    )
    return subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-e", "@vars.json", "book.yml"],
        capture_output=True, text=True, env=env, cwd=tmp_path, timeout=120,
    )  # fmt: skip


@pytest.mark.requires_tool("ansible-playbook")
def test_the_health_hook_passes_on_a_really_installed_driver(tmp_path):
    r = _run_health(tmp_path, allow_no_run=True)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]


@pytest.mark.requires_tool("ansible-playbook")
def test_the_health_hook_refuses_a_driver_that_differs_by_one_newline(tmp_path):
    r = _run_health(tmp_path, allow_no_run=True, extra_byte=True)
    assert r.returncode != 0 and "differs from the role's" in r.stdout, r.stdout[-3000:]


@pytest.mark.requires_tool("ansible-playbook")
def test_the_health_hook_right_after_an_install_fails_unless_the_site_allows_no_run(tmp_path):
    r = _run_health(tmp_path, allow_no_run=False)
    assert r.returncode != 0 and "stale, failed or missing job record" in r.stdout, r.stdout[-3000:]


# ----------------------------------------------------------------------------- the sentence match


def test_the_page_reader_is_off_by_default_and_its_slice_is_its_host_roles():
    assert DEFAULTS["cti_research_pages_enabled"] is False
    assert VARS["cti_research_pages_slice"] == limits.slice_name("cti-research", "reader")


def test_the_reader_unit_holds_no_credential_and_writes_only_what_it_read():
    ctx = _ctx()
    unit = _render("pages.service.j2", ctx)
    assert "LoadCredential" not in unit and "credentials/" not in unit
    lines = set(unit.splitlines())
    assert {
        "User=hnx-cti-research-pages",
        "Slice=hnx-cti_research-reader.slice",
        "CapabilityBoundingSet=",
        "ProtectSystem=strict",
        "NoNewPrivileges=yes",
    } <= lines
    assert [x for x in lines if x.startswith("ReadWritePaths=")] == [
        x for x in lines if x.startswith("ReadWritePaths=") and x.endswith("/got")
    ]
    path = _render("pages.path.j2", ctx)
    assert "PathChanged=/var/lib/hnx-modules/cti-research/pages/shadow/in" in path


def test_the_matcher_unit_has_no_network_and_no_credential():
    ctx = _ctx()
    unit = _render("match.service.j2", ctx, "real")
    lines = set(unit.splitlines())
    assert {"PrivateNetwork=yes", "IPAddressDeny=any", "RestrictAddressFamilies=AF_UNIX"} <= lines
    assert "PrivatePIDs=yes" in lines  # the lane's job, same user, has network and a login
    assert "User=hnx-cti-research-real" in lines and "LoadCredential" not in unit
    assert "ReadWritePaths=/var/lib/hnx-modules/cti-research/real" in lines
    assert "/pages/real/got" in _render("match.path.j2", ctx, "real")


def test_the_job_unit_gets_the_list_directory_and_nothing_more_when_pages_are_on():
    off = _render("job-lane.conf.j2", _ctx(), ("threat-weekly", "real"))
    on = _render(
        "job-lane.conf.j2", _ctx(cti_research_pages_enabled=True), ("threat-weekly", "real")
    )
    added = [x for x in on.splitlines() if x not in off.splitlines() and not x.startswith("#")]
    assert added == ["ReadWritePaths=/var/lib/hnx-modules/cti-research/pages/real/in"]


def _fake_systemctl(tmp_path: Path, answer: str = "") -> tuple[str, Path]:
    """A systemctl that writes down how it was called and prints ``answer``."""
    cli, log = tmp_path / "systemctl", tmp_path / "systemctl.log"
    (tmp_path / "answer").write_text(answer)
    cli.write_text(f'#!/bin/sh\necho "$*" >> {log}\ncat {tmp_path}/answer\n')
    cli.chmod(0o755)
    log.touch()
    return str(cli), log


def _play(tmp_path: Path, tasks: list, *args: str, **given) -> subprocess.CompletedProcess:
    play = [{"hosts": "localhost", "gather_facts": False, "vars": {
        **DEFAULTS, **VARS, "cti_research_logical_id": "cti-research", **given,
    }, "tasks": tasks}]  # fmt: skip
    (tmp_path / "play.yml").write_text(_dump(play))
    return subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-c", "local",
         *args, str(tmp_path / "play.yml")],
        capture_output=True, text=True, env={**os.environ, "ANSIBLE_LOCALHOST_WARNING": "False",
                                             "ANSIBLE_LOCAL_TEMP": str(tmp_path / "ansible")},
    )  # fmt: skip


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("enabled", [True, False])
def test_the_pages_tasks_install_the_units_or_remove_them(tmp_path, enabled):
    units, bin_dir = tmp_path / "units", tmp_path / "libexec"
    systemctl, log = _fake_systemctl(tmp_path)
    units.mkdir()
    bin_dir.mkdir()
    if not enabled:
        for name in ("hnx-cti-research-pages.path", "hnx-cti-research-match-real.service"):
            (units / name).write_text("old")
        (bin_dir / "hnx-cti-research-pages").write_text("old")
    tasks = ld.load_yaml(ROLE / "tasks" / "pages.yml")
    for block in tasks:
        for task in block["block"]:
            for module in ("ansible.builtin.copy", "ansible.builtin.template"):
                if module in task:
                    del task[module]["owner"], task[module]["group"]  # runs unprivileged
                    src = task[module]["src"]
                    folder = "files" if module.endswith("copy") else "templates"
                    task[module]["src"] = f"{ROLE}/{folder}/{src}"
    r = _play(
        tmp_path, tasks, cti_research_unit_dir=str(units), cti_research_bin_dir=str(bin_dir),
        cti_research_systemctl_cli=systemctl, cti_research_pages_enabled=enabled,
    )  # fmt: skip
    assert r.returncode == 0, r.stdout + r.stderr
    expected = {
        "hnx-cti-research-pages.service",
        "hnx-cti-research-pages.path",
        *(
            f"hnx-cti-research-match-{lane}.{k}"
            for lane in ("real", "shadow")
            for k in ("service", "path")
        ),
    }
    assert {p.name for p in units.iterdir()} == (expected if enabled else set())
    assert (bin_dir / "hnx-cti-research-pages").exists() is enabled
    started = {x.split()[-1] for x in log.read_text().splitlines() if x.startswith("enable --now ")}
    assert started == ({x for x in expected if x.endswith(".path")} if enabled else set())


def _health_of_the_units(tmp_path: Path, *states: str) -> tuple[subprocess.CompletedProcess, str]:
    block = ld.load_yaml(ROLE / "tasks" / "health.yml")[0]["block"]
    names = ("Ask for the state of the page reader's", "They wait for work, and none of")
    tasks = [t for t in block if t["name"].startswith(names)]
    assert len(tasks) == 2
    systemctl, log = _fake_systemctl(tmp_path, "\n".join(f"ActiveState={s}\n" for s in states))
    r = _play(
        tmp_path, tasks, cti_research_systemctl_cli=systemctl, cti_research_pages_enabled=True
    )
    return r, log.read_text()


@pytest.mark.requires_tool("ansible-playbook")
def test_the_health_hook_asks_for_every_unit_of_the_sentence_match(tmp_path):
    r, asked = _health_of_the_units(
        tmp_path, "active", "inactive", "active", "active", "activating", "inactive"
    )
    assert r.returncode == 0, r.stdout + r.stderr
    lanes = [f"hnx-cti-research-match-{x}" for x in ("real", "shadow")]
    assert sorted(asked.split()[2:]) == sorted(
        f"{unit}.{kind}"
        for unit in ("hnx-cti-research-pages", *lanes)
        for kind in ("path", "service")
    )


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize(
    "states",
    [
        ("active", "inactive", "inactive", "active", "inactive", "inactive"),  # one does not wait
        ("active", "failed", "active", "active", "inactive", "inactive"),  # one failed
    ],
)
def test_the_health_hook_sees_a_unit_that_does_not_wait_or_failed(tmp_path, states):
    r, _ = _health_of_the_units(tmp_path, *states)
    assert r.returncode != 0 and "the sentence match does not run" in r.stdout, r.stdout[-3000:]


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("dry", [True, False])
def test_only_a_dry_run_passes_without_the_readers_slice(tmp_path, dry):
    block = ld.load_yaml(ROLE / "tasks" / "readiness.yml")
    tasks = [t for b in block for t in b.get("block", [b]) if "slice" in _dump([t])]
    assert len(tasks) == 2
    r = _play(
        tmp_path, tasks, *(["--check"] if dry else []), cti_research_unit_dir=str(tmp_path),
        cti_research_pages_enabled=True, hnx_module_slice="hnx-cti_research-worker.slice",
    )  # fmt: skip
    assert (r.returncode == 0) is dry, r.stdout[-3000:]
