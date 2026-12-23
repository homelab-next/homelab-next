# SPDX-License-Identifier: Apache-2.0
"""The scheduled self-audit feature module (its README), found through ``tests.modules.atomic_red_team_module``.

* The manifest: a draft feature at 0.1.0 (no product block, no slot, no registry row, no secret), one
  isolated host role with a small footprint, optional install-time egress only, no declared dataset (see the manifest).
* The defaults hold no address and no lab name, pin one 40-hex commit, schedule on the calendar and
  review three read-only Linux tests by guid.
* The templates render (settings, unit, timer) and the runner, run against a fictional checkout, runs
  only the reviewed test, refuses elevation and sudo, and records every refusal.
* A fictional overlay that places it on an isolated guest checks clean and renders its checks; a guest
  that is not isolated is refused.
* role_lint passes the role and the lifecycle playbooks.
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import jinja2
import pytest
import yaml

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from tests.modules.atomic_red_team_module import MID, MODULE, ROLE_DIR, RUNNER, P, defaults, var

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]
SLOTS = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
REQUIRED = sorted(s for s, d in SLOTS.items() if d.get("required_in_core"))
MANIFEST = ld.load_yaml(MODULE / "module.yml")
DEFAULTS = defaults()
SPEC = yaml.safe_load((ROLE_DIR / "meta" / "argument_specs.yml").read_text())["argument_specs"]


def test_the_manifest_is_a_draft_feature_on_one_isolated_role_with_bounded_install_egress():
    m = MANIFEST
    assert m["kind"] == "feature" and m["id"] == MID
    assert m["status"] == "draft" and m["version"] == "0.1.0"
    assert not {"product", "licence", "credentials", "provides", "bundle"} & set(m)
    hosts = m["requires"]["hosts"]
    assert [h["role"] for h in hosts] == ["assessor"]
    assert hosts[0]["exposure"] == "isolated" and hosts[0]["roles"] == [f"role:{P[:-1]}"]
    fp = hosts[0]["footprint"]
    assert set(fp) == {"cpu", "memory_mb", "disk_gb"}
    assert (
        fp["cpu"] <= 1 and fp["memory_mb"] <= 1024 and fp["disk_gb"] <= 4
    )  # fits a 4 / 16 / 80 guest
    (egress,) = m["egress"]
    assert egress["host"] == "assessor" and egress["to"] == ["internet"]
    assert egress["optional"] is True and "install" in egress["purpose"]
    assert (
        "data" not in m
    )  # a declared dataset needs a staging proof, which a new module cannot yet show
    assert (
        ROLE_DIR / "tasks" / "export.yml"
    ).is_file()  # the records are still exported, by hook and by remove.yml
    assert "tasks_from: export" in (MODULE / "playbooks" / "remove.yml").read_text()
    assert "services" not in m["contributes"] and not (MODULE / "registry").exists()
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == [P[:-1]]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))


def test_the_config_keys_match_the_role_defaults():
    cfg = MANIFEST["config"]
    for key in ("upstream_commit", "oncalendar"):
        assert cfg[key]["default"] == DEFAULTS[var(key)], key
    assert re.fullmatch(r"[0-9a-f]{40}", DEFAULTS[var("upstream_commit")])  # a hash, never a branch


def test_the_defaults_hold_no_address_no_secret_and_no_lab_name():
    text = (ROLE_DIR / "defaults" / "main.yml").read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert not re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", code)
    assert not re.search(r"\.(casa|local|lan)\b", code)
    assert not [k for k in DEFAULTS if re.search(r"pass|token|secret|_ref\Z", k)]
    assert DEFAULTS[var("emit_table")] == ""  # the lake emitter is a stub
    assert DEFAULTS[var("held_reason")] == ""


def test_the_reviewed_tests_are_few_named_by_guid_and_each_has_a_reason():
    tests = DEFAULTS[var("techniques")]
    assert 1 <= len(tests) <= 3
    for t in tests:
        assert set(t) == {"technique", "test", "why"}
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", t["technique"])
        assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", t["test"])
        assert len(t["why"]) >= 10
    assert len({t["test"] for t in tests}) == len(tests)
    assert SPEC["main"]["options"][var("techniques")]["default"] == tests


def test_the_argument_specs_cover_every_default_and_every_hook():
    opts = SPEC["main"]["options"]
    assert opts[var("logical_id")]["required"] is True
    assert set(DEFAULTS) <= set(opts), sorted(set(DEFAULTS) - set(opts))
    for key, default in DEFAULTS.items():
        assert opts[key].get("default") == default, key
    for hook in ("main", "health", "readiness", "backup", "restore", "upgrade", "export"):
        assert hook in SPEC
        assert hook == "main" or (ROLE_DIR / "tasks" / f"{hook}.yml").is_file()


def test_the_schedule_is_a_calendar_never_an_interval():
    lines = (ROLE_DIR / "templates" / "run.timer.j2").read_text().splitlines()
    assert any(ln.startswith("OnCalendar=") for ln in lines)
    assert not any(ln.startswith(("OnUnitActiveSec=", "OnBootSec=")) for ln in lines)
    assert any(ln.startswith("Persistent=true") for ln in lines)


def _render(template: str, **over) -> str:
    variables = dict(DEFAULTS)
    variables.update(yaml.safe_load((ROLE_DIR / "vars" / "main.yml").read_text()))
    variables[var("logical_id")] = MID
    variables.update(over)
    # select_autoescape with default_for_string=False: the templates are systemd
    # units and json, not html, so from_string calls stay unescaped and CodeQL
    # sees that autoescape was considered
    for _ in range(4):  # resolve the variables' references to each other, as the role does
        env = jinja2.Environment(
            undefined=jinja2.StrictUndefined,
            autoescape=jinja2.select_autoescape(default_for_string=False),
        )
        variables = {
            k: env.from_string(v).render(variables) if isinstance(v, str) else v
            for k, v in variables.items()
        }
    env = jinja2.Environment(
        undefined=jinja2.StrictUndefined,
        autoescape=jinja2.select_autoescape(default_for_string=False),
    )
    env.filters["to_nice_json"] = lambda v: json.dumps(
        v, indent=4, sort_keys=True
    )  # the role's filter
    return env.from_string((ROLE_DIR / "templates" / template).read_text()).render(variables)


def test_the_settings_unit_and_timer_render_from_the_defaults():
    settings = json.loads(_render("run.json.j2"))
    assert [t["test"] for t in settings["techniques"]] == [
        t["test"] for t in DEFAULTS[var("techniques")]
    ]
    assert all(
        set(t) == {"technique", "test"} for t in settings["techniques"]
    )  # the reason stays in the role
    assert settings["commit"] == DEFAULTS[var("upstream_commit")]
    assert settings["src"].endswith("/src") and settings["runs"].endswith("/runs")
    unit = _render("run.service.j2")
    # the discovery commands read interface state through inet sockets; nothing may be sent or received
    assert "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6" in unit
    assert "IPAddressDeny=any" in unit
    # dash prefix required by the repo-wide ExecStopPost invariant (so a bad
    # hnx-last-run finish can't fail the unit); health.yml's is-failed check
    # catches a failed finish separately
    assert "ExecStopPost=-+" in unit
    n, to = len(DEFAULTS[var("techniques")]), DEFAULTS[var("test_timeout_s")]
    assert (
        f"TimeoutStartSec={n * to * 5 + 120}" in unit
    )  # (3 prerequisite checks + command + cleanup)
    assert "NoNewPrivileges=yes" in unit and "ProtectSystem=strict" in unit
    rw = [ln for ln in unit.splitlines() if ln.startswith("ReadWritePaths=")]
    assert rw == [f"ReadWritePaths={settings['runs']}"]
    assert f"MemoryMax={DEFAULTS[var('memory_max')]}" in unit
    timer = _render("run.timer.j2")
    assert f"OnCalendar={DEFAULTS[var('oncalendar')]}" in timer
    assert f"Unit=hnx-{MID}-run.service" in timer


def test_the_source_task_pins_the_hash_checks_head_and_checks_out_only_listed_techniques():
    text = (ROLE_DIR / "tasks" / "source.yml").read_text()
    assert var("upstream_commit") in text and "--depth" in text and "--filter=blob:none" in text
    assert "HEAD is the pinned commit" in text
    assert "sparse-checkout" in text and "map(attribute='technique')" in text


# ----------------------------------------------------------------------------- the runner


def _runner():
    spec = importlib.util.spec_from_file_location("hnx_runner_under_test", RUNNER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _checkout(tmp: Path) -> dict:
    """A fictional scenario checkout: one safe test, one needing elevation, one calling sudo, one
    with a failing prerequisite, one not listed."""

    def test(n, name, command, **kw):
        base = {"name": name, "auto_generated_guid": f"00000000-0000-4000-8000-00000000000{n}",
                "supported_platforms": ["linux"], "executor": {"name": "sh", "command": command}}  # fmt: skip
        base.update(kw)
        return base

    tests = [
        test(
            1,
            "safe",
            'echo hello > "#{output_file}"; cat "#{output_file}"',
            input_arguments={"output_file": {"default": "/tmp/x.txt"}},
        ),
        test(
            2,
            "elevated",
            "id",
            executor={"name": "sh", "command": "id", "elevation_required": True},
        ),
        test(3, "sudo", "sudo id"),
        test(
            4,
            "prereq",
            "echo never",
            dependencies=[{"prereq_command": "exit 1", "get_prereq_command": "touch NEVER"}],
        ),
        test(5, "unlisted", "echo unlisted"),
    ]
    d = tmp / "src" / "atomics" / "T9999"
    d.mkdir(parents=True)
    (d / "T9999.yaml").write_text(
        yaml.safe_dump({"attack_technique": "T9999", "atomic_tests": tests})
    )
    reviewed = [
        {"technique": "T9999", "test": f"00000000-0000-4000-8000-00000000000{i}"}
        for i in (1, 2, 3, 4)
    ]
    return _seal(tmp, reviewed)


def _git(src: Path, *argv: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-C", str(src), *argv],
        capture_output=True, text=True, check=True,
    ).stdout.strip()  # fmt: skip


def _seal(tmp: Path, reviewed: list, timeout: int = 20, commit: str | None = None) -> dict:
    """Commit the fictional checkout (the runner reads the checkout's HEAD) and write the settings."""
    src = tmp / "src"
    if not (src / ".git").exists():
        _git(src, "init", "--quiet")
    _git(src, "add", "-A")
    _git(src, "commit", "--quiet", "--allow-empty", "-m", "fixture")
    cfg = {"src": str(src), "runs": str(tmp / "runs"), "timeout": timeout,
           "commit": commit or _git(src, "rev-parse", "HEAD"), "techniques": reviewed}  # fmt: skip
    path = tmp / "run.json"
    path.write_text(json.dumps(cfg))
    return {"settings": path, "runs": tmp / "runs", "src": src}


def test_the_runner_runs_only_the_reviewed_safe_test_and_records_every_refusal(tmp_path):
    env = _checkout(tmp_path)
    code = _runner().main(["--settings", str(env["settings"])])
    doc = json.loads((env["runs"] / "last-run.json").read_text())
    by = {t["test"][-1]: t for t in doc["tests"]}
    assert code == 0 and doc["ok"] is True and doc["status"] == "ok"
    assert by["1"]["status"] == "ok" and by["1"]["exit_code"] == 0 and by["1"]["output_bytes"] == 6
    assert by["2"]["status"] == "skipped" and "elevation" in by["2"]["reason"]
    assert by["3"]["status"] == "skipped" and "sudo" in by["3"]["reason"]
    assert by["4"]["status"] == "prereq-missing"
    assert not (env["runs"] / "NEVER").exists()  # the prerequisite's install command is never run
    assert "unlisted" not in " ".join(t.get("name", "") for t in doc["tests"])
    assert sorted(p.name for p in env["runs"].glob("*.json")) == sorted(
        ["last-run.json", doc["run_id"] + ".json"]
    )
    assert "hello" in (env["runs"] / (doc["run_id"] + ".output.txt")).read_text()
    assert not list(env["runs"].glob("art-*"))  # the run's working directory is gone


def test_a_run_where_nothing_ran_is_not_a_success(tmp_path):
    env = _checkout(tmp_path)
    cfg = json.loads(env["settings"].read_text())
    cfg["techniques"] = cfg["techniques"][1:4]
    env["settings"].write_text(json.dumps(cfg))
    assert _runner().main(["--settings", str(env["settings"])]) == 1
    assert json.loads((env["runs"] / "last-run.json").read_text())["status"] == "nothing-ran"


# ----------------------------------------------------------------------------- runner: failure paths

G = "00000000-0000-4000-8000-0000000000{:02d}"


def _one(tmp: Path, tests: list, timeout: int = 20, raw: str | None = None, commit=None) -> dict:
    """A checkout of technique T9999 holding `tests` (or the raw YAML text), all of them reviewed."""
    d = tmp / "src" / "atomics" / "T9999"
    d.mkdir(parents=True, exist_ok=True)
    full = [
        {
            "name": f"t{i}",
            "auto_generated_guid": G.format(i),
            "supported_platforms": ["linux"],
            **t,
            "executor": {"name": "sh", **t["executor"]},
        }
        for i, t in enumerate(tests, 1)
    ]
    (d / "T9999.yaml").write_text(
        raw if raw is not None else yaml.safe_dump({"atomic_tests": full})
    )
    reviewed = [{"technique": "T9999", "test": G.format(i)} for i in range(1, len(tests) + 1)]
    return _seal(tmp, reviewed, timeout, commit)


def _go(env) -> tuple[int, dict]:
    code = _runner().main(["--settings", str(env["settings"])])
    return code, json.loads((env["runs"] / "last-run.json").read_text())


def test_a_defect_skip_beside_a_pass_is_degraded_not_ok(tmp_path):
    env = _one(tmp_path, [{"executor": {"command": "echo hi"}}])
    cfg = json.loads(env["settings"].read_text())
    cfg["techniques"].append({"technique": "T9999", "test": G.format(99)})  # not in the file
    env["settings"].write_text(json.dumps(cfg))
    code, doc = _go(env)
    assert code == 1 and doc["ok"] is False and doc["status"] == "degraded"
    by = {t["test"]: t for t in doc["tests"]}
    assert by[G.format(1)]["status"] == "ok"
    assert by[G.format(99)]["reason_code"] == "guid-not-in-file"
    assert "not in the pinned file" in by[G.format(99)]["reason"]


def test_a_failing_test_is_failed_and_a_slow_one_times_out_and_both_leave_a_record(tmp_path):
    env = _one(tmp_path / "a", [{"executor": {"command": "echo out; exit 3"}}])
    code, doc = _go(env)
    t = doc["tests"][0]
    assert code == 1 and doc["ok"] is False and doc["status"] == "failed"
    assert t["status"] == "failed" and t["exit_code"] == 3
    env = _one(tmp_path / "b", [{"executor": {"command": "echo partial; sleep 5"}}], timeout=1)
    code, doc = _go(env)
    t = doc["tests"][0]
    assert code == 1 and doc["ok"] is False and t["status"] == "timeout"
    assert (env["runs"] / "last-run.json").is_file()
    assert "partial" in (env["runs"] / (doc["run_id"] + ".output.txt")).read_text()


def test_a_timeout_kills_the_grandchildren_too(tmp_path):
    marker = tmp_path / "late"
    cmd = f"(sleep 2; touch {marker}) & wait"
    env = _one(tmp_path, [{"executor": {"command": cmd}}], timeout=1)
    code, doc = _go(env)
    assert code == 1 and doc["tests"][0]["status"] == "timeout"
    import time

    time.sleep(2.5)
    assert not marker.exists()


def test_output_that_is_not_utf8_is_recorded_not_a_crash(tmp_path):
    env = _one(tmp_path, [{"executor": {"command": "printf '\\377\\376ok'"}}])
    code, doc = _go(env)
    assert code == 0 and doc["tests"][0]["status"] == "ok" and doc["tests"][0]["output_bytes"] > 0


def test_a_missing_malformed_or_empty_scenario_file_is_a_defect_skip_with_a_record(tmp_path):
    cases = {
        "missing": (None, "scenario-file-unreadable"),
        "malformed": (": [", "yaml-parse-error"),
        "empty": ("", "yaml-parse-error"),
    }
    for name, (raw, code_) in cases.items():
        tmp = tmp_path / name
        if raw is None:
            (tmp / "src" / "atomics").mkdir(parents=True)
            env = _seal(tmp, [{"technique": "T9999", "test": G.format(1)}])
        else:
            env = _one(tmp, [{"executor": {"command": "true"}}], raw=raw)
        code, doc = _go(env)
        (t,) = doc["tests"]
        assert code == 1 and doc["ok"] is False, name
        assert t["status"] == "skipped" and t["reason_code"] == code_, name
        assert (env["runs"] / (doc["run_id"] + ".json")).is_file(), name


def test_a_prerequisite_that_calls_sudo_skips_the_test_and_never_runs(tmp_path):
    marker = tmp_path / "prereq_ran_marker"
    dep = {"prereq_command": f"touch {marker}; sudo true", "get_prereq_command": "true"}
    env = _one(tmp_path, [{"executor": {"command": "echo hi"}, "dependencies": [dep]}])
    _code, doc = _go(env)
    t = doc["tests"][0]
    assert t["status"] == "skipped" and t["reason_code"] == "prereq-needs-sudo"
    assert not marker.exists()
    assert doc["ok"] is False  # nothing ran at all


def test_a_prerequisite_install_command_is_never_run(tmp_path):
    never = tmp_path / "get_prereq_ran"
    dep = {"prereq_command": "exit 1", "get_prereq_command": f"touch {never}"}
    env = _one(tmp_path, [{"executor": {"command": "echo hi"}, "dependencies": [dep]}])
    _, doc = _go(env)
    assert doc["tests"][0]["status"] == "prereq-missing"
    assert not never.exists()  # an absolute path: the run's working directory is not where it looks


def test_a_prerequisite_check_that_hangs_is_recorded_as_a_timeout(tmp_path):
    dep = {"prereq_command": "sleep 5", "get_prereq_command": "true"}
    env = _one(tmp_path, [{"executor": {"command": "echo hi"}, "dependencies": [dep]}], timeout=1)
    code, doc = _go(env)
    assert code == 1 and doc["tests"][0]["status"] == "prereq-timeout" and doc["status"] == "failed"


def test_a_failing_cleanup_fails_the_run_and_keeps_its_output(tmp_path):
    env = _one(
        tmp_path, [{"executor": {"command": "echo ran", "cleanup_command": "echo broken; exit 1"}}]
    )
    code, doc = _go(env)
    t = doc["tests"][0]
    assert code == 1 and doc["ok"] is False and doc["status"] == "failed"
    assert t["status"] == "cleanup-failed" and t["cleanup_exit_code"] == 1
    assert "broken" in (env["runs"] / (doc["run_id"] + ".output.txt")).read_text()


def test_a_checkout_that_is_not_the_pinned_commit_runs_nothing(tmp_path):
    marker = tmp_path / "ran"
    env = _one(tmp_path, [{"executor": {"command": f"touch {marker}"}}], commit="deadbeef")
    code, doc = _go(env)
    assert code == 1 and doc["ok"] is False and doc["status"] == "commit-mismatch"
    assert doc["pinned_commit"] == "deadbeef" and doc["checkout_commit"] == _git(
        env["src"], "rev-parse", "HEAD"
    )
    assert doc["tests"] == [] and not marker.exists()


def test_a_crash_still_writes_a_minimal_record_and_reraises(tmp_path, monkeypatch):
    env = _one(tmp_path, [{"executor": {"command": "true"}}])
    runner = _runner()

    def boom(*_a):
        raise PermissionError("scan refused")

    monkeypatch.setattr(runner, "run_one", boom)
    with pytest.raises(PermissionError):
        runner.main(["--settings", str(env["settings"])])
    doc = json.loads((env["runs"] / "last-run.json").read_text())
    assert doc["ok"] is False and doc["status"] == "crashed"
    assert doc["error_type"] == "PermissionError" and "scan refused" in doc["error"]


def test_the_runner_reads_the_upstream_shapes(tmp_path):
    """Trimmed copies of three upstream scenario files: a block-scalar command with typed arguments, a
    dependency block, several commands in one block."""
    lib = FIXTURES / "scenario_library"
    reviewed = []
    for f in sorted(lib.glob("T*.yaml")):
        d = tmp_path / "src" / "atomics" / f.stem
        d.mkdir(parents=True)
        shutil.copy(f, d / f.name)
        guid = yaml.safe_load(f.read_text())["atomic_tests"][0]["auto_generated_guid"]
        reviewed.append({"technique": f.stem, "test": guid})
    env = _seal(tmp_path, reviewed)
    _, doc = _go(env)
    by = {t["technique"]: t for t in doc["tests"]}
    assert by["T1082"]["status"] == "ok" and by["T1033"]["status"] == "ok", by
    assert by["T1016"]["status"] in ("ok", "prereq-missing")  # arp may be absent here
    assert doc["status"] in ("ok", "failed")  # never degraded: every guid was found and parsed
    assert "linux" in (env["runs"] / (doc["run_id"] + ".output.txt")).read_text().lower()


def test_the_role_checks_what_it_installs_and_what_it_restores():
    t = ROLE_DIR / "tasks"
    assert "sparse-checkout" in (t / "source.yml").read_text()
    assert "reapply" in (t / "source.yml").read_text()
    assert "auto_generated_guid" in (t / "source.yml").read_text()
    assert "import yaml" in (t / "readiness.yml").read_text()
    assert "is-failed" in (t / "health.yml").read_text()
    assert "length > 0" in (t / "validate.yml").read_text()
    assert "*.json" in (t / "restore.yml").read_text()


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
    reg["hosts"]["assess-1"] = {"address": GUEST, "zone": "mgmt", "role": "assess"}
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
    (lab / "guests" / "assess-1.yml").write_text(
        "# SPDX-License-Identifier: Apache-2.0\n"
        "id: guest:assess-1\nkind: vm\nprovisioning: terraform\nstatus: planned\n"
        "placement: {node: hv-01, vmid: 244, vmid_scheme: freeform}\n"
        "resources:\n  cpu: {cores: 4}\n  memory: {size_mb: 8192}\n"
        "  disks: [{name: rootfs, size_gb: 60, pool: fast}]\n"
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
    host = {"guest": "guest:assess-1"}
    if isolated:
        host["isolated"] = True
    sel = {
        "profile": "intel-pilot",
        "hosts": {"assess": host},
        "slots": {},
        "features": {MID: {"placement": {"assessor": "assess"}}},
        "incumbents": incumbents,
    }
    if grant:
        sel["grants"] = {"egress": {MID: {"assessor": ["internet"]}}}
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
    host = "mod_" + P + "assessor"
    plays = [p for p in yaml.safe_load((dest / "modules.yml").read_text()) if p["hosts"] == host]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith(f"modules/{MID}/roles/{P[:-1]}")
    assert plays[0]["vars"]["hnx_module_slice"] == f"hnx-{P[:-1]}-assessor.slice"
    checks = yaml.safe_load((dest / "checks" / f"{MID}.yml").read_text())
    hooks = [t["name"].split(":")[0] for p in checks if p["hosts"] == host for t in p["tasks"]]
    assert hooks == ["readiness", "health"]


def test_a_guest_that_is_not_isolated_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path / "ov", isolated=False, grant=False)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code != 0
    assert f"{MID}/assessor" in out and "isolated" in out, out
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
    r = subprocess.run([*lint, str(ROLE_DIR)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    books = sorted(str(p) for p in (MODULE / "playbooks").glob("*.yml"))
    inv = str(ROOT / "ansible" / "inventory" / "example" / "hosts.yml")
    r = subprocess.run(
        [*lint, "--playbook", *books, "--inventory", inv], capture_output=True, text=True
    )
    assert r.returncode == 0, r.stdout + r.stderr
