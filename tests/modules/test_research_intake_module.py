# SPDX-License-Identifier: Apache-2.0
"""The file intake of a closed research machine, as a module (``tests.modules.research_intake_module``).

* The manifest: a draft feature on one isolated host role, no way out, no dataset; its secrets are references in
  its own namespace.
* The unit gives the service nothing: no network of its own, two folders to write, no privilege; the port is
  the socket unit's; no key and no digest is in a unit.
* The defaults and the argument specs agree, hold no address, delete nothing and open no reader account.
* A fictional overlay that places it on an isolated guest checks clean; a guest that is not isolated is refused.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from research_intake_module import MID, MODULE, ROLE, ROLE_DIR, ROOT, load, ref, var

from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld

FIXTURES = Path(__file__).resolve().parent / "fixtures"
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]
SLOTS = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
REQUIRED = sorted(s for s, d in SLOTS.items() if d.get("required_in_core"))
MANIFEST = ld.load_yaml(MODULE / "module.yml")
DEFAULTS = load("defaults/main.yml")
SPEC = load("meta/argument_specs.yml")["argument_specs"]


def test_the_manifest_is_a_draft_feature_on_one_isolated_machine_without_a_way_out():
    m = MANIFEST
    assert (m["kind"], m["id"], m["status"]) == ("feature", MID, "draft")
    assert m["egress"] == "none"
    assert [c["cap"] for c in m["requires"]["capabilities"]] == ["cap:secrets"]
    (host,) = m["requires"]["hosts"]
    assert host["exposure"] == "isolated" and host["roles"] == [f"role:{ROLE}"]
    # no dataset: a possible sample is never exported or backed up, and the hooks say so
    assert "data" not in m and m["lifecycle"]["remove"]["export_first"] is False
    assert "services" not in m["contributes"]
    for name, item in m["config"].items():
        assert item["type"] == "secret" and item["default"] == ref(name.replace("_", "-"))
        assert DEFAULTS[var(f"{name}_ref")] == item["default"]


def test_the_defaults_and_the_argument_specs_agree():
    for hook in ("main", "health", "readiness", "backup", "restore", "upgrade", "export"):
        opts = SPEC[hook]["options"]
        needed = {k for k, o in opts.items() if o.get("required")}
        assert needed == {var(n) for n in ("logical_id", "listen_address", "hostname", "senders")}
        assert {k: o["default"] for k, o in opts.items() if k not in needed} == DEFAULTS


def test_the_defaults_are_the_careful_ones():
    assert DEFAULTS[var("max_file_bytes")] == 2 * 1024**3
    assert DEFAULTS[var("retention_days")] == 90 and DEFAULTS[var("retention_delete")] is False
    assert DEFAULTS[var("reader_pubkey_ref")] == ""
    files = [p for p in ROLE_DIR.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    text = "\n".join(p.read_text() for p in files)
    assert "validate_certs" not in text and "accept-new" not in text


def unit(name: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for line in (ROLE_DIR / "templates" / name).read_text().splitlines():
        if m := re.match(r"([A-Za-z]+)=(.*)", line):
            out.setdefault(m[1], []).append(m[2])
    return out


@pytest.mark.parametrize(
    ("setting", "value"),
    [
        ("PrivateNetwork", ["yes"]),
        ("RestrictAddressFamilies", ["AF_UNIX"]),
        ("ProtectSystem", ["strict"]),
        ("ProtectHome", ["yes"]),
        ("NoNewPrivileges", ["yes"]),
        ("CapabilityBoundingSet", [""]),
        ("AmbientCapabilities", [""]),
        ("LimitCORE", ["0"]),
        ("User", ["{{ research_intake_user }}"]),
        ("ReadWritePaths", ["{{ research_intake_incoming_dir }} {{ research_intake_index_dir }}"]),
        # never the files' folder: the service would see this mount's noexec and not the disk's
        ("NoExecPaths", ["{{ research_intake_index_dir }}"]),
        ("SystemCallFilter", ["@system-service", "~@privileged @resources"]),
        ("SystemCallArchitectures", ["native"]),
        ("MemoryDenyWriteExecute", ["yes"]),
        ("UMask", ["0027"]),
        ("RequiresMountsFor", ["{{ research_intake_incoming_dir }}"]),
    ],
)
def test_the_service_is_given_nothing_it_does_not_need(setting, value):
    assert unit("intake.service.j2")[setting] == value


def test_the_port_is_the_sockets_and_no_unit_holds_a_secret():
    sock = unit("intake.socket.j2")
    assert sock["ListenStream"] == [
        "{{ research_intake_listen_address }}:{{ research_intake_port }}"
    ]
    for name in ("intake.service.j2", "intake.socket.j2", "intake.json.j2"):
        text = (ROLE_DIR / "templates" / name).read_text()
        assert "hnx_secret" not in text and "sha256" not in text and "Environment" not in text


def test_every_task_that_looks_a_secret_up_keeps_it_out_of_the_output():
    seen = 0
    for path in (ROLE_DIR / "tasks").glob("*.yml"):
        for task in yaml.safe_load(path.read_text()):
            for t in task.get("block", [task]):
                if "hnx_secret" in yaml.safe_dump(t):
                    seen += 1
                    assert t.get("no_log") is True, f"{path.name}: {t['name']}"
    assert seen == 4


def test_the_file_of_the_senders_keys_is_never_shown():
    """Its template looks the keys up, so the task itself names no secret."""
    (task,) = (t for t in load("tasks/config.yml") if "senders.json" in yaml.safe_dump(t))
    assert "hnx_secret" in (ROLE_DIR / "templates" / "senders.json.j2").read_text()
    assert task["no_log"] is True


def test_the_removal_names_neither_the_files_nor_the_index():
    (play,) = yaml.safe_load((MODULE / "playbooks" / "remove.yml").read_text())
    (gone,) = (t["loop"] for t in play["tasks"] if "ansible.builtin.file" in t)
    assert len(gone) == 5
    for path in gone:
        assert "incoming" not in path and "index" not in path
        assert "data_root" not in path or path.endswith("/reader")


def _args(ov: Path) -> list[str]:
    return [
        "--root", str(ROOT), "--overlay", str(ov),
        "--keyring", str(ROOT / "examples" / "keyring" / "keyring.json"),
        "--mcp-catalog", str(ROOT / "examples" / "mcp"),
    ]  # fmt: skip


def _dump(doc) -> str:
    return "# SPDX-License-Identifier: Apache-2.0\n" + yaml.safe_dump(doc, sort_keys=False)


def overlay(tmp: Path, isolated: bool) -> Path:
    """A fictional site that places the module on one guest."""
    lab = tmp / "lab"
    (lab / "guests").mkdir(parents=True)
    reg = ld.load_yaml(ROOT / "examples" / "services.yml")
    reg["hosts"]["closed-1"] = {"address": GUEST, "zone": "mgmt", "role": "assess"}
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
    guest = {
        "id": "guest:closed-1", "kind": "vm", "provisioning": "terraform", "status": "planned",
        "placement": {"node": "hv-01", "vmid": 244, "vmid_scheme": "freeform"},
        "resources": {"cpu": {"cores": 4}, "memory": {"size_mb": 8192},
                      "disks": [{"name": "rootfs", "size_gb": 60, "pool": "fast"}]},
        "image": {"logical": "debian-13-cloudinit", "kind": "template-clone", "os_type": "linux-6"},
        "cloudinit": {"user": "ansible", "ssh_authorized_keys": ["operator"]},
        "network": {"zone": "mgmt", "ip": GUEST}, "capability": "cap:cti-pipeline",
        "backup": {"policy": "none"}, "owners": {"primary": "platform-team"},
        "baseline": {"names": ["base"]}, "firewall_rules": {"policy_out": "DROP"},
    }  # fmt: skip
    (lab / "guests" / "closed-1.yml").write_text(_dump(guest))
    names = {r["capability"]: n for n, r in reg["services"].items()}
    sel = {
        "profile": "intel-pilot",
        "hosts": {
            "closed": {"guest": "guest:closed-1", **({"isolated": True} if isolated else {})}
        },
        "slots": {},
        "features": {MID: {"placement": {"server": "closed"}}},
        "incumbents": {s: {"service": names[s], "why": "fictional"} for s in REQUIRED},
    }
    (lab / "modules.yml").write_text(_dump(sel))
    return tmp


def test_a_site_places_it_on_an_isolated_guest_with_its_checks(tmp_path, capsys):
    ov = overlay(tmp_path / "ov", isolated=True)
    assert mcli.main(["check", *_args(ov)]) == 0, capsys.readouterr().out
    out = tmp_path / "out"
    assert mcli.main(["render", *_args(ov), "--out", str(out)]) == 0, capsys.readouterr().out
    host = f"mod_{ROLE}_server"
    plays = [p for p in yaml.safe_load((out / "modules.yml").read_text()) if p["hosts"] == host]
    assert len(plays) == 1 and plays[0]["become"] is True
    checks = yaml.safe_load((out / "checks" / f"{MID}.yml").read_text())
    hooks = [t["name"].split(":")[0] for p in checks if p["hosts"] == host for t in p["tasks"]]
    assert hooks == ["readiness", "health"]


def test_a_guest_that_is_not_isolated_is_refused(tmp_path, capsys):
    assert mcli.main(["check", *_args(overlay(tmp_path / "ov", isolated=False))]) != 0
    out = capsys.readouterr().out
    assert f"{MID}/server" in out and "isolated" in out


def test_role_lint_passes_the_role_and_the_playbooks():
    lint = [sys.executable, str(ROOT / "tools" / "role_lint.py")]
    inv = str(ROOT / "ansible" / "inventory" / "example" / "hosts.yml")
    books = sorted(str(p) for p in (MODULE / "playbooks").glob("*.yml"))
    for args in ([str(ROLE_DIR)], ["--playbook", *books, "--inventory", inv]):
        r = subprocess.run([*lint, *args], capture_output=True, text=True, check=False)
        assert r.returncode == 0, r.stdout + r.stderr
