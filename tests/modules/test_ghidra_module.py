# SPDX-License-Identifier: Apache-2.0
"""The static-analysis feature module, ``modules/ghidra`` (its README).

* The manifest: a feature (no product, no credentials, no secrets), one isolated host role of about
  8 vCPU, 32 GB and 200 GB, install-time internet egress declared optional and bounded, two datasets
  exported before a removal, no registry row, no public route.
* The pin: the release's sha256 is 64 hex, the download is refused when it differs (``get_url`` with
  the checksum, run before the unpack), the JDK major version is checked, and the manifest and the
  role defaults agree.
* The defaults hold no lab value; the argument specs cover every entry point and every default.
* A fictional overlay that places it on an isolated guest checks clean and renders ``modules.yml``
  and ``checks/ghidra.yml``; the same overlay with a guest that is not isolated is refused.
* The analysis unit has no network and the post-script never executes the analysed program.
* role_lint passes the role and the lifecycle playbooks.
"""

from __future__ import annotations

import base64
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
MODULE = ROOT / "modules" / "ghidra"
ROLE = MODULE / "roles" / "ghidra"
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]
SLOTS = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
REQUIRED = sorted(s for s, d in SLOTS.items() if d.get("required_in_core"))
MANIFEST = ld.load_yaml(MODULE / "module.yml")
DEFAULTS = ld.load_yaml(ROLE / "defaults" / "main.yml")
VARS = ld.load_yaml(ROLE / "vars" / "main.yml")
SPECS = yaml.safe_load((ROLE / "meta" / "argument_specs.yml").read_text())["argument_specs"]
HOOKS = ("main", "health", "readiness", "backup", "restore", "upgrade", "export")
# the release notes and the asset digest of Ghidra 12.2 give this sha256 for the zip
UPSTREAM_SHA256 = "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67"


def task_text(name: str) -> str:
    return (ROLE / "tasks" / name).read_text()


def test_the_manifest_is_a_feature_on_one_isolated_role_with_bounded_install_egress():
    m = MANIFEST
    assert m["kind"] == "feature" and m["id"] == "ghidra"
    assert not {"product", "licence", "credentials", "provides", "bundle", "identifiers"} & set(m)
    assert "capabilities" not in m["requires"]  # no secret, no other service
    hosts = m["requires"]["hosts"]
    assert [h["role"] for h in hosts] == ["server"]
    assert hosts[0]["exposure"] == "isolated" and hosts[0]["roles"] == ["role:ghidra"]
    assert hosts[0]["kind"] == "vm"
    assert hosts[0]["footprint"] == {"cpu": 8, "memory_mb": 32768, "disk_gb": 200}
    egress = m["egress"]
    assert len(egress) == 1 and egress[0]["host"] == "server"
    assert egress[0]["to"] == ["internet"] and egress[0]["optional"] is True
    assert "install" in egress[0]["purpose"] and "no network" in egress[0]["purpose"]
    assert [d["id"] for d in m["data"]] == ["results", "projects"]
    assert all(d["retention"] == {"keep": "forever"} for d in m["data"])
    assert m["lifecycle"]["remove"]["export_first"] is True
    assert "services" not in m["contributes"] and not (MODULE / "registry").exists()
    assert not (MODULE / "conformance").exists()
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == ["ghidra"]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))


def test_the_config_keys_match_the_role_defaults():
    cfg = MANIFEST["config"]
    for key in cfg:
        assert cfg[key]["default"] == DEFAULTS[key], key
    assert DEFAULTS["ghidra_sha256"] == UPSTREAM_SHA256
    assert re.fullmatch(r"[0-9a-f]{64}", DEFAULTS["ghidra_sha256"])
    assert DEFAULTS["ghidra_jdk_major"] == 25 and "25" in DEFAULTS["ghidra_jdk_package"]
    assert DEFAULTS["ghidra_version"] == "12.2" and DEFAULTS["ghidra_release_date"] == "20261016"


def test_the_defaults_hold_no_address_no_lab_name_and_no_secret():
    text = (ROLE / "defaults" / "main.yml").read_text()
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    assert not re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", code)
    assert not re.search(r"\.(casa|local|lan)\b", code)
    assert not [k for k in DEFAULTS if re.search(r"pass|token|secret|private", k)]
    assert DEFAULTS["ghidra_delivery_user"] == "" and DEFAULTS["ghidra_delivery_public_keys"] == []
    assert DEFAULTS["ghidra_keep_analysed"] is False and DEFAULTS["ghidra_start"] is True
    assert DEFAULTS["ghidra_per_file_timeout_s"] < DEFAULTS["ghidra_analysis_timeout_s"]


def test_argument_specs_cover_every_entry_point_and_every_default():
    assert set(SPECS) == set(HOOKS)
    main = SPECS["main"]["options"]
    assert main["ghidra_logical_id"]["required"] is True
    assert set(DEFAULTS) <= set(main)
    for key, default in DEFAULTS.items():
        assert main[key]["default"] == default and main[key]["description"], key
    assert {"ghidra_target_version", "ghidra_target_date", "ghidra_target_sha256"} <= set(
        SPECS["upgrade"]["options"]
    )
    assert SPECS["restore"]["options"]["ghidra_restore_source"]["required"] is True
    for hook in HOOKS[1:]:
        assert set(DEFAULTS) <= set(SPECS[hook]["options"]), hook


def test_the_download_is_refused_unless_its_sha256_is_the_pin():
    install = yaml.safe_load(task_text("install.yml"))
    fetch = next(t for t in install if "ansible.builtin.get_url" in t)
    assert fetch["ansible.builtin.get_url"]["checksum"] == "sha256:{{ ghidra_sha256 }}"
    names = [next(k for k in t if k.startswith("ansible.builtin.")) for t in install]
    # the verified fetch comes before the unpack, and the marker with the verified sha256 last
    assert names.index("ansible.builtin.get_url") < names.index("ansible.builtin.unarchive")
    marker = [i for i, t in enumerate(install) if "ansible.builtin.copy" in t]
    assert marker and marker[0] > names.index("ansible.builtin.unarchive")
    assert "ghidra_sha256" in task_text("health.yml")  # the marker is compared with the pin
    validate = task_text("validate.yml")
    assert "ghidra_sha256 is match(ghidra_sha_pattern)" in validate
    assert VARS["ghidra_sha_pattern"] == r"^[0-9a-f]{64}\Z"
    for bad in ("", "0" * 63, "G" * 64, UPSTREAM_SHA256.upper(), UPSTREAM_SHA256 + "0"):
        assert not re.match(VARS["ghidra_sha_pattern"].replace(r"\Z", "$"), bad), bad
    assert "ghidra_target_sha256 is match(ghidra_sha_pattern)" in task_text("upgrade.yml")
    assert "validate_certs" not in task_text("install.yml")


def test_the_jdk_major_version_is_checked_and_the_release_is_https_only():
    java = task_text("java.yml")
    assert "ghidra_jdk_major" in java and "JAVA_VERSION" in java
    # Ghidra's own launcher decides whether it accepts the JDK, at install and in health
    assert "LaunchSupport" in task_text("launcher.yml") and "failed_when" not in task_text(
        "launcher.yml"
    )
    # a rerun on a guest that is closed again refreshes no package list
    assert "ansible_facts.packages" in java
    assert "HnxExport.java" in task_text("launcher.yml")  # compiled against the release's libraries
    for hook in ("main.yml", "health.yml"):
        assert "launcher.yml" in task_text(hook), hook
    assert VARS["ghidra_url_pattern"].startswith("^https://")
    assert DEFAULTS["ghidra_release_repository"].startswith(
        "https://github.com/NationalSecurityAgency/"
    )


def test_the_analysis_unit_has_no_network_and_runs_as_the_module_user():
    unit = (ROLE / "templates" / "hnx-ghidra-analyze.service.j2").read_text()
    for line in ("Type=oneshot", "User={{ ghidra_user }}", "PrivateNetwork=yes", "IPAddressDeny=any",
                 "RestrictAddressFamilies=AF_UNIX", "NoNewPrivileges=yes", "ProtectSystem=strict",
                 "CapabilityBoundingSet=", "ReadWritePaths={{ ghidra_data_root }}",
                 "MemoryMax={{ ghidra_memory_max }}"):  # fmt: skip
        assert line in unit, line
    assert "AF_INET" not in unit
    assert (
        "PathChanged={{ ghidra_inbox }}"
        in (ROLE / "templates" / "hnx-ghidra-analyze.path.j2").read_text()
    )
    assert (
        "OnCalendar={{ ghidra_sweep_calendar }}"
        in (ROLE / "templates" / "hnx-ghidra-analyze.timer.j2").read_text()
    )
    assert "OnBootSec" not in (ROLE / "templates" / "hnx-ghidra-analyze.timer.j2").read_text()


def test_the_post_script_reads_the_program_and_never_runs_it():
    java = (ROLE / "files" / "HnxExport.java").read_text()
    for word in ("Runtime", "ProcessBuilder", "exec(", "System.load", "URLConnection", "Socket"):
        assert word not in java, word
    assert "getScriptArgs" in java and "DecompInterface" in java
    py = (ROLE / "files" / "hnx_ghidra_analyze.py").read_text()
    assert "shell=True" not in py and "os.system" not in py
    assert "-import" in py and "-postScript" in py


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
        "  disks: [{name: rootfs, size_gb: 200, pool: fast}]\n"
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
        "features": {"ghidra": {"placement": {"server": "range"}}},
        "incumbents": incumbents,
    }
    if grant:
        sel["grants"] = {"egress": {"ghidra": {"server": ["internet"]}}}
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
        if p["hosts"] == "mod_ghidra_server"
    ]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith("modules/ghidra/roles/ghidra")
    assert plays[0]["vars"]["hnx_module_slice"] == "hnx-ghidra-server.slice"
    checks = yaml.safe_load((dest / "checks" / "ghidra.yml").read_text())
    hooks = [
        t["name"].split(":")[0]
        for p in checks
        if p["hosts"] == "mod_ghidra_server"
        for t in p["tasks"]
    ]
    assert hooks == ["readiness", "health"]


def test_a_guest_that_is_not_isolated_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path / "ov", isolated=False, grant=False)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code != 0
    assert "ghidra/server" in out and "isolated" in out, out
    code = mcli.main(["render", *_args(ov), "--out", str(tmp_path / "out")])
    assert code != 0, capsys.readouterr().out


def test_a_grant_of_the_internet_to_the_role_is_listed_not_implied(tmp_path, capsys):
    ov = overlay(tmp_path / "ov", grant=True)
    code = mcli.main(["check", *_args(ov)])
    out = capsys.readouterr().out
    assert code == 0, out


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


def test_the_reference_delivery_is_a_forced_write_only_rrsync_into_the_inbox():
    text = task_text("delivery.yml")
    assert 'restrict,command="{{ ghidra_rrsync }} -wo {{ ghidra_inbox }}"' in text
    assert "ghidra_delivery_user != ''" in text
    assert VARS["ghidra_rrsync"] == "/usr/bin/rrsync"
    # the keys file belongs to the owner, not to the delivery account
    assert 'owner: "{{ ghidra_owner }}"' in text.split("authorized keys")[1]
    # the real form: the key type and 32 bytes, each with a length, in base64
    blob = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(32)).decode()
    ok = f"ssh-ed25519 {blob} sender@example"
    pattern = VARS["ghidra_pubkey_pattern"].replace(r"\Z", "$")
    assert re.match(pattern, ok)
    for bad in ("ssh-rsa " + "A" * 43, "ssh-ed25519 short", ok + '" ; evil', 'command="x" ' + ok):
        assert not re.match(pattern, bad), bad
    assert "ghidra_delivery_user" in task_text("validate.yml")
    assert "rsync" in task_text("java.yml")


def test_the_readme_states_the_assemblyline_contract():
    text = (MODULE / "README.md").read_text()
    assert "## Used by AssemblyLine" in text
    for needle in ("<sha256>.json", '"sid"', "submitted_utc", '"source": "assemblyline"', "rrsync -wo",
                   "results contract", "sidecar"):  # fmt: skip
        assert needle.lower() in text.lower(), needle
    for banned in ("red team", "offensive", "attack"):
        assert banned not in text.lower() and banned not in str(MANIFEST).lower(), banned
