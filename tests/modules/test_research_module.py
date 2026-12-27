# SPDX-License-Identifier: Apache-2.0
"""The research provider module, ``modules/<id>`` (its README.md).

* The public tree loads clean and the module's ``roles/`` holds only its one contributed role.
* The manifest says what the README says: the account's name and password and no other secret of its
  own, internet egress for the pages it cites, no public route, an image pinned by tag and digest
  whose tag is the product's version, the slot stateful with an object-tree export, and the two
  slots it needs (the gateway's inference, the metasearch service) named.
* A fictional overlay that places it on a guest (an egress grant, no public route, a metasearch
  incumbent) passes ``hnx modules check --overlay`` and renders ``modules.yml`` on
  ``mod_<id>_server``; a registry row that differs, a missing egress grant and a guest without the
  ``base`` baseline are refused.
* The module's own probe reads the health path and the anonymous session check from the resolved
  endpoint only, and says so when the service is not ok or answers an anonymous caller.
* No lab value is in the module: no address, no host, no account name and no default for the ids of
  the rows it is wired to.
* role_lint passes the role and the lifecycle playbooks.
"""

from __future__ import annotations

import copy
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.conform.adapters._env import AdapterConfigError
from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from tests.modules.play_vars import without_footprint
from tests.modules.research_front import Server
from tests.modules.research_module import MID, MODULE, P, ref

ROOT = Path(__file__).resolve().parents[2]

FIXTURES = Path(__file__).resolve().parent / "fixtures"
GUEST = ld.load_yaml(ROOT / "examples" / "services.yml")["hosts"]["dns-core"]["address"]
REQUIRED = sorted(
    s
    for s, d in ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"].items()
    if d.get("required_in_core")
)


class _NoAliases(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def _dump(doc) -> str:
    return yaml.dump(doc, Dumper=_NoAliases, sort_keys=False)


def _args(ov: Path) -> list[str]:
    return [
        "--root", str(ROOT), "--overlay", str(ov),
        "--keyring", str(ROOT / "examples" / "keyring" / "keyring.json"),
        "--mcp-catalog", str(ROOT / "examples" / "mcp"),
    ]  # fmt: skip


def bound_row() -> dict:
    row = ld.load_yaml(MODULE / "registry" / "services.yml")["services"]["research"]
    version = str(ld.load_yaml(MODULE / "module.yml")["product"]["version"])
    return {**copy.deepcopy(row), "host": "research-1", "version": version}


def overlay(tmp: Path, grant: bool = True) -> Path:
    lab = tmp / "lab"
    (lab / "guests").mkdir(parents=True)
    reg = ld.load_yaml(ROOT / "examples" / "services.yml")
    reg["hosts"]["research-1"] = {"address": GUEST, "zone": "mgmt", "role": "research"}
    reg["services"]["web-research"] = bound_row()
    reg["services"]["search-incumbent"] = {
        "capability": "web-search", "impl": "example", "host": "runtime-core", "protocol": "tcp",
        "port": 7099, "health": {"kind": "none"}, "owner": "platform-team", "version": "1.0",
        "tls": "none",
    }  # fmt: skip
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
    (lab / "guests" / "research-1.yml").write_text(
        "# SPDX-License-Identifier: Apache-2.0\n"
        "id: guest:research-1\nkind: vm\nprovisioning: terraform\nstatus: planned\n"
        "placement: {node: hv-01, vmid: 243, vmid_scheme: freeform}\n"
        "resources:\n  cpu: {cores: 2}\n  memory: {size_mb: 4096}\n"
        "  disks: [{name: rootfs, size_gb: 30, pool: fast}]\n"
        "image: {logical: debian-13-cloudinit, kind: template-clone, os_type: linux-6}\n"
        "cloudinit: {user: ansible, ssh_authorized_keys: [operator]}\n"
        f"network: {{zone: mgmt, ip: {GUEST}}}\n"
        "capability: cap:research\nbackup: {policy: none}\n"
        "owners: {primary: platform-team}\nbaseline: {names: [base]}\n"
    )
    rows = {n: r["capability"] for n, r in reg["services"].items()}
    incumbents = {
        slot: {"service": next(n for n, c in rows.items() if c == slot), "why": "fictional"}
        for slot in [*REQUIRED, "web-search"]
    }
    sel = {
        "profile": "research-pilot",
        "hosts": {"research": {"guest": "guest:research-1"}},
        "slots": {"research": [{"provider": MID, "instance": "web-research", "placement": {"server": "research"}}]},
        "incumbents": incumbents,
    }  # fmt: skip
    if grant:
        sel["grants"] = {"egress": {MID: {"server": ["internet"]}}}
    (lab / "modules.yml").write_text(_dump(sel))
    return tmp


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
    assert sorted(p.name for p in (MODULE / "roles").iterdir()) == [MID]
    assert not any(p.is_symlink() for p in MODULE.rglob("*"))
    manifest = ld.load_yaml(MODULE / "module.yml")
    assert [c["file"] for c in manifest["contributes"]["roles"]] == [f"roles/{MID}"]


@pytest.mark.static
def test_the_slot_is_provisional_and_stateful_with_an_object_tree_export():
    slots = ld.load_yaml(ROOT / "examples" / "modules" / "slots.yml")["slots"]
    assert slots["research"]["contract"] is None and slots["research"]["stateful"] is True
    assert slots["research"]["export_formats"] == ["object-tree"]
    entry = ld.load_yaml(MODULE / "module.yml")["provides"]["slots"]["research"]
    assert entry["provisional"] is True
    assert entry["migration"] == {
        "formats": ["object-tree"], "export": f"role:{MID}", "import": f"role:{MID}",
    }  # fmt: skip


def test_the_manifest_names_the_account_and_the_slots_it_needs_and_internet_egress():
    manifest = ld.load_yaml(MODULE / "module.yml")
    assert manifest["kind"] == "provider" and manifest["id"] == MID
    # the account is the module's only secret: the gateway key is the gateway spec's entry
    assert [(c["secret"], c["identity"], c["holder"]) for c in manifest["credentials"]] == [
        (ref("username"), "key-id", "provider"),
        (ref("password"), "password", "provider"),
    ]
    assert manifest["identifiers"] == [{"kind": "secret-name", "name": MID, "on_remove": "keep"}]
    caps = {c["cap"] for c in manifest["requires"]["capabilities"]}
    assert caps == {"cap:secrets", "cap:inference", "cap:web-search"}
    assert manifest["egress"] == [
        {"host": "server", "to": ["internet"], "purpose": manifest["egress"][0]["purpose"]}
    ]
    host = manifest["requires"]["hosts"][0]
    assert (
        host["role"] == "server" and host["kind"] == "vm" and host["guest"]["baselines"] == ["base"]
    )
    assert host["footprint"] == {"cpu": 2, "memory_mb": 4096, "disk_gb": 20}
    assert [d["id"] for d in manifest["data"]] == ["accounts"]
    assert manifest["lifecycle"]["remove"]["export_first"] is True
    row = ld.load_yaml(MODULE / "registry" / "services.yml")["services"]["research"]
    assert row["capability"] == "research" and row["protocol"] == "http"
    assert row["port"] == 8087 and row["auth"] == "own" and row["tls"] == "none"
    assert row["health"] == {"kind": "http", "path": "/api/v1/health", "expect_status": 200}
    assert "public_hostname" not in row  # private: a site may add an edge route later
    assert "version" not in row  # a provider's row takes product.version


def test_the_image_is_pinned_by_tag_and_digest_and_the_tag_is_the_product_version():
    defaults = ld.load_yaml(MODULE / "roles" / MID / "defaults" / "main.yml")
    version = str(ld.load_yaml(MODULE / "module.yml")["product"]["version"])
    ref_, digest = defaults[P + "image"].split("@")
    repo, tag = ref_.rsplit(":", 1)
    assert tag == version and repo.split("/")[0] == "docker.io"
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", digest)


def test_the_defaults_carry_no_lab_value_and_the_ids_of_the_rows_have_none():
    d = ld.load_yaml(MODULE / "roles" / MID / "defaults" / "main.yml")
    # the three ids the site must set are not defaulted (a default would be a lab's name)
    for name in ("logical_id", "gateway_id", "search_id"):
        assert P + name not in d, name
    assert d[P + "port"] == 8087 and d[P + "allow_registrations"] is False
    assert d[P + "login_rate_limit"] == "5 per 15 minutes"
    assert d[P + "bind"] == "{{ ansible_host }}"
    manifest = ld.load_yaml(MODULE / "module.yml")
    declared = {c["secret"] for c in manifest["credentials"]}
    assert {d[P + "username_ref"], d[P + "passphrase_ref"]} == declared
    # no address, no private name anywhere in the module (docs/, CONTRIBUTING rule 5)
    files = [p for p in MODULE.rglob("*") if p.is_file() and "__pycache__" not in p.parts]
    text = "\n".join(p.read_text() for p in files)
    assert not re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text.replace("0.0.0.0", ""))


# ----------------------------------------------------------------------------- an overlay


def test_an_overlay_placing_the_module_on_a_guest_checks_clean_and_renders(tmp_path, capsys):
    ov = overlay(tmp_path / "ov")
    code, out = _check(ov, capsys)
    assert code == 0, out
    dest = tmp_path / "out"
    code = mcli.main(["render", *_args(ov), "--out", str(dest)])
    out = capsys.readouterr().out
    assert code == 0, out
    books = yaml.safe_load((dest / "modules.yml").read_text())
    plays = [p for p in books if p["hosts"] == f"mod_{MID}_server"]
    assert len(plays) == 1 and plays[0]["become"] is True
    assert plays[0]["roles"][0]["role"].endswith(f"modules/{MID}/roles/{MID}")
    assert without_footprint(plays[0]["vars"]) == {"hnx_module_slice": f"hnx-{MID}-server.slice"}


def test_a_registry_row_that_differs_is_named(tmp_path, capsys):
    ov = overlay(tmp_path)
    reg = ld.load_yaml(ov / "lab" / "services.yml")
    reg["services"]["web-research"]["auth"] = "idp"
    (ov / "lab" / "services.yml").write_text(_dump(reg))
    code, out = _check(ov, capsys)
    assert code == 1 and "registry: services.web-research.auth" in out, out


def test_the_pages_egress_needs_the_sites_grant(tmp_path, capsys):
    code, out = _check(overlay(tmp_path, grant=False), capsys)
    assert code == 1 and "egress" in out, out


def test_a_guest_without_the_base_baseline_is_refused(tmp_path, capsys):
    ov = overlay(tmp_path)
    g = ov / "lab" / "guests" / "research-1.yml"
    g.write_text(g.read_text().replace("names: [base]", "names: []"))
    code, out = _check(ov, capsys)
    assert code == 1 and "base" in out, out


# ----------------------------------------------------------------------------- the probe


def test_the_probe_reads_the_health_path_and_the_anonymous_session_check_from_the_endpoint(
    monkeypatch,
):
    from homelabnext.conform.adapters.research import make

    monkeypatch.delenv("HNX_ENDPOINT_RESEARCH", raising=False)
    with pytest.raises(AdapterConfigError, match="HNX_ENDPOINT_RESEARCH"):
        make()  # no default endpoint
    with Server() as srv:
        monkeypatch.setenv("HNX_ENDPOINT_RESEARCH", "http://{}:{}".format(*srv.addr))
        probe = make()
        assert probe.health() and probe.refuses_anonymous()
        assert srv.paths == ["/api/v1/health", "/auth/check"]  # no credential, nothing written
    probe.close()


@pytest.mark.parametrize(
    "kw", [{"health_status": 500}, {"health_body": "not json"}, {"health_body": {"status": "down"}}]
)
def test_the_probe_says_so_when_the_service_is_not_ok(monkeypatch, kw):
    from homelabnext.conform.adapters.research import make

    with Server(**kw) as srv:
        monkeypatch.setenv("HNX_ENDPOINT_RESEARCH", "http://{}:{}".format(*srv.addr))
        assert make().health() is False


def test_the_probe_says_so_when_an_anonymous_caller_is_let_in(monkeypatch):
    from homelabnext.conform.adapters.research import make

    with Server() as srv:
        monkeypatch.setenv("HNX_ENDPOINT_RESEARCH", "http://{}:{}".format(*srv.addr))
        probe = make()
        probe._get = lambda path: (200, b"{}")  # an open service answers the check with 200
        assert probe.refuses_anonymous() is False


# ----------------------------------------------------------------------------- lint


def test_role_lint_passes_the_role_and_the_lifecycle_playbooks():
    lint = [sys.executable, str(ROOT / "tools" / "role_lint.py")]
    r = subprocess.run([*lint, str(MODULE / "roles" / MID)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    books = sorted(str(p) for p in (MODULE / "playbooks").glob("*.yml"))
    inv = str(ROOT / "ansible" / "inventory" / "example" / "hosts.yml")
    r = subprocess.run(
        [*lint, "--playbook", *books, "--inventory", inv], capture_output=True, text=True
    )
    assert r.returncode == 0, r.stdout + r.stderr
