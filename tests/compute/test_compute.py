# SPDX-License-Identifier: Apache-2.0
"""Guest model: loading, semantic validation, goldens for every target, plan, CLI, registry."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext import cli as hnx
from homelabnext.compute import (
    TARGETS,
    ComputeError,
    MappingZones,
    SiteAdapter,
    ZoneInfo,
    ZoneLookup,
    load_fleet,
    load_guests,
    open_site,
    plan,
    render,
    validate,
)
from homelabnext.compute.gen import registry_hosts
from homelabnext.compute.plan import read_tree

HERE = Path(__file__).resolve().parent
FLEET = HERE / "fleet"
SITE = HERE / "site.yml"
KEYS = HERE / "keys.yml"
GOLDEN = HERE / "golden"

# A stub site model: the compute model never needs W13's real one.
STUB = MappingZones(
    [
        ZoneInfo("mgmt", "192.0.2.0/24", "192.0.2.1", None, 10, subnet6="2001:db8:0:10::/64"),
        ZoneInfo(
            "data", "198.51.100.0/25", "198.51.100.1", ("198.51.100.100", "198.51.100.126"), 20
        ),
        ZoneInfo("compute", "198.51.100.128/25", "198.51.100.129", None, 30),
        ZoneInfo("edge", "203.0.113.0/24", "203.0.113.1", None, 40),
    ]
)


@pytest.fixture(scope="module")
def good():
    return load_fleet(FLEET, STUB, keys_path=KEYS)


#: libvirt cannot tag a bridge port or enforce the .fw rules, so its golden fleet uses
#: per-VLAN bridges and host-filtered NICs (homelabnext/compute/gen/libvirt.py)
LIBVIRT_EXEMPTION = {
    "reason": "Filtered on the libvirt host by its nftables ruleset, not by the hypervisor.",
    "review_by": "2027-03-31",
    "filtered_by": "guest:hv-a",
}


def _libvirt_ready(doc):
    doc["network"].update(
        vlan_tag_mode="per_vlan_bridge", firewall="disabled", firewall_exemption=LIBVIRT_EXEMPTION
    )
    doc.pop("firewall_rules", None)


@pytest.fixture(scope="module")
def libvirt_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("libvirt") / "fleet"
    shutil.copytree(FLEET, d)
    for name in ("lake-core", "edge-core", "infer-core"):
        p = d / f"{name}.yml"
        doc = yaml.safe_load(p.read_text())
        _libvirt_ready(doc)
        p.write_text(yaml.safe_dump(doc, sort_keys=False))
    _libvirt_host_filters(d)
    return d


def _libvirt_host_filters(d: Path) -> None:
    """hv-a is the libvirt host: it runs the host firewall the exempted NICs point at."""
    p = d / "hv-a.yml"
    doc = yaml.safe_load(p.read_text())
    doc["baseline"] = {"names": ["base"]}
    p.write_text(yaml.safe_dump(doc, sort_keys=False))


@pytest.fixture(scope="module")
def libvirt_fleet(libvirt_dir):
    return load_fleet(libvirt_dir, STUB, keys_path=KEYS)


def _tf(fleet):
    """The Terraform render of ``fleet``, one file per resource."""
    return render(fleet, "terraform-proxmox")


def mutate(tmp_path: Path, name: str, edit) -> Path:
    d = tmp_path / "fleet"
    shutil.copytree(FLEET, d)
    p = d / f"{name}.yml"
    doc = yaml.safe_load(p.read_text())
    edit(doc)
    p.write_text(yaml.safe_dump(doc, sort_keys=False))
    return d


def problems_of(d: Path) -> str:
    with pytest.raises(ComputeError) as ei:
        load_fleet(d, STUB)
    return str(ei.value)


# ---------------------------------------------------------------- loading
def test_stub_satisfies_protocol():
    assert isinstance(STUB, ZoneLookup)


def test_example_fleet_loads_and_validates(good):
    assert len(good.guests) == 7
    assert validate(good) == []
    assert [g.name for g in good.manual()] == ["secrets-core"]
    assert "hv-a" not in [g.name for g in good.iac()]


def test_support_files_are_not_guests():
    guests, problems = load_guests(FLEET)
    assert problems == [] and len(guests) == 7


def test_site_file_reader_matches_stub():
    zones, domain = open_site(SITE)
    assert domain == "example.internal"
    assert zones.zone("data") == STUB.zone("data")
    assert zones.zone("nope") is None


def test_site_adapter_duck_types_objects():
    from types import SimpleNamespace as NS

    z = NS(
        id="data",
        subnet="198.51.100.0/25",
        gateway="198.51.100.1",
        dhcp={"range": ["198.51.100.100", "198.51.100.126"]},
        vlan_id=20,
    )
    assert SiteAdapter(NS(zones=[z])).zone("data") == STUB.zone("data")
    assert SiteAdapter(NS(zones={"data": z})).zone("data") == STUB.zone("data")
    assert SiteAdapter(NS(zones=[z])).zone("none") is None


def test_file_name_must_match_id(tmp_path):
    d = tmp_path / "f"
    shutil.copytree(FLEET, d)
    (d / "lake-core.yml").rename(d / "other.yml")
    assert "must be lake-core.yml" in problems_of(d)


def test_duplicate_yaml_key_rejected(tmp_path):
    d = tmp_path / "f"
    shutil.copytree(FLEET, d)
    with (d / "edge-core.yml").open("a") as fh:
        fh.write("capability: cap:idp\n")
    assert "duplicate key" in problems_of(d)


def test_schema_negative_surfaces_as_problem(tmp_path):
    d = mutate(tmp_path, "edge-core", lambda x: x["network"].update(firewall=True))
    assert "network/firewall" in problems_of(d)


# ---------------------------------------------------------------- semantics
CASES = [
    ("unknown-zone", "lake-core", lambda d: d["network"].update(zone="nowhere"), "does not exist"),
    (
        "ip-outside-subnet",
        "lake-core",
        lambda d: d["network"].update(ip="203.0.113.40"),
        "outside zone",
    ),
    (
        "ip-in-dhcp-pool",
        "lake-core",
        lambda d: d["network"].update(ip="198.51.100.101"),
        "DHCP pool",
    ),
    (
        "ip-is-gateway",
        "lake-core",
        lambda d: d["network"].update(ip="198.51.100.1"),
        "zone gateway",
    ),
    (
        "octet-mismatch",
        "lake-core",
        lambda d: d["placement"].update(vmid=41, vmid_scheme="octet"),
        "last octet 40",
    ),
    ("duplicate-ip", "bus-core", lambda d: d["network"].update(ip="198.51.100.40"), "already used"),
    (
        "duplicate-vmid",
        "bus-core",
        lambda d: d["placement"].update(vmid=140, vmid_scheme="freeform"),
        "vmid 140",
    ),
    (
        "gpu-on-lxc",
        "idp-core",
        lambda d: d.update(gpu={"profile": "accel-a"}),
        "gpu requires kind vm",
    ),
    (
        "gpu-count-zero",
        "infer-core",
        lambda d: d["gpu"].update(count=0),
        "count",
    ),
    (
        "gpu-count-too-many",
        "infer-core",
        lambda d: d["gpu"].update(count=17),
        "count",
    ),
    (
        "gpu-count-not-an-integer",
        "infer-core",
        lambda d: d["gpu"].update(count="4"),
        "count",
    ),
    (
        "gpu-tensor-parallel-above-count",
        "infer-core",
        lambda d: d["gpu"].update(count=1, tensor_parallel=2),
        "tensor_parallel 2 exceeds gpu.count 1",
    ),
    (
        "shared-dir-mapping-twice",
        "infer-core",
        lambda d: d.update(
            shared_dirs=[
                {"host_path": "/a", "mount_path": "/a", "mapping": "m1"},
                {"host_path": "/b", "mount_path": "/b", "mapping": "m1"},
            ]
        ),
        "mapping m1 more than once",
    ),
    (
        "shared-dir-mount-path-twice",
        "infer-core",
        lambda d: d.update(
            shared_dirs=[
                {"host_path": "/a", "mount_path": "/m", "mapping": "m1"},
                {"host_path": "/b", "mount_path": "/m", "mapping": "m2"},
            ]
        ),
        "mount_path /m more than once",
    ),
    ("manual-without-steps", "secrets-core", lambda d: d.pop("lifecycle"), "requires_root_steps"),
    (
        "unknown-capability",
        "lake-core",
        lambda d: d.update(capability="cap:made-up"),
        "known capability",
    ),
    (
        "unknown-group",
        "lake-core",
        lambda d: d.update(capability_groups=["cap_nope"]),
        "inventory group",
    ),
    (
        "unknown-backup-policy",
        "lake-core",
        lambda d: d["backup"].update(policy="hourly"),
        "policy set",
    ),
    ("host-wrong-provisioning", "hv-a", lambda d: d.update(provisioning="terraform"), "host-only"),
    ("vm-without-vmid", "edge-core", lambda d: d["placement"].pop("vmid"), "vmid is required"),
    (
        "balloon-above-memory",
        "bus-core",
        lambda d: d["resources"]["memory"].update(balloon_min_mb=99999),
        "balloon",
    ),
]


@pytest.mark.parametrize(("label", "name", "edit", "expect"), CASES, ids=[c[0] for c in CASES])
def test_semantic_negative(tmp_path, label, name, edit, expect):
    d = mutate(tmp_path, name, edit)
    msg = problems_of(d)
    assert expect in msg, msg


def test_per_vlan_bridge_needs_vlan_id(tmp_path):
    d = mutate(tmp_path, "bus-core", lambda x: None)
    zones = MappingZones([ZoneInfo("data", "198.51.100.0/25", "198.51.100.1", None, None)])
    with pytest.raises(ComputeError, match="needs a zone with a vlan_id"):
        load_fleet(d, zones)


def test_inherit_gateway_needs_zone_gateway(tmp_path):
    zones = MappingZones(
        [
            ZoneInfo(z, STUB.zone(z).subnet, None, None, 1)
            for z in ("mgmt", "data", "compute", "edge")
        ]
    )
    with pytest.raises(ComputeError, match="declares none"):
        load_fleet(FLEET, zones)


def test_manual_guest_excluded_from_iac_but_listed(good):
    tf = _tf(good)
    assert not any("secrets-core" in k for k in tf if k.endswith(".tf"))
    assert "pct create 131 as a privileged container" in tf["MANUAL.md"]
    assert "secrets-core" in render(good, "inventory")["hosts.yml"]


# ---------------------------------------------------------------- goldens
def _golden_cases():
    return sorted(TARGETS)


@pytest.mark.parametrize("target", _golden_cases())
def test_target_matches_golden(good, libvirt_fleet, target):
    out = render(libvirt_fleet if target == "libvirt" else good, target)
    assert out
    gdir = GOLDEN / target
    if os.environ.get("HNX_UPDATE_GOLDEN") == "1":
        shutil.rmtree(gdir, ignore_errors=True)
        for rel, text in out.items():
            (gdir / rel).parent.mkdir(parents=True, exist_ok=True)
            (gdir / rel).write_text(text, encoding="utf-8")
    want = read_tree(gdir)
    assert set(out) == set(want), f"file set differs: {set(out) ^ set(want)}"
    for rel in out:
        assert out[rel] == want[rel], f"{target}/{rel} differs from golden"


@pytest.mark.parametrize("target", _golden_cases())
def test_render_is_deterministic(good, libvirt_fleet, target):
    fleet = libvirt_fleet if target == "libvirt" else good
    assert render(fleet, target) == render(fleet, target)


def test_unresolved_key_renders_placeholder_never_material():
    f = load_fleet(FLEET, STUB)  # no keys supplied
    ud = render(f, "cloudinit")["lake-core/user-data"]
    assert "<ssh-key:operator>" in ud and "AAAA" not in ud


def test_load_keys_refuses_private_key_without_echo(tmp_path):
    from homelabnext.compute import ComputeError, load_keys

    secret = "SUPERSECRETBYTES"
    p = tmp_path / "k.yml"
    dashes = "-" * 5
    pem = f"{dashes}BEGIN OPENSSH PRIVATE KEY{dashes}\n{secret}\n{dashes}END OPENSSH PRIVATE KEY{dashes}\n"
    p.write_text(yaml.safe_dump({"keys": {"op": pem}}))
    with pytest.raises(ComputeError) as e:
        load_keys(p)
    assert secret not in str(e.value) and "BEGIN" not in str(e.value) and "op" in str(e.value)


@pytest.mark.parametrize("val", ["hunter2", "ssh-ed25519", "ssh-ed25519 AAAA\nssh-rsa BBBB", "42"])
def test_load_keys_refuses_non_public_key_values(tmp_path, val):
    from homelabnext.compute import ComputeError, load_keys

    p = tmp_path / "k.yml"
    p.write_text(yaml.safe_dump({"keys": {"op": val}}))
    with pytest.raises(ComputeError) as e:
        load_keys(p)
    msg = str(e.value).split(str(p), 1)[1]  # the path is not the message
    assert "op" in msg and str(val) not in msg


def test_load_keys_yaml_error_does_not_echo_key_body(tmp_path):
    from homelabnext.compute import ComputeUnreadable, load_keys

    p = tmp_path / "k.yml"
    dashes = "-" * 5
    p.write_text(
        f"keys:\n  k: {dashes}BEGIN OPENSSH PRIVATE KEY{dashes}\nb3BlbnNzaFNFQ1JFVA\n  : x\n"
    )
    with pytest.raises(ComputeUnreadable) as e:
        load_keys(p)
    assert "b3BlbnNzaFNFQ1JFVA" not in str(e.value)


def test_load_keys_refuses_odd_names_duplicates_and_loose_values(tmp_path):
    from homelabnext.compute import ComputeError, load_keys

    for text in (
        yaml.safe_dump({"keys": {"b3BlbnNzaFNFQ1JFVA" * 6: "ssh-ed25519 AAAAEXAMPLE x"}}),
        yaml.safe_dump({"keys": {"a\x1bb": "ssh-ed25519 AAAAEXAMPLE x"}}),
        "keys:\n  k: ssh-ed25519 AAAAEXAMPLE a\n  k: ssh-ed25519 AAAAEXAMPLE b\n",
        yaml.safe_dump({"keys": {"k": "ssh-ed25519 AAAAEXAMPLE x\x1b[31m"}}),
        yaml.safe_dump({"keys": {"k": "ssh-ed25519 AAAA"}}),
    ):
        p = tmp_path / "k.yml"
        p.write_text(text)
        with pytest.raises(ComputeError) as e:
            load_keys(p)
        assert "b3BlbnNzaFNFQ1JFVA" not in str(e.value) and "\x1b" not in str(e.value)


def test_render_out_refuses_unresolved_key_names(tmp_path, capsys):
    out = tmp_path / "o"
    assert run_cli("render", *BASE, "--target", "cloudinit", "--out", str(out)) == 1
    err = capsys.readouterr().err
    assert "operator" in err and not out.exists()
    # stdout render keeps the placeholder
    assert run_cli("render", *BASE, "--target", "cloudinit") == 0
    assert "<ssh-key:operator>" in capsys.readouterr().out


def test_validate_checks_key_names_when_keys_given(tmp_path, capsys):
    k = tmp_path / "k.yml"
    k.write_text(yaml.safe_dump({"keys": {"other": "ssh-ed25519 AAAAEXAMPLE x"}}))
    assert run_cli("validate", *BASE, "--keys", str(k)) == 1
    assert "operator" in capsys.readouterr().err
    assert run_cli("validate", *BASE, "--keys", str(KEYS)) == 0


def test_terraform_shapes(good):
    tf = _tf(good)
    vm = tf["vm-infer-core.tf"]
    assert 'resource "proxmox_virtual_environment_vm" "infer_core"' in vm
    assert 'mapping = "gpu-a"' in vm and "bios" in vm
    ct = tf["ct-idp-core.tf"]
    assert 'resource "proxmox_virtual_environment_container" "idp_core"' in ct
    assert "mount_point" in ct and "read_only = true" in ct
    assert "ignore_changes = [clone, operating_system]" in tf["vm-bus-core.tf"]
    assert '"${var.default_bridge}v20"' in tf["vm-bus-core.tf"]
    assert "endpoint" in tf["providers.tf"] and "198." not in tf["providers.tf"]


def test_terraform_gpu_default_is_one_hostpci(good):
    vm = _tf(good)["vm-infer-core.tf"]
    assert vm.count("hostpci {") == 1 and 'device  = "hostpci0"' in vm and "hostpci1" not in vm


def test_terraform_gpu_count_emits_one_hostpci_per_device(tmp_path):
    d = mutate(tmp_path, "infer-core", lambda x: x["gpu"].update(count=4, tensor_parallel=4))
    vm = _tf(load_fleet(d, STUB))["vm-infer-core.tf"]
    assert vm.count("hostpci {") == 4
    for i in range(4):
        assert f'device  = "hostpci{i}"' in vm
    assert "hostpci4" not in vm
    assert vm.count('mapping = "gpu-a"') == 4 and vm.count("pcie    = true") == 4


def test_libvirt_skips_non_vm_and_manual(libvirt_fleet):
    lv = render(libvirt_fleet, "libvirt")
    assert "idp-core.sh" not in lv and "lake-core.sh" in lv
    assert "kind lxc" in lv["SKIPPED.txt"] and "secrets-core: not terraform" in lv["SKIPPED.txt"]
    assert "backing_store" in lv["lake-core.sh"]


def test_inventory_groups(good):
    inv = yaml.safe_load(render(good, "inventory")["hosts.yml"])
    ch = inv["all"]["children"]
    assert "lake-core.example.internal" in ch["cap_lake"]["hosts"]
    assert "lake-core.example.internal" in ch["cap_query"]["hosts"]
    assert set(ch["guests"]["hosts"]) >= {"hv-a.example.internal"}
    assert "tag_gpu" in ch


def test_backup_jobs_exclude_opt_outs(good):
    jobs = yaml.safe_load(render(good, "backup-jobs")["backup-jobs.yml"])["jobs"]
    members = {m["guest"] for j in jobs for m in j["members"]}
    assert "guest:bus-core" not in members and "guest:secrets-core" in members


def test_backup_jobs_host_only_renders_kind_not_vmid(tmp_path):
    """A host-only guest (a physical sensor, a DNS Pi, the hypervisor's own config) that
    declares a backup policy has no vmid: the render says so explicitly with
    ``kind: host-only`` in place of vmid, so a job dispatcher can tell a file-level backup from
    a vzdump without reading the absence of a field (ADR-0042). VM members are unchanged."""
    d = tmp_path / "fleet"
    shutil.copytree(FLEET, d)
    # The example fleet's hv-a is the hypervisor (kind: host, provisioning: host-only); giving it
    # a named backup policy is enough to exercise the host-only path through backup_jobs render.
    p = d / "hv-a.yml"
    doc = yaml.safe_load(p.read_text())
    doc["backup"] = {"policy": "daily", "retain": {"daily": 7}}
    p.write_text(yaml.safe_dump(doc, sort_keys=False))
    fleet = load_fleet(d, STUB, keys_path=KEYS)
    jobs = yaml.safe_load(render(fleet, "backup-jobs")["backup-jobs.yml"])["jobs"]
    daily = next(j for j in jobs if j["policy"] == "daily")
    hv = next(m for m in daily["members"] if m["guest"] == "guest:hv-a")
    assert hv["kind"] == "host-only"
    assert "vmid" not in hv
    # the VM members in the same job still carry their vmid, unchanged
    for m in daily["members"]:
        if m["guest"] != "guest:hv-a":
            assert "vmid" in m and isinstance(m["vmid"], int)
            assert "kind" not in m


def test_backup_vmids_on_node_filters_policy_and_node(good):
    from homelabnext.compute.gen.backup_jobs import members_on_node, vmids_on_node

    # the "daily" policy's members on hv-a: idp-core (130), lake-core (140), secrets-core (131)
    # and edge-core (110); their vmids sorted, no duplicate (B5: the deploy reads this to
    # reconcile /etc/pve/jobs.cfg, the hand list is retired)
    vmids = vmids_on_node(good, "daily", "hv-a")
    assert vmids == sorted(vmids) and len(vmids) == len(set(vmids))
    assert 140 in vmids  # lake-core on hv-a under daily
    # secrets-core is in the daily policy with retain {daily: 14} -- the filter keeps it (an
    # opt-out, not a retain override, is what skips a guest; LL: the retain mismatch in the
    # lab's node-a-daily siem row is the same shape)
    assert 131 in vmids
    # the vmids match the members list reported (same set; vmids is sorted by vmid, the members
    # list by guest id, so compare as sets)
    assert set(vmids) == {g.vmid for g in members_on_node(good, "daily", "hv-a")}
    # a guest in policy "weekly" (infer-core, vmid 230) is NOT in daily
    assert 230 not in vmids
    # "none" and an unknown policy both yield an empty list, never every opt-out
    assert vmids_on_node(good, "none", "hv-a") == []
    assert vmids_on_node(good, "no-such-policy", "hv-a") == []
    # a known policy on an unknown node is also empty (the lab has only hv-a today)
    assert vmids_on_node(good, "daily", "no-such-node") == []


def test_cli_backup_members_prints_the_sorted_csv(good, capsys):
    from homelabnext.compute.cli import main

    rc = main(
        [
            "backup-members",
            str(FLEET),
            "--site",
            str(SITE),
            "--policy",
            "daily",
            "--node",
            "hv-a",
        ]
    )
    out = capsys.readouterr().out.strip()
    # one line, a sorted vmid CSV: pass into `pvesh set /cluster/backup/<id> --vmid <csv>`
    assert rc == 0, f"exit {rc}"
    vmids = [int(x) for x in out.split(",")]
    assert vmids == sorted(vmids) and len(vmids) == len(set(vmids))
    assert 140 in vmids and 131 in vmids and 230 not in vmids
    rc = main(
        [
            "backup-members",
            str(FLEET),
            "--site",
            str(SITE),
            "--policy",
            "daily",
            "--node",
            "hv-a",
            "--json",
        ]
    )
    import json as _json

    assert rc == 0
    assert set(_json.loads(capsys.readouterr().out)) == set(vmids)


def test_cli_backup_members_empty_pair_is_an_error_without_allow_empty(good, capsys):
    from homelabnext.compute.cli import main

    rc = main(
        [
            "backup-members",
            str(FLEET),
            "--site",
            str(SITE),
            "--policy",
            "daily",
            "--node",
            "no-such-node",
        ]
    )
    cap = capsys.readouterr()
    # exit 1 (empty, no --allow-empty); the reconciler must not read "" as "the job is empty"
    assert rc == 1 and "no guest" in cap.err and cap.out == ""
    rc = main(
        [
            "backup-members",
            str(FLEET),
            "--site",
            str(SITE),
            "--policy",
            "daily",
            "--node",
            "no-such-node",
            "--allow-empty",
        ]
    )
    cap = capsys.readouterr()
    assert rc == 0 and cap.out == "\n"  # the empty join is one blank line


def test_cli_backup_members_refuses_policy_none(good, capsys):
    from homelabnext.compute.cli import main

    rc = main(
        [
            "backup-members",
            str(FLEET),
            "--site",
            str(SITE),
            "--policy",
            "none",
            "--node",
            "hv-a",
        ]
    )
    cap = capsys.readouterr()
    # 'none' is the opt-out marker, never a job (an opt-out list is not a backup job's membership)
    assert rc == 2 and "opt-out marker" in cap.err


def test_unknown_target(good):
    with pytest.raises(ComputeError, match="unknown target"):
        render(good, "nope")


# ---------------------------------------------------------------- registry feed
def test_registry_hosts_feed_existing_generators(good):
    from homelabnext.generators import generate
    from homelabnext.registry.model import build_registry

    frag = registry_hosts.fragment(good)
    doc = {
        "registry_version": 1,
        "lab": {"name": "northwind", "domain": "example.internal", "owner": "platform-team"},
        "services": {
            "lake-query": {
                "capability": "lake-query",
                "host": "lake-core",
                "protocol": "https",
                "port": 8443,
                "health": {"kind": "tcp"},
                "metrics": {"path": "/metrics"},
                "owner": "data-team",
                "version": "1.0",
                "tls": "internal",
                "clients": ["data", "compute"],
            }
        },
    }
    merged = registry_hosts.merge_into_registry(doc, frag)
    reg = build_registry(merged)
    out = generate(reg, ["dns_zone", "hosts_file", "prometheus"])
    blob = "\n".join(t for gen in out.values() for t in gen.values())
    assert "198.51.100.40" in blob


def test_the_registry_fragment_derives_no_host_role_from_a_guest(good):
    """Merging the fragment used to write ``role: <guest capability>``, so a guest's claim (say
    cap:agent-runtime) became the host role the runner is found by."""
    frag = registry_hosts.fragment(good)
    assert frag["hosts"] and all(set(h) == {"address", "zone"} for h in frag["hosts"].values())
    merged = registry_hosts.merge_into_registry({"zones": {}, "hosts": {}}, frag)
    assert all("role" not in h for h in merged["hosts"].values())
    text = registry_hosts.render(good)["registry-hosts.yml"]
    assert "role:" not in text


def test_registry_merge_conflict_is_an_error(good):
    frag = registry_hosts.fragment(good)
    doc = {
        "zones": {},
        "hosts": {"lake-core": {"address": "192.0.2.99", "zone": "mgmt", "role": "x"}},
    }
    with pytest.raises(ComputeError, match="differs"):
        registry_hosts.merge_into_registry(doc, frag)


# ---------------------------------------------------------------- plan
def test_plan_reports_add_change_remove(good):
    old = _tf(good)
    new = dict(old)
    new["vm-edge-core.tf"] = old["vm-edge-core.tf"].replace("cores = 2", "cores = 4")
    del new["vm-bus-core.tf"]
    new["vm-extra.tf"] = "x\n"
    p = plan(old, new)
    assert p.added == ("vm-extra.tf",) and p.removed == ("vm-bus-core.tf",)
    assert p.changed == ("vm-edge-core.tf",)
    assert "-    cores = 2" in p.diff and "+    cores = 4" in p.diff
    assert "/dev/null" in p.diff
    assert plan(old, old).empty


# ---------------------------------------------------------------- CLI
def run_cli(*args):
    return hnx.main(["guests", *args])


BASE = [str(FLEET), "--site", str(SITE)]


def test_cli_validate_ok(capsys):
    assert run_cli("validate", *BASE) == 0
    assert "ok: 7 guests (5 rendered, 1 manual)" in capsys.readouterr().out


def test_cli_validate_fails_on_bad_fleet(tmp_path, capsys):
    d = mutate(tmp_path, "lake-core", lambda x: x["network"].update(ip="198.51.100.101"))
    assert run_cli("validate", str(d), "--site", str(SITE)) == 1
    assert "DHCP pool" in capsys.readouterr().err


@pytest.mark.parametrize("target", sorted(TARGETS))
def test_cli_render_writes_tree(tmp_path, libvirt_dir, target, capsys):
    out = tmp_path / "o"
    base = [str(libvirt_dir), *BASE[1:]] if target == "libvirt" else BASE
    assert run_cli("render", *base, "--keys", str(KEYS), "--target", target, "--out", str(out)) == 0
    assert read_tree(out) == read_tree(GOLDEN / target)


def test_cli_plan_against_previous_render(tmp_path, capsys):
    out = tmp_path / "prev"
    run_cli("render", *BASE, "--keys", str(KEYS), "--target", "inventory", "--out", str(out))
    assert (
        run_cli(
            "plan",
            *BASE,
            "--keys",
            str(KEYS),
            "--target",
            "inventory",
            "--against",
            str(out),
            "--exit-code",
        )
        == 0
    )
    (out / "hosts.yml").write_text("all: {}\n")
    capsys.readouterr()
    code = run_cli("plan", *BASE, "--target", "inventory", "--against", str(out), "--exit-code")
    text = capsys.readouterr().out
    assert code == 3 and "1 to change" in text and "host_vars/" not in text.split("\n")[0]
    # an input that cannot be read is 2, never the code a script reads as "changes pending"
    missing = tmp_path / "nosuch"
    code = run_cli(
        "plan",
        str(missing),
        *BASE[1:],
        "--target",
        "inventory",
        "--against",
        str(out),
        "--exit-code",
    )
    assert code == 2 and "not a directory" in capsys.readouterr().err


def test_cli_unknown_target_rejected():
    assert run_cli("render", *BASE, "--target", "bogus") == 2


# ---------------------------------------------------------------- security regressions
def test_libvirt_refuses_what_it_cannot_isolate(good):
    with pytest.raises(ComputeError) as ei:
        render(good, "libvirt")
    msg = str(ei.value)
    for gid in ("guest:lake-core", "guest:edge-core", "guest:infer-core"):
        assert f"{gid}: zone" in msg and f"{gid}: the NIC firewall is enabled" in msg
    assert "guest:bus-core" not in msg  # per-VLAN bridge, documented exemption


def test_libvirt_uses_the_per_vlan_bridge_and_quotes_expansions(libvirt_fleet):
    lv = render(libvirt_fleet, "libvirt")
    sh = lv["lake-core.sh"]
    assert '--network "bridge=${HNX_DEFAULT_BRIDGE:?set HNX_DEFAULT_BRIDGE}v20,model=virtio"' in sh
    assert '--disk "path=${HNX_POOL_BULK}/lake-core-data.raw,' in sh
    assert "# vlan" not in sh
    for text in lv.values():
        for line in text.splitlines():
            if line.lstrip().startswith(("--disk", "--network", "--hostdev", "--filesystem")):
                assert line.split(" ", 3)[3 if line.startswith("  ") else 1].startswith('"'), line


@pytest.mark.requires_tool("shellcheck")
def test_libvirt_scripts_pass_shellcheck(libvirt_fleet, tmp_path):
    import subprocess

    for name, text in render(libvirt_fleet, "libvirt").items():
        if name.endswith(".sh"):
            p = tmp_path / name
            p.write_text(text)
            r = subprocess.run(["shellcheck", "-s", "sh", str(p)], capture_output=True, text=True)
            assert r.returncode == 0, r.stdout


def test_cloudinit_sudo_is_per_guest_and_off_by_default(good):
    ci = render(good, "cloudinit")
    assert "sudo:" not in ci["edge-core/user-data"]  # no cloudinit.sudo -> no rule
    assert 'sudo: "ALL=(ALL) ALL"' in ci["bus-core/user-data"]  # sudo: password
    assert 'sudo: "ALL=(ALL) NOPASSWD:ALL"' in ci["lake-core/user-data"]  # explicit opt-in
    for text in ci.values():
        if "user-data" in text or text.startswith("#cloud-config"):
            assert "lock_passwd: true" in text


def test_loader_refuses_control_characters_the_schema_pattern_lets_through(tmp_path):
    d = mutate(tmp_path, "lake-core", lambda x: x["cloudinit"].update(user="ansible\n"))
    assert "unsafe: cloudinit/user: control character" in problems_of(d)
    d = mutate(
        tmp_path / "b", "lake-core", lambda x: x["resources"]["disks"][0].update(pool="fast\n")
    )
    assert "unsafe: resources/disks/0/pool" in problems_of(d)


def test_hcl_quote_escapes_template_sequences():
    from homelabnext.compute.gen._text import hq, hqlist, q

    assert hq("a${var.x}b") == '"a$${var.x}b"'
    assert hq("%{ if true }x%{ endif }") == '"%%{ if true }x%%{ endif }"'
    assert hq("plain") == q("plain") == '"plain"'
    assert hq("$x %y") == '"$x %y"'  # only the template openers change
    assert hq(3) == "3" and hq(True) == "true"
    assert hqlist(["${a}", "b"]) == '["$${a}", "b"]'
    assert q("${a}") == '"${a}"'  # YAML has no templates: q leaves it alone


def test_terraform_provider_constraint_is_bounded(good):
    tf = _tf(good)["providers.tf"]
    assert 'version = "~> 0.76"' in tf and ">=" not in tf


def test_hnx_guests_reads_the_site_once(monkeypatch):
    """Zones, flows, power, deploy access, addresses and prefixes all come from one read of the
    site file (a SOPS-encrypted site is decrypted once, and every fact is of the same bytes)."""
    import homelabnext.network.loader as loader

    calls = []
    real = loader.load_site
    monkeypatch.setattr(loader, "load_site", lambda p: calls.append(p) or real(p))
    assert hnx.main(["guests", "validate", str(FLEET), "--site", str(SITE)]) == 0
    assert len(calls) == 1


def _share(read_only=None, mapping="pcap-share"):
    item = {"host_path": "/tank/pcap", "mount_path": "/data/pcap"}
    if mapping:
        item["mapping"] = mapping
    if read_only is not None:
        item["read_only"] = read_only
    return lambda d: d.update(shared_dirs=[item])


def test_vm_shared_dir_renders_virtiofs_block_and_guest_mount(tmp_path):
    f = load_fleet(mutate(tmp_path, "infer-core", _share()), STUB)
    vm = _tf(f)["vm-infer-core.tf"]
    assert vm.count("virtiofs {") == 1 and 'mapping = "pcap-share"' in vm
    assert "/tank/pcap" not in vm
    ud = render(f, "cloudinit")["infer-core/user-data"]
    assert (
        'mounts:\n  - ["pcap-share", "/data/pcap", "virtiofs", "defaults,nofail", "0", "0"]' in ud
    )


def test_vm_shared_dir_read_only_is_a_ro_mount(tmp_path):
    f = load_fleet(mutate(tmp_path, "infer-core", _share(read_only=True)), STUB)
    ud = render(f, "cloudinit")["infer-core/user-data"]
    assert '"defaults,nofail,ro"' in ud


def test_vm_shared_dir_without_mapping_is_refused_naming_the_guest(tmp_path):
    f = load_fleet(mutate(tmp_path, "infer-core", _share(mapping=None)), STUB)
    with pytest.raises(ComputeError) as ei:
        _tf(f)
    assert "guest:infer-core" in str(ei.value) and "directory mapping" in str(ei.value)


def test_vm_share_uses_the_user_data_snippet_even_without_sudo_or_packages(tmp_path):
    d = mutate(tmp_path, "infer-core", _share(read_only=True))
    ci = yaml.safe_load((d / "infer-core.yml").read_text())["cloudinit"]
    assert "sudo" not in ci and "packages" not in ci
    f = load_fleet(d, STUB)
    vm = _tf(f)["vm-infer-core.tf"]
    assert 'user_data_file_id = var.cloudinit_user_data["infer-core"]' in vm
    assert "user_account" not in vm
    ud = render(f, "cloudinit")["infer-core/user-data"]
    assert '"virtiofs", "defaults,nofail,ro"' in ud
    assert "infer-core" in _tf(f)["USER_DATA.md"]


def test_vm_without_share_keeps_the_user_account_block(good):
    vm = _tf(good)["vm-infer-core.tf"]
    assert "user_account" in vm and "user_data_file_id" not in vm


def test_every_vm_with_shares_gets_fstab_virtiofs(tmp_path):
    f = load_fleet(mutate(tmp_path, "infer-core", _share(read_only=True)), STUB)
    out = render(f, "cloudinit")
    assert (
        "pcap-share /data/pcap virtiofs defaults,nofail,ro 0 0" in out["infer-core/fstab-virtiofs"]
    )


def test_vm_without_cloudinit_gets_an_fstab_artifact(tmp_path):
    f = load_fleet(
        mutate(tmp_path, "infer-core", lambda d: (_share(True)(d), d.pop("cloudinit"))), STUB
    )
    out = render(f, "cloudinit")
    assert (
        "pcap-share /data/pcap virtiofs defaults,nofail,ro 0 0" in out["infer-core/fstab-virtiofs"]
    )


def test_container_shared_dir_render_is_unchanged(tmp_path):
    f = load_fleet(mutate(tmp_path, "idp-core", _share(read_only=True)), STUB)
    ct = _tf(f)["ct-idp-core.tf"]
    assert "virtiofs" not in ct and 'volume    = "/tank/pcap"' in ct
    assert "read_only = true" in ct
