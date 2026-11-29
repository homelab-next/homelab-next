# SPDX-License-Identifier: Apache-2.0
"""The planes the 2026-11-29 GPU-guest teardown had to check by hand: mappings, snippets, EDR
clients, structured DNS records, renamed volumes, all-guest backup jobs."""

from __future__ import annotations

from homelabnext.decommission import Adapters, MemTree, Status, Target, run

T = Target("gpu-01", vmid=140, ips=("192.0.2.140",))


def one(plane, snap, target=T, files=None):
    r = run(target, Adapters.from_snapshot(snap, MemTree(files or {})), [plane])
    return r.results[0]


def hv(**kw):
    base = {
        "guest_configs": {},
        "firewall_files": [],
        "volumes": [],
        "backup_jobs": [],
        "ha": [],
        "mappings": [],
        "snippets": [],
    }
    base.update(kw)
    return {"hypervisor": base}


# ---- hv-mapping


def test_mapping_only_user_is_target_is_remnant():
    r = one("hv-mapping", hv(mappings=[{"id": "m1", "description": "", "users": [140]}]))
    assert r.status is Status.REMNANT and "only user" in r.items[0]


def test_mapping_description_names_target_is_remnant_even_if_orphaned():
    r = one("hv-mapping", hv(mappings=[{"id": "m1", "description": "x4 for gpu-01", "users": []}]))
    assert r.status is Status.REMNANT and "names the guest" in r.items[0]


def test_mapping_id_naming_target_is_remnant():
    r = one("hv-mapping", hv(mappings=[{"id": "gpu-01-slot2", "description": "", "users": []}]))
    assert r.status is Status.REMNANT


def test_orphaned_mapping_is_info_not_failure():
    r = one("hv-mapping", hv(mappings=[{"id": "spare", "description": "spare", "users": []}]))
    assert r.status is Status.INFO and "orphaned mapping" in r.items[0]


def test_mapping_shared_with_a_live_guest_is_clean():
    maps = [{"id": "m1", "description": "", "users": [140, 141]}, {"id": "m2", "users": [141]}]
    assert one("hv-mapping", hv(mappings=maps)).status is Status.CLEAN


def test_mapping_numbered_sibling_is_not_the_target():
    r = one("hv-mapping", hv(mappings=[{"id": "m", "description": "for gpu-010", "users": [5]}]))
    assert r.status is Status.CLEAN


# ---- hv-snippets


def test_snippet_with_the_guest_name_is_remnant():
    r = one("hv-snippets", hv(snippets=["gpu-01-user-data.yaml", "gpu-02-user-data.yaml"]))
    assert r.status is Status.REMNANT and r.items == ["gpu-01-user-data.yaml"]


def test_snippet_of_a_numbered_sibling_is_not_a_hit():
    snaps = ["gpu-010-user-data.yaml", "gpu-01-2.yaml", "xgpu-01.yaml"]
    assert one("hv-snippets", hv(snippets=snaps)).status is Status.CLEAN


def test_snippet_of_a_longer_known_guest_is_ambiguous_never_a_delete_name():
    snap = hv(snippets=["gpu-01-db-user-data.yaml"])
    snap["guests"] = ["gpu-01-db"]
    r = one("hv-snippets", snap)
    assert r.status is Status.REVIEW and r.items[0].startswith("AMBIGUOUS")


# ---- hv-volumes by name, backups by vmid


def test_renamed_volume_carrying_the_name_is_flagged_not_silenced():
    snap = hv(volumes=["vmdata/retired-gpu-01-disk0-20261129", "vmdata/vm-141-disk-0"])
    r = one("hv-volumes", snap)
    assert r.status is Status.REMNANT
    assert r.items == [
        "vmdata/retired-gpu-01-disk0-20261129 [renamed volume carries the guest name]"
    ]


def test_backups_of_the_vmid_are_orphans():
    vols = [
        "bk:backup/vzdump-qemu-140-2026_11_01.vma.zst",
        "pbs:backup/vm/140/2026-11-01T00:00:00Z",
    ]
    r = one("hv-volumes", hv(volumes=[*vols, "bk:backup/vzdump-qemu-1400-x.vma"]))
    assert r.status is Status.REMNANT and len(r.items) == 2


# ---- hv-backup all-jobs


def test_all_job_covers_the_guest_unless_excluded():
    job = {"id": "nightly", "all": True, "exclude": [141]}
    assert one("hv-backup", hv(backup_jobs=[job])).status is Status.REMNANT
    job["exclude"] = [140]
    assert one("hv-backup", hv(backup_jobs=[job])).status is Status.CLEAN


# ---- per-key unmeasured


def test_a_key_the_exporter_could_not_collect_is_skip_not_clean():
    snap = hv()
    del snap["hypervisor"]["snippets"]
    snap["hypervisor"]["unmeasured"] = {"snippets": "ssh failed"}
    r = one("hv-snippets", snap)
    assert r.status is Status.SKIP and "ssh failed" in r.detail
    assert one("hv-ha", snap).status is Status.CLEAN  # the other keys still measure


def test_an_old_snapshot_without_the_new_keys_skips_the_new_planes():
    snap = {"hypervisor": {"guest_configs": {}, "volumes": []}}
    assert one("hv-mapping", snap).status is Status.SKIP


# ---- edr-roster


def test_edr_client_with_the_hostname_is_remnant():
    snap = {"edr": {"clients": [{"client_id": "C.1", "hostname": "gpu-01"}]}}
    r = one("edr-roster", snap)
    assert r.status is Status.REMNANT and r.items == ["C.1 gpu-01"]


def test_edr_other_hosts_and_numbered_siblings_are_clean():
    clients = [{"client_id": "C.1", "hostname": "gpu-010"}, {"client_id": "C.2", "hostname": "web"}]
    assert one("edr-roster", {"edr": {"clients": clients}}).status is Status.CLEAN


def test_edr_without_an_api_config_is_skip_never_clean():
    r = one("edr-roster", {"edr": {"unreachable": "no API client config"}})
    assert r.status is Status.SKIP
    assert run(T, Adapters(), ["edr-roster"]).results[0].status is Status.SKIP


# ---- dns structured records


def rec(name, typ, rdata):
    return {"zone": "z", "name": name, "type": typ, "rdata": rdata}


def test_dns_matches_name_or_rdata_of_address_and_alias_records():
    recs = [
        rec("gpu-01.example.test", "A", "192.0.2.9"),
        rec("svc.example.test", "A", "192.0.2.140"),
        rec("alias.example.test", "CNAME", "gpu-01.example.test"),
        rec("other.example.test", "A", "192.0.2.1"),
        rec("gpu-01.example.test", "TXT", "note"),
    ]
    r = one("dns", {"dns": {"records": recs}})
    assert r.status is Status.REMNANT and len(r.items) == 3


def test_dns_ip_prefix_and_sibling_names_do_not_match():
    recs = [
        rec("gpu-010.example.test", "A", "192.0.2.1400"),
        rec("x.gpu-01.example.test", "A", "192.0.2.5"),
    ]
    assert one("dns", {"dns": {"records": recs}}).status is Status.CLEAN


# ---- inventory: a comment is history, not an entry


def test_a_comment_in_group_vars_is_review_not_remnant():
    files = {"group_vars/all.yml": "# gpu-01 was retired on 2026-11-29\nkeep: 1\n"}
    r = one("inventory", {}, files=files)
    assert r.status is Status.REVIEW and r.items[0].startswith("group_vars/all.yml:1")
    files["group_vars/all.yml"] += "host: gpu-01\n"
    assert one("inventory", {}, files=files).status is Status.REMNANT
