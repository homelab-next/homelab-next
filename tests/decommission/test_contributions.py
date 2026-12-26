# SPDX-License-Identifier: Apache-2.0
"""The ``contributions`` plane (ADR-0040 plan step 11): ``hnx decommission check --module``, on a
throwaway repository holding the example modules.  The module audited is removed after the base
commit; what is still there comes from a census file and a snapshot file."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from homelabnext.decommission import PLANES, contributions
from homelabnext.decommission.cli import main
from homelabnext.decommission.planes import MODULE_PLANES
from homelabnext.modules import census
from tests.modules.test_census import write_census

ROOT = Path(__file__).resolve().parents[2]
GONE = "example-object-store"  # selected by the small lab until removed
LIVE = "external-collector"
NAMED = ("units", "rows", "mcp_servers", "agents", "tables")
LABELLED = ("sso_clients", "dns_records", "firewall_rules", "secrets")


def _git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return done.stdout.strip()


@pytest.fixture
def repo(tmp_path):
    """``(root, base)``: the example modules committed, then ``GONE`` removed from the tree."""
    root = tmp_path / "repo"
    shutil.copytree(ROOT / "examples" / "modules", root / "examples" / "modules")
    _git(root, "init", "-q")
    _git(root, "add", "-A")
    _git(root, "commit", "-qm", "base")
    base = _git(root, "rev-parse", "HEAD")
    shutil.rmtree(root / "examples" / "modules" / GONE)
    return root, base


def _inventory(tmp_path: Path, labelled=None, not_gathered=(), **kinds) -> Path:
    doc = {"schema_version": "1.0", "not_gathered": list(not_gathered)}
    for kind in NAMED:
        if kind not in not_gathered:
            doc[kind] = kinds.get(kind, [])
    if labelled is not None:
        doc["labelled"] = {
            k: [{"name": n, **({"label": lb} if lb else {})} for n, lb in v]
            for k, v in labelled.items()
        }
    if not doc["not_gathered"]:
        del doc["not_gathered"]
    path = tmp_path / "inventory.json"
    path.write_text(json.dumps(doc))
    return path


def _run(capsys, repo, *extra: str, module: str = GONE):
    root, base = repo
    code = main(
        [
            "check",
            "--module",
            module,
            "--root",
            str(root),
            "--base",
            base,
            "--examples",
            "--json",
            *extra,
        ]
    )
    out, err = capsys.readouterr()
    doc = json.loads(out) if out else {"results": []}
    return code, {r["plane"]: r for r in doc["results"]}, doc.get("verdict"), err


def _site(tmp_path: Path) -> str:
    return str(shutil.copy(ROOT / "examples/modules/sites/small-lab.yml", tmp_path / "site.yml"))


EMPTY = {"sso_clients": [], "dns_records": [], "firewall_rules": [], "secrets": []}


def test_the_leftovers_of_a_removed_module_are_remnants(repo, tmp_path, capsys):
    inventory = _inventory(
        tmp_path,
        units=[f"{GONE}-sync", "unrelated"],
        tables=["table:example_object_store.index"],
        labelled={
            "sso_clients": [("console", GONE), ("other", LIVE)],
            "dns_records": [("samples.example.test/A", GONE)],
            "firewall_rules": [("chain-store", GONE)],
            "secrets": [(f"secret:{GONE}/admin-token", None)],
        },
    )
    code, got, verdict, _ = _run(capsys, repo, "--running", str(inventory))
    assert (code, verdict) == (1, "REMNANTS")
    for kind in ("units", "tables", *LABELLED):
        assert got[kind]["status"] == "REMNANT", kind
    assert got["sso_clients"]["items"] == [f"console (labelled {GONE})"]


def test_a_clean_removal_is_clean_and_says_what_was_not_looked_at(repo, tmp_path, capsys):
    inventory = _inventory(
        tmp_path, units=["unrelated"], not_gathered=["rows"], labelled={"sso_clients": []}
    )
    code, got, verdict, _ = _run(capsys, repo, "--running", str(inventory))
    assert (code, verdict) == (0, "CLEAN")
    assert got["units"]["status"] == got["sso_clients"]["status"] == "CLEAN"
    # a kind nobody read is SKIP with its reason, never CLEAN
    for kind in ("rows", "dns_records", "firewall_rules", "secrets", "volumes"):
        assert got[kind]["status"] == "SKIP", kind
    assert "module_census_firewall_become" in got["firewall_rules"]["detail"]
    assert "module_census_dns_reader" in got["dns_records"]["detail"]
    for kind in ("dashboards", "alert_rules"):
        assert got[kind]["status"] == "SKIP" and "no reader yet" in got[kind]["detail"]
    assert set(got) == set(contributions.KINDS)


def test_a_declared_kind_not_looked_at_is_not_proven_and_fails_strict(repo, tmp_path, capsys):
    # the object store declares a service row, a host role and credentials; no agent, no table
    inventory = _inventory(
        tmp_path, labelled={"sso_clients": [], "dns_records": []}, not_gathered=["agents"]
    )
    code, got, _, _ = _run(capsys, repo, "--running", str(inventory))
    assert code == 0
    detail = got["firewall_rules"]["detail"]
    assert detail.startswith("declared by the base manifest (1), not looked at: ")
    assert not got["agents"]["detail"].startswith("declared")
    root, base = repo
    args = ["check", "--module", GONE, "--root", str(root), "--base", base, "--examples"]
    args += ["--running", str(inventory), "--strict"]
    assert main([*args, "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["verdict"] == "UNRESOLVED"
    assert doc["not_proven"] == ["rows", "firewall_rules", "secrets"]
    assert main(args) == 1
    assert "not proven: rows, firewall_rules, secrets\nverdict:" in capsys.readouterr().out


def test_a_full_census_of_a_clean_removal_passes_strict(repo, tmp_path, capsys):
    path = _inventory(tmp_path, labelled=EMPTY)
    registry = tmp_path / "services.yml"
    registry.write_text("services: {}\n")
    doc = json.loads(path.read_text())
    doc["volumes"] = [{"host": "data", "unused_anonymous": 0, "unread": [], "found": []}]
    doc["notify_pairs"] = []
    path.write_text(json.dumps(doc))
    args = ("--running", str(path), "--services", str(registry), "--strict")
    code, got, verdict, _ = _run(capsys, repo, *args)
    assert (code, verdict) == (0, "CLEAN")
    # skipped, but never declared by any manifest
    assert got["dashboards"]["status"] == got["alert_rules"]["status"] == "SKIP"


def test_nothing_measured_is_exit_100(repo, tmp_path, capsys):
    code, got, verdict, _ = _run(capsys, repo)
    assert (code, verdict) == (100, "UNMEASURED")
    assert {r["status"] for r in got.values()} == {"SKIP"}


def test_a_name_that_only_mentions_the_id_is_review_not_remnant(repo, tmp_path, capsys):
    inventory = _inventory(
        tmp_path,
        units=[f"backup-{GONE}"],
        labelled={**EMPTY, "sso_clients": [(f"old-{GONE}", None), (f"x-{GONE}", LIVE)]},
    )
    code, got, verdict, _ = _run(capsys, repo, "--running", str(inventory))
    assert (code, verdict) == (0, "CLEAN")
    assert got["units"]["status"] == got["sso_clients"]["status"] == "REVIEW"
    assert got["sso_clients"]["items"] == [f"name only, not labelled: old-{GONE}"]


def test_an_object_with_no_owner_label_is_never_a_clean_removal(repo, tmp_path, capsys):
    records = [(f"r{i}.example.test/A", None) for i in range(12)]
    inventory = _inventory(
        tmp_path, labelled={**EMPTY, "dns_records": records, "secrets": [("secret:loose", None)]}
    )
    code, got, _, _ = _run(capsys, repo, "--running", str(inventory))
    assert code == 0
    assert got["dns_records"]["status"] == got["secrets"]["status"] == "REVIEW"
    assert "12 with no owner label" in got["dns_records"]["detail"]
    assert len(got["dns_records"]["items"]) <= 5


@pytest.mark.parametrize("found", [[], [("h1/inet/hnx_egress/m_x", LIVE)]])
def test_rules_read_on_some_hosts_are_never_clean(repo, tmp_path, capsys, found):
    path = _inventory(tmp_path, labelled={**EMPTY, "firewall_rules": found})
    doc = json.loads(path.read_text())
    doc["partly_read"] = {"firewall_rules": {"hosts": 3, "not_read": ["b", "c"]}}
    path.write_text(json.dumps(doc))
    _, got, _, _ = _run(capsys, repo, "--running", str(path))
    rules = got["firewall_rules"]
    assert rules["status"] == "REVIEW"
    assert "read on 1 of 3 hosts" in rules["detail"] and "b, c" in rules["detail"]
    doc["labelled"]["firewall_rules"] = [{"name": "h1/x", "label": GONE}]
    path.write_text(json.dumps(doc))
    _, got, _, _ = _run(capsys, repo, "--running", str(path))
    assert got["firewall_rules"]["status"] == "REMNANT"


def test_what_the_manifest_keeps_is_reported_as_kept(repo, tmp_path, capsys):
    inventory = _inventory(
        tmp_path,
        labelled={**EMPTY, "dns_records": [("siem.example.test/A", "example-siem-suite")]},
    )
    code, got, _, _ = _run(capsys, repo, "--running", str(inventory), module="example-siem-suite")
    assert code == 0 and got["dns_records"]["status"] == "CLEAN"
    (item,) = got["dns_records"]["items"]
    assert item.startswith("kept: siem.example.test/A") and "on_remove: keep" in item


def test_volumes_are_review_and_a_part_read_host_is_not_clean(repo, tmp_path, capsys):
    path = _inventory(tmp_path, labelled=EMPTY)
    doc = json.loads(path.read_text())
    host = {"host": "data", "unused_anonymous": 0, "unread": [], "found": []}
    for found, unread, status in (
        ([{"kind": "folder", "name": f"/var/lib/hnx-modules/{GONE}"}], [], "REVIEW"),
        ([], ["no access to the container engine"], "SKIP"),
        ([], [], "CLEAN"),
    ):
        doc["volumes"] = [{**host, "found": found, "unread": unread}]
        path.write_text(json.dumps(doc))
        _, got, _, _ = _run(capsys, repo, "--running", str(path))
        assert got["volumes"]["status"] == status


def test_the_census_the_gatherer_writes_is_read(repo, tmp_path, capsys):
    d = write_census(tmp_path / "c", {"data": [f"hnx-{GONE}.service enabled"]})
    inventory, _ = census.gather(d)
    path = tmp_path / "gathered.json"
    path.write_text(json.dumps(inventory))
    code, got, _, _ = _run(capsys, repo, "--running", str(path))
    assert code == 1 and got["units"]["status"] == "REMNANT"


def test_a_snapshot_secret_name_adds_a_remnant_and_never_cleans(repo, tmp_path, capsys):
    snap = tmp_path / "state.json"
    snap.write_text(json.dumps({"secrets": {"names": [f"secret:{GONE}/access-key"]}}))
    code, got, _, _ = _run(capsys, repo, "--snapshot", str(snap))
    assert code == 1 and got["secrets"]["status"] == "REMNANT"
    snap.write_text(json.dumps({"secrets": {"names": ["unrelated_password"]}}))
    code, got, _, _ = _run(capsys, repo, "--snapshot", str(snap))
    assert code == 100 and got["secrets"]["status"] == "SKIP"


def test_the_positive_control(repo, tmp_path, capsys):
    site = _site(tmp_path)
    live = _inventory(tmp_path, units=[f"{LIVE}-edge"], labelled=EMPTY)
    args = ("--running", str(live), "--site", site, "--control", LIVE)
    code, got, _, _ = _run(capsys, repo, *args)
    assert code == 0 and got["units"]["status"] == "CLEAN"
    # the selection still names the removed module, and the report says so
    assert got["selection"]["status"] == "INFO"
    empty = _inventory(tmp_path, labelled=EMPTY)
    code, got, _, err = _run(capsys, repo, *args)
    assert str(empty) == str(live) and code == 1 and not got
    assert "POSITIVE CONTROL FAILED" in err
    code, _, _, err = _run(capsys, repo, "--site", site, "--control", LIVE)
    assert code == 100 and "not measured" in err
    code, _, _, err = _run(capsys, repo, "--site", site, "--control", "other-object-store")
    assert code == 2 and "does not select" in err


def test_a_base_without_the_module_is_an_error_not_an_empty_target(repo, capsys):
    code, got, _, err = _run(capsys, repo, module="never-was")
    assert code == 2 and not got
    assert "never-was is not in" in err


@pytest.mark.parametrize(
    ("args", "why"),
    [
        (["check", "--module", "a"], "needs --base"),
        (["plan", "--module", "a", "--base", "HEAD"], "check only"),
        (["check", "guest", "--module", "a", "--base", "HEAD"], "a guest NAME"),
        (["check", "guest", "--base", "HEAD"], "go with --module"),
        (["check", "--module", "a", "--base", "HEAD", "--control", "b"], "needs --site"),
        (["check", "--module", "../a", "--base", "HEAD"], "not a module id"),
        (["check", "--module", "a", "--base", "--output=x"], ""),
    ],
)
def test_usage_errors_are_exit_2(args, why, capsys):
    assert main(args) == 2
    assert why in capsys.readouterr().err


def test_control_characters_never_reach_the_output(repo, tmp_path, capsys):
    path = _inventory(tmp_path, labelled=EMPTY)
    doc = json.loads(path.read_text())
    doc["notify_pairs"] = [{"problem": "p", "recovery": "r", "module": GONE}]
    path.write_text(json.dumps(doc))
    snap = tmp_path / "state.json"
    snap.write_text(json.dumps({"secrets": {"names": [f"secret:{GONE}/a\x1b[31m\nb"]}}))
    root, base = repo
    main(
        [
            "check",
            "--module",
            GONE,
            "--root",
            str(root),
            "--base",
            base,
            "--examples",
            "--running",
            str(path),
            "--snapshot",
            str(snap),
        ]
    )
    out = capsys.readouterr().out
    assert "\x1b" not in out and f"secret:{GONE}/a?[31m?b" in out


def test_the_plane_is_a_module_plane_not_a_guest_plane():
    assert {"contributions"} == MODULE_PLANES
    assert not MODULE_PLANES & set(PLANES)


def _audit(kind: str, inventory: dict, secrets=None, ids=(), services=None, **subject):
    """One kind's result for a hand-made module ``store`` that declares it."""
    s = contributions.Subject("store", "0" * 40, declared={kind: 1}, **subject)
    doc = {"schema_version": "1.0", **inventory}
    report = contributions.audit(s, doc, secrets, ids, services)
    (result,) = [r for r in report.results if r.plane == kind]
    return result, kind in report.not_proven


def _hosts(*found: dict) -> dict:
    return {
        "volumes": [{"host": "data", "unused_anonymous": 0, "unread": [], "found": list(found)}]
    }


def test_a_longer_module_ids_volume_is_not_ours():
    other = {"kind": "volume", "name": "store-ui_db", "project": "store-ui", "volume": "db"}
    result, _ = _audit("volumes", _hosts(other), ids={"store-ui"})
    assert result.status == "CLEAN" and not result.items


ROOTS = "/var/lib/hnx-modules"


def test_a_declared_path_outside_the_data_root_is_looked_for():
    declared = {f"{ROOTS}/store-maintenance"}
    there = {"kind": "folder", "name": f"{ROOTS}/store-maintenance"}
    result, _ = _audit("volumes", _hosts(there), volumes=declared)
    assert result.status == "REVIEW"
    assert _audit("volumes", _hosts(), volumes=declared)[0].status == "CLEAN"


@pytest.mark.parametrize("path", ["/srv/store", f"{ROOTS}/shared/store"])
def test_a_declared_path_the_census_never_lists_is_not_proven(path):
    shared = {"kind": "folder", "name": f"{ROOTS}/shared"}
    result, gap = _audit("volumes", _hosts(shared), volumes={path})
    assert result.status == "SKIP" and gap and path in result.detail
    # something else of the module's is listed: the gap stays beside the REVIEW
    own = {"kind": "folder", "name": f"{ROOTS}/store"}
    result, gap = _audit("volumes", _hosts(shared, own), volumes={path})
    assert result.status == "REVIEW" and gap


@pytest.mark.parametrize("device", [f"{ROOTS}/store/db", "/srv/store/db"])
def test_a_volume_bound_to_a_path_of_the_module_is_found(device):
    volume = {"kind": "volume", "name": "made-by-hand", "device": device}
    result, _ = _audit("volumes", _hosts(volume), volumes={"/srv/store"})
    assert result.items == ["volume made-by-hand on data"]


def test_a_snapshot_of_kept_names_alone_does_not_clean_secrets():
    keep = {("secret-name", "store")}
    result, gap = _audit("secrets", {}, ["secret:store/key"], keep=keep)
    # an inventory with no labelled secrets did not read them
    assert result.status == "SKIP" and gap
    assert result.items[0].startswith("kept: secret:store/key")


@pytest.mark.parametrize("names", [5, "secret:store/key", {"secret:store/key": 1}, [1]])
def test_a_malformed_snapshot_is_one_that_could_not_say(repo, tmp_path, capsys, names):
    snap = tmp_path / "state.json"
    snap.write_text(json.dumps({"secrets": {"names": names}}))
    code, got, _, _ = _run(capsys, repo, "--snapshot", str(snap))
    assert code == 100 and got["secrets"]["status"] == "SKIP"
    assert "not a list of strings" in got["secrets"]["detail"]


def test_a_role_timer_whose_unit_cannot_be_told_is_not_proven(repo):
    root, base = repo
    s = contributions.subject_at(root, base, LIVE, ["examples/modules"])
    assert s.timers == {
        "timer:external_collector_receiver/pull": {"pull", "external-collector-receiver-pull"}
    }
    timers = {"timer:store_role/sweep": {"sweep", "store-role-sweep"}}
    result, gap = _audit("units", {"units": []}, timers=timers)
    assert result.status == "SKIP" and gap and "timer:store_role/sweep" in result.detail
    result, gap = _audit("units", {"units": ["sweep"]}, timers=timers)
    assert result.status == "REMNANT" and not gap


def test_a_providers_row_that_still_answers_is_review():
    result, _ = _audit("rows", {}, services=["samples"], shared_rows={"samples"})
    assert result.status == "REVIEW"


def test_a_declared_pair_with_no_module_still_counts():
    pairs = {"notify_pairs": [{"problem": "Store: down", "recovery": "Store: up"}]}
    result, _ = _audit("notify_pairs", pairs, notify={"Store: down"})
    assert result.status == "REMNANT"


def test_a_timer_with_a_unit_is_looked_for_by_that_name():
    result, _ = _audit("units", {"units": []}, units={"feed-pull"})
    assert result.status.name == "CLEAN"
