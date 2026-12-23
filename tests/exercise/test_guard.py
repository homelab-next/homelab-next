# SPDX-License-Identifier: Apache-2.0
"""The target guard: each refusal alone and by name, the whole-set rule, and the absence of any
override.  Guests are invented (example.internal style names, documentation addresses)."""

from __future__ import annotations

import ast
import inspect
import json
import os
from pathlib import Path

import pytest
import yaml

from homelabnext import cli as hnx
from homelabnext.exercise import cli as xcli
from homelabnext.exercise import guard
from homelabnext.exercise.guard import Agent, TargetRefused

NOW = 2_000_000_000.0


def guest_doc(name, ip, *, tags=("range-target",), zone="isolated", status="live"):
    doc = {
        "id": f"guest:{name}",
        "kind": "vm",
        "provisioning": "terraform",
        "placement": {"node": "hv-a", "vmid": 300},
        "resources": {
            "cpu": {"cores": 1},
            "memory": {"size_mb": 1024},
            "disks": [{"name": "rootfs", "size_gb": 8, "pool": "fast"}],
        },
        "image": {"logical": "debian-12-cloudinit", "kind": "template-clone", "os_type": "linux-6"},
        "cloudinit": {"user": "ansible", "ssh_authorized_keys": ["operator"]},
        "network": {"zone": zone, "ip": ip, "firewall": "enabled"},
        "capability": "cap:orchestration",
        "tags": list(tags),
        "backup": {"policy": "none"},
        "owners": {"primary": "platform-team"},
        "status": status,
    }
    if not tags:
        del doc["tags"]
    return doc


def write_inventory(root: Path, guests: dict[str, dict], age: float = 0.0) -> Path:
    d = root / "guests"
    d.mkdir()
    for name, doc in guests.items():
        p = d / f"{name}.yml"
        p.write_text(yaml.safe_dump(doc))
        os.utime(p, (NOW - age, NOW - age))
    return d


GOOD = {
    "range-1": guest_doc("range-1", "192.0.2.50"),
    "range-2": guest_doc("range-2", "192.0.2.51"),
    "siem-1": guest_doc("siem-1", "192.0.2.10", tags=("siem", "prod"), zone="mgmt"),
}


@pytest.fixture
def inv(tmp_path):
    d = write_inventory(tmp_path, GOOD)
    site = tmp_path / "site.yml"
    site.write_text(yaml.safe_dump({"scope": {"exclude": {"offensive": ["198.51.100.0/24"]}}}))
    return guard.load_inventory(d, site, now=NOW)


def refused(targets, inv, agents=()):
    with pytest.raises(TargetRefused) as exc:
        guard.assert_targets(targets, inv, agents)
    return exc.value


def rules(exc):
    return sorted({r.rule for r in exc.reasons})


def make(tmp_path, guests, site=None, age=0.0, **kw):
    d = write_inventory(tmp_path, guests, age)
    s = None
    if site is not None:
        s = tmp_path / "site.yml"
        s.write_text(yaml.safe_dump(site))
    return guard.load_inventory(d, s, now=NOW, **kw)


def site(*excl):
    return {"scope": {"exclude": {"offensive": list(excl)}}}


def test_a_good_set_passes(inv):
    guard.assert_targets(["range-1", "guest:range-2"], inv, [Agent("range-1", "192.0.2.50")])


def test_empty_set(inv):
    assert rules(refused([], inv)) == [1]


def test_unknown_guest(inv):
    exc = refused(["no-such"], inv)
    assert rules(exc) == [2] and exc.reasons[0].target == "guest:no-such"


def test_untagged(tmp_path):
    i = make(tmp_path, {"a": guest_doc("a", "192.0.2.60", tags=())}, site())
    assert rules(refused(["a"], i)) == [3]


def test_protected_tag(tmp_path):
    i = make(tmp_path, {"a": guest_doc("a", "192.0.2.60", tags=("range-target", "lake"))}, site())
    assert rules(refused(["a"], i)) == [4]


def test_every_constant_protected_tag_refuses(tmp_path):
    for tag in sorted(guard.PROTECTED_TAGS):
        d = tmp_path / tag
        d.mkdir()
        i = make(d, {"a": guest_doc("a", "192.0.2.60", tags=("range-target", tag))}, site())
        assert rules(refused(["a"], i)) == [4], tag


def test_protected_tag_without_lab_tag_names_both_rules(tmp_path):
    i = make(tmp_path, {"a": guest_doc("a", "192.0.2.60", tags=("prod",))}, site())
    assert rules(refused(["a"], i)) == [3, 4]


def test_mixed_set_is_refused_whole_and_names_the_offender(inv):
    exc = refused(["range-1", "siem-1"], inv)
    assert {r.target for r in exc.reasons} == {"guest:siem-1"}
    assert exc.args and "range-1" not in str(exc)  # nothing partial: only the offender is named


def test_not_live(tmp_path):
    for status in ("planned", "retired"):
        d = tmp_path / status
        d.mkdir()
        i = make(d, {"a": guest_doc("a", "192.0.2.60", status=status)}, site())
        assert rules(refused(["a"], i)) == [5]


def test_zone_not_isolated(tmp_path):
    i = make(tmp_path, {"a": guest_doc("a", "192.0.2.60", zone="lab")}, site())
    assert rules(refused(["a"], i)) == [5]


def test_address_inside_offensive_exclusion(tmp_path):
    i = make(tmp_path, {"a": guest_doc("a", "192.0.2.60")}, site("192.0.2.0/24"))
    assert rules(refused(["a"], i)) == [6]


def test_extra_address_inside_exclusion_counts(tmp_path):
    doc = guest_doc("a", "198.51.100.5")
    doc["network"]["extra_addresses"] = [{"address": "192.0.2.77", "why": "a second NIC for tests"}]
    i = make(tmp_path, {"a": doc}, site("192.0.2.64/26"))
    assert rules(refused(["a"], i)) == [6]


def test_no_site_means_exclusions_unknown_and_refuses(tmp_path):
    i = make(tmp_path, {"a": guest_doc("a", "192.0.2.60")})
    assert rules(refused(["a"], i)) == [6]


def test_a_site_without_the_exclusion_part_is_refused(tmp_path):
    d = write_inventory(tmp_path, {"a": guest_doc("a", "192.0.2.60")})
    s = tmp_path / "s.yml"
    s.write_text(yaml.safe_dump({"scope": {}}))
    with pytest.raises(TargetRefused) as exc:
        guard.load_inventory(d, s, now=NOW)
    assert rules(exc.value) == [6]


def test_agent_that_maps_to_no_target(inv):
    assert rules(refused(["range-1"], inv, [Agent("stranger", "192.0.2.99")])) == [7]


def test_agent_with_right_name_wrong_address_or_other_target(inv):
    assert rules(refused(["range-1"], inv, [Agent("range-1", "192.0.2.51")])) == [7]
    assert rules(refused(["range-1"], inv, [Agent("range-2", "192.0.2.51")])) == [7]


def test_agent_on_a_protected_guest_refuses_every_run(inv):
    exc = refused(["range-1"], inv, [Agent("siem-1", "192.0.2.10")])
    assert 8 in rules(exc)
    assert [r.rule for r in guard.agent_findings([Agent("siem-1", "192.0.2.10")], inv)] == [8]


def test_inventory_missing(tmp_path):
    for path in (tmp_path / "nope", tmp_path):
        with pytest.raises(TargetRefused) as exc:
            guard.load_inventory(path, now=NOW)
        assert rules(exc.value) == [9]


def test_inventory_unreadable(tmp_path):
    d = write_inventory(tmp_path, GOOD)
    (d / "range-1.yml").write_text("id: [unclosed")
    with pytest.raises(TargetRefused) as exc:
        guard.load_inventory(d, now=NOW)
    assert rules(exc.value) == [9]


def test_inventory_stale_and_fresh_edge(tmp_path):
    d = write_inventory(tmp_path, GOOD, age=guard.INVENTORY_MAX_AGE + 1)
    with pytest.raises(TargetRefused) as exc:
        guard.load_inventory(d, now=NOW)
    assert rules(exc.value) == [9]
    d2 = tmp_path / "again"
    d2.mkdir()
    ok = write_inventory(d2, GOOD, age=guard.INVENTORY_MAX_AGE - 1)
    assert guard.load_inventory(ok, now=NOW)


def test_a_site_can_add_a_protected_tag_and_cannot_remove_one(tmp_path):
    guests = {"a": guest_doc("a", "192.0.2.60", tags=("range-target", "crown"))}
    guard.assert_targets(["a"], make(tmp_path, guests, site()))
    d = tmp_path / "x"
    d.mkdir()
    added = make(d, guests, site(), extra_protected=["crown"])
    assert rules(refused(["a"], added)) == [4]
    assert guard.protected_tags(["crown"]) >= guard.PROTECTED_TAGS
    assert guard.protected_tags([]) == guard.PROTECTED_TAGS
    # an inventory cannot carry a smaller set: the constant is always unioned in
    inv2 = guard.Inventory(added.guests, added.exclusions, frozenset())
    assert guard.protected_tags(inv2.extra_protected) >= guard.PROTECTED_TAGS


def test_non_inventory_or_bad_agents_fail_closed(inv):
    assert rules(refused(["range-1"], list(inv.guests))) == [9]  # type: ignore[arg-type]
    assert rules(refused(["range-1"], inv, ["not-an-agent"])) == [7]  # type: ignore[list-item]
    assert rules(refused("range-1", inv)) == [1]  # type: ignore[arg-type]


# --- no override of any kind -----------------------------------------------------------------


def test_the_guard_takes_exactly_these_parameters():
    assert list(inspect.signature(guard.assert_targets).parameters) == [
        "targets",
        "guests",
        "agents",
    ]
    assert list(inspect.signature(guard.evaluate).parameters) == ["targets", "guests", "agents"]


def test_guard_module_reads_no_environment_variable():
    tree = ast.parse(Path(guard.__file__).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            assert node.attr not in {"environ", "getenv", "putenv"}, node.lineno
        if isinstance(node, ast.ImportFrom) and node.module == "os":
            assert not {a.name for a in node.names} & {"environ", "getenv"}


def test_cli_parser_has_no_override_option():
    sub = xcli._parser()._subparsers._group_actions[0].choices
    for p in [xcli._parser(), *sub.values()]:
        for action in p._actions:
            for opt in action.option_strings:
                if p is sub["check"] and opt == "--allow-high-level":
                    continue  # the rule-level limit of a listed name, never the target guard
                assert not any(w in opt for w in ("force", "override", "skip", "allow")), opt


# --- hnx exercise check-targets --------------------------------------------------------------


def run_cli(capsys, *args):
    code = xcli.main(list(args))
    out = capsys.readouterr()
    return code, out.out, out.err


def fresh_dir(tmp_path, guests=GOOD, age=0.0):
    # the CLI uses the real clock: files are written now
    d = write_inventory(tmp_path, guests)
    now = __import__("time").time()
    for p in d.iterdir():
        os.utime(p, (now - age, now - age))
    return d


def test_check_targets_lists_who_passes_and_why_not(tmp_path, capsys):
    d = fresh_dir(tmp_path)
    s = tmp_path / "s.yml"
    s.write_text(yaml.safe_dump(site("198.51.100.0/24")))
    code, out, _ = run_cli(capsys, "check-targets", "--guests", str(d), "--site", str(s), "--json")
    doc = json.loads(out)
    assert code == 0
    assert doc["would_pass"] == ["guest:range-1", "guest:range-2"]
    siem = next(g for g in doc["guests"] if g["guest"] == "guest:siem-1")
    assert not siem["pass"] and any("rule 4" in r for r in siem["reasons"])


def test_check_targets_without_a_site_says_scope_was_not_checked(tmp_path, capsys):
    d = fresh_dir(tmp_path)
    code, out, _ = run_cli(capsys, "check-targets", "--guests", str(d))
    assert code == 0 and "not checked" in out


def test_check_targets_with_a_stale_or_missing_inventory_exits_1(tmp_path, capsys):
    d = fresh_dir(tmp_path, age=guard.INVENTORY_MAX_AGE + 100)
    assert run_cli(capsys, "check-targets", "--guests", str(d))[0] == 1
    assert run_cli(capsys, "check-targets", "--guests", str(tmp_path / "none"))[0] == 1


def test_check_targets_reports_an_agent_on_a_protected_guest(tmp_path, capsys):
    d = fresh_dir(tmp_path)
    a = tmp_path / "agents.json"
    a.write_text(json.dumps([{"host": "siem-1", "address": "192.0.2.10"}]))
    code, out, _ = run_cli(capsys, "check-targets", "--guests", str(d), "--agents", str(a))
    assert code == 1 and "rule 8" in out


def test_check_targets_protect_tag_adds(tmp_path, capsys):
    d = fresh_dir(tmp_path)
    code, out, _ = run_cli(
        capsys, "check-targets", "--guests", str(d), "--protect-tag", "range-target", "--json"
    )
    assert code == 1 and json.loads(out)["would_pass"] == []


def test_the_command_is_registered():
    assert "exercise" in hnx.COMMANDS
