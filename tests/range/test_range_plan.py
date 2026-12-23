# SPDX-License-Identifier: Apache-2.0
"""``homelabnext.range.plan``: every refusal, the blocked template and the clean plan."""

from __future__ import annotations

import ast
import copy
import importlib.util
import ipaddress
import json
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.range import plan as planner

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"
CLASSIFIER = ROOT / "modules" / "artex-cc" / "roles" / "artex_cc" / "files" / "hnx_artex_cc.py"


def _load(name: str):
    return yaml.safe_load((FIXTURES / name).read_text())


def _classify():
    name = "hnx_artex_cc"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, CLASSIFIER)
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name].ScopeClassifier.from_path(FIXTURES / "scope.yml").classify


def _plan(doc, *, file_stem="linux-emulation", claims=(), registry=None):
    return planner.plan(
        doc,
        file_stem=file_stem,
        registry=registry or _load("ranges/_templates.yml"),
        classify=_classify(),
        claims=list(claims),
    )


@pytest.fixture
def doc():
    return _load("ranges/linux-emulation.yml")


def _member(doc, **changes):
    doc["members"][0].update(changes)
    return doc


def _addresses(doc, *addresses):
    doc["members"][0]["network"]["addresses"] = list(addresses)
    doc["members"][0]["count"] = len(addresses)
    return doc


def _refusals(result) -> str:
    assert result.exit_code == 2, result
    return "\n".join(result.refused)


def test_the_clean_plan_has_one_row_per_address(doc):
    result = _plan(doc)
    assert (result.exit_code, result.refused, result.blocked) == (0, [], [])
    assert [
        (r.hostname, r.role, r.node, r.template_vmid, r.vmid, r.address) for r in result.rows
    ] == [
        (f"linux-emulation-{n}", "server-linux", "node-a", 7100, n, f"192.0.2.{n}")
        for n in (231, 232, 233)
    ]


def test_a_template_that_is_missing_blocks_and_is_named():
    result = _plan(_load("ranges/ad-small.yml"), file_stem="ad-small")
    assert result.exit_code == 3 and not result.refused
    assert result.blocked == [
        "member 1 (dc): template 'windows-server-golden' is not registered for node 'node-a'"
    ]
    assert [r.template_vmid for r in result.rows] == [None, 7300, 7300, 7200]


def test_a_template_listed_but_not_present_blocks(doc):
    result = _plan(_member(doc, placement="node-b"))
    assert result.exit_code == 3
    assert (
        "member 1 (server-linux): template 'debian-13-cloudinit' is marked not present on node"
        in (result.blocked[0])
    )


@pytest.mark.parametrize(
    "address,answer", [("192.0.2.110", "excluded"), ("192.0.2.230", "excluded"),
                       ("198.51.100.5", "trusted"), ("203.0.113.150", "unscoped")]
)  # fmt: skip
def test_an_address_the_classifier_does_not_call_target_is_refused(doc, address, answer):
    text = _refusals(_plan(_addresses(doc, address)))
    assert f"member 1 (server-linux): address {address} is {answer!r}" in text


def test_two_members_with_one_address(doc):
    doc["members"].append(copy.deepcopy(doc["members"][0]))
    doc["members"][1]["role"] = "web"
    _addresses(doc, "192.0.2.231")
    doc["members"][1]["network"]["addresses"] = ["192.0.2.231"]
    doc["members"][1]["count"] = 1
    text = _refusals(_plan(doc))
    assert "member 2 (web): address 192.0.2.231 is already used by member 1 (server-linux)" in text


def test_one_member_listing_an_address_twice(doc):
    text = _refusals(_plan(_addresses(doc, "192.0.2.231", "192.0.2.231")))
    assert "member 1 (server-linux): address 192.0.2.231 is already used by member 1" in text


def test_two_addresses_with_one_last_octet(doc):
    text = _refusals(_plan(_addresses(doc, "192.0.2.231", "198.51.100.231")))
    assert "member 1 (server-linux): VMID 231" in text and "already used by member 1" in text


@pytest.mark.parametrize("what", ["guest record alpha.yml", "manifest other.yml"])
def test_an_address_another_record_or_manifest_holds(doc, what):
    claim = planner.Claim(ipaddress.ip_address("192.0.2.232"), None, what)
    text = _refusals(_plan(doc, claims=[claim]))
    assert f"member 1 (server-linux): address 192.0.2.232 is already used by {what}" in text


@pytest.mark.parametrize("what", ["guest record beta.yml", "manifest other.yml"])
def test_a_vmid_another_record_or_manifest_holds(doc, what):
    text = _refusals(_plan(doc, claims=[planner.Claim(None, 233, what)]))
    assert f"member 1 (server-linux): VMID 233 (of 192.0.2.233) is already used by {what}" in text


def test_count_different_from_the_addresses(doc):
    text = _refusals(_plan(_member(doc, count=2)))
    assert "member 1 (server-linux): count is 2 but 3 addresses are listed" in text


def test_a_count_written_as_a_float_is_still_compared(doc):
    assert "count is 2.0 but 3" in _refusals(_plan(_member(doc, count=2.0)))


def test_role_and_template_that_do_not_fit(doc):
    text = _refusals(_plan(_member(doc, template="windows11-golden")))
    assert (
        "member 1 (server-linux): role 'server-linux' takes template 'debian-13-cloudinit', "
        "not 'windows11-golden'"
    ) in text


def test_unknown_template(doc):
    text = _refusals(_plan(_member(doc, template="no-such-golden")))
    assert "member 1 (server-linux): unknown template 'no-such-golden'" in text


def test_teardown_policy_auto(doc):
    doc["teardown_policy"] = "auto"
    text = _refusals(_plan(doc))
    assert "teardown_policy: 'auto' is refused" in text


def test_name_different_from_the_file_name(doc):
    text = _refusals(_plan(doc, file_stem="something-else"))
    assert "name: 'linux-emulation' differs from the file name 'something-else'" in text


def test_unknown_field_in_a_member_and_at_the_top(doc):
    doc["colour"] = "blue"
    text = _refusals(_plan(_member(doc, snapshot=True)))
    assert "member 1 (server-linux): unknown field 'snapshot'" in text
    assert "manifest: unknown field 'colour'" in text


def test_unknown_field_inside_network_names_the_member(doc):
    doc["members"][0]["network"]["vlan"] = 5
    assert "member 1 (server-linux): network: unknown field 'vlan'" in _refusals(_plan(doc))


def test_a_template_vmid_on_never_use_is_not_cloned(doc):
    registry = _load("ranges/_templates.yml")
    registry["never_use"] = [7100]
    text = _refusals(_plan(doc, registry=registry))
    assert "member 1 (server-linux): template VMID 7100 on node 'node-a' is on never_use" in text


def test_a_member_vmid_on_never_use_is_not_taken(doc):
    text = _refusals(_plan(_addresses(doc, "192.0.2.177")))
    assert "member 1 (server-linux): VMID 177 (of 192.0.2.177) is on never_use" in text


def test_a_member_vmid_that_is_a_template_on_that_node(doc):
    registry = _load("ranges/_templates.yml")
    registry["templates"]["windows11-golden"]["nodes"]["node-a"]["vmid"] = 232
    text = _refusals(_plan(doc, registry=registry))
    assert "VMID 232 (of 192.0.2.232) is already used by template 'windows11-golden'" in text


def test_a_vmid_below_100_is_refused(doc):
    text = _refusals(_plan(_addresses(doc, "192.0.2.99")))
    assert "VMID 99 (of 192.0.2.99) is below 100" in text


@pytest.mark.parametrize(
    "field,value",
    [("scope_class", "trusted"), ("schema", "hnx-range/v2"), ("ttl", 0), ("ttl", "soon"),
     ("name", "Bad_Name"), ("owner", ""), ("members", []), ("purpose", "two\nlines")],
)  # fmt: skip
def test_a_field_the_schema_refuses(doc, field, value):
    doc[field] = value
    result = _plan(doc)
    assert result.exit_code == 2 and result.refused and not result.rows


@pytest.mark.parametrize("bad", [None, [], "text", {}, {"members": "x"}, {"members": [None, 3]}])
def test_a_document_of_the_wrong_shape_is_refused_not_crashed(bad):
    result = _plan(bad)
    assert result.exit_code == 2 and result.refused and not result.rows


def test_every_problem_is_reported_in_one_run(doc):
    doc["teardown_policy"] = "auto"
    doc["colour"] = "blue"
    _member(doc, count=5, template="no-such-golden")
    doc["members"][0]["network"]["addresses"] = ["192.0.2.110", "192.0.2.232", "192.0.2.232"]
    text = _refusals(_plan(doc, file_stem="x"))
    for part in ("auto", "colour", "count is 5", "unknown template", "takes template",
                 "'excluded'", "already used by member 1", "differs from the file name"):  # fmt: skip
        assert part in text, part


def test_a_member_vmid_that_is_a_template_on_another_node(doc):
    registry = _load("ranges/_templates.yml")
    registry["templates"]["debian-13-cloudinit"]["nodes"]["node-b"]["vmid"] = 232
    text = _refusals(_plan(doc, registry=registry))
    assert (
        "VMID 232 (of 192.0.2.232) is already used by template 'debian-13-cloudinit' on node 'node-b'"
        in text
    )


def test_a_vmid_clash_with_a_guest_says_on_which_node(doc):
    claim = planner.Claim(None, 233, "guest record beta.yml", node="node-b")
    assert "already used by guest record beta.yml on node 'node-b'" in _refusals(
        _plan(doc, claims=[claim])
    )


def test_a_node_no_template_lists_is_refused_not_blocked(doc):
    result = _plan(_member(doc, placement="node-x"))
    assert result.exit_code == 2 and not result.blocked
    assert (
        "member 1 (server-linux): no template in the registry lists node 'node-x'"
        in result.refused[0]
    )


def test_a_vmid_written_as_a_float_prints_as_a_whole_number(doc):
    registry = _load("ranges/_templates.yml")
    registry["templates"]["debian-13-cloudinit"]["nodes"]["node-a"]["vmid"] = 7100.0
    assert [str(r.template_vmid) for r in _plan(doc, registry=registry).rows] == ["7100"] * 3


def test_two_templates_with_one_vmid_on_a_node_are_refused():
    registry = _load("ranges/_templates.yml")
    registry["templates"]["ubuntu-2404-cloudinit"]["nodes"]["node-a"]["vmid"] = 7100
    assert planner.registry_problems(registry) == [
        "templates 'debian-13-cloudinit' and 'ubuntu-2404-cloudinit' share VMID 7100 on node 'node-a'"
    ]


@pytest.mark.parametrize("key", ["template", "node"])
def test_a_control_character_in_the_registry_is_a_problem(key):
    registry = _load("ranges/_templates.yml")
    templates = registry["templates"]
    if key == "template":
        templates["windows11-golden\n"] = templates.pop("windows11-golden")
    else:
        nodes = templates["windows11-golden"]["nodes"]
        nodes["node-a\n"] = nodes.pop("node-a")
    assert "control character" in planner.registry_problems(registry)[0]


def test_an_address_ending_in_255_is_refused(doc):
    text = _refusals(_plan(_addresses(doc, "192.0.2.255")))
    assert "member 1 (server-linux): address 192.0.2.255 ends in 255" in text


@pytest.mark.parametrize("source", ["registry", "record"])
def test_a_hostname_that_is_a_node_name_is_refused(doc, source):
    registry = _load("ranges/_templates.yml")
    claims = []
    if source == "registry":
        registry["templates"]["windows11-golden"]["nodes"]["linux-emulation-232"] = {
            "vmid": 7300,
            "present": True,
        }
    else:
        claims = [planner.Claim(None, None, "guest record x.yml", node="linux-emulation-232")]
    text = _refusals(_plan(doc, registry=registry, claims=claims))
    assert "member 1 (server-linux): hostname linux-emulation-232 is the name of a node" in text


@pytest.mark.parametrize(
    "role,template", [("workstation-win", "windows11-golden"), ("dc", "windows-server-golden")]
)
def test_two_windows_members_with_the_same_first_15_characters(doc, role, template):
    doc["name"] = "abcdefghijkl"  # with "-23" that is 15 characters
    _member(doc, role=role, template=template)
    text = _refusals(_plan(doc, file_stem=doc["name"]))
    assert "hostname abcdefghijkl-232 has the same first 15 characters as abcdefghijkl-231" in text


def test_windows_names_that_differ_within_15_characters_are_fine(doc):
    doc["name"] = "abcdefghij"
    _member(doc, role="workstation-win", template="windows11-golden")
    assert _plan(doc, file_stem=doc["name"]).exit_code == 0


def test_refused_wins_over_blocked(doc):
    result = _plan(_member(doc, placement="node-b", count=1))
    assert result.exit_code == 2 and result.blocked and result.refused


def test_ttl_is_information_only(doc):
    doc["ttl"] = 1
    assert _plan(doc).exit_code == 0


def test_the_schema_and_the_role_table_name_the_same_roles():
    schema = json.loads((ROOT / "homelabnext" / "range" / "manifest.schema.json").read_text())
    member = schema["properties"]["members"]["items"]
    assert sorted(member["properties"]["role"]["enum"]) == sorted(planner.ROLE_TEMPLATES)


@pytest.mark.parametrize("name", ["manifest.schema.json", "templates.schema.json"])
def test_the_schemas_are_valid(name):
    import jsonschema

    jsonschema.Draft202012Validator.check_schema(
        json.loads((ROOT / "homelabnext" / "range" / name).read_text())
    )


def test_the_package_root_uses_no_range_builtin():
    """Importing ``homelabnext.range`` binds ``range`` in ``homelabnext/__init__.py``'s globals."""
    tree = ast.parse((ROOT / "homelabnext" / "__init__.py").read_text())
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Name) and n.id == "range"]
