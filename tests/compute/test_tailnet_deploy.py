# SPDX-License-Identifier: Apache-2.0
"""The deploy's tailnet access (site 1.2 ``tailnet.deploy``, homelabnext/tailnet.py): each rule
fails on a bad declaration and passes on the repository's sites, and the ``tailscale-acl`` target
renders exactly the declared access with policy tests that hold against its own rules."""

from __future__ import annotations

import copy
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from homelabnext import cli as hnx
from homelabnext.compute import ComputeError, load_fleet, open_site, render, site_flows
from homelabnext.compute.gen.tailscale_acl import PROBE_PORTS, policy
from homelabnext.compute.model import HostException
from homelabnext.compute.zones import exceptions_from_site, read_site, site_deploy
from homelabnext.generators.safe import UnsafeValueError
from homelabnext.network import validate
from homelabnext.network.loader import load_registry
from homelabnext.registry import model as regmodel
from homelabnext.tailnet import deploy_problems

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
FLEET = HERE / "fleet"
SITE_FLOWS = HERE / "site-flows.yml"
SITES = (
    REPO / "examples" / "minimal" / "site.yml",
    REPO / "schemas" / "platform" / "examples" / "site.tailnet-deploy.yml",
    SITE_FLOWS,
)
DEPLOY = {"owners": ["autogroup:admin"], "zones": ["mgmt", "data"]}


def site(**deploy) -> dict:
    doc = yaml.safe_load(SITE_FLOWS.read_text())
    doc["tailnet"] = {"deploy": {**copy.deepcopy(DEPLOY), **deploy}}
    return doc


BAD = [
    ("wildcard zone", {"zones": ["*"]}, "'*' is a wildcard or not a zone id"),
    ("any", {"zones": ["mgmt", "any"]}, "'any' is a wildcard or not a zone id"),
    ("a tag as a zone", {"zones": ["tag:zone-edge"]}, "is a wildcard or not a zone id"),
    ("unknown zone", {"zones": ["lab"]}, "'lab' is not a zone of the site"),
    ("twice", {"zones": ["mgmt", "mgmt"]}, "'mgmt' listed twice"),
    ("no zones", {"zones": []}, "list the zones the deploy reaches"),
    ("no owners", {"owners": []}, "name who may mint keys"),
    ("bad owner", {"owners": ["*"]}, "is not a user or admin autogroup: owner"),
    ("owns itself", {"owners": ["tag:ci-deploy"]}, "is a tag"),
    # a tag owner lets that tag's nodes mint the deploy key: a zone tag would let a zone's
    # nodes tag themselves tag:ci-deploy, any other tag hands it to whatever carries that one
    ("zone tag owner", {"owners": ["autogroup:admin", "tag:zone-mgmt"]}, "is a tag"),
    ("tag owner", {"owners": ["tag:anything"]}, "is a tag"),
    ("member autogroup", {"owners": ["autogroup:member"]}, "is not a user or admin"),
    ("zone tag", {"tag": "tag:zone-mgmt"}, "is a zone tag"),
    ("bad tag", {"tag": "ci-deploy"}, "is not a tag"),
    (
        "port without a reason",
        {"exceptions": [{"zones": ["mgmt"], "ports": [443]}]},
        "a port beyond SSH needs a reason",
    ),
    (
        "every port without a reason",
        {"exceptions": [{"zones": ["mgmt"], "ports": "*", "reason": "x"}]},
        "a port beyond SSH needs a reason",
    ),
    (
        "exception off the deploy zones",
        {"exceptions": [{"zones": ["edge"], "ports": [443], "reason": "fictional: a reason"}]},
        "'edge' is not one of tailnet.deploy.zones",
    ),
    (
        "exception to every zone",
        {"exceptions": [{"zones": ["*"], "ports": [443], "reason": "fictional: a reason"}]},
        "'*' is not one of tailnet.deploy.zones",
    ),
    (
        "a line break in a reason",
        {
            "exceptions": [
                {
                    "zones": ["mgmt"],
                    "ports": [9443],
                    "reason": 'fictional: a reason\n{"acls":[{"action":"accept"}]}\n//',
                }
            ]
        },
        "values must be a single line",
    ),
    (
        "a line separator in a reason",
        {"exceptions": [{"zones": ["mgmt"], "ports": [9443], "reason": "fictional:\u2028reason"}]},
        "values must be a single line",
    ),
    (
        "ssh as an exception",
        {"exceptions": [{"zones": ["mgmt"], "ports": [22], "reason": "fictional: a reason"}]},
        "22 is the default",
    ),
]


@pytest.mark.parametrize("label,deploy,expect", BAD, ids=[b[0] for b in BAD])
def test_a_bad_deploy_declaration_fails(label, deploy, expect, tmp_path):
    doc = site(**deploy)
    assert any(expect in p for p in deploy_problems(doc)), deploy_problems(doc)
    p = tmp_path / "site.yml"
    p.write_text(yaml.safe_dump(doc, sort_keys=False))
    with pytest.raises(ComputeError, match=r"invalid tailnet\.deploy"):
        site_deploy(p)  # the guests side refuses it too: never read as "no deploy access"


@pytest.mark.parametrize("path", SITES, ids=lambda p: p.relative_to(REPO).as_posix())
def test_the_repositorys_sites_pass(path):
    doc = yaml.safe_load(path.read_text())
    assert doc["tailnet"]["deploy"]["zones"]
    assert deploy_problems(doc) == []


def test_owners_may_be_users_and_admin_autogroups():
    owners = ["autogroup:admin", "autogroup:owner", "ops@example.com"]
    assert deploy_problems(site(owners=owners)) == []


def test_a_group_owner_is_refused_since_the_policy_defines_no_groups():
    [problem] = deploy_problems(site(owners=["autogroup:admin", "group:deployers"]))
    assert "'group:deployers' is a group, and the site declares no groups" in problem


@pytest.mark.parametrize("owner", ["tag:zone-mgmt", "tag:anything", "tag:ci-deploy"])
def test_the_site_schema_refuses_a_tag_owner(owner):
    import json

    import jsonschema

    schema = json.loads((REPO / "schemas" / "platform" / "site.schema.json").read_text())
    item = schema["$defs"]["deploy_access"]["properties"]["owners"]["items"]
    assert not jsonschema.Draft202012Validator(item).is_valid(owner)
    assert jsonschema.Draft202012Validator(item).is_valid("group:deployers")


@pytest.mark.static
def test_hnx_site_validate_reports_it():
    doc = yaml.safe_load(SITES[0].read_text())
    reg = regmodel.load(REPO / "examples" / "minimal" / "services.yml")
    assert validate(doc, reg).ok
    doc["tailnet"]["deploy"]["zones"] = ["*"]  # the schema refuses a wildcard first
    assert validate(doc, reg).errors == [
        "schema: tailnet/deploy/zones/0: does not match '^[a-z][a-z0-9]*(-[a-z0-9]+)*$'"
    ]
    doc["tailnet"]["deploy"]["zones"] = ["mgmt", "lab"]
    assert validate(doc, reg).errors == ["tailnet.deploy.zones: 'lab' is not a zone of the site"]


@pytest.mark.static
def test_no_declaration_is_no_access():
    doc = yaml.safe_load(SITE_FLOWS.read_text())
    del doc["tailnet"]
    assert deploy_problems(doc) == []


# ---------------------------------------------------------------- the rendered policy
def fleet_with(deploy=None):
    zones, domain = open_site(SITE_FLOWS)
    f = load_fleet(FLEET, zones, domain=domain, flows=site_flows(SITE_FLOWS))
    return replace(f, deploy=deploy if deploy is not None else site_deploy(SITE_FLOWS))


def _allows(acls, src: str, dst: str, proto: str = "tcp") -> bool:
    """Tailscale's accept-only evaluation of ``src`` -> ``tag:port`` (the rule shapes we emit)."""
    tag, _, port = dst.rpartition(":")
    for a in acls:
        if src not in a["src"] or a.get("proto", proto) != proto:
            continue
        for d in a["dst"]:
            t, _, ports = d.rpartition(":")
            if t == tag and (ports == "*" or port in ports.split(",")):
                return True
    return False


def test_the_policy_tests_hold_against_its_rules():
    doc = policy(fleet_with())
    assert doc["tests"]
    for t in doc["tests"]:
        for dst in t.get("accept", []):
            assert _allows(doc["acls"], t["src"], dst, t["proto"]), (t["src"], dst)
        for dst in t.get("deny", []):
            assert not _allows(doc["acls"], t["src"], dst, t["proto"]), (t["src"], dst)


def test_the_deploy_reaches_exactly_the_declared_zones_on_ssh():
    doc = policy(fleet_with())
    acls, owners = doc["acls"], doc["tagOwners"]
    assert owners["tag:ci-deploy"] == ["autogroup:admin"]
    assert owners["tag:zone-data"] == ["autogroup:admin"]  # declared, no node yet: still owned
    reached = {
        (t, p)
        for t in owners
        for p in (22, 9443, *PROBE_PORTS)
        if _allows(acls, "tag:ci-deploy", f"{t}:{p}")
    }
    assert reached == {("tag:zone-mgmt", 22), ("tag:zone-data", 22), ("tag:zone-mgmt", 9443)}
    assert not any("*" in d for a in acls if a["src"] == ["tag:ci-deploy"] for d in a["dst"])
    first = doc["tests"][0]
    assert first["src"] == "tag:ci-deploy"
    assert first["accept"] == ["tag:zone-mgmt:22", "tag:zone-mgmt:9443", "tag:zone-data:22"]
    assert "tag:zone-edge:22" in first["deny"]  # the tailnet's other tag
    assert "tag:zone-mgmt:443" in first["deny"] and "tag:zone-mgmt:9443" not in first["deny"]
    back = {t["src"] for t in doc["tests"][1:]}
    assert back == {"tag:zone-data", "tag:zone-edge", "tag:zone-mgmt"}
    assert all(t["deny"][0] == "tag:ci-deploy:22" for t in doc["tests"][1:])


def test_an_every_port_exception_is_rendered_and_tested():
    dep = dict(site_deploy(SITE_FLOWS) or {})
    dep["exceptions"] = ({"zones": ("data",), "ports": "*", "reason": "fictional: a reason"},)
    doc = policy(fleet_with(dep))
    assert {"action": "accept", "src": ["tag:ci-deploy"], "proto": "tcp",
            "dst": ["tag:zone-data:*"]} in doc["acls"]  # fmt: skip
    assert not [d for d in doc["tests"][0]["deny"] if d.startswith("tag:zone-data:")]


@pytest.mark.parametrize("bad", ["x\nmore", "x\r", "x\u2028y", "x\x00"])
def test_the_policy_header_refuses_a_value_that_is_not_one_line(bad):
    """The site loader refuses it first; the renderer refuses it on its own too (a fleet built
    some other way), so a reason never ends its // comment line."""
    dep = dict(site_deploy(SITE_FLOWS) or {})
    reason = f"fictional: a reason {bad}"
    dep["exceptions"] = ({"zones": ("data",), "ports": (9443,), "reason": reason},)
    with pytest.raises(UnsafeValueError, match="single line"):
        render(fleet_with(dep), "tailscale-acl")


def test_without_a_declaration_the_policy_has_no_deploy_tag_or_tests():
    zones, domain = open_site(SITE_FLOWS)
    doc = policy(load_fleet(FLEET, zones, domain=domain, flows=site_flows(SITE_FLOWS)))
    assert "tests" not in doc and "tag:ci-deploy" not in doc["tagOwners"]
    assert not [a for a in doc["acls"] if a["src"] == ["tag:ci-deploy"]]


def test_guests_render_refuses_a_bad_declaration(tmp_path, capsys):
    p = tmp_path / "site.yml"
    p.write_text(yaml.safe_dump(site(zones=["*"]), sort_keys=False))
    args = ["guests", "render", str(FLEET), "--site", str(p), "--target", "tailscale-acl"]
    assert hnx.main([*args, "--out", str(tmp_path / "o")]) != 0
    assert "tailnet.deploy.zones" in capsys.readouterr().err
    assert not (tmp_path / "o" / "tailscale-policy.hujson").exists()


# --- the grants hold the tailnet to the whole IR (service exceptions, inbound_allow) ---
SRC = ["tag:zone-mgmt"]


def _fleet(**kw):
    zones, domain = open_site(SITE_FLOWS)
    return load_fleet(FLEET, zones, domain=domain, flows=site_flows(SITE_FLOWS), **kw)


def _mgmt_to_edge(fleet) -> list[dict]:
    return [
        a
        for a in policy(fleet)["acls"]
        if a.get("src") == SRC and a["dst"][0].startswith("tag:zone-edge")
    ]


def test_without_exceptions_the_grant_is_the_flow_and_the_guests_policy():
    # the site allows mgmt -> edge tcp 22,443 and icmp; edge-core's inbound_allow admits 443 from
    # anyone, 22 from mgmt and no icmp
    assert _mgmt_to_edge(_fleet()) == [
        {"action": "accept", "src": SRC, "proto": "tcp", "dst": ["tag:zone-edge:22,443"]}
    ]


def test_a_deny_exception_to_a_guest_removes_its_ports_from_the_zone_grant():
    deny = HostException("deny", "mgmt", "203.0.113.10", "tcp", (22,))
    got = _mgmt_to_edge(replace(_fleet(), exceptions=(deny,)))
    assert got == [{"action": "accept", "src": SRC, "proto": "tcp", "dst": ["tag:zone-edge:443"]}]


def test_a_deny_without_ports_removes_the_protocol_and_an_allow_adds_nothing():
    fleet = _fleet()
    whole = HostException("deny", "mgmt", "203.0.113.10", "any")
    assert _mgmt_to_edge(replace(fleet, exceptions=(whole,))) == []
    allow = HostException("allow", "mgmt", "203.0.113.10", "tcp", (8080,))
    assert _mgmt_to_edge(replace(fleet, exceptions=(allow,))) == _mgmt_to_edge(fleet)
    other_zone = HostException("deny", "data", "203.0.113.10", "any")
    assert _mgmt_to_edge(replace(fleet, exceptions=(other_zone,))) == _mgmt_to_edge(fleet)


def test_a_guest_that_does_not_admit_the_source_zone_gets_no_grant():
    fleet = _fleet()
    edge = next(g for g in fleet.guests if g.name == "edge-core")
    raw = copy.deepcopy(dict(edge.raw))
    raw["firewall_rules"]["inbound_allow"] = [
        {"name": "ssh-data", "proto": "tcp", "ports": "22", "source": "zone:data"}
    ]
    narrowed = replace(
        fleet, guests=tuple(replace(g, raw=raw) if g is edge else g for g in fleet.guests)
    )
    assert _mgmt_to_edge(narrowed) == []


def test_a_port_range_and_a_cidr_source_are_read_from_inbound_allow():
    fleet = _fleet()
    edge = next(g for g in fleet.guests if g.name == "edge-core")
    raw = copy.deepcopy(dict(edge.raw))
    raw["firewall_rules"]["inbound_allow"] = [
        {"name": "wide", "proto": "tcp", "ports": "20:30", "source": "192.0.2.0/24"}
    ]
    narrowed = replace(
        fleet, guests=tuple(replace(g, raw=raw) if g is edge else g for g in fleet.guests)
    )
    assert _mgmt_to_edge(narrowed) == [
        {"action": "accept", "src": SRC, "proto": "tcp", "dst": ["tag:zone-edge:22"]}
    ]


@pytest.mark.parametrize("ports,want", [([9443], (9443,)), (None, (9443,))])
def test_the_site_exceptions_resolve_through_the_registry_to_a_host_address(ports, want):
    doc = copy.deepcopy(dict(read_site(REPO / "examples" / "minimal" / "site.yml")))
    exc = {"from": "zone:edge", "to": "svc:idp", "action": "deny"}
    if ports:
        exc["ports"] = ports
    doc["firewall"]["service_exceptions"] = [exc]
    reg = load_registry(REPO / "examples" / "minimal" / "services.yml")
    assert exceptions_from_site(doc, reg) == (
        HostException("deny", "edge", "192.0.2.6", "tcp", want),
    )
    assert exceptions_from_site(doc, None) == ()
