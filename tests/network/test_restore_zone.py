# SPDX-License-Identifier: Apache-2.0
"""The restore zone (ADR-0042 decision 3, site model): a zone with ``purpose: restore`` has no
route to another zone and no egress; its only flows are the two generated to the backup host.
The verdicts are read back from what the two firewall adapters render."""

from __future__ import annotations

import copy
import ipaddress
import json
from pathlib import Path

import pytest
import yaml
from fwverdict import Controller, Nft
from netutil import check_golden, render

from homelabnext import _yaml
from homelabnext.network import adapters, build_ir, load_site, validate
from homelabnext.network.ir import evaluate
from homelabnext.network.loader import load_registry
from homelabnext.network.validate import restore_zone_problems

ROOT = Path(__file__).resolve().parents[2]
FOUR_BOX = ROOT / "examples" / "four-box-lab"
[CONTROLLER] = adapters.names_for("switch")

_LAB = load_site(FOUR_BOX / "site.yml")
_NETS = {z["id"]: ipaddress.ip_network(z["subnet"]) for z in _LAB["zones"]}
#: the restore zone's subnet: the second /26 beside the edge's, in the same documentation range
RESTORE_NET = list(_NETS["edge"].supernet(new_prefix=24).subnets(new_prefix=26))[1]
BACKUP_HOST = "store-1"  # the four-box lab's data-zone host
ZONE = {
    "id": "restore",
    "purpose": "restore",
    "vlan_id": 60,
    "subnet": str(RESTORE_NET),
    "gateway": str(RESTORE_NET[1]),
    "egress": {"internet": "deny", "inter_zone": {"default": "deny"}},
    "tags": ["lab"],
}
BACKUP_ROW = {
    "capability": "backup",
    "host": BACKUP_HOST,
    "protocol": "https",
    "port": 8007,
    "health": {"kind": "tcp"},
    "owner": "platform-team",
    "version": "3.2",
    "tls": "internal",
    "tlp_ceiling": "red",
    "description": "The backup server: the restore sets and the drill records.",
}
INSIDE = str(RESTORE_NET[6])  # an address in the restore zone
_REG_HOSTS = _yaml.safe_load((FOUR_BOX / "services.yml").read_text(encoding="utf-8"))["hosts"]
BACKUP = str(_REG_HOSTS[BACKUP_HOST]["address"])
#: one address in every other zone, and one on the internet
LIVE = {zid: str(net[11]) for zid, net in _NETS.items()}
INTERNET = str(_NETS["sandbox"].supernet(new_prefix=24)[200])


def _registry(path, *, backup=True, hosts=None, backup_host=BACKUP_HOST, ntp_host=None):
    """The four-box registry with the restore zone, optionally a backup service and more hosts."""
    reg_doc = _yaml.safe_load((FOUR_BOX / "services.yml").read_text(encoding="utf-8"))
    reg_doc["zones"]["restore"] = {"cidr": ZONE["subnet"], "description": "restore drills"}
    reg_doc["hosts"].update(hosts or {})
    if backup:
        reg_doc["services"]["backup"] = {**BACKUP_ROW, "host": backup_host}
    if ntp_host:
        reg_doc["services"]["ntp"]["host"] = ntp_host
    path.write_text(yaml.safe_dump(reg_doc), encoding="utf-8")
    return load_registry(path)


@pytest.fixture
def site(tmp_path):
    """The four-box lab with a restore zone and a backup service on one of its hosts."""
    doc = copy.deepcopy(load_site(FOUR_BOX / "site.yml"))
    doc["zones"].append(copy.deepcopy(ZONE))
    for sw in doc["switches"]:
        for pa in sw["port_assignments"]:
            if pa.get("kind") == "trunk":
                pa["vlans"] = [*pa["vlans"], 60]
    return doc, _registry(tmp_path / "services.yml")


def _errors(doc, reg):
    return validate(doc, reg).errors


def test_the_example_with_a_restore_zone_validates_and_renders(site):
    doc, reg = site
    rep = validate(doc, reg)
    assert rep.ok, rep.errors
    ir = build_ir(doc, reg)
    assert ir.policy.restore == ("restore",)
    for name in ("linux", CONTROLLER):
        assert render(name, ir)


def test_exactly_one_generated_flow_each_way_to_the_backup_host(site):
    doc, reg = site
    ir = build_ir(doc, reg)
    touching = [
        r
        for r in ir.policy.rules
        if str(RESTORE_NET) in r.src.cidrs + r.dst.cidrs and r.action == "allow"
    ]
    assert [r.id for r in touching] == [
        "restore_zone[restore]:to-zone",
        "restore_zone[restore]:to-backup",
    ]
    into, back = touching
    assert (into.src.cidrs, into.dst.cidrs, into.ports) == (
        (f"{BACKUP}/32",),
        (str(RESTORE_NET),),
        (22,),
    )
    assert (back.src.cidrs, back.dst.cidrs, back.ports) == (
        (str(RESTORE_NET),),
        (f"{BACKUP}/32",),
        (8007,),
    )


def test_the_zone_is_isolated_both_ways_except_the_push_and_the_pull(site):
    doc, reg = site
    ir = build_ir(doc, reg)
    ports = (22, 53, 80, 443, 8007, 9000)

    def verdict(src, dst, proto, port):
        return evaluate(ir.policy, src, dst, proto, port).action

    assert verdict(BACKUP, INSIDE, "tcp", 22) == "allow"
    assert verdict(INSIDE, BACKUP, "tcp", 8007) == "allow"
    for other in (*LIVE.values(), INTERNET):  # every other zone and the internet
        for port in ports:
            for proto in ("tcp", "udp"):
                assert verdict(INSIDE, other, proto, port) == "deny", (other, proto, port)
                assert verdict(other, INSIDE, proto, port) == "deny", (other, proto, port)
        assert verdict(INSIDE, other, "icmp", None) == "deny"
        assert verdict(other, INSIDE, "icmp", None) == "deny"
    # the backup host has no other way in or out
    for port in ports:
        if port != 22:
            assert verdict(BACKUP, INSIDE, "tcp", port) == "deny"
        if port != 8007:
            assert verdict(INSIDE, BACKUP, "tcp", port) == "deny"
    assert verdict(INSIDE, BACKUP, "udp", 8007) == "deny"


def test_the_rendered_firewalls_say_the_same(site):
    """Read back from the router's forward chain and from the controller's rule sets."""
    doc, reg = site
    ir = build_ir(doc, reg)
    ir.options.setdefault("linux", {}).setdefault("wan_interface", "wan0")
    nft = Nft(render("linux", ir)["etc/nftables.d/50-hnx-site.nft"])
    files = render(CONTROLLER, ir)
    ctl = Controller(files["firewall-rules.json"], files["networks.json"])
    iface = {i.zone: i.name for i in ir.interfaces}
    zone_of = {BACKUP: "data", LIVE["mgmt"]: "mgmt", LIVE["edge"]: "edge", INSIDE: "restore"}
    probes = [INSIDE, BACKUP, LIVE["mgmt"], LIVE["edge"], INTERNET]
    checked = 0
    for src in probes:
        for dst in probes:
            if src == dst or INSIDE not in (src, dst):
                continue
            for proto, port in (("tcp", 22), ("tcp", 8007), ("tcp", 443), ("udp", 8007)):
                want = (
                    "accept"
                    if evaluate(ir.policy, src, dst, proto, port).action == "allow"
                    else "drop"
                )
                a, b = ipaddress.ip_address(src), ipaddress.ip_address(dst)
                iif = iface.get(zone_of.get(src), "wan0")
                oif = iface.get(zone_of.get(dst), "wan0")
                assert nft.verdict(a, b, proto, port, iif, oif)[0] == want, (src, dst, proto, port)
                to_wan = oif == "wan0"
                assert ctl.verdict(a, b, proto, port, to_wan)[0] == want, (src, dst, proto, port)
                checked += 1
    assert checked == 32


def test_the_router_answers_the_zone_no_resolver(site):
    doc, reg = site
    ir = build_ir(doc, reg)
    nft = render("linux", ir)["etc/nftables.d/50-hnx-site.nft"]
    assert 'iifname "vlan60" meta l4proto { tcp, udp } th dport 53 drop' in nft
    files = render(CONTROLLER, ir)
    assert "restore zone restore: no resolver" in files["firewall-rules.json"]


def test_a_site_without_a_restore_zone_digests_as_before(doc, registry):
    ir = build_ir(doc, registry)
    assert "restore" not in ir.to_dict()["policy"]
    assert not ir.policy.restore


def test_golden_renders(site):
    doc, reg = site
    ir = build_ir(doc, reg)
    check_golden("restore-zone-linux", render("linux", ir))
    # the controller's payload is not a golden (its files name the product): read its two rules
    rules = json.loads(render(CONTROLLER, ir)["firewall-rules.json"])["objects"]
    flows = {r["name"].split("restore_zone-")[-1]: r for r in rules if "restore_zone" in r["name"]}
    assert set(flows) == {"restore-to-zone", "restore-to-backup"}
    assert flows["restore-to-zone"]["src_address"] == BACKUP
    assert "src_networkconf_id" not in flows["restore-to-zone"]
    assert flows["restore-to-backup"]["dst_address"] == BACKUP


# --- refusals ---------------------------------------------------------------------------------


def test_a_restore_zone_with_internet_is_refused(site):
    doc, reg = site
    doc["zones"][-1]["egress"]["internet"] = "allow"
    assert any("restore zone needs egress.internet=deny" in e for e in _errors(doc, reg))


@pytest.mark.parametrize(
    "rule",
    [
        {"from": "mgmt", "to": "restore", "action": "allow"},
        {"from": "restore", "to": "data", "action": "allow"},
        {"from": "mgmt", "to": "any", "action": "allow", "ports": [22]},
    ],
)
def test_a_zone_rule_that_routes_the_zone_is_refused(site, rule):
    doc, reg = site
    doc["firewall"]["zone_to_zone"].append(rule)
    errs = _errors(doc, reg)
    assert any("restore zone" in e for e in errs), errs


def test_an_exception_from_the_zone_or_into_it_is_refused(site):
    doc, reg = site
    doc["firewall"]["service_exceptions"].append(
        {"from": "zone:restore", "to": "svc:dns", "action": "allow"}
    )
    errs = _errors(doc, reg)
    assert any("allow from restore zone 'restore'" in e for e in errs), errs


def test_a_service_inside_the_zone_cannot_be_reached(site, tmp_path):
    doc, reg = site
    assert restore_zone_problems(doc, reg) == []
    inside = {"drill-1": {"address": INSIDE, "zone": "restore", "role": "drill"}}
    errs = restore_zone_problems(
        doc, _registry(tmp_path / "inside.yml", hosts=inside, ntp_host="drill-1")
    )
    assert any("lives in restore zone 'restore'" in e for e in errs), errs


def test_a_restore_zone_needs_a_backup_service(site, tmp_path):
    doc, _ = site
    errs = _errors(doc, _registry(tmp_path / "none.yml", backup=False))
    assert any("no primary backup service" in e for e in errs), errs


def test_the_backup_host_may_not_live_in_the_zone(site, tmp_path):
    doc, _ = site
    inside = {"drill-1": {"address": INSIDE, "zone": "restore", "role": "storage"}}
    errs = _errors(doc, _registry(tmp_path / "in-zone.yml", hosts=inside, backup_host="drill-1"))
    assert any("must be outside every restore zone" in e for e in errs), errs


def test_no_restore_zone_no_problem():
    doc = load_site(FOUR_BOX / "site.yml")
    assert restore_zone_problems(doc) == []
