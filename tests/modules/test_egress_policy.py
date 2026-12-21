# SPDX-License-Identifier: Apache-2.0
"""Declared egress as network policy (ADR-0027 follow-up 6): the nftables ruleset, service and
timer rendered from the three example sites, and every input that reaches the ruleset checked."""

from __future__ import annotations

import ast
import copy
import ipaddress
import itertools
import json
import re
from pathlib import Path

import pytest
import yaml

from homelabnext.modules import egress as eg
from homelabnext.modules import limits as ml
from homelabnext.modules import rules as mr
from homelabnext.modules.scope import EMBEDDED_V4
from tests.modules.example_root import examples_with_publishing

ROOT = Path(__file__).resolve().parents[2]
MODULES_DIR = examples_with_publishing()


def load(p):
    return yaml.safe_load(Path(p).read_text())


MODULES = {p.parent.name: load(p) for p in sorted(MODULES_DIR.glob("*/module.yml"))}
SITES = {p.stem: load(p) for p in sorted((MODULES_DIR / "sites").glob("*.yml"))}


def rows(mod: str) -> dict:
    return mr._rows(MODULES[mod], MODULES_DIR / mod, load)


def render(site, mods=None):
    return eg.render(SITES[site] if isinstance(site, str) else site, mods or MODULES, rows)


def chain(nft: str, mod: str, role: str) -> list[str]:
    name = eg._chain(mod, role)
    body = nft.split(f"  chain {name} {{\n", 1)[1].split("\n  }\n", 1)[0]
    return [ln.strip() for ln in body.splitlines()]


@pytest.mark.parametrize("site", sorted(SITES))
def test_every_lab_placement_jumps_from_its_slice_to_its_chain(site):
    files = render(site)
    sel = mr.selected(SITES[site], MODULES)
    hosts = SITES[site]["hosts"]
    placed = [p for p in mr._placed(SITES[site], sel) if hosts[p[4]]["kind"] != "external"]
    assert placed
    for mod, _inst, role, _h, host in placed:
        nft = files[f"{host}/hnx-egress.nft"]
        path = f"hnx.slice/{ml.slice_name(mod)}/{ml.slice_name(mod, role)}"
        assert (
            f'socket cgroupv2 level 3 "{path}" jump {eg._chain(mod, role)} comment "hnx:{mod}"\n'
            in nft
        )
        assert chain(nft, mod, role)[-1] == "drop"
        svc = files[f"{host}/hnx-egress.service"]
        assert ml.slice_name(mod, role) in svc.split("Requires=")[1].split("\n")[0]
    for host in {p[4] for p in placed}:
        nft = files[f"{host}/hnx-egress.nft"]
        assert nft.index("ct state established,related accept") < nft.index("socket cgroupv2")
        assert nft.rstrip().endswith("}")
        assert '    socket cgroupv2 level 1 "hnx.slice" drop\n' in nft
        assert "table inet hnx_egress\ndelete table inet hnx_egress\n" in nft


def test_external_hosts_get_nothing():
    assert not any(k.startswith("collector-edge/") for k in render("small-lab"))


def test_a_required_slot_with_rows_allows_only_their_ports_and_dns_only_53():
    nft = render("small-lab")["data/hnx-egress.nft"]
    lake = chain(nft, "example-lake", "lake")
    assert "ip daddr 192.0.2.11 tcp dport 9000 accept" in lake  # the object store's row
    assert "ip6 daddr 2001:db8:20::11 tcp dport 9000 accept" in lake
    # the platform provides dns without rows: port 53 only, never the whole host
    assert "ip daddr 192.0.2.10 udp dport 53 accept" in lake
    assert "ip daddr 192.0.2.10 tcp dport 53 accept" in lake
    assert "ip daddr 192.0.2.10 accept" not in lake


def test_an_any_port_rule_absorbs_the_port_rules_of_its_address():
    receiver = chain(render("small-lab")["data/hnx-egress.nft"], "external-collector", "receiver")
    assert "ip daddr 192.0.2.11 accept" in receiver  # the lake catalog has no row
    assert "ip daddr 192.0.2.11 tcp dport 9000 accept" not in receiver


def test_a_svc_target_resolves_to_its_row_only():
    """A row target is its placed host's addresses at the row's port.  (In the example the edge
    role also requires the collector's slots, which already open the data host: requirements are
    the module's, not a role's.)"""
    s = eg._Site(SITES["small-lab"], MODULES, rows)
    got = s.service("t", "external-collector-receiver")
    assert sorted((a.family, a.addr, a.proto, a.port) for a in got) == [
        ("ip", "192.0.2.11", "tcp", 8443),
        ("ip6", "2001:db8:20::11", "tcp", 8443),
    ]
    assert {a.port for a in s.service("t", "samples")} == {9000}  # an instance name
    assert {a.port for a in s.service("t", "object-store")} == {9000}  # a slot name


def test_internet_is_everything_outside_the_lab_and_only_when_declared():
    files = render("full")
    host = SITES["full"]["features"]["publishing"]["placement"]["publisher"]
    nft = files[f"{host}/hnx-egress.nft"]
    pub = chain(nft, "publishing", "publisher")
    assert "ip daddr != @not_internet4 accept" in pub
    assert "ip6 daddr 2000::/3 ip6 daddr != @not_internet6 accept" in pub
    lab4 = re.search(r"set not_internet4 \{.*?elements = \{ (.*?) \}", nft, re.S).group(1)
    assert "192.0.2.0/24" in lab4 and "169.254.0.0/16" in lab4  # scope.trusted.nets is the lab
    for name in re.findall(r"chain (m_\S+) \{", nft):
        if name != eg._chain("publishing", "publisher"):
            assert "@not_internet4" not in nft.split(f"chain {name} {{")[1].split("}")[0], name


def test_an_isolated_role_may_reach_nothing():
    files = render("full")
    for mod, role in (("example-sandbox", "detonation"), ("example-detonation", "engine")):
        host = next(
            f.split("/")[0] for f, body in files.items() if eg._chain(mod, role) + " {" in body
        )
        assert chain(files[f"{host}/hnx-egress.nft"], mod, role)[-2:] == [
            f'limit rate 10/minute log prefix "hnx-egress {mod}/{role} " drop',
            "drop",
        ]
        assert len(chain(files[f"{host}/hnx-egress.nft"], mod, role)) == 2


def test_the_timer_reloads_and_the_service_holds_only_cap_net_admin():
    files = render("small-lab")
    assert f"OnUnitActiveSec={eg.RELOAD_S}s" in files["data/hnx-egress.timer"]
    svc = files["data/hnx-egress.service"]
    assert "CapabilityBoundingSet=CAP_NET_ADMIN\n" in svc and "NoNewPrivileges=yes" in svc
    assert "ExecStart=/usr/sbin/nft -f /etc/hnx/egress/hnx-egress.nft\n" in svc


def test_a_host_without_addresses_that_must_be_reached_is_refused():
    site = copy.deepcopy(SITES["small-lab"])
    del site["hosts"]["data"]["addresses"]
    with pytest.raises(eg.EgressError, match="host data has no addresses"):
        render(site)


@pytest.mark.parametrize(
    "bad",
    [
        "192.0.2.1; flush ruleset",
        "192.0.2.0/24",
        "not-an-address",
        7,
        "192.0.2.1\n",
        "fe80::1%x accept",  # scrub-allow: special-use addresses the policy must refuse
        "::ffff:192.0.2.1",
        "64:ff9b::c000:201",  # scrub-allow: special-use addresses the policy must refuse
        "127.0.0.1",
        "224.0.0.1",  # scrub-allow: special-use addresses the policy must refuse
        "::",
    ],
)
def test_a_bad_address_never_reaches_the_ruleset(bad):
    site = copy.deepcopy(SITES["small-lab"])
    site["hosts"]["data"]["addresses"] = [bad]
    with pytest.raises(eg.EgressError, match="host data"):
        render(site)


@pytest.mark.parametrize(
    ("key", "value", "match"),
    [
        ("port", 0, "port"),
        ("port", 70000, "port"),
        ("port", "9000", "port"),
        ("port", True, "port"),
        ("protocol", "ftp", "protocol"),
        ("host", "nowhere", "not placed"),
    ],
)
def test_a_bad_row_is_refused(key, value, match):
    def bad_rows(mod):
        r = copy.deepcopy(rows(mod))
        if mod == "example-object-store":
            r["object-store"][key] = value
        return r

    with pytest.raises(eg.EgressError, match=match):
        eg.render(SITES["small-lab"], MODULES, bad_rows)


def test_unknown_targets_and_names_are_refused():
    mods = copy.deepcopy(MODULES)
    mods["external-collector"]["egress"][0]["to"] = ["svc:no-such-row"]
    site = copy.deepcopy(SITES["small-lab"])
    site["hosts"]["collector-edge"]["kind"] = "vm"
    site["hosts"]["collector-edge"]["addresses"] = ["192.0.2.20"]
    with pytest.raises(eg.EgressError, match="svc:no-such-row"):
        render(site, mods)
    mods["external-collector"]["egress"][0]["to"] = ["svc:Bad Name"]
    with pytest.raises(eg.EgressError, match="service"):
        render(site, mods)
    mods["external-collector"]["egress"][0]["to"] = ["ftp://x"]
    with pytest.raises(eg.EgressError, match="egress target"):
        render(site, mods)


def test_a_bad_trusted_net_is_refused():
    site = copy.deepcopy(SITES["small-lab"])
    site["scope"]["trusted"]["nets"] = ["192.0.2.0/24 }"]
    with pytest.raises(eg.EgressError, match=r"trusted\.nets"):
        render(site)


def test_render_is_deterministic_and_the_readme_lists_every_role():
    assert render("full") == render("full")
    readme = render("small-lab")["README.md"]
    assert (
        "| data | example-lake | lake | 192.0.2.10 tcp/53, 192.0.2.10 udp/53, 192.0.2.11 tcp/9000"
        in readme
    )
    assert "| data | example-object-store | store | 192.0.2.10 (all ports) |" in readme
    assert "Not covered:" in readme


def _sets(nft: str) -> tuple[list, list]:
    out = []
    for name in ("not_internet4", "not_internet6"):
        body = re.search(rf"set {name} \{{.*?elements = \{{ (.*?) \}}", nft, re.S).group(1)
        out.append([ipaddress.ip_network(x) for x in body.split(", ")])
    return out[0], out[1]


@pytest.mark.parametrize(
    "nets",
    [
        ["10.1.2.0/24"],  # scrub-allow: special-use networks a site may trust
        ["192.168.1.0/24", "192.168.1.0/24"],  # scrub-allow: special-use networks a site may trust
        ["172.16.0.0/12"],  # scrub-allow: special-use networks a site may trust
    ],
)
def test_trusted_nets_inside_special_ranges_never_overlap_in_a_set(nets):
    """nftables refuses a whole interval set when one element overlaps another."""
    site = copy.deepcopy(SITES["small-lab"])
    site["scope"]["trusted"]["nets"] = nets
    for net_set in _sets(render(site)["data/hnx-egress.nft"]):
        for a, b in itertools.combinations(net_set, 2):
            assert not a.overlaps(b), (a, b)


def test_internet_is_global_unicast_and_never_a_lab_host():
    site = copy.deepcopy(SITES["full"])
    # the lab's hosts are not inside the trusted net
    private = str(ipaddress.ip_network((0x0A00_0000, 8)))  # the lab's hosts are not inside it
    site["scope"]["trusted"]["nets"] = [private]
    v4, v6 = _sets(render(site)["data-core/hnx-egress.nft"])

    def internet(addr):
        a = ipaddress.ip_address(addr)
        return not any(a in n for n in (v4 if a.version == 4 else v6))

    for host in site["hosts"].values():
        for a in host.get("addresses", []):
            assert not internet(a), a
    specials = [
        "224.0.0.1",  # scrub-allow: special-use addresses that are never the internet
        "255.255.255.255",
        "240.0.0.1",
        "198.18.0.1",
        "192.0.0.1",
        "ff02::1",
        "64:ff9b::a00:1",  # scrub-allow: special-use addresses that are never the internet
        "::",
        "2002::1",  # scrub-allow: special-use addresses that are never the internet
        "100.64.0.1",  # scrub-allow: special-use addresses that are never the internet
    ]
    for special in specials:
        assert not internet(special), special
    assert internet(str(ipaddress.ip_address(0x0808_0808)))  # a public address


def _format_template(text: str) -> str:
    """Render the one template shape the role uses, ``{{ '<fmt>' | format(<ints>) }}``, without
    Jinja (not a test dependency); any other shape fails the test rather than being guessed at."""
    m = re.fullmatch(r"\{\{ '([^']*)' \| format\(([^)]*)\) \}\}", text)
    assert m, f"unexpected template shape: {text!r}"
    return m.group(1) % ast.literal_eval(f"({m.group(2)},)")


@pytest.mark.parametrize("addr", [str(a) for a in eg.METADATA])
def test_a_cloud_metadata_service_is_never_a_hosts_address(addr):
    site = copy.deepcopy(SITES["small-lab"])
    site["hosts"]["data"]["addresses"] = [addr]
    with pytest.raises(eg.EgressError, match="cloud metadata service"):
        render(site)


@pytest.mark.static
def test_the_metadata_services_are_never_the_internet_and_match_the_guest_firewall():
    """No role reaches one over ``internet``, and the guest firewall refuses the same list."""
    for addr in eg.METADATA:
        assert any(addr in n for n in eg.NOT_INTERNET), addr
    role_vars = yaml.safe_load(
        (ROOT / "ansible/roles/nftables_host/vars/main.yml").read_text(encoding="utf-8")
    )
    guest = [
        _format_template(t)
        for t in [*role_vars["nftables_host_refused_v4"], *role_vars["nftables_host_refused_v6"]]
    ]
    assert sorted(map(ipaddress.ip_address, guest), key=str) == sorted(eg.METADATA, key=str)


def test_not_internet_holds_no_global_address():
    """Every never-internet network is non-global, except the IPv4-embedding IPv6 prefixes and
    the broad IETF blocks that mix both (refused as a whole, on purpose)."""
    for net in eg.NOT_INTERNET:
        if net in EMBEDDED_V4 or net.prefixlen <= 23:
            continue
        assert not net.network_address.is_global, net


def test_dns_without_rows_is_port_53_only():
    got = chain(render("small-lab")["core/hnx-egress.nft"], "example-agent-runtime", "runtime")
    assert got[:2] == [
        "ip daddr 192.0.2.10 tcp dport 53 accept",
        "ip daddr 192.0.2.10 udp dport 53 accept",
    ]
    assert "ip daddr 192.0.2.10 accept" not in got


def test_a_fallback_is_reached_only_when_the_preferred_slot_is_absent():
    m = MODULES["external-collector"]
    prefs = m.get("prefers", {}).get("capabilities", [])
    assert prefs, "the example collector prefers a slot"
    pref = prefs[0]
    s = eg._Site(SITES["small-lab"], MODULES, rows)
    allows, _ = eg._role_policy(s, "external-collector", "receiver")
    to = pref["fallback"].get("to", "").removeprefix("cap:")
    if to and to in s.choices and pref["cap"].removeprefix("cap:") in s.choices:
        fallback_only = set(s.slot("t", to)) - set(s.slot("t", pref["cap"].removeprefix("cap:")))
        assert not (fallback_only & set(allows))


def test_fleet_units_start_only_after_the_policy():
    files = eg.render(
        SITES["full"], MODULES, rows, lambda m: {"publishing-run"} if m == "publishing" else set()
    )
    host = SITES["full"]["features"]["publishing"]["placement"]["publisher"]
    dropin = files[f"{host}/hnx-publishing-run.service.d/50-hnx-egress.conf"]
    assert "Requires=hnx-egress.service\nAfter=hnx-egress.service\n" in dropin


def test_the_service_fails_closed_before_loading():
    svc = render("small-lab")["data/hnx-egress.service"]
    assert "ExecStartPre=/usr/bin/test -f /sys/fs/cgroup/cgroup.controllers\n" in svc
    path = "hnx.slice/hnx-example_lake.slice/hnx-example_lake-lake.slice"
    assert f"ExecStartPre=/usr/bin/test -d /sys/fs/cgroup/{path}\n" in svc
    assert svc.index("ExecStartPre") < svc.index("ExecStart=/usr/sbin/nft")
    assert "Requires=hnx-example_lake-lake.slice" in svc and "Before=network-pre.target" in svc


@pytest.mark.static
def test_protocols_are_the_registry_s():
    schema = json.loads((ROOT / "schemas/platform/service.json").read_text())
    enum = None
    stack = [schema]
    while stack and enum is None:
        node = stack.pop()
        if isinstance(node, dict):
            if (
                "protocol" in node
                and isinstance(node["protocol"], dict)
                and "enum" in node["protocol"]
            ):
                enum = node["protocol"]["enum"]
            stack += list(node.values())
        elif isinstance(node, list):
            stack += node
    assert sorted(enum) == sorted(eg.PROTOCOLS)


@pytest.mark.parametrize("port", [53, 853])
def test_an_internet_role_never_reaches_any_dns_outside_the_lab(port):
    """Plain DNS (53) as well as DNS over TLS and QUIC (853): a public resolver is never reached,
    and the lab's own resolvers stay reachable because their accepts come first."""
    host = SITES["full"]["features"]["publishing"]["placement"]["publisher"]
    pub = chain(render("full")[f"{host}/hnx-egress.nft"], "publishing", "publisher")
    drop = pub.index(f"meta l4proto {{ tcp, udp }} th dport {port} drop")
    assert drop < pub.index("ip daddr != @not_internet4 accept")
    assert drop < pub.index("ip6 daddr 2000::/3 ip6 daddr != @not_internet6 accept")
    lab = [i for i, ln in enumerate(pub) if re.fullmatch(r"ip6? daddr [0-9a-f.:]+ .*accept", ln)]
    assert lab and max(lab) < drop  # the lab's resolvers (and slots) are accepted before it


def test_the_labs_own_public_addresses_are_never_the_internet():
    """``scope.trusted.wan`` is what the internet sees the lab as: its port forwards lead back
    into the lab, so an ``internet`` role must not reach them."""
    site = copy.deepcopy(SITES["full"])
    wan4 = str(ipaddress.ip_network((0x5DB8_D800, 29)))  # global, outside every special range
    wan6 = f"{_global6(0x77)}/64"
    site["scope"]["trusted"]["wan"] = [wan4, wan6]
    v4, v6 = _sets(render(site)["data-core/hnx-egress.nft"])
    for addr in (ipaddress.ip_network(wan4)[1], ipaddress.ip_network(wan6)[1]):
        assert any(addr in n for n in (v4 if addr.version == 4 else v6)), addr
    assert not any(ipaddress.ip_address(0x0808_0808) in n for n in v4)  # the internet still is


def test_a_dynamic_wan_source_is_refused_by_the_egress_render():
    site = copy.deepcopy(SITES["full"])
    site["scope"]["trusted"]["wan"] = [{"source": "wan-address"}]
    with pytest.raises(eg.EgressError, match=r"trusted\.wan.*dynamic"):
        render(site)


def _global6(zone: int, host: int | None = None) -> str:
    """A global IPv6 built from integers (no literal): the /64 of ``zone``, or its host ``host``."""
    base = (0x2600 << 112) | (zone << 64)
    return str(
        ipaddress.IPv6Address(base | host) if host is not None else ipaddress.IPv6Address(base)
    )


def _network(*, delegated: str | None = None) -> dict:
    doc: dict = {"zones": [{"id": "lab", "subnet6": f"{_global6(0x30)}/64"}]}
    if delegated:
        doc["delegated_prefixes6"] = [{"prefix": delegated, "why": "the ISP delegation"}]
    return doc


def test_a_zone_prefix_inside_a_delegated_prefix_leaves_no_overlapping_elements():
    """nft refuses overlapping elements in an interval set, so a zone numbered from a delegated
    prefix (the usual case) must collapse into it rather than fail the whole ruleset's load."""
    net = _network(delegated=f"{_global6(0)}/56")  # holds the zone's {_global6(0x30)}/64
    for text in _render_net(net).values():
        if "not_internet6" not in text:
            continue
        _, v6 = _sets(text)
        assert all(not a.overlaps(b) for i, a in enumerate(v6) for b in v6[i + 1 :]), v6


def _render_net(network, site="full"):
    return eg.render(SITES[site], MODULES, rows, None, network=network)


def _host_nft(files, site="full"):
    return files[
        f"{SITES[site]['features']['publishing']['placement']['publisher']}/hnx-egress.nft"
    ]


def test_an_unlisted_guest_in_a_zone_prefix_is_never_the_internet():
    """S3: a guest's SLAAC address in a zone's global prefix is not in any host's ``addresses``;
    with the network model given, the whole prefix is the lab."""
    site = copy.deepcopy(SITES["full"])
    site["hosts"]["runtime-core"]["addresses"] = ["192.0.2.13", _global6(0x30, 0x13)]
    nft = _host_nft(eg.render(site, MODULES, rows, None, network=_network()), "full")
    _, v6 = _sets(nft)
    ip = ipaddress.ip_address(_global6(0x30, 0xABCD))  # SLAAC: listed nowhere
    assert any(ip in n for n in v6)
    assert not any(ipaddress.ip_address(_global6(0x31, 1)) in n for n in v6)  # another prefix


def test_a_delegated_prefix_is_never_the_internet():
    delegated = f"{_global6(0x40)}/60"
    v6 = _sets(_host_nft(_render_net(_network(delegated=delegated))))[1]
    assert any(ipaddress.ip_address(_global6(0x4F, 7)) in n for n in v6)


def test_without_the_network_model_the_readme_says_lab_ipv6_may_be_the_internet():
    readme = _render_net(None)["README.md"]
    assert "no network model" in readme and "treated as the internet" in readme
    with_net = _render_net(_network())["README.md"]
    assert "no network model" not in with_net and "zone `subnet6`" in with_net


@pytest.mark.parametrize(
    "network, match",
    [
        ({"zones": "x"}, "zones"),
        ({"zones": [{"id": "a", "subnet6": "fe80::/64"}]}, "subnet6"),
        ({"zones": [], "delegated_prefixes6": "x"}, "delegated_prefixes6"),
    ],
)
def test_a_bad_network_model_is_refused(network, match):
    with pytest.raises(eg.EgressError, match=match):
        _render_net(network)


def test_the_ipv6_internet_accept_is_global_unicast_only():
    """The docs promise global unicast: the accept needs ``2000::/3`` as well as the deny-list."""
    nft = _host_nft(_render_net(None))
    pub = chain(nft, "publishing", "publisher")
    assert "ip6 daddr 2000::/3 ip6 daddr != @not_internet6 accept" in pub


def test_render_reads_the_overlays_network_model_by_default(tmp_path, capsys):
    """With --overlay the network model is lab/site.yml, as the role table and registry default
    to the overlay's own: the protection does not depend on remembering a flag."""
    from homelabnext.modules import cli as mcli

    lab = tmp_path / "ov" / "lab"
    lab.mkdir(parents=True)
    (lab / "modules.yml").write_text(yaml.safe_dump(SITES["small-lab"]), encoding="utf-8")
    (lab / "site.yml").write_text(yaml.safe_dump(_network()), encoding="utf-8")
    (lab / "mcp").mkdir()
    (lab / "keyring").mkdir()
    (lab / "keyring" / "keyring.json").write_text('{"principals": []}', encoding="utf-8")
    argv = ["render", "--root", str(ROOT), "--examples", "--overlay", str(lab.parent)]
    assert mcli.main([*argv, "--out", str(tmp_path / "out")]) == 0
    assert "no network model" not in capsys.readouterr().out
    nfts = sorted((tmp_path / "out/egress").glob("*/hnx-egress.nft"))
    assert nfts
    for f in nfts:
        _, v6 = _sets(f.read_text())
        assert any(ipaddress.ip_address(_global6(0x30, 9)) in n for n in v6)


def test_render_cli_notes_the_missing_network_model(tmp_path, capsys):
    from homelabnext.modules import cli as mcli

    site = tmp_path / "site.yml"
    site.write_text(yaml.safe_dump(SITES["small-lab"]), encoding="utf-8")
    argv = ["render", "--root", str(ROOT), "--examples", "--site", str(site)]
    mcli.main([*argv, "--out", str(tmp_path / "a")])
    assert "no network model" in capsys.readouterr().out
    net = tmp_path / "net.yml"
    net.write_text(yaml.safe_dump(_network()), encoding="utf-8")
    code = mcli.main([*argv, "--network", str(net), "--out", str(tmp_path / "b")])
    assert "no network model" not in capsys.readouterr().out
    assert code == 0
    nfts = sorted((tmp_path / "b/egress").glob("*/hnx-egress.nft"))
    assert nfts
    for f in nfts:
        _, v6 = _sets(f.read_text())
        assert any(ipaddress.ip_address(_global6(0x30, 9)) in n for n in v6)


def test_a_requirement_reaches_its_slot_only_from_the_roles_it_names():
    """``requires``/``prefers`` ``capabilities[].hosts``: a role it leaves out reaches none of
    those slots (only DNS stays); naming the role, or naming none, reaches them as before."""
    site = SITES["full"]
    host = site["features"]["publishing"]["placement"]["publisher"]
    before = chain(render("full")[f"{host}/hnx-egress.nft"], "publishing", "publisher")

    def scoped(hosts):
        mods = copy.deepcopy(MODULES)
        for block in ("requires", "prefers"):
            for c in mods["publishing"].get(block, {}).get("capabilities", []):
                c["hosts"] = hosts
        return chain(render(site, mods)[f"{host}/hnx-egress.nft"], "publishing", "publisher")

    assert scoped(["publisher"]) == before
    left_out = scoped(["another-role"])
    assert left_out != before
    accepts = [ln for ln in left_out if re.match(r"ip6? daddr [0-9a-f.:]+ ", ln)]
    assert accepts and all(re.search(r" (tcp|udp) dport 53 accept$", ln) for ln in accepts)


@pytest.mark.static
def test_a_svc_target_naming_a_provider_row_is_refused_by_check_as_by_render():
    """A provider's rows are reached by their slot or instance name; naming one of its rows
    directly is no service, for the site rules as for the generator (it once passed the one and
    failed the other)."""
    from homelabnext.modules import loader as ld

    mods = copy.deepcopy(MODULES)
    mods["publishing"]["egress"][0]["to"].append("svc:example-object-store-console")
    tree = ld.Tree(mods, {n: MODULES_DIR / n for n in mods}, dict.fromkeys(mods, "fixture"))
    ins = ld.inputs(tree)
    all_rows = copy.deepcopy(ins.rows)
    console = {**rows("example-object-store")["object-store"], "capability": "object-store"}
    all_rows["example-object-store"]["example-object-store-console"] = console
    slots = load(MODULES_DIR / "slots.yml")["slots"]
    roles = json.loads((ROOT / "examples/model_roles.json").read_text())["roles"]
    probs = mr.site_problems(
        SITES["full"], mods, slots, rows=all_rows, units=ins.units,
        privileged_units=ins.privileged_units, roles=roles,
    )  # fmt: skip
    assert any("svc:example-object-store-console, which is no service" in p for p in probs)
    with pytest.raises(eg.EgressError, match="svc:example-object-store-console is no selected"):
        eg.render(SITES["full"], mods, lambda m: all_rows.get(m, {}))


# ------------------------------------------------- what the policy does not enforce: containers


def _role(base: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        (base / rel).parent.mkdir(parents=True, exist_ok=True)
        (base / rel).write_text(text)
    return base


@pytest.mark.parametrize(
    "files",
    [
        {"tasks/main.yml": "- ansible.builtin.include_role: {name: compose_app}\n"},
        {"tasks/main.yml": "- import_role: {name: ../../ansible/roles/compose_app}\n"},
        {"tasks/app.yml": "- block:\n  - ansible.legacy.include_role: {name: compose_app}\n"},
        {"tasks/main.yml": "- debug: {msg: x}\n", "meta/main.yml": "dependencies: [compose_app]\n"},
        {"meta/main.yml": "dependencies:\n- {role: compose_app}\n"},
        {"tasks/main.yml": "- [unclosed\n"},  # unreadable: warned about, never silent
        # reached through include_tasks, at any depth under tasks/
        {"tasks/main.yml": "- include_tasks: sub/app.yml\n",
         "tasks/sub/app.yml": "- include_role: {name: compose_app}\n"},
        {"tasks/main.yml": "- include_role: {name: homelab.core.compose_app}\n"},  # an FQCN
        {"tasks/main.yml": "- include_role: {name: '{{ runner_role }}'}\n"},  # may be it
        {"tasks/main.yml": "- community.docker.docker_container: {name: x, image: y}\n"},
        {"tasks/main.yml": "- ansible.builtin.command: {argv: [docker, run, -d, x]}\n"},
        {"tasks/main.yml": "- shell: /usr/bin/docker compose up -d\n"},
    ],
)  # fmt: skip
def test_a_role_that_runs_containers_is_a_container_role(tmp_path, files):
    assert eg.runs_containers(_role(tmp_path / "r", files), load)


def test_a_task_file_reached_through_a_link_counts_as_a_container_role(tmp_path):
    role = _role(tmp_path / "r", {"tasks/main.yml": "- debug: {msg: x}\n"})
    (tmp_path / "elsewhere.yml").write_text("- debug: {msg: y}\n")
    (role / "tasks" / "linked.yml").symlink_to(tmp_path / "elsewhere.yml")
    assert eg.runs_containers(role, load)


def test_a_symlinked_directory_under_tasks_counts_as_a_container_role(tmp_path):
    role = _role(tmp_path / "r", {"tasks/main.yml": "- include_tasks: sub/app.yml\n"})
    (tmp_path / "elsewhere").mkdir()
    (tmp_path / "elsewhere" / "app.yml").write_text("- debug: {msg: y}\n")
    (role / "tasks" / "sub").symlink_to(tmp_path / "elsewhere", target_is_directory=True)
    assert eg.runs_containers(role, load)


@pytest.mark.parametrize(
    "files",
    [
        {"tasks/main.yml": "- debug: {msg: x}\n",
         "handlers/main.yml": "- name: restart\n  ansible.builtin.command: {argv: [docker, restart, x]}\n"},
        {"tasks/main.yml": "- include_tasks: app.j2\n",
         "tasks/app.j2": "- include_role: {name: compose_app}\n"},  # any file name
    ],
)  # fmt: skip
def test_handlers_and_any_task_file_name_are_read(tmp_path, files):
    assert eg.runs_containers(_role(tmp_path / "r", files), load)


@pytest.mark.parametrize(
    "files",
    [
        {"tasks/main.yml": "- ansible.builtin.include_role: {name: docker_engine}\n"},
        {"tasks/main.yml": "- debug: {msg: compose_app}\n"},  # a word, not a role use
        {"tasks/main.yml": "- command: {argv: [dockerd, --validate]}\n"},  # not the client
        {"meta/main.yml": "dependencies: []\n"},
        {},
    ],
)
def test_any_other_role_is_not(tmp_path, files):
    assert not eg.runs_containers(_role(tmp_path / "r", files), load)


def test_each_placed_container_role_is_warned_about_and_no_other(tmp_path):
    site = copy.deepcopy(SITES["small-lab"])
    mods = copy.deepcopy(MODULES)
    sel = mr.selected(site, mods)
    dirs = {m: tmp_path / m for m in sel}
    lake = sel["example-lake"]
    lake["contributes"] = {"roles": [{"file": "roles/lake"}]}
    next(h for h in lake["requires"]["hosts"] if h["role"] == "lake")["roles"] = ["role:lake"]
    _role(
        dirs["example-lake"] / "roles/lake",
        {"tasks/main.yml": "- include_role: {name: compose_app}\n"},
    )
    got = eg.unenforced(site, sel, dirs, load)
    assert len(got) == 1, got
    assert got[0].startswith("example-lake/lake on data: egress")
    assert "is NOT enforced: the role runs containers (compose_app) on a bridge network" in got[0]
    assert "forward chain or run them on the host network" in got[0]
    lake.pop("egress", None)
    assert "egress: none (the default) is NOT enforced" in eg.unenforced(site, sel, dirs, load)[0]
    lake["egress"] = [{"host": "lake", "to": ["internet"]}]
    assert "egress to internet is NOT enforced" in eg.unenforced(site, sel, dirs, load)[0]
    # deliberate: a role that is not a container role is not warned about (its policy is
    # rendered and installed by hand, like every role's; docs/modules/apply.md)
    (dirs["example-lake"] / "roles/lake/tasks/main.yml").write_text("- debug: {msg: x}\n")
    assert eg.unenforced(site, sel, dirs, load) == []


def _publisher_nft(optional: bool, granted: bool) -> str:
    site = copy.deepcopy(SITES["full"])
    host = site["features"]["publishing"]["placement"]["publisher"]
    mods = copy.deepcopy(MODULES)
    for e in mods["publishing"]["egress"]:
        e["optional"] = optional
    if granted:
        site["grants"] = {"egress": {"publishing": {"publisher": ["internet"]}}}
    else:
        (site.get("grants") or {}).get("egress", {}).pop("publishing", None)
    return render(site, mods)[f"{host}/hnx-egress.nft"]


def test_an_optional_entry_opens_only_what_the_site_grants_and_then_acts_like_a_mandatory_one():
    internet = "ip daddr != @not_internet4 accept"
    assert internet in chain(
        _publisher_nft(False, True), "publishing", "publisher"
    )  # mandatory: always
    assert internet not in chain(
        _publisher_nft(True, False), "publishing", "publisher"
    )  # optional, not granted
    granted = _publisher_nft(True, True)
    assert internet in chain(granted, "publishing", "publisher")  # optional, granted
    assert granted == _publisher_nft(False, True)  # identical to the mandatory rendering
