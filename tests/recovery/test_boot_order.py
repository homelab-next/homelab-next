# SPDX-License-Identifier: Apache-2.0
"""The start order after the lab was off (ADR-0042 decision 7): ``hnx recovery order``.

The goldens of the example labs are the command's ``--out`` of each; regenerate one with
``hnx recovery order --registry examples/<lab>/services.yml --guests examples/<lab>/guests
--site examples/<lab>/site.yml --out tests/recovery/golden/<lab>.boot-order.json``.
"""

import copy
import ipaddress
import json
import random
import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext.recovery import cli, graph
from homelabnext.registry.model import RegistryError, build_registry

ROOT = Path(__file__).resolve().parents[2]
GOLDEN = Path(__file__).parent / "golden"
EXAMPLE_MODULES = ROOT / "examples" / "modules"
LABS = ("four-box-lab", "lab-topology", "minimal")


def doc(rows, hosts=None):
    """A registry document: ``rows`` maps a capability (also the row name) to extra fields."""
    hosts = hosts or {"box": "server"}
    example = yaml.safe_load((ROOT / "examples/minimal/services.yml").read_text())
    zone, spec = next(iter(example["zones"].items()))
    first = ipaddress.ip_network(spec["cidr"]).network_address
    services = {}
    for i, (name, extra) in enumerate(rows.items()):
        services[name] = {
            "capability": name,
            "host": next(iter(hosts)),
            "protocol": "https",
            "port": 1000 + i,
            "health": {"kind": "tcp"},
            "owner": "team",
            "version": "1.0",
            "tls": "internal",
            **extra,
        }
    return {
        "registry_version": 1,
        "lab": {"name": "test", "domain": "example.internal"},
        "zones": {zone: spec},
        "hosts": {
            h: {"address": str(first + n + 1), "zone": zone, "role": role}
            for n, (h, role) in enumerate(hosts.items())
        },
        "services": services,
    }


class Guest:
    def __init__(self, name, node, kind="vm", status="live"):
        self.name, self.node, self.kind = name, node, kind
        self.raw = {"status": status}


def order_of(rows, **kw):
    g = graph.build(build_registry(doc(rows)), **kw)
    return g, *graph.order(g)


def tier_of(tiers):
    return {n: i for i, members in enumerate(tiers) for n in members}


def skip(cap, how="refuses-until-ready"):
    return {"capability": cap, "reason": "it holds what it needs", "degraded": how}


REF = {"auth": "own", "public_hostname": "app.example.com", "edge_tls": {"ca": "secret:app/ca"}}

#: the cycle negatives of the decision: (rows, the cycle's members, the edge to declare)
CYCLES = {
    "dns": (
        {"dns": dict(REF), "secrets": {}},
        {"svc:dns", "svc:secrets"},
        ("dns", "secrets"),
    ),
    "sign-in": (
        {"idp": {"upstreams": ["edge"]}, "edge": {"upstreams": ["idp"]}},
        {"svc:idp", "svc:edge"},
        ("edge", "idp"),
    ),
    "secrets": (
        {"secrets": {"upstreams": ["idp"]}, "idp": {"upstreams": ["secrets"]}},
        {"svc:idp", "svc:secrets"},
        ("secrets", "idp"),
    ),
    "storage": (
        {"secrets": {"upstreams": ["object-store"]}, "object-store": {"upstreams": ["secrets"]}},
        {"svc:object-store", "svc:secrets"},
        ("object-store", "secrets"),
    ),
}


@pytest.mark.parametrize("name", CYCLES)
def test_a_cycle_is_refused_and_named(name):
    rows, members, _ = CYCLES[name]
    _, tiers, cycles = order_of(rows)
    assert tiers == []
    (c,) = cycles
    assert set(c["members"]) == members
    assert c["path"][0] == c["path"][-1] and set(c["path"]) == members


@pytest.mark.parametrize("name", CYCLES)
def test_a_declared_start_without_breaks_the_cycle(name):
    rows, _, (row, cap) = CYCLES[name]
    rows = copy.deepcopy(rows)
    rows[row]["start_without"] = [
        skip(cap, "serves-static" if name == "dns" else "refuses-until-ready")
    ]
    g, tiers, cycles = order_of(rows)
    assert cycles == []
    t = tier_of(tiers)
    assert t[f"svc:{row}"] < t[f"svc:{cap}"]
    assert [(s["from"], s["capability"]) for s in g.skipped] == [(f"svc:{row}", cap)]


def test_every_row_waits_for_dns_and_an_idp_row_for_the_sign_in():
    g, tiers, _ = order_of(
        {
            "dns": {},
            "idp": {},
            "auth-proxy": {},
            "app": {"auth": "idp"},
        }
    )
    t = tier_of(tiers)
    assert t["host:box"] < t["svc:dns"] < t["svc:idp"]
    assert t["svc:app"] > max(t["svc:idp"], t["svc:auth-proxy"])
    assert g.unresolved == []


def test_a_secret_reference_anywhere_in_a_row_waits_for_the_secret_store_and_gates_the_unseal():
    rows = {"secrets": {}, "app": dict(REF)}
    g = graph.build(build_registry(doc(rows)))
    tiers, _ = graph.order(g)
    out = graph.document(build_registry(doc(rows)), g, tiers)
    t = tier_of(tiers)
    assert t["svc:secrets"] < t["svc:app"]
    (gate,) = out["gates"]
    assert gate["after_tier"] == t["svc:secrets"] + 1 and gate["where"] == "a console on box"
    assert "operator" in gate["who"]


@pytest.mark.parametrize(
    "extra",
    [
        {
            "auth": "idp",
            "public_hostname": "app.example.com",
            "front_door": {"header": "X-Edge-Key", "secret": "secret:app/key"},
        },
        {"auth": "own", "public_hostname": "app.example.com", "edge_tls": {"ca": "secret:app/ca"}},
        {"metrics": {"path": "/m", "auth": {"kind": "bearer", "secret": "secret:app/token"}}},
    ],
)
def test_a_secret_reference_in_the_front_door_the_edge_or_the_metrics_waits_for_the_store(extra):
    g, _, _ = order_of({"secrets": {}, "idp": {}, "auth-proxy": {}, "app": extra})
    assert ("svc:app", "svc:secrets") in {(e.src, e.dst) for e in g.edges}


def test_a_status_sources_secret_is_the_hubs_own_and_makes_no_edge():
    lab = yaml.safe_load((ROOT / "examples/lab-topology/services.yml").read_text())
    (source,) = lab["services"]["ups-monitor"]["status_sources"]
    assert source["auth"]["secret"].startswith("secret:")
    g, _, _ = order_of({"secrets": {}, "app": {"protocol": "tcp", "status_sources": [source]}})
    assert ("svc:app", "svc:secrets") not in {(e.src, e.dst) for e in g.edges}


def test_a_needed_capability_with_no_row_is_listed_as_unresolved():
    g, _, cycles = order_of({"app": {"auth": "idp"}, "idp": {}})
    assert cycles == []
    assert [(u["from"], u["capability"]) for u in g.unresolved] == [
        ("svc:app", "auth-proxy"),
        ("svc:app", "dns"),
        ("svc:idp", "dns"),
    ]


def test_substrate_then_hypervisor_then_guest_then_service():
    reg = build_registry(doc({"app": {}}, hosts={"web": "apps", "gw": "router", "nas": "storage"}))
    g = graph.build(reg, guests=[Guest("web", "hv"), Guest("hv", "hv", "host")], devices=["sw"])
    tiers, cycles = graph.order(g)
    assert cycles == []
    assert tiers == [["host:gw", "host:nas", "host:sw"], ["host:hv"], ["host:web"], ["svc:app"]]


def test_a_virtual_machine_is_never_substrate_and_a_retired_guest_is_not_started():
    reg = build_registry(doc({"app": {}}, hosts={"fw": "router"}))
    guests = [Guest("fw", "hv"), Guest("gone", "hv", status="retired")]
    g = graph.build(reg, guests=guests, nodes=["hv"])
    tiers, _ = graph.order(g)
    assert tiers == [["host:hv"], ["host:fw"], ["svc:app"]]


def test_a_virtual_router_of_the_site_is_not_substrate():
    reg = build_registry(doc({"app": {}}, hosts={"web": "apps"}))
    g = graph.build(reg, guests=[Guest("fw", "hv"), Guest("hv", "hv", "host")], devices=["fw"])
    tiers, cycles = graph.order(g)
    assert cycles == []
    t = tier_of(tiers)
    assert t["host:hv"] < t["host:fw"]


def test_a_retired_physical_storage_host_is_no_node_and_no_crash():
    reg = build_registry(doc({"app": {}}, hosts={"web": "apps", "nas": "storage"}))
    gone = Guest("nas", "nas", "host", status="retired")
    g = graph.build(reg, guests=[gone, Guest("web", "web", "host")], devices=["nas"])
    tiers, _ = graph.order(g)
    assert "host:nas" not in tier_of(tiers)


@pytest.mark.parametrize(
    "guests,says",
    [
        ([Guest("web", "hv-typo")], "guest:web: placement.node 'hv-typo' is declared nowhere"),
        (
            [Guest("web", "old"), Guest("old", "old", "host", status="retired")],
            "guest:web: placement.node 'old' is retired",
        ),
        ([Guest("web", "hv", status="retired")], "service app: its host 'web' is a retired guest"),
    ],
)
def test_a_placement_that_cannot_start_is_refused_by_name(guests, says):
    reg = build_registry(doc({"app": {}}, hosts={"web": "apps", "hv": "hypervisor"}))
    with pytest.raises(graph.GraphError, match=says):
        graph.build(reg, guests=guests)


def test_a_hypervisor_only_the_nodes_file_declares_is_known():
    reg = build_registry(doc({"app": {}}))
    g = graph.build(reg, guests=[Guest("web", "hv")], nodes=["hv"])
    assert "host:hv" in g.nodes


def second(rows, cap, name, **standing):
    """``doc(rows)`` with a second row ``name`` of the capability ``cap``."""
    d = doc(rows)
    d["services"][name] = dict(
        d["services"][cap],
        port=2000,
        standing={"until": "2027-01-01", "why": "on trial beside it", **standing},
    )
    return build_registry(d)


@pytest.mark.parametrize("cap", ["dns", "secrets", "idp"])
def test_an_eval_row_of_a_platform_capability_waits_for_its_primary(cap):
    reads = {"metrics": {"path": "/m", "auth": {"kind": "bearer", "secret": "secret:app/token"}}}
    extra = {"dns": {}, "secrets": reads, "idp": {"auth": "idp"}}[cap]
    rows = {"dns": {}, "secrets": {}, "idp": {}, "auth-proxy": {}}
    rows[cap] = extra
    g = graph.build(second(rows, cap, "trial", tier="eval"))
    assert ("svc:trial", f"svc:{cap}") in {(e.src, e.dst) for e in g.edges}


def modules(*names, cap="secrets"):
    return {
        n: {
            "kind": "provider",
            "product": {"name": n},
            "requires": {"capabilities": [{"cap": f"cap:{cap}"}]},
        }
        for n in names
    }


def test_every_row_of_a_modules_product_takes_its_requires():
    reg = build_registry(
        doc(
            {
                "dns": {"impl": "res"},
                "dns-secondary": {"impl": "res", "replica_of": "dns"},
                "secrets": {},
            }
        )
    )
    selection = {"slots": {"dns": [{"provider": "res", "instance": "a"}]}}
    requires, unordered, notes = graph.module_requires(reg, selection, modules("res"))
    assert requires == [("dns", "secrets", "res"), ("dns-secondary", "secrets", "res")]
    assert unordered == [] and notes == []


def test_a_row_no_module_can_be_tied_to_is_said():
    reg = build_registry(doc({"inference": {"impl": "other"}, "secrets": {}}))
    lines = [{"provider": p, "instance": p} for p in ("one", "two")]
    selection = {"slots": {"inference": lines}}
    requires, _, notes = graph.module_requires(reg, selection, modules("one", "two"))
    assert requires == []
    assert notes == ["svc:inference: the requirements of module(s) one, two are not applied to it"]


def test_a_legacy_row_is_not_tied_to_the_new_module_and_that_is_said():
    reg = second({"edge": {"impl": "web"}, "secrets": {}}, "edge", "edge-before", tier="legacy")
    selection = {"slots": {"edge": [{"provider": "web", "instance": "a"}]}}
    requires, _, notes = graph.module_requires(reg, selection, modules("web"))
    assert requires == [("edge", "secrets", "web")]
    assert notes == ["svc:edge-before: the requirements of module(s) web are not applied to it"]


def test_a_module_requirement_is_an_edge_and_a_start_without_skips_it():
    rows = {"secrets": {"upstreams": ["app"]}, "app": {}}
    _, _, cycles = order_of(rows, requires=[("app", "secrets", "m")])
    assert [set(c["members"]) for c in cycles] == [{"svc:app", "svc:secrets"}]
    rows["app"] = {"start_without": [skip("secrets")]}
    g, _, cycles = order_of(rows, requires=[("app", "secrets", "m")])
    assert cycles == [] and g.skipped


def test_module_requires_reach_the_rows_of_the_modules_slot():
    reg = build_registry(doc({"edge": {"impl": "acme-edge"}, "secrets": {}}))
    mods = {
        "acme-edge": {
            "kind": "provider",
            "product": {"name": "acme-edge"},
            "requires": {"capabilities": [{"cap": "cap:secrets"}]},
        },
        "job": {"kind": "feature", "requires": {"capabilities": [{"cap": "cap:secrets"}]}},
    }
    selection = {
        "slots": {"edge": [{"provider": "acme-edge", "instance": "e"}]},
        "features": {"job": {}},
    }
    requires, unordered, _ = graph.module_requires(reg, selection, mods)
    assert requires == [("edge", "secrets", "acme-edge")]
    assert unordered == ["job"]


@pytest.mark.parametrize(
    "row,how",
    [
        ({"capability": "auth-proxy", "upstreams": ["idp"]}, "serves-static"),
        ({"auth": "idp"}, "queues"),
    ],
)
def test_a_sign_in_edge_may_only_refuse_until_ready(row, how):
    rows = {"idp": {}, "auth-proxy": {"upstreams": ["idp"]}}
    name = row.pop("capability", "app")
    rows[name] = dict(row, start_without=[skip("idp", how)])
    with pytest.raises(RegistryError) as exc:
        build_registry(doc(rows))
    assert "refuses-until-ready" in str(exc.value.problems)


def test_a_start_without_that_names_no_edge_of_the_row_is_refused():
    with pytest.raises(RegistryError) as exc:
        build_registry(doc({"app": {"start_without": [skip("events")]}, "events": {}}))
    assert "not an edge of the row" in str(exc.value.problems)


def test_a_start_without_on_an_implicit_edge_the_row_does_not_have_is_noted():
    g, _, _ = order_of({"app": {"start_without": [skip("secrets")]}, "secrets": {}})
    assert g.notes == ["svc:app: start_without secrets removes no edge"]


def random_registry(rng):
    """A registry with secret references, ``auth: idp``, eval rows and start_without, and random
    module requirements; some are orderable and some have cycles."""
    caps = ["dns", "secrets", "idp", "auth-proxy", *(f"c{i}" for i in range(rng.randint(2, 6)))]
    p = rng.choice([0.01, 0.04, 0.12])
    rows = {}
    for c in caps:
        rows[c] = {"upstreams": [u for u in caps if u != c and rng.random() < p]}
    requires = [(c, need, "m") for c in caps for need in caps if need != c and rng.random() < p / 2]
    d = doc(rows, hosts={"aa": "server", "bb": "server", "gw": "router"})
    for i, c in enumerate(rng.sample(caps, rng.randint(0, 3))):
        d["services"][f"trial{i}"] = dict(
            d["services"][c],
            port=2000 + i,
            standing={"tier": "eval", "until": "2027-01-01", "why": "on trial beside it"},
        )
    for name, s in d["services"].items():
        s["host"] = rng.choice(["aa", "bb"])
        s["upstreams"] = [u for u in s["upstreams"] if u != s["capability"]]
        if rng.random() < p * 2:
            s["metrics"] = {
                "path": "/m",
                "port": 3000 + len(name) + sum(map(ord, name)),
                "auth": {"kind": "bearer", "secret": "secret:app/token"},
            }
        if rng.random() < p * 2:
            s["auth"] = "idp"
        own = sorted(set(s["upstreams"]) | {"dns", "secrets", "idp"})
        chosen = [e for e in own if rng.random() < 0.3][:8]
        if chosen:
            s["start_without"] = [skip(e) for e in chosen]
    return d, requires


def expected_edges(d, requires):
    """The edges decision 7 asks for, worked out from the document alone."""
    primary = {s["capability"]: n for n, s in d["services"].items() if "standing" not in s}
    out = {("host:aa", "host:hv"), ("host:bb", "host:hv")}
    out |= {(f"host:{h}", "host:gw") for h in ("aa", "bb", "hv")}
    for name, s in d["services"].items():
        needs = {*s["upstreams"], "dns"}
        needs |= {need for row, need, _ in requires if row == name}
        if "secret:" in json.dumps(s):
            needs.add("secrets")
        if s.get("auth") == "idp":
            needs |= {"idp", "auth-proxy"}
        needs -= {e["capability"] for e in s.get("start_without", [])}
        out.add((f"svc:{name}", f"host:{s['host']}"))
        out |= {(f"svc:{name}", f"svc:{primary[c]}") for c in needs if primary[c] != name}
    return out


def has_cycle(edges):
    """Peel off what waits for nothing; what stays is on or behind a cycle."""
    left = set(edges)
    while True:
        waiting = {a for a, _ in left}
        ready = {pair for pair in left if pair[1] not in waiting}
        if not ready:
            return bool(left)
        left -= ready


def test_in_generated_registries_the_edges_are_the_declared_ones_and_point_earlier():
    ordered = refused = 0
    for seed in range(400):
        rng = random.Random(seed)
        d, requires = random_registry(rng)
        guests = [Guest("aa", "hv"), Guest("bb", "hv")]
        build = lambda doc_, gs, req: graph.build(  # noqa: E731
            build_registry(doc_), guests=gs, nodes=["hv"], requires=req
        )
        g = build(d, guests, requires)
        want = expected_edges(d, requires)
        assert {(e.src, e.dst) for e in g.edges} == want, seed
        tiers, cycles = graph.order(g)
        assert bool(cycles) == has_cycle(want), seed
        if cycles:
            refused += 1
            for c in cycles:
                assert c["path"][0] == c["path"][-1], seed
                assert all(pair in want for pair in zip(c["path"], c["path"][1:], strict=False)), (
                    seed
                )
        else:
            ordered += 1
            t = tier_of(tiers)
            assert set(t) == set(g.nodes), seed
            assert all(t[b] < t[a] for a, b in want), seed
        shuffled = copy.deepcopy(d)
        for key in ("services", "hosts"):
            items = list(shuffled[key].items())
            rng.shuffle(items)
            shuffled[key] = dict(items)
        again = build(shuffled, guests[::-1], requires[::-1])
        assert graph.order(again) == (tiers, cycles), seed
        assert (again.edges, again.skipped, again.unresolved, again.notes) == (
            g.edges,
            g.skipped,
            g.unresolved,
            g.notes,
        ), seed
    assert ordered > 40 and refused > 40, (ordered, refused)


# ---------------------------------------------------------------- the command


def lab_args(lab):
    base = ROOT / "examples" / lab
    return [
        "order",
        "--registry",
        str(base / "services.yml"),
        "--guests",
        str(base / "guests"),
        "--site",
        str(base / "site.yml"),
    ]


@pytest.mark.parametrize("lab", LABS)
def test_the_example_labs_boot_order_matches_its_golden(lab, capsys):
    assert (
        cli.main([*lab_args(lab), "--out", str(GOLDEN / f"{lab}.boot-order.json"), "--check"]) == 0
    )
    assert cli.main([*lab_args(lab), "--json"]) == 0
    printed = json.loads(capsys.readouterr().out.split("\n", 1)[1])
    assert printed == json.loads((GOLDEN / f"{lab}.boot-order.json").read_text())


def write(tmp_path, rows):
    f = tmp_path / "services.yml"
    f.write_text(yaml.safe_dump(doc(rows)))
    return str(f)


def test_the_command_writes_the_file_and_check_finds_drift(tmp_path, capsys):
    reg = write(tmp_path, {"app": {}})
    out = tmp_path / "boot-order.json"
    args = ["order", "--registry", reg, "--out", str(out)]
    assert cli.main([*args, "--check"]) == 1  # not written yet
    assert not out.exists()
    assert cli.main(args) == 0 and cli.main([*args, "--check"]) == 0
    assert "generated by hnx" in json.loads(out.read_text())["_generated"]
    out.write_text("{}\n")
    assert cli.main([*args, "--check"]) == 1
    assert out.read_text() == "{}\n"
    text = capsys.readouterr().out
    assert "tier 2" in text and "svc:app" in text
    assert "no --guests" in text and "no --selection" in text


def test_the_command_names_a_cycle_exits_1_and_writes_nothing(tmp_path, capsys):
    reg = write(tmp_path, CYCLES["storage"][0])
    out = tmp_path / "boot-order.json"
    assert cli.main(["order", "--registry", reg, "--out", str(out)]) == 1
    assert not out.exists()
    err = capsys.readouterr().err
    assert "cycle: svc:object-store -> svc:secrets -> svc:object-store" in err
    assert cli.main(["order", "--registry", reg, "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["cycles"][0]["members"] == [
        "svc:object-store",
        "svc:secrets",
    ]


@pytest.mark.parametrize(
    "extra,code",
    [
        (["--check"], 2),
        (["--selection", "modules.yml"], 2),
        (["--modules", "modules"], 2),
        (["--guests", "nowhere"], 2),
        (["--site", "nowhere.yml"], 2),
        (["--selection", "nowhere.yml", "--modules", "nowhere"], 2),
    ],
)
def test_usage_and_unreadable_inputs_exit_2(tmp_path, monkeypatch, extra, code):
    reg = write(tmp_path, {"app": {}})
    (tmp_path / "modules.yml").write_text("slots: {}\n")
    monkeypatch.chdir(tmp_path)
    assert cli.main(["order", "--registry", reg, *extra]) == code


def test_an_invalid_registry_guest_file_or_selection_is_refused(tmp_path, capsys):
    bad = write(tmp_path, {"app": {"upstreams": ["nothing"]}})
    assert cli.main(["order", "--registry", bad]) == 1
    reg = write(tmp_path, {"app": {}})
    (tmp_path / "guests").mkdir()
    (tmp_path / "guests" / "x.yml").write_text("id: guest:x\n")
    assert cli.main(["order", "--registry", reg, "--guests", str(tmp_path / "guests")]) == 1
    sel = tmp_path / "modules.yml"
    sel.write_text("slots: {edge: [{provider: absent, instance: e}]}\n")
    args = ["order", "--registry", reg, "--selection", str(sel), "--modules", str(EXAMPLE_MODULES)]
    assert cli.main(args) == 1
    assert "absent" in capsys.readouterr().err


def test_the_command_reads_a_real_module_selection(tmp_path, capsys):
    manifest = yaml.safe_load((EXAMPLE_MODULES / "example-lake/module.yml").read_text())
    rows = {"lake-catalog": {"impl": manifest["product"]["name"]}, "object-store": {}}
    reg = write(tmp_path, rows)
    sel = tmp_path / "modules.yml"
    sel.write_text("slots: {lake-catalog: [{provider: example-lake, instance: lake}]}\n")
    args = ["order", "--registry", reg, "--selection", str(sel), "--modules", str(EXAMPLE_MODULES)]
    assert cli.main([*args, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    edge = {"from": "svc:lake-catalog", "to": "svc:object-store", "why": ["requires: example-lake"]}
    assert edge in out["edges"]


SITE = "site_version: 1\nsite: x\n"


@pytest.mark.parametrize("switches", ["switches: 5\n", "router: {model: acme}\n", ""])
def test_a_site_file_that_is_not_a_site_is_refused(tmp_path, capsys, switches):
    reg = write(tmp_path, {"app": {}})
    site = tmp_path / "site.yml"
    site.write_text(SITE + switches)
    assert cli.main(["order", "--registry", reg, "--site", str(site)]) == 1
    assert "schema:" in capsys.readouterr().err


@pytest.mark.parametrize("flag", ["--site", "--selection"])
def test_an_input_that_does_not_parse_exits_2(tmp_path, flag):
    reg = write(tmp_path, {"app": {}})
    bad = tmp_path / "bad.yml"
    bad.write_text("a: [\n")
    extra = [flag, str(bad)]
    if flag == "--selection":
        extra += ["--modules", str(EXAMPLE_MODULES)]
    assert cli.main(["order", "--registry", reg, *extra]) == 2


def test_the_notes_are_in_the_document(tmp_path, capsys):
    reg = write(tmp_path, {"app": {"start_without": [skip("secrets")]}, "secrets": {}})
    out = tmp_path / "boot-order.json"
    assert cli.main(["order", "--registry", reg, "--out", str(out)]) == 0
    notes = json.loads(out.read_text())["notes"]
    assert "svc:app: start_without secrets removes no edge" in notes
    assert any(n.startswith("no --guests") for n in notes)
    capsys.readouterr()
    assert cli.main(["order", "--registry", reg, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["notes"] == notes


def test_the_nodes_file_declares_a_hypervisor_that_has_no_guest_file(tmp_path, capsys):
    base = ROOT / "examples/minimal"
    guests = tmp_path / "guests"
    shutil.copytree(base / "guests", guests)
    (guests / "hv-a.yml").unlink()
    args = ["order", "--registry", write(tmp_path, {"app": {}}), "--guests", str(guests)]
    assert cli.main(args) == 1
    assert "placement.node 'hv-a' is declared nowhere" in capsys.readouterr().err
    (guests / "_nodes.yml").write_text("nodes: {hv-a: {}}\n")
    assert cli.main(args) == 0
