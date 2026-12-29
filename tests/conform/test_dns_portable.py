# SPDX-License-Identifier: Apache-2.0
"""The Technitium adapter's export and import (feature ``portable``) against the loopback
stand-in."""

from __future__ import annotations

import json

import pytest

from conformance.fakes.dns_zone import PortableDnsZone
from conformance.protocols.dns import DnsError
from conformance.suites._util import ip
from homelabnext.conform.adapters.dns_zone import ApiZone
from homelabnext.conform.core import run_checks
from homelabnext.conform.registry import load_suite
from homelabnext.modules.importcheck import ImportRefused, build_manifest
from tests.modules.dns_front import FakeDnsAdmin

PASSWORD = "admin-password-fake"
ZONE = "svc.example.internal"
HOST = f"h.{ZONE}"
A, B, C = ip(1), ip(2), ip(3)


@pytest.fixture
def servers():
    made: list[FakeDnsAdmin] = []

    def server(**kw):
        srv = FakeDnsAdmin(password=PASSWORD).__enter__()
        made.append(srv)
        return srv

    yield server
    for srv in made:
        srv.__exit__()


def _zone(srv, **kw):
    kw.setdefault("portable", True)
    kw.setdefault("export_ceiling", "red")  # a contract shows no labels: exports are red
    return ApiZone(srv.url, user="admin", password=lambda: PASSWORD, **kw)


def _seed(z):
    z.add(HOST, "A", A, 120)
    z.add(HOST, "A", B, 120)
    z.add(HOST, "AAAA", "2001:db8::7", 60)
    z.add(f"t.{ZONE}", "TXT", 'quote " back \\ line\nbreak ' + "x" * 300, 3600)
    z.add(f"alias.{ZONE}", "CNAME", HOST, 30)


def _exported(z, tmp_path, name="out"):
    d = tmp_path / name
    d.mkdir()
    return d, z.export(d, "zone-file")


def _written(tmp_path, *lines):
    d = tmp_path / "hand"
    d.mkdir()
    (d / "zone.db").write_text("".join(line + "\n" for line in lines), encoding="utf-8")
    (d / "index.json").write_text(json.dumps({"records": len(lines)}), encoding="utf-8")
    return d, build_manifest(d, "dns", "zone-file")


def _row(name, rtype, rdata, disabled=False):
    return {"name": name, "type": rtype, "ttl": 60, "disabled": disabled, "rData": rdata}


def test_the_dns_suite_passes_with_the_portable_checks(servers):
    res = run_checks(load_suite("dns"), lambda: _zone(servers(), disposable=True))
    assert [(r.check, r.evidence) for r in res if r.status != "pass"] == []
    assert len(res) == len(load_suite("dns").specs)


def test_the_portable_checks_write_nothing_into_a_zone_not_marked_disposable(servers):
    srv = servers()
    res = run_checks(load_suite("dns"), lambda: _zone(srv))
    failed = [r for r in res if r.status == "fail" and "import" in r.check]
    assert failed and all("not proved" in r.evidence for r in failed)


def test_an_export_moves_to_the_fake_and_back_and_the_zone_is_kept(servers, tmp_path):
    a = _zone(servers())
    _seed(a)
    d, manifest = _exported(a, tmp_path)
    fake = PortableDnsZone()
    fake.import_(d, manifest)
    assert fake.records() == a.records()
    srv = servers()
    b = _zone(srv)
    b.import_(*_exported(fake, tmp_path, "back"))
    assert b.records() == a.records()
    b.close()
    assert ZONE in srv.zones  # the adapter created it, but what was imported is not scratch


def test_what_the_contract_does_not_show_stays_and_is_counted(servers, tmp_path):
    srv = servers()
    z = _zone(srv)
    _seed(z)
    srv.zones[ZONE] += [
        _row(HOST, "MX", {"exchange": "mail"}),
        _row(f"off.{ZONE}", "A", {"ipAddress": C}, disabled=True),
    ]
    d, manifest = _exported(z, tmp_path)
    assert json.loads((d / "index.json").read_bytes())["left_behind"] == {
        "SOA": 1,
        "NS": 1,
        "MX": 1,
        "disabled": 1,
    }
    z.add(f"new.{ZONE}", "A", C)
    z.allow_removal = True
    z.import_(d, manifest)
    kinds = sorted((r["type"], r["disabled"]) for r in srv.zones[ZONE])
    assert kinds.count(("MX", False)) == 1 and ("A", True) in kinds
    assert f"new.{ZONE}" not in {r.name for r in z.records()}


@pytest.mark.parametrize(
    ("lines", "match"),
    [
        ((f"h.other.test. 60 IN A {A}",), "not in the zone"),
        ((f"h{ZONE}. 60 IN A {A}",), "not in the zone"),
        ((f"{HOST}. 60 IN A {A}", f"{HOST}. 90 IN A {B}"), "different ttls"),
        ((f"{HOST}. 60 IN A {A}", f"{HOST}. 60 IN A {A}"), "does not hold"),
        ((f"{HOST}. 60 IN CNAME x.{ZONE}.", f"{HOST}. 60 IN A {A}"), "does not hold"),
        ((f"{HOST}. 999999 IN A {A}",), "SOA expire"),
        ((f"mail.{ZONE}. 60 IN CNAME {HOST}.",), "clashes"),
        ((f"off.{ZONE}. 60 IN A {C}",), "clashes"),
        ((f"cn.{ZONE}. 60 IN A {A}",), "clashes"),
    ],
)
def test_an_export_this_server_cannot_hold_is_refused_and_nothing_changes(
    servers, tmp_path, lines, match
):
    srv = servers()
    z = _zone(srv)
    z.add(HOST, "A", C)
    for row in srv.zones[ZONE]:
        if row["type"] == "SOA":
            row["rData"]["expire"] = 604800
    srv.zones[ZONE] += [
        _row(f"mail.{ZONE}", "MX", {"exchange": "mail"}),
        _row(f"off.{ZONE}", "A", {"ipAddress": C}, disabled=True),
        _row(f"cn.{ZONE}", "CNAME", {"cname": HOST}, disabled=True),
    ]
    before = json.dumps(srv.zones)
    with pytest.raises(ImportRefused, match=match):
        z.import_(*_written(tmp_path, *lines))
    assert json.dumps(srv.zones) == before


def test_a_zone_that_is_not_primary_is_not_imported_into(servers, tmp_path):
    srv = servers()
    z = _zone(srv)
    srv.zone_types[ZONE] = "Secondary"
    before = json.dumps(srv.zones)
    with pytest.raises(ImportRefused, match="primary"):
        z.import_(*_written(tmp_path, f"{HOST}. 60 IN A {A}"))
    assert json.dumps(srv.zones) == before


def test_a_txt_record_of_several_strings_stops_the_export(servers, tmp_path):
    srv = servers()
    z = _zone(srv)
    srv.zones[ZONE].append(_row(HOST, "TXT", {"text": "onetwo", "splitText": True}))
    with pytest.raises(DnsError, match=r"several strings.*enter it again as one string"):
        _exported(z, tmp_path)


def test_an_export_of_a_zone_the_adapter_had_to_create_is_refused(servers, tmp_path):
    z = _zone(servers())
    with pytest.raises(DnsError, match="found no record"):
        _exported(z, tmp_path)


def test_an_adapter_not_configured_portable_neither_exports_nor_imports(servers, tmp_path):
    z = _zone(servers(), portable=False)
    assert "portable" not in z.features
    for call in (z.records, lambda: z.export(tmp_path, "zone-file")):
        with pytest.raises(DnsError, match="not configured"):
            call()
    with pytest.raises(DnsError, match="not configured"):
        z.import_(tmp_path, {})


def test_an_import_into_a_zone_in_use_removes_nothing_unless_allowed(servers, tmp_path):
    z = _zone(servers())
    _seed(z)
    d, manifest = _exported(z, tmp_path)
    z.add(f"new.{ZONE}", "A", C)
    before = z.records()
    with pytest.raises(ImportRefused, match=rf"remove 1 thing.*new\.{ZONE} A {C}.*allow_removal"):
        z.import_(d, manifest)
    assert z.records() == before


def test_an_export_that_finds_no_record_is_refused_unless_asked_for(servers, tmp_path):
    srv = servers()
    srv.add_zone(ZONE)
    with pytest.raises(DnsError, match=r"found no record.*allow_empty_export"):
        _exported(_zone(srv), tmp_path)
    assert not list((tmp_path / "out").iterdir())
    assert _exported(_zone(srv, allow_empty_export=True), tmp_path, "ok")[1]


@pytest.mark.parametrize("records", [None, [], [{"type": "SOA"}], [_row(HOST, "A", {})]])
def test_a_record_listing_that_is_not_complete_stops_the_export(servers, tmp_path, records):
    srv = servers()
    z = _zone(srv, allow_empty_export=True)
    real = srv._records

    def cut(op, zone, form):
        if op == "get" and form.get("listZone") == "true":
            return 200, {"status": "ok", "response": {"records": records}}, "json"
        return real(op, zone, form)

    srv._records = cut
    with pytest.raises(DnsError, match="not complete"):
        _exported(z, tmp_path)


def test_a_zone_with_a_txt_record_of_several_strings_is_not_imported_into(servers, tmp_path):
    # the server joins the strings with nothing between them in ``text`` and sets ``splitText``:
    # https://github.com/TechnitiumSoftware/DnsServer/blob/master/DnsServerCore/WebServiceZonesApi.cs
    srv = servers()
    z = _zone(srv, allow_removal=True)
    srv.zones[ZONE].append(_row(HOST, "TXT", {"text": "onetwo", "splitText": True}))
    with pytest.raises(DnsError, match=r"several strings.*enter it again as one string"):
        _exported(z, tmp_path)
    before = json.dumps(srv.zones)
    with pytest.raises(ImportRefused, match=r"several strings.*enter it again as one string"):
        z.import_(*_written(tmp_path, f"{HOST}. 60 IN A {A}"))
    assert json.dumps(srv.zones) == before


def test_an_export_to_a_destination_with_no_declared_ceiling_reads_nothing(servers, tmp_path):
    srv = servers()
    z = _zone(srv, export_ceiling=None)
    z._all = lambda: pytest.fail("the zone was read")
    with pytest.raises(ValueError, match="no TLP ceiling is declared"):
        _exported(z, tmp_path)


# -- what a run against the real server showed ---------------------------------------------------


def test_a_new_cname_target_takes_the_old_ones_place(servers):
    z = _zone(servers())
    z.add(f"sw.{ZONE}", "CNAME", "one.example.com")
    z.add(f"sw.{ZONE}", "CNAME", "two.example.com")
    assert [r.value for r in z.lookup(f"sw.{ZONE}", "CNAME")] == ["two.example.com"]


def test_a_name_that_is_not_ascii_is_found_and_moved(servers, tmp_path):
    a, b = _zone(servers()), _zone(servers())
    name = f"caf\u00e9.{ZONE}"
    a.add(name, "A", A)
    a.add(name, "A", A)
    a.add(f"to.{ZONE}", "CNAME", "b\u00fccher.example.com")
    a.add(f"to.{ZONE}", "CNAME", "b\u00fccher.example.com")
    assert [r.value for r in a.lookup(name, "A")] == [A]
    d, manifest = _exported(a, tmp_path)
    assert b"xn--caf-dma." in (d / "zone.db").read_bytes()
    b.import_(d, manifest)
    assert b.records() == a.records()
    # a file that spells the names as they are read is the same zone: nothing is removed
    hand = _written(
        tmp_path,
        f"caf\\195\\169.{ZONE}. 300 IN A {A}",
        f"to.{ZONE}. 300 IN CNAME b\\195\\188cher.example.com.",
    )
    b.import_(*hand)
    assert b.records() == a.records()


def test_an_address_written_long_is_the_same_record(servers):
    z = _zone(servers())
    z.add(HOST, "AAAA", "2001:DB8:0:0::9")
    z.add(HOST, "AAAA", "2001:DB8:0:0::9")
    assert z.remove(HOST, "AAAA", "2001:DB8:0:0:0::9") == 1


def test_an_export_names_the_record_whose_ttl_is_zero(servers, tmp_path):
    srv = servers()
    z = _zone(srv)
    srv.zones[ZONE].append({**_row(HOST, "A", {"ipAddress": A}), "ttl": 0})
    d = tmp_path / "out"
    d.mkdir()
    with pytest.raises(DnsError, match=rf"{HOST} has a A record.*ttl"):
        z.export(d, "zone-file")


@pytest.mark.parametrize(("held", "right"), [("modify", "delete"), ("delete", "modify")])
def test_a_missing_right_is_refused_before_anything_changes(servers, tmp_path, held, right):
    a, srv = _zone(servers()), servers()
    b = _zone(srv, allow_removal=True)
    a.add(HOST, "A", A)
    b.add(HOST, "A", B)  # to be taken out, and A to be added: both rights are needed
    d, manifest = _exported(a, tmp_path)
    before = b.records()
    srv.rights = {held}
    with pytest.raises(ImportRefused, match=f"may not {right}"):
        b.import_(d, manifest)
    assert b.records() == before
    srv.rights = {"modify", "delete"}
    b.import_(d, manifest)
    srv.rights = set()
    b.import_(d, manifest)  # nothing to change, so no right is asked for
    assert b.records() == a.records()
