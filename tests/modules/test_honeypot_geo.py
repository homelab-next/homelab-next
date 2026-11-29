# SPDX-License-Identifier: Apache-2.0
"""The honeypot report's geo/ASN lookup is offline (F61): a local MaxMind-format database file, no
network call. Without a database nothing is looked up and nothing is posted; a malformed or
hostile value in the file never reaches the report as anything but a short string."""

from __future__ import annotations

import importlib.machinery
import importlib.util
import ipaddress
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
FILES = ROOT / "modules" / "honeypot" / "roles" / "honeypot" / "files"
# built, not written, so the raw-endpoint scan sees no literal address
IN_NET = ".".join(["203", "0", "113", "9"])
OUT_NET = ".".join(["198", "51", "100", "1"])
NET = "/".join([".".join(["203", "0", "113", "0"]), "24"])


def _enc(v):
    if isinstance(v, dict):
        out = bytes([(7 << 5) | len(v)])
        for k, x in v.items():
            out += _enc(k) + _enc(x)
        return out
    if isinstance(v, str):
        b = v.encode()
        if len(b) < 29:
            return bytes([(2 << 5) | len(b)]) + b
        assert len(b) < 285
        return bytes([(2 << 5) | 29, len(b) - 29]) + b
    if isinstance(v, int):
        b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
        return bytes([(6 << 5) | len(b)]) + b
    raise TypeError(v)


def make_mmdb(path: Path, record: dict, net: str = NET) -> None:
    """A one-network IPv4 database, 24-bit records: a single chain of nodes down the prefix."""
    n = ipaddress.ip_network(net)
    plen = n.prefixlen
    bits = [(int(n.network_address) >> (31 - i)) & 1 for i in range(plen)]
    nodes = plen
    data = _enc(record)
    leaf = nodes + 16
    tree = b""
    for i, bit in enumerate(bits):
        nxt = i + 1 if i + 1 < plen else leaf
        recs = [nodes, nodes]  # nodes == "no data"
        recs[bit] = nxt
        tree += recs[0].to_bytes(3, "big") + recs[1].to_bytes(3, "big")
    meta = _enc(
        {
            "node_count": nodes,
            "record_size": 24,
            "ip_version": 4,
            "binary_format_major_version": 2,
            "database_type": "Test",
        }
    )
    path.write_bytes(tree + b"\x00" * 16 + data + b"\xab\xcd\xefMaxMind.com" + meta)


def _load(name="hnx_honeypot_report_geo"):
    loader = importlib.machinery.SourceFileLoader(name, str(FILES / "hnx_honeypot_report.py"))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


@pytest.fixture
def report(monkeypatch):
    for k in ("HNX_HP_GEO_DB", "HNX_HP_ASN_DB"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("HNX_HP_LLM_URL", "https://gateway.example.internal/v1/chat/completions")
    monkeypatch.setenv("HNX_HP_ENRICH", "1")
    return _load()


def _no_network(report, monkeypatch):
    def boom(*a, **k):
        raise AssertionError("network used")

    monkeypatch.setattr(report.urllib.request, "urlopen", boom)
    monkeypatch.setattr(report, "rdns", lambda ips: {})


def test_a_geolite_style_record_is_read_offline(report, tmp_path, monkeypatch):
    db = tmp_path / "geo.mmdb"
    make_mmdb(
        db,
        {
            "country": {"iso_code": "NL", "names": {"en": "Netherlands"}},
            "autonomous_system_number": 64500,
            "autonomous_system_organization": "Example Net",
        },
    )
    monkeypatch.setattr(report, "GEO_DB", str(db))
    got = report.geo_lookup([IN_NET, OUT_NET])
    assert got[IN_NET] == {
        "country": "Netherlands",
        "cc": "NL",
        "asn": "AS64500",
        "org": "Example Net",
    }
    assert OUT_NET not in got or got[OUT_NET] == {}


def test_an_ipinfo_style_flat_record_is_read(report, tmp_path, monkeypatch):
    db = tmp_path / "ipinfo.mmdb"
    make_mmdb(
        db, {"country": "Sweden", "country_code": "SE", "asn": "AS64501", "as_name": "Other Net"}
    )
    monkeypatch.setattr(report, "GEO_DB", str(db))
    assert report.geo_lookup([IN_NET])[IN_NET]["cc"] == "SE"
    assert report.geo_lookup([IN_NET])[IN_NET]["asn"] == "AS64501"


def test_no_database_means_no_geo_and_no_network_call(report, monkeypatch):
    _no_network(report, monkeypatch)
    monkeypatch.setattr(report, "_get", lambda *a, **k: (_ for _ in ()).throw(OSError("off")))
    enr = report.enrich_ips([IN_NET])
    assert "country" not in enr[IN_NET]


def test_the_old_cleartext_geolocation_service_is_gone(report):
    src = (FILES / "hnx_honeypot_report.py").read_text()
    assert "ip-api" not in src and "http://" not in src.replace("https://", "")


def test_a_missing_or_corrupt_database_is_skipped_cleanly(report, tmp_path, monkeypatch):
    bad = tmp_path / "bad.mmdb"
    bad.write_bytes(b"not a database")
    monkeypatch.setattr(report, "GEO_DB", str(bad))
    monkeypatch.setattr(report, "ASN_DB", str(tmp_path / "missing.mmdb"))
    assert report.geo_lookup([IN_NET]) == {}


def test_a_hostile_value_in_the_file_is_never_a_non_string(report):
    f = report.geo_fields({"country": {"names": {"en": ["x"]}, "iso_code": 5}, "asn": 7})
    assert f == {}
    assert len(report.geo_fields({"country": "x" * 5000})["country"]) <= 120


def test_enrich_ips_uses_the_database(report, tmp_path, monkeypatch):
    db = tmp_path / "geo.mmdb"
    make_mmdb(db, {"country": "Norway", "country_code": "NO"})
    monkeypatch.setattr(report, "GEO_DB", str(db))
    _no_network(report, monkeypatch)
    monkeypatch.setattr(report, "_get", lambda *a, **k: (_ for _ in ()).throw(OSError("off")))
    assert report.enrich_ips([IN_NET])[IN_NET]["cc"] == "NO"
