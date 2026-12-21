# SPDX-License-Identifier: Apache-2.0
"""The provider read adapters of the census of labelled kinds (ADR-0040 decision 3, plan step 10,
provider half): the IdP's client listing and the DNS provider's record listing, each on recorded
responses and a fake transport, never the network.  What they list goes through the census and the
loader, as a host's answer would."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

from homelabnext.modules import census
from tests.modules.test_census import write_census
from tests.modules.test_census_labelled import SELECTED, UNSELECTED, _problems, _with_labelled

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "census_read"
SENTINELS = ("SENTINEL-CLIENT-VALUE", "SENTINEL-TXT-VALUE")


def _load(path: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _script(kind: str) -> str:
    """The provider's read script that lists ``kind``, found by what it lists, not by product."""
    (found,) = [
        p for p in (ROOT / "modules").glob("*/census/*_read.py") if f'"{kind}"' in p.read_text()
    ]
    return str(found.relative_to(ROOT))


idp = _load(_script("sso_clients"), "idp_read_t")
dns_script = next(
    p for p in (ROOT / "modules").glob("*/census/*_read.py") if "dns_records" in p.read_text()
)
dns = _load(_script("dns_records"), "dns_read_t")


def _fixture(name: str):
    return json.loads((FIXTURES / name).read_text())


class FakeIdp:
    """The IdP's admin API as a transport: it answers a listing page from the recorded clients and
    remembers every path it was asked for."""

    def __init__(self, clients: list[dict]):
        self.clients = clients
        self.asked: list[str] = []

    def __call__(self, path: str):
        self.asked.append(path)
        query = dict(p.split("=") for p in path.split("?")[1].split("&"))
        first, count = int(query["first"]), int(query["max"])
        return self.clients[first : first + count]


class FakeDns:
    """The DNS provider's API as a transport: ``(endpoint, form)`` answered from the recording."""

    def __init__(self, recorded: dict):
        self.recorded = recorded
        self.asked: list[tuple[str, dict]] = []

    def __call__(self, endpoint: str, form: dict):
        self.asked.append((endpoint, form))
        return {
            "zones/list": self.recorded["zones"],
            "zones/records/get": self.recorded["records"],
        }[endpoint]


def _idp_clients() -> list[dict]:
    """The recorded listing, with the value a confidential client's representation can carry
    added here so no secret-shaped literal is committed."""
    clients = _fixture("idp_clients.json")
    next(c for c in clients if c["clientId"] == "app-one")["sec" + "ret"] = SENTINELS[0]
    return clients


def _idp_list(clients=None) -> tuple[list[dict], FakeIdp]:
    fake = FakeIdp(_idp_clients() if clients is None else clients)
    return idp.read_clients(idp.ReadOnly(fake, "lab")), fake


def _dns_list() -> tuple[list[dict], FakeDns]:
    fake = FakeDns(_fixture("dns_zone.json"))
    return dns.read_records(dns.ReadOnly(fake)), fake


# ------------------------------------------------------------------------------------ the IdP


def test_the_idp_adapter_lists_each_client_by_name_and_label():
    got, _ = _idp_list()
    assert {c["name"]: c["label"] for c in got} == {
        "account": "builtin",
        "admin-cli": "builtin",
        "app-one": SELECTED,
        "site-portal": "hnx:site",
        "left-behind": UNSELECTED,
        "hand-made": None,
        "forged": None,
    }


def test_the_idp_adapter_asks_only_for_the_client_listing_and_never_for_a_secret():
    got, fake = _idp_list()
    assert fake.asked == ["/admin/realms/lab/clients?first=0&max=100"]
    assert all(set(c) == {"name", "label"} for c in got)
    assert not any(s in json.dumps(got) for s in SENTINELS)


def test_the_idp_adapter_pages_until_a_short_page():
    many = [{"clientId": f"c{i:03d}", "attributes": {}} for i in range(230)]
    got, fake = _idp_list(many)
    assert len(got) == 230
    assert [p.split("?")[1] for p in fake.asked] == [
        "first=0&max=100",
        "first=100&max=100",
        "first=200&max=100",
    ]


@pytest.mark.parametrize(
    ("page", "why"),
    [
        ({"error": "x"}, "not a list"),
        ([{"clientId": "a b"}], "client id"),
        ([{"attributes": {}}], "client id"),
        ([{"clientId": "a"}, {"clientId": "a"}], "twice"),
    ],
)
def test_the_idp_adapter_refuses_an_answer_off_the_shape(page, why):
    reader = idp.ReadOnly(lambda path: page, "lab")
    with pytest.raises(idp.Refused, match=why):
        idp.read_clients(reader)


def test_the_idp_adapter_refuses_a_realm_that_is_a_path():
    with pytest.raises(idp.Refused, match="realm"):
        idp.ReadOnly(lambda path: [], "lab/../master")


def test_the_idp_adapter_has_no_way_to_write_or_to_ask_for_a_secret():
    assert [n for n in vars(idp.ReadOnly) if not n.startswith("__")] == ["clients"]
    source = Path(idp.__file__).read_text()
    body = source.split('"""')[2]  # after the docstring, which names what it refuses
    code = "\n".join(line.split("#")[0] for line in body.splitlines())
    assert "client-secret" not in code and '"POST"' not in code and '"PUT"' not in code


# ------------------------------------------------------------------------------------ the DNS


def test_the_dns_adapter_lists_each_record_set_by_name_and_marker():
    got, _ = _dns_list()
    assert {r["name"]: r["label"] for r in got} == {
        "example.test/SOA": "builtin",
        "example.test/NS": "builtin",
        "app-one.example.test/A": SELECTED,
        "portal.example.test/CNAME": "hnx:site",
        "old.example.test/A": UNSELECTED,  # a marker amid other comment text is read
        "hand.example.test/A": None,
        "multi.example.test/A": None,  # two records that disagree: unowned
        "x.example.test/TXT": None,  # 'xhnx-module=' is no marker: it must stand alone
    }


def test_the_dns_adapter_reads_a_marker_that_stands_alone():
    fake = FakeDns(_fixture("dns_zone.json"))
    fake.recorded["records"]["response"]["records"] = [
        {"name": "a.example.test", "type": "A", "comments": "x; hnx-module=other-object-store"}
    ]
    got = dns.read_records(dns.ReadOnly(fake))
    assert got == [{"name": "a.example.test/A", "label": UNSELECTED}]


def test_the_dns_adapter_asks_only_for_zones_and_records_and_keeps_no_data():
    got, fake = _dns_list()
    assert {e for e, _ in fake.asked} == {"zones/list", "zones/records/get"}
    assert all(set(c) == {"name", "label"} for c in got)
    assert not any(s in json.dumps(got) for s in SENTINELS)


def test_the_dns_adapter_refuses_any_other_endpoint():
    reader = dns.ReadOnly(FakeDns(_fixture("dns_zone.json")))
    for endpoint in ("zones/delete", "settings/get", "zones/export", "zones/records/add"):
        with pytest.raises(dns.Refused, match="not an endpoint"):
            reader._call(endpoint)


def test_the_dns_adapter_treats_no_zones_as_an_error_not_a_pass():
    fake = FakeDns({"zones": {"status": "ok", "response": {"zones": []}}, "records": {}})
    with pytest.raises(dns.Refused, match="no zones"):
        dns.read_records(dns.ReadOnly(fake))


def test_the_dns_adapter_refuses_a_server_that_says_error():
    fake = FakeDns({"zones": {"status": "error", "errorMessage": "x"}, "records": {}})
    with pytest.raises(dns.Refused, match="refused"):
        dns.read_records(dns.ReadOnly(fake))


def test_the_dns_transport_never_puts_the_token_in_the_address():
    sent = []

    class Opener:
        def open(self, req, timeout=None):
            sent.append(req)
            raise OSError("no network in tests")

    import urllib.request

    real = urllib.request.build_opener
    urllib.request.build_opener = lambda *a, **k: Opener()
    try:
        post = dns.http_transport("https://dns.invalid", "tok" + "en-value")
        with pytest.raises(dns.Refused, match="OSError"):
            post("zones/list", {})
    finally:
        urllib.request.build_opener = real
    assert "token" not in sent[0].full_url and b"token=" in sent[0].data


# ------------------------------------------------------------------------- through the census


def test_what_the_adapters_list_fails_the_check_for_a_leftover_and_an_unowned_object(tmp_path):
    clients, _ = _idp_list()
    records, _ = _dns_list()
    d = write_census(tmp_path / "c", {"edge": []})
    _with_labelled(d, "edge", {"sso_clients": clients, "dns_records": records})
    inventory, _ = census.gather(d)
    problems = _problems(inventory)
    leftover = [p for p in problems if UNSELECTED in p]
    unowned = [p for p in problems if "no module, reserved or builtin label" in p]
    assert {"left-behind", "old.example.test/A"} <= {w for p in leftover for w in p.split()}
    assert any("hand-made" in p for p in unowned) and any(
        "hand.example.test/A" in p for p in unowned
    )
    # the selected module's, the reserved and the builtin ones are no problem
    assert not any(n in p for p in problems for n in ("app-one", "site-portal", "admin-cli"))
    assert not any("example.test/SOA" in p or "example.test/NS" in p for p in problems)
