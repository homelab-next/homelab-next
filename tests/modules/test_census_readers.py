# SPDX-License-Identifier: Apache-2.0
"""The readers of the labelled kinds against odd input (ADR-0040 decision 3, plan step 10): the
secret-name reader and its policy, the firewall ruleset reader, and what the SSO and DNS readers
must never take for an answer.  Fakes only, never the network."""

from __future__ import annotations

import importlib.util
import ipaddress
import json
import re
import subprocess
import sys
import urllib.parse
from pathlib import Path

import pytest

from homelabnext.modules import census
from homelabnext.modules import loader as ld
from tests.modules.test_census import write_census
from tests.modules.test_census_labelled import _problems, _with_labelled

ROOT = Path(__file__).resolve().parents[2]
(STORE_READER,) = (ROOT / "ansible" / "roles").glob("*/files/census_read.py")


def _load(path: Path, name: str):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _provider(kind: str) -> Path:
    (found,) = [
        p for p in (ROOT / "modules").glob("*/census/*_read.py") if f'"{kind}"' in p.read_text()
    ]
    return found


bao = _load(STORE_READER, "secret_read_t")
idp = _load(_provider("sso_clients"), "idp_read_odd_t")
dns = _load(_provider("dns_records"), "dns_read_odd_t")


class FakeStore:
    """A KV version 2 mount's metadata as ``request(method, path, token, body)``."""

    def __init__(self, entries: dict[str, dict | None], deny: tuple[str, ...] = ()):
        self.entries, self.deny = entries, deny
        self.asked: list[tuple[str, str]] = []

    def __call__(self, method: str, path: str, token: str = "", body=None):
        self.asked.append((method, path))
        if path == "/v1/auth/approle/login":
            return 200, {"auth": {"client_token": "t-1"}}
        if path == "/v1/auth/token/revoke-self":
            return 204, None
        route, _, query = path.partition("?")
        at = urllib.parse.unquote(route.removeprefix("/v1/secret/metadata/"))
        if at in self.deny:
            return 403, None
        if query:
            keys = sorted(
                {
                    (rest.split("/")[0] + "/") if "/" in rest else rest
                    for rest in (n[len(at) :] for n in self.entries if n.startswith(at))
                }
            )
            return (200, {"data": {"keys": keys}}) if keys else (404, None)
        if at not in self.entries:
            return 404, None
        return 200, {"data": {"custom_metadata": self.entries[at], "versions": {}}}


CFG = {"role_id": "r", "secret": "s", "namespaces": {"idp": "hnx:core"}}


def test_the_secret_reader_lists_names_and_owners_and_no_value():
    store = FakeStore(
        {
            "app/admin-password": None,
            "app/deep/er/key": {"hnx_module": "other-module"},
            "idp/clients/auth-proxy": None,
            "loose": None,
            "x/forged": {"hnx_module": "builtin"},
            "x/odd": {"hnx_module": "Not A Label"},
            "builtin/y": None,
            "site/kept": {"hnx_module": "hnx:site"},
        }
    )
    got = {e["name"]: e["label"] for e in bao.run(CFG, store)}
    assert got == {
        "secret:app/admin-password": "app",
        "secret:app/deep/er/key": "other-module",
        "secret:idp/clients/auth-proxy": "hnx:core",
        "secret:loose": None,
        "secret:x/forged": None,
        "secret:x/odd": None,
        "secret:builtin/y": None,
        "secret:site/kept": "hnx:site",
    }
    assert not any("/data/" in path for _, path in store.asked)
    assert store.asked[-1] == ("POST", "/v1/auth/token/revoke-self")


@pytest.mark.parametrize(
    ("entries", "deny", "why"),
    [
        ({}, (), "lists nothing"),
        ({"a/b": None}, ("",), "HTTP 403"),
        ({"a/b": None}, ("a/",), "HTTP 403"),
        ({"a/b": None}, ("a/b",), "HTTP 403"),
        ({"a/b\nc": None}, (), "not a name"),
        ({"a b": None}, (), "not a name"),
        ({"a/../b": None}, (), "not a name"),
        ({"a//b": None}, (), "not a name"),
    ],
)
def test_the_secret_reader_that_may_not_read_says_so_and_never_lists_short(entries, deny, why):
    store = FakeStore(entries, deny)
    with pytest.raises(bao.Refused, match=why) as err:
        bao.run(CFG, store)
    assert "\n" not in str(err.value)
    assert store.asked[-1] == ("POST", "/v1/auth/token/revoke-self")


@pytest.mark.parametrize(
    "cfg",
    [
        {"role_id": "r"},
        {**CFG, "namespaces": {"idp": "builtin"}},
        {**CFG, "namespaces": ["idp"]},
        {**CFG, "mount": "secret/data"},
    ],
)
def test_the_secret_reader_refuses_settings_off_the_shape(cfg):
    with pytest.raises(bao.Refused, match="settings"):
        bao.run(cfg, FakeStore({"a/b": None}))


def test_the_secret_reader_sends_its_token_over_https_only():
    with pytest.raises(bao.Refused, match="https"):
        bao.https("http://store.example.com", None)


def test_the_census_policy_reads_no_data_path():
    text = STORE_READER.with_name("census-policy.hcl").read_text()
    code = "\n".join(line.split("#")[0] for line in text.splitlines())
    rules = re.findall(r'path\s+"([^"]*)"\s*\{\s*capabilities\s*=\s*\[([^\]]*)\]\s*\}', code)
    assert rules and len(rules) == code.count("path ")
    for path, capabilities in rules:
        assert path.startswith("secret/metadata/"), path
        assert set(re.findall(r'"(\w+)"', capabilities)) <= {"list", "read"}, path


# --------------------------------------------------------------------------- the ruleset


@pytest.fixture(scope="module")
def firewall():
    pytest.importorskip("ansible.module_utils.basic")  # the test floor has no ansible-core
    return _load(
        ROOT / "ansible" / "roles" / "module_census" / "library" / "firewall_labels.py",
        "firewall_t",
    )


def _rule(chain, handle, comment=None, jump=None, table="hnx_egress"):
    rule = {"family": "inet", "table": table, "chain": chain, "handle": handle, "expr": []}
    if jump:
        rule["expr"] = [{"match": {}}, {"jump": {"target": jump}}]
    if comment is not None:
        rule["comment"] = comment
    return {"rule": rule}


def _ruleset(*items, chains=()):
    return {
        "nftables": [
            {"metainfo": {"version": "1.0"}},
            *({"chain": {"family": "inet", "table": "hnx_egress", "name": c}} for c in chains),
            *items,
        ]
    }


def test_the_ruleset_reader_lists_module_chains_and_labelled_rules(firewall):
    doc = _ruleset(
        _rule("output", 1, "hnx:some-module", jump="m_some_module__web"),
        _rule("output", 2, "hnx:other", jump="m_some_module__db"),  # not that chain's module
        _rule("output", 3, jump="m_bare__web"),
        _rule("output", 4),
        _rule("m_some_module__web", 5),
        _rule("input", 9, "hnx:gone", table="filter"),
        _rule("input", 10, "hnx:builtin", table="filter"),  # no rule says it is the provider's
        _rule("input", 11, "hnx:" + "a" * 65, table="filter"),
        _rule("input", 12, "allow ssh", table="filter"),
        chains=("output", "m_some_module__web", "m_some_module__db", "m_bare__web", "by_hand"),
    )
    got = {o["name"]: o["label"] for o in firewall.labelled(doc, "h1")}
    assert got == {
        "h1/inet/hnx_egress/m_some_module__web": "hnx:some-module",
        "h1/inet/hnx_egress/m_some_module__db": None,
        "h1/inet/hnx_egress/m_bare__web": None,
        "h1/inet/hnx_egress/by_hand": None,
        "h1/inet/filter/input:9": "hnx:gone",
        "h1/inet/filter/input:10": None,
        "h1/inet/filter/input:11": None,
    }


def test_the_ruleset_reader_reads_what_the_egress_generator_writes(firewall):
    # the generator's chain name and comment for one role, as nft lists them back
    from homelabnext.modules import egress, labels

    chain = egress._chain("some-module", "web-front")
    doc = _ruleset(
        _rule("output", 1, labels.comment_label("some-module"), jump=chain),
        chains=("output", chain),
    )
    assert [o["label"] for o in firewall.labelled(doc, "h")] == ["hnx:some-module"]


@pytest.mark.parametrize(
    "doc",
    [{}, {"nftables": []}, {"nftables": [{"table": {}}]}, _ruleset(chains=("a\nb",))],
)
def test_the_ruleset_reader_never_takes_another_answer_for_an_empty_ruleset(doc, firewall):
    with pytest.raises((ValueError, KeyError)):
        firewall.labelled(doc, "h")


def test_a_host_with_no_labelled_rule_reads_as_none(firewall):
    assert firewall.labelled(_ruleset(), "h") == []


# --------------------------------------------------------------------------- SSO and DNS


def test_an_empty_client_listing_is_not_a_realm_without_clients():
    with pytest.raises(idp.Refused, match="may not view"):
        idp.read_clients(idp.ReadOnly(lambda path: [], "lab"))


@pytest.mark.parametrize("stored", ["builtin", "hnx:builtin", "a" * 65, "Not-An-Id"])
def test_a_label_somebody_else_stored_is_no_owner(stored):
    clients = [{"clientId": "c", "attributes": {"hnx.module": stored}}]
    got = idp.read_clients(idp.ReadOnly(lambda path: clients, "lab"))
    assert got == [{"name": "c", "label": None}]
    assert dns._label(f"hnx-module={stored}", False) is None


def _dns(zones, records):
    answers = {"zones/list": zones, "zones/records/get": records}
    return dns.read_records(dns.ReadOnly(lambda e, f: {"status": "ok", "response": answers[e]}))


def test_an_answer_with_no_record_list_is_not_an_empty_zone():
    zone = {"zones": [{"name": "example.com"}]}
    for records in ({}, {"records": None}, {"records": "x"}):
        with pytest.raises(dns.Refused, match="no list of records"):
            _dns(zone, records)
    with pytest.raises(dns.Refused, match="no list of zones"):
        _dns({}, {})


def test_the_records_of_the_servers_own_zones_are_builtin():
    got = _dns(
        {"zones": [{"name": "localhost", "internal": True}]},
        {"records": [{"name": "localhost", "type": "A"}]},
    )
    assert got == [{"name": "localhost/A", "label": "builtin"}]


@pytest.mark.parametrize(
    ("script", "cfg", "why"),
    [
        (_provider("sso_clients"), {"client_id": "c"}, "secret is not"),
        (_provider("sso_clients"), {"client_id": "c", "secret": "v-1"}, "address is required"),
        (_provider("dns_records"), {"address": "ftp://x", "secret": "v-1"}, "https"),
        (_provider("dns_records"), {"address": "http://dns.example.com"}, "is not set"),
        (STORE_READER, {"address": "x", "secret": "v-1"}, "https"),
    ],
)
def test_each_reader_runs_from_its_source_with_its_settings_on_stdin(script, cfg, why):
    # as the census role runs it: python3 -I -c <source>, no file beside it
    run = subprocess.run(
        [sys.executable, "-I", "-c", script.read_text()],
        input=json.dumps(cfg),
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert run.returncode == 1 and why in run.stderr, run.stderr
    assert "v-1" not in run.stderr + run.stdout


# --------------------------------------------------------------- coverage, markers, transport


def _gathered(tmp_path, blocks: dict[str, dict | None]):
    """``census.gather`` over the hosts of ``blocks``, each with its labelled block."""
    d = write_census(tmp_path / "c", {host: [] for host in blocks})
    for host, block in blocks.items():
        if block is not None:
            _with_labelled(d, host, block)
    return census.gather(d)[0]


def test_rules_read_on_some_hosts_are_recorded_and_said(tmp_path):
    inventory = _gathered(tmp_path, {"a": {"firewall_rules": []}, "b": None, "c": None})
    assert inventory["partly_read"] == {"firewall_rules": {"hosts": 3, "not_read": ["b", "c"]}}
    assert ld._errors(ld._schema("platform", "module_inventory.schema.json"), inventory) == []
    _problems(inventory)
    assert any("firewall_rules: compared on 1 of 3 hosts" in n for n in _problems.notes)


def test_a_kind_read_and_found_empty_is_read(tmp_path):
    inventory = _gathered(tmp_path, {"a": {"dns_records": [], "firewall_rules": []}})
    assert inventory["labelled"] == {"dns_records": [], "firewall_rules": []}
    assert not {"dns_records", "firewall_rules"} & set(inventory["not_gathered"])
    assert "partly_read" not in inventory


@pytest.mark.parametrize(
    "comment",
    [
        "hnx-module=app.OLD",
        "hnx-module=app, hnx-module=other",
        "hnx-module=app hnx-module=",
        "hnx-module=app/x",
    ],
)
def test_a_comment_that_does_not_name_exactly_one_owner_names_none(comment):
    assert dns._label(comment, False) is None
    assert dns._label(comment, True) is None


def test_one_owner_said_twice_is_one_owner():
    assert dns._label("hnx-module=app; hnx-module=app, kept", False) == "app"


@pytest.mark.parametrize(
    "address",
    ["http://dns.example.com", "http://localhost.example.com", "ftp://dns.example.com", "https://"],
)
def test_the_dns_token_is_not_sent_in_the_clear_off_the_host(address):
    with pytest.raises(dns.Refused, match="https"):
        dns.http_transport(address, "v-1")


def test_the_dns_token_may_go_in_the_clear_to_loopback_alone():
    for host in (ipaddress.IPv4Address(0x7F000001), f"[{ipaddress.IPv6Address(1)}]"):
        assert dns.http_transport(f"http://{host}", "v-1")
