# SPDX-License-Identifier: Apache-2.0
"""``homelabnext.own_scope``: is an indicator ours, by a site's list and registry."""

from __future__ import annotations

import datetime as dt

import pytest

from homelabnext.own_scope import OwnScopeError, build, classify

TODAY = dt.date(2026, 2, 1)
DOC = {
    "version": 1,
    "confirmed": "2026-01-20",
    "max_age_days": 30,
    "domains": ["example.com"],
    "names": ["spare-host"],
    "addresses": ["8.8.4.4", "208.67.222.222/16"],
}
REGISTRY = {
    "lab": {"domain": "lab.test"},
    "hosts": {"node-a": {"address": "192.0.2.10"}},
    "services": {"wiki": {"public_hostname": "wiki.example.org"}},
}
GUESTS = [
    (
        "g.yml",
        {
            "id": "guest:guest-b",
            "network": {"ip": "198.51.100.7/24", "extra_addresses": [{"address": "1.0.0.1"}]},
        },
    )
]


@pytest.mark.parametrize(
    ("indicator", "verdict"),
    [
        ("example.com", "ours"),
        ("a.b.Example.COM.", "ours"),
        ("hxxps://wiki[.]example[.]org/path?q=1", "ours"),
        ("wiki.example.org:443", "ours"),
        ("domain:x.lab.test", "ours"),
        ("node-a", "ours"),
        ("guest-b", "ours"),
        ("wiki", "ours"),
        ("spare-host", "ours"),
        ("8.8.4.4", "ours"),
        ("ip:8[.]8[.]4[.]4", "ours"),
        ("http://8.8.4.4:8080/x", "ours"),
        ("::ffff:8.8.4.4", "ours"),
        ("208.67.220.220", "ours"),
        ("208.67.220.220/14", "ours"),
        ("192.0.2.10", "ours"),
        ("198.51.100.7", "ours"),
        ("127.0.0.1", "not-public"),
        ("::1", "not-public"),
        ("8.8.8.8", "not-listed"),
        ("1.0.0.1", "ours"),
        ("::ffff:8.8.4.4/120", "ours"),
        ("[2606:4700:4700::1111]:53", "not-listed"),  # scrub-allow: a public resolver
        ("evil-example.com", "not-listed"),
        ("example.com.evil.net", "not-listed"),
        ("user@example.net", "not-listed"),
        ("d41d8cd98f00b204e9800998ecf8427e", "not-applicable"),
        ("somebody", "unchecked"),
        ("2130706433", "unchecked"),
        ("0x7f000001", "unchecked"),
        ("999.1.1.1", "unchecked"),
        ("two words", "unchecked"),
        ("x" * 3000, "unchecked"),
    ],
)
def test_classify(indicator, verdict):
    scope = build(DOC, REGISTRY, GUESTS)
    assert classify(scope, indicator, TODAY)["verdict"] == verdict


def test_a_stale_list_never_says_not_ours():
    scope = build(DOC)
    late = dt.date(2026, 6, 1)
    assert classify(scope, "8.8.8.8", late)["verdict"] == "unchecked"
    assert classify(scope, "evil.net", late)["verdict"] == "unchecked"
    assert classify(scope, "8.8.4.4", late)["verdict"] == "ours"


@pytest.mark.parametrize(
    "doc",
    [
        None,
        {**DOC, "version": 2},
        {**DOC, "confirmed": "soon"},
        {**DOC, "max_age_days": 0},
        {**DOC, "addresses": ["not-an-address"]},
        {**DOC, "domains": "example.com"},
        {**DOC, "surprise": 1},
        {**DOC, "domains": [], "addresses": []},
    ],
)
def test_a_list_that_cannot_be_read_is_refused(doc):
    with pytest.raises(OwnScopeError):
        build(doc)


def test_a_registry_part_that_cannot_be_read_is_refused():
    with pytest.raises(OwnScopeError):
        build(DOC, {"hosts": ["node-a"]})


@pytest.mark.parametrize("extra", ["8.8.8.8", [{"mac": "x"}], ["8.8.8.8"]])
def test_an_unreadable_extra_address_is_refused(extra):
    with pytest.raises(OwnScopeError):
        build(DOC, None, [("g.yml", {"network": {"extra_addresses": extra}})])
