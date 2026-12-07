# SPDX-License-Identifier: Apache-2.0
"""The per-host DNS window feature extractor (homelabnext/decide/dns_window.py)."""

from __future__ import annotations

import json

from homelabnext.decide.dns_window import (
    NON_INTERNET,
    Query,
    baseline_score,
    registered_domain,
    window_state,
)
from homelabnext.decide.questions import load_registry


def test_registered_domain_keeps_a_cc_sld():
    assert registered_domain("a.b.example.co.uk") == "example.co.uk"
    assert registered_domain("WWW.Example.COM.") == "example.com"
    assert registered_domain("x.y.example.de") == "example.de"
    assert registered_domain("wpad") == "wpad"


def _dga_burst():
    return [
        Query(f"{w}-{v}.eu", nxdomain=True)
        for w, v in [
            ("smoke", "prisoners"),
            ("cold", "letters"),
            ("brave", "summers"),
            ("quiet", "rivers"),
        ]
    ]


def test_new_nxdomain_registered_domains_are_counted_and_lead_the_sample():
    seen = {"github.com", "ubuntu.com"}
    qs = [Query("api.github.com", False, 30), Query("archive.ubuntu.com", False, 5), *_dga_burst()]
    s = window_state("host-a", qs, window_s=3600, seen_before=seen)
    assert s["distinct_registered_domains"] == 6
    assert s["nx_registered_domains"] == 4
    assert s["new_registered_domains"] == 4
    assert s["new_nx_registered_domains"] == 4
    assert baseline_score(s) == 4.0
    assert all(x["nx"] and x["new"] for x in s["sample"][:4])
    assert s["sample"][-1]["name"] in ("api.github.com", "archive.ubuntu.com")
    assert s["queries"] == 39
    assert s["tld_mix"] == {"eu": 4, "com": 2}


def test_a_registered_domain_with_one_resolving_name_is_not_nxdomain():
    qs = [Query("typo.example.org", True), Query("www.example.org", False)]
    s = window_state("h", qs, window_s=60, seen_before=set())
    assert s["nx_registered_domains"] == 0
    assert s["new_nx_registered_domains"] == 0


def test_internal_reverse_mdns_and_single_label_names_never_count_as_registered_domains():
    # every non-internet suffix (reverse, mDNS, a stub's search suffix, ...) under a real-looking name
    qs = [Query("example.com" + suffix, True) for suffix in NON_INTERNET]
    qs += [
        Query("dashboards.lab.example", True, 3),
        Query("qwhjkasdz", True),  # Chrome's intranet-redirect probe
        Query("wpad", True),
    ]
    s = window_state("h", qs, window_s=60, seen_before=set(), internal_suffixes=["lab.example"])
    assert s["distinct_registered_domains"] == 0
    assert s["single_label_nx"] == 2
    assert s["excluded"] == {"internal": len(NON_INTERNET) + 3, "single_label": 2}
    assert baseline_score(s) == 0.0


def test_without_a_baseline_novelty_is_null_and_the_score_falls_back_to_nxdomain():
    s = window_state("h", _dga_burst(), window_s=60)
    assert s["new_registered_domains"] is None and s["new_nx_registered_domains"] is None
    assert s["newly_registered_domains"] is None
    assert all(x["new"] is None for x in s["sample"])
    assert baseline_score(s) == 4.0


def test_newly_registered_feed_is_matched_on_the_registered_domain():
    s = window_state(
        "h", [Query("a.fresh-thing.xyz", False)], window_s=60, newly_registered={"fresh-thing.xyz"}
    )
    assert s["newly_registered_domains"] == 1


def test_sample_is_bounded_and_state_fits_the_question_input():
    qs = [Query(f"n{i}.example{i}.com", i % 2 == 0) for i in range(500)]
    s = window_state("h", qs, window_s=3600, seen_before=set())
    assert len(s["sample"]) == 40
    q = load_registry()["dga-host-window"]
    assert q.input["state"] == "object"
    # about four characters per token: the serialised state stays inside the question's budget
    assert len(json.dumps(s)) / 4 < q.input["max_tokens"]
