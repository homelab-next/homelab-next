# SPDX-License-Identifier: Apache-2.0
"""When, where and how often: the details a source delivers with an event (``mapping.details``),
the lines and the page they make for a signed-in viewer, and that nobody else ever sees them."""

from __future__ import annotations

import html
import json
import re
from dataclasses import replace

import pytest
from agent_helpers import AUTHORIZED, request
from status_helpers import REGISTRY
from test_hud import FORGED, NOT_VIEWER, Lab, d, hrefs, served, text_of  # noqa: F401
from test_hud_panels import page, view

from homelabnext.registry.model import load
from homelabnext.status import cli, sources_from_registry
from homelabnext.status import hud as H
from homelabnext.status import hud_words as W
from homelabnext.status.mapping import MAX_SUMMARY, apply_declarative
from homelabnext.status.model import iso
from homelabnext.status.names import Names
from homelabnext.status.views import words_problems

SOURCE = "metrics-targets"  # any polled source of the example registry
WANTED = {
    "first": "extra.first",
    "last": ["extra.last", "seen", "created"],
    "count": "extra.count",
    "host": "extra.host",
    "account": "extra.user",
    "ref": "extra.ref",
    "id": "id",
}
MAPPING = {"items": "$[*]", "item": "title", "state": "sev", "states": {"high": "fail", "low": "ok"},
           "summary": "text", "details": WANTED}  # fmt: skip
PRIVATE = ("node-secret.example", "somebody-private", "ref-4711")


def entry(title="Odd sign-in", sev="high", ident=7, text="a sign-in at night", **extra):
    return {"id": ident, "title": title, "sev": sev, "text": text, "extra": extra}


def drafts(*entries):
    return apply_declarative(list(entries), MAPPING, "x")


@pytest.fixture
def lab(tmp_path):
    return _lab(tmp_path)


def _lab(tmp_path):
    lab = Lab(tmp_path)
    spec = replace(lab.site.specs[SOURCE], mapping=MAPPING)
    lab.site.specs[SOURCE] = spec
    lab.site.details = lab.hub.details
    return lab


def _event(lab, **extra):
    seen = {
        "last": iso(lab.clock() - 7200),
        "host": PRIVATE[0],
        "user": PRIVATE[1],
        "ref": PRIVATE[2],
    }
    lab.rec(SOURCE, *drafts(entry(**{**seen, **extra})))


# ---------------------------------------------------------------- from the payload
def test_the_first_selector_that_finds_something_counts_and_nothing_is_guessed():
    (one,) = drafts({**entry(host="node-a", count="3"), "created": "2026-01-02T03:04:05.678"})
    assert one.details == {"title": "Odd sign-in", "last": "2026-01-02T03:04:05Z", "count": 3,
                           "host": "node-a", "id": "7"}  # fmt: skip
    (bad,) = drafts({**entry(last="yesterday", count="-3", host=" ", user=["a"]), "id": None})
    assert bad.details == {"title": "Odd sign-in"}
    (true,) = drafts(entry(count=True, host="h" * 999))
    assert "count" not in true.details and len(true.details["host"]) == MAX_SUMMARY


def test_entries_of_one_kind_become_one_reading_with_first_last_and_count():
    got = drafts(
        entry(ident=1, last="2026-01-03T00:00:00Z", host="node-b", text="the newest"),
        entry(ident=2, last="2026-01-01T00:00:00Z", host="node-a", count=5),
        entry("Something else", ident=3),
    )
    one, other = got
    assert (one.item, one.state, one.summary) == ("Odd-sign-in", "fail", "the newest")
    assert one.details == {
        "first": "2026-01-01T00:00:00Z", "last": "2026-01-03T00:00:00Z", "count": 6,
        "host": "node-a, node-b", "id": "1", "title": "Odd sign-in",
    }  # fmt: skip
    assert other.item == "Something-else" and other.details == {
        "id": "3",
        "title": "Something else",
    }


def test_a_red_reading_never_carries_the_words_of_an_entry_that_is_fine():
    red = {"last": "2026-01-01T00:00:00Z", "host": "node-a", "user": "mallory"}
    fine = {"last": "2026-01-05T00:00:00Z", "host": "node-b", "user": "backup-svc", "count": 9}
    entries = [
        entry(ident=1, text="attack", **red),
        entry(ident=2, text="resolved, all fine", sev="low", **fine),
    ]
    for given in (entries, entries[::-1]):
        (one,) = drafts(*given)
        assert (one.state, one.summary) == ("fail", "attack")
        assert one.details == {
            "first": red["last"], "last": red["last"], "count": 1,
            "host": "node-a", "account": "mallory", "id": "1", "title": "Odd sign-in",
        }  # fmt: skip


def test_facts_that_differ_are_all_named_and_a_count_of_nothing_adds_nothing():
    (one,) = drafts(entry(user="b", count=0), entry(user="a", count=3), entry(user="b"))
    assert one.details["account"] == "a, b" and one.details["count"] == 4


@pytest.mark.parametrize(
    "delivered, shown",
    [
        ("EXAMPLE\\\\user", "EXAMPLE\\user"),  # escaped once too often
        ("EXAMPLE\\user", "EXAMPLE\\user"),
        ("C:\\\\dir\\\\a.exe", "C:\\dir\\a.exe"),
        ("\\\\server\\share", "\\\\server\\share"),  # a share's own two stay
        ("user", "user"),
    ],
)
def test_a_name_shows_each_backslash_once(delivered, shown):
    (one,) = drafts(entry(user=delivered))
    assert one.details["account"] == shown


def test_without_a_time_the_entry_the_product_lists_first_speaks():
    (one,) = drafts(entry(ident=2, text="listed first"), entry(ident=1, text="listed second"))
    assert (one.summary, one.details["id"], one.details["count"]) == ("listed first", "2", 2)
    assert not {"first", "last"} & set(one.details)
    (dated,) = drafts(entry(ident=2), entry(ident=1, last="2026-01-01T00:00:00Z", text="dated"))
    assert dated.summary == "dated"  # a known time goes before none


def test_two_titles_that_make_the_same_id_are_both_named_and_the_id_never_moves():
    for a, b in (("Сбой", "Вход"), ("a b!", "a b?"), ("t" * 128 + "1", "t" * 128 + "2")):
        (alone,) = drafts(entry(a, ident=1))
        for given in ([entry(a), entry(b)], [entry(b), entry(a)], [entry(a), entry(b, "low")]):
            (one,) = drafts(*given)
            assert one.item == alone.item  # else the hub would report a recovery that is none
        (both,) = drafts(entry(a), entry(b))
        assert both.details["title"] == " / ".join(sorted((a, b))) and both.details["count"] == 2


@pytest.mark.parametrize(
    "never", ["0001-01-01T00:00:00Z", "1970-01-01T00:00:00Z", "9999-12-31T23:59:59-01:00"]
)
def test_a_product_that_writes_a_zero_time_means_no_time(never):
    (one,) = drafts(entry(first=never, last="2026-01-02T00:00:00Z"))
    assert "first" not in one.details and one.details["last"] == "2026-01-02T00:00:00Z"


def test_half_a_surrogate_pair_reaches_neither_page_nor_link(lab):
    (one,) = drafts({**entry("Broken \ud800 title", host="node\udfff"), "id": "\ud800"})
    lab.rec(SOURCE, one)
    assert "Broken ? title" in lab.list(f"source={SOURCE}&item={one.item}")


def test_a_built_in_mapper_promises_no_details(lab):
    spec = lab.site.specs[SOURCE]
    lab.site.specs[SOURCE] = replace(spec, mapping={"builtin": "agent-push", "details": WANTED})
    lab.rec(SOURCE, d("node-a", "fail", "too old"))
    assert "details delivered" not in lab.list(f"source={SOURCE}&item=node-a")


def test_a_mapping_without_details_is_what_it_was():
    plain = {k: v for k, v in MAPPING.items() if k != "details"}
    got = apply_declarative([entry(), entry()], plain, "x")
    assert len(got) == 2 and all(x.details is None for x in got)


# ---------------------------------------------------------------- who sees them
def test_details_are_in_no_document_and_on_no_page_of_somebody_not_admitted(tmp_path, served):  # noqa: F811
    lab = _lab(tmp_path)
    _event(lab)
    assert set(lab.hub.details()) == {f"{SOURCE}/{lab.site.specs[SOURCE].module}/Odd-sign-in"}
    internal = json.dumps([lab.hub.snapshot(), lab.doc()])
    assert not any(p in internal for p in PRIVATE)
    base = served(lab)
    one = f"{H.LIST}?source={SOURCE}&item=Odd-sign-in"
    for route in ("/index.html", "/status.json", H.LIST, one, H.PANELS):
        for headers in ({}, FORGED, NOT_VIEWER):
            code, _, body = request(base, route, headers=headers)
            assert not any(p.encode() in body for p in PRIVATE), (route, headers)
            assert code == 200 if route in ("/index.html", "/status.json") else code == 403
    code, _, body = request(base, one, headers=AUTHORIZED)
    assert code == 200 and all(p.encode() in body for p in PRIVATE)


# ---------------------------------------------------------------- the line
def test_a_line_says_when_where_and_how_often_and_leads_to_its_page(lab):
    _event(lab, first=iso(lab.clock() - 3 * 86400), count=13)
    part = view(page(lab), "modules")
    said = text_of(part)
    assert f"last {W.stamp_text(lab.clock(), iso(lab.clock() - 7200))}, first " in said
    assert (
        "(3d 0h ago), 13 times \u00b7 node-secret.example \u00b7 account somebody-private" in said
    )
    assert f"{H.LIST}?source={SOURCE}&item=Odd-sign-in" in hrefs(part)


def test_a_row_that_needs_an_eye_says_when_and_where_before_it_is_opened(lab):
    _event(lab, count=3)
    row = re.search(r'<details class="row"><summary>.*?</summary>', lab.list(f"source={SOURCE}"))
    said = text_of(row.group(0))
    assert "(2h 0m ago), 3 times" in said and PRIVATE[0] in said
    title = lab.ctx().source_title(SOURCE)
    assert title not in said  # the page's own title says it
    lab.rec("invariants", d("X-01", "fail", "no"))
    mixed = re.findall(r'<span class="rw">(.*?)</span>', lab.list(""))
    assert any(title in x and PRIVATE[0] in x for x in mixed)
    # one that is fine keeps its times inside: a list of a hundred stays short
    lab.rec(SOURCE, *drafts(entry(sev="low", last=iso(lab.clock() - 60), host=PRIVATE[0])))
    assert 'class="rw"' not in lab.list(f"source={SOURCE}")


def test_an_event_is_called_what_the_product_calls_it_not_by_its_id(lab):
    lab.rec(SOURCE, *drafts(entry("Queue is flooded. Check it, now!", text="13 events")))
    for body in (view(page(lab), "modules"), lab.list(f"source={SOURCE}")):
        assert "Queue is flooded. Check it, now!" in text_of(body)
        assert "Queue-is-flooded" not in text_of(body)


def test_a_title_loses_its_full_stop_and_nothing_else():
    assert W.heading("The disk is full.") == "The disk is full"
    assert W.heading("Disk full (db1).") == "Disk full (db1)" and W.heading("95 %.") == "95 %"
    assert W.heading(" Full... ") == "Full..." and W.heading("Really?") == "Really?"
    assert W.heading("...") == "..." and W.heading("") == ""


def test_no_line_has_a_full_stop_and_a_colon_together(lab):
    lab.rec(SOURCE, *drafts(entry(title="The disk is full.", last=iso(lab.clock() - 60))))
    text = text_of(view(page(lab), "modules"))
    assert "The disk is full" in text and "The disk is full." not in text


def test_an_event_without_facts_says_so_and_a_plain_check_does_not(lab):
    lab.rec(SOURCE, *drafts(entry()))
    lab.rec("invariants", d("X-01", "fail", "too old"))
    part = text_of(view(page(lab), "modules"))
    assert part.count("no details delivered") == 1
    assert "No details delivered" in lab.list(f"source={SOURCE}&item=Odd-sign-in")
    assert "details delivered" not in lab.list("source=invariants&item=X-01")


def test_the_newest_event_stands_first_within_one_state(lab):
    when = {"Aaa old": 9000, "Bbb new": 60, "Ccc middle": 3600}
    lab.rec(SOURCE, *drafts(*(entry(t, last=iso(lab.clock() - s)) for t, s in when.items())))
    for body in (view(page(lab), "modules"), lab.list(f"source={SOURCE}")):
        at = [body.index(f">{t}<") for t in ("Bbb new", "Ccc middle", "Aaa old")]
        assert at == sorted(at)


# ---------------------------------------------------------------- the page of one reading
def test_the_page_of_one_reading_has_the_facts_and_the_raw_text_last(lab):
    lab.site.names = Names(hosts={}, criteria=lambda: {"X-01": "Backups are fresh"})
    raw = "fail at 2026-01-01T00:00:00Z: [exit 1] count(up) = 3 (want eq 0)"
    lab.rec("invariants", d("X-01", "fail", raw))
    body = lab.list("source=invariants&item=X-01")
    top, technical = body.split("<summary>Technical text</summary>")
    assert "Backups are fresh" in top and "[exit 1]" not in top and "[exit 1]" in technical
    assert "since " in top and "/hud/list?source=invariants" in hrefs(technical)


def test_a_reading_that_is_gone_and_a_strange_item_are_answered_calmly(lab):
    _event(lab)
    gone = lab.list(f"source={SOURCE}&item=no-such")
    assert "no longer reported" in text_of(gone)
    bad = lab.list(f"source={SOURCE}&item=%3Cscript%3Ealert(1)%3C/script%3E")
    assert "<script>alert" not in bad and "no longer reported" in text_of(bad)
    assert "Everything not OK" in lab.list("source=no-such&item=x")


def test_hostile_details_are_text(lab):
    _event(lab, host="<img src=x>", user='"><script>x</script>', ref="a&b")
    for body in (page(lab), lab.list(f"source={SOURCE}&item=Odd-sign-in")):
        assert "<img" not in body and "<script>x" not in body
        assert "&lt;img src=x&gt;" in body


def test_links_lead_on_only_where_the_target_exists(lab):
    lab.site.names = Names(criteria=lambda: {"X-01": "Backups are fresh"})
    lab.site.opens = {SOURCE: ("https://cases.example/alerts?id={id}", "Open in the case manager")}
    lab.site.views["words"]["sources"].setdefault(SOURCE, {}).update(
        {"do": "Look at it", "runbook": "RB-001"}
    )
    _event(lab)
    lab.rec("invariants", d("X-01", "fail", "too old"))
    ctx = lab.ctx()
    pages = {
        p: {"id": p, "kind": "page", "panel": p, "available": True}
        for p in ("invariants", "runbooks")
    }
    one = lab.site._one(ctx, pages, SOURCE, "Odd-sign-in")
    assert {"https://cases.example/alerts?id=7", "/runbooks?id=RB-001#RB-001"} <= set(hrefs(one))
    assert "Look at it" in one
    check = lab.site._one(ctx, pages, "invariants", "X-01")
    assert "/invariants?id=X-01#X-01" in hrefs(check)
    without = {p: {**m, "available": False} for p, m in pages.items()}
    assert not [h for h in hrefs(lab.site._one(ctx, without, SOURCE, "Odd-sign-in")) if "RB-" in h]
    lab.rec(SOURCE, *drafts({**entry(), "id": None}))  # no id: no link to a wrong place
    assert "cases.example" not in lab.site._one(lab.ctx(), pages, SOURCE, "Odd-sign-in")


def test_an_id_cannot_leave_its_place_in_the_link(lab):
    lab.site.opens = {SOURCE: ("https://cases.example/alerts?id={id}", "Open")}
    lab.rec(SOURCE, *drafts(entry(ident="7&x=1#/../")))
    href = next(h for h in hrefs(lab.list(f"source={SOURCE}&item=Odd-sign-in")) if "cases." in h)
    assert href == "https://cases.example/alerts?id=7%26x%3D1%23%2F..%2F"


def test_every_link_of_the_signed_in_overview_answers(tmp_path, served):  # noqa: F811
    lab = _lab(tmp_path)
    _event(lab)
    lab.rec("invariants", d("X-01", "fail", "too old"))
    lab.rec("orchestrator-queues", error="ConnectionError: refused")
    base = served(lab)
    body = request(base, "/index.html", headers=AUTHORIZED)[2].decode()
    mine = {h for h in hrefs(body) if h.startswith((H.LIST, "/index.html#"))}
    assert len([h for h in mine if "&item=" in h]) >= 2
    for href in sorted(mine):
        path, _, anchor = href.partition("#")
        code, _, got = request(base, path, headers=AUTHORIZED)
        assert code == 200, href
        assert not anchor or f'id="{anchor}"' in got.decode(), href
        assert "&item=" not in href or "no longer reported" not in got.decode()


# ---------------------------------------------------------------- the lab's words
def test_the_product_link_is_made_from_the_registry_and_checked():
    registry = load(REGISTRY)
    svc = next(s for s in registry.sorted_services() if not s.public_hostname)
    said = {"open": {"service": svc.name, "path": "/a?id={id}", "title": "Open it"}}
    ((sid, (href, title)),) = cli._opens({"words": {"sources": {"s": said}}}, registry).items()
    assert (sid, title) == ("s", "Open it") and href.endswith("/a?id={id}")
    assert registry.alias(svc.capability) in href
    said["open"]["service"] = "no-such"
    views = {"words": {"sources": {SOURCE: said}}}
    problems = words_problems(views, sources_from_registry(registry), registry)
    assert any("no-such" in p for p in problems)
    assert cli._opens(views, registry) == {}


def test_a_link_into_a_product_must_be_one_a_browser_opens():
    registry = load(REGISTRY)
    name = next(n for n, svc in registry.services.items() if svc.scheme == "https")
    svc = replace(registry.services[name], protocol="ssh", public_hostname=None)
    registry = replace(registry, services={**registry.services, name: svc})
    said = {"title": "A", "open": {"service": name, "path": "/x", "title": "Open it"}}
    views = {"words": {"sources": {SOURCE: said}}}
    specs = sources_from_registry(load(REGISTRY))
    assert any("speaks ssh" in p for p in words_problems(views, specs, registry))
    assert not words_problems(views, specs, load(REGISTRY))


@pytest.mark.parametrize(
    "raw, said",
    [
        (
            'fail at 2026-01-01T00:00:00Z: [exit 1] count(X{a="b"}) = 3 (want eq 0)',
            "3 found, none expected",
        ),
        (
            "pass at 2026-01-01T00:00:00Z: count(up) = 12 (want min 1)",
            "12 found, at least 1 expected",
        ),
        ("pass: time() - max(x) = 2541.6 (want max 10800)", "2542 found, at most 10800 expected"),
        ("fail: a / b = 0.25 (want eq 1)", "0.25 found, 1 expected"),
        ("pass: https://a.example/health: HTTP 200", "the answer was HTTP 200"),
        ("fail: [exit 1] https://a.example/health: HTTP 502", "the answer was HTTP 502"),
        # the verdict is not in the sentence: an address may have to refuse
        ("fail: https://a.example/admin: HTTP 200", "the answer was HTTP 200"),
        ("fail: a = 0.004 (want eq 0.001)", "0.004 found, 0.001 expected"),
        ("fail: a = 0.004 (want eq 0)", "0.004 found, none expected"),
        ("fail: a = 0.999 (want min 1)", "0.999 found, at least 1 expected"),
        ("fail: a = 10800.4 (want max 10800)", "10800.4 found, at most 10800 expected"),
        ("fail: a = 10900.4 (want max 10800)", "10900 found, at most 10800 expected"),
        ("pass: a = 0.001 (want max 10)", "0.001 found, at most 10 expected"),
        ("pass: a = -0.001 (want min -5)", "-0.001 found, at least -5 expected"),
        ("pass: a = 2.004 (want max 5)", "2 found, at most 5 expected"),
        ("pass: a = 40.126 (want max 85)", "40.13 found, at most 85 expected"),
        ("fail: a = 1.2.3 (want eq 0)", "a = 1.2.3 (want eq 0)"),
        ("pass: a.example:443: connected", "it accepts connections"),
        (
            "error: [exit 100] cannot measure: the query returned no series (nothing is exporting it)",
            "not measured: nothing delivers this figure yet, or it has stopped",
        ),
        ('pass: {"jobs": {}}', "the result stands in the technical text"),
        ('fail: [exit 1] [{"a": 1}, {"b": 2}]', "the result stands in the technical text"),
        ('fail: {"jobs": {"x": "a very long...', "the result stands in the technical text"),
        ("critical: [FIRING:2] DiskFull on node-a", "[FIRING:2] DiskFull on node-a"),
        ("[node-a] backup failed", "[node-a] backup failed"),
        ("{{host}} unreachable", "{{host}} unreachable"),
        ("fail: 3 = many (want eq few)", "3 = many (want eq few)"),
        ("fail: two hosts did not answer", "two hosts did not answer"),
    ],
)
def test_a_check_says_what_it_found_and_what_was_expected(raw, said):
    assert W.plain_reason(raw, "X-01") == said


def test_plain_text_only_in_the_lines(lab):
    _event(lab)
    assert not re.search(r"\{id\}|None", html.unescape(text_of(view(page(lab), "modules"))))


def test_a_source_whose_readings_all_mean_one_thing_is_not_named_behind_each(lab):
    said = lab.site.views["words"]["sources"].setdefault(SOURCE, {})
    said["title"] = "Alerts nobody took"

    def named(**extra):
        _event(lab, **extra)
        lab.rec("invariants", d("X-01", "fail", "too old"))
        body = lab.list("group=no-such")  # everything that is not OK: several sources
        return "Alerts nobody took" in text_of(body), "nobody has taken yet" in text_of(body)

    assert named(text="Odd sign-in") == (True, False)
    said["means"] = "new alert that nobody has taken yet"
    assert named(text="Odd sign-in") == (False, True)
    # a reading that says something else names its source: one with a text of its own, a silent one
    assert named(text="a sign-in at night") == (True, False)
    lab.clock.advance(90 * 86400)
    assert "Alerts nobody took" in text_of(lab.list("group=no-such"))
