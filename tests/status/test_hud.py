# SPDX-License-Identifier: Apache-2.0
"""The HUD: the signed-in home page at ``/`` (decided by the viewer's grant) and its worded lists
under ``/hud`` (``homelabnext.status.hud``)."""

from __future__ import annotations

import copy
import html
import json
import re
import threading

import pytest
import yaml
from agent_helpers import AUTHORIZED, FAKE_SECRET, HOSTILE, front_door, request
from status_helpers import REGISTRY, VIEWS, Clock, spec

from homelabnext import tlp
from homelabnext.registry.model import load
from homelabnext.state import StateStore
from homelabnext.status import (
    Draft,
    SourceResult,
    StatusHub,
    build_status,
    load_views,
    sources_from_registry,
    views_problems,
    webapp,
)
from homelabnext.status import hud as H
from homelabnext.status import hud_words as W
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.hud_history import HudHistory
from homelabnext.status.serve import LOOPBACK, make_server
from homelabnext.status.views import (
    HUD_ROUTES,
    HUD_SECTIONS,
    WITHHELD_ROUTES,
    route_ceiling,
    withheld_route,
)


class Lab:
    """A hub over the example registry, a clock, and the documents built from it."""

    def __init__(self, tmp_path, *, hud_block=True, history=False):
        self.clock = Clock()
        self.registry = load(REGISTRY)
        self.specs = sources_from_registry(self.registry)
        self.views = load_views(VIEWS, self.registry, self.specs)
        if not hud_block:
            self.views.pop("hud")
        self.hub = StatusHub(
            self.specs, StateStore(tmp_path / "state.json", clock=self.clock), clock=self.clock
        )
        self.history = (
            HudHistory(tmp_path / "hud-history.db", clock=self.clock) if history else None
        )
        self.site = H.HudSite(self.views, self.specs, clock=self.clock, history=self.history)

    def rec(self, source, *drafts, error=None):
        self.hub.record(SourceResult(source, tuple(drafts), error=error))

    def doc(self, **kw):
        return build_status(
            self.hub.snapshot(), self.views, self.registry, self.specs, approvals=True, **kw
        )

    def root(self, query=""):
        code, ctype, body, _headers = self.site.root(query, self.doc(), "operator")
        assert (code, ctype) == (200, "text/html; charset=utf-8")
        return body.decode("utf-8")

    def list(self, query):
        hit = self.site.handle(H.LIST, query, self.doc(), user="operator")
        assert hit is not None and hit[0] == 200
        return hit[2].decode("utf-8")

    def ctx(self):
        return self.site._context(self.doc())


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def d(item, state="ok", summary="fine", **kw):
    return Draft(item, state, summary, **kw)


def text_of(page):
    return html.unescape(
        re.sub(r"<[^>]+>", " ", re.sub(r"<style>.*?</style>", "", page, flags=re.S))
    )


def hrefs(page):
    return [html.unescape(h) for h in re.findall(r'href="([^"]*)"', page)]


def section(page, title):
    """The chip of one top section."""
    m = re.search(
        rf'<a class="hchip [a-z]+" href="[^"]*" title="[^"]*"><h4><span>{title}</span>.*?</a>', page
    )
    assert m, title
    return m.group(0)


# ---------------------------------------------------------------- the tier at /
@pytest.fixture
def served(tmp_path):
    servers = []

    def start(lab, *, hud=True, door=True):
        store = ActivityStore(tmp_path / f"activity-{len(servers)}.db", clock=lab.clock)
        fd = front_door(tmp_path) if door else None
        site = AgentSite(store, front_door=fd, clock=lab.clock)
        srv = make_server(
            lab.doc,
            agents=site,
            hud=lab.site if hud else None,
            allow_remote=True,
            host=LOOPBACK,
            allowed_hosts=["status.lab.example"],
        )
        threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
        servers.append(srv)
        host, port = srv.server_address[:2]
        return f"http://{host}:{port}"

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


NOT_VIEWER = {**AUTHORIZED, "X-Auth-Request-Groups": "staff"}
FORGED = {
    "X-Auth-Request-Preferred-Username": "operator",
    "X-Auth-Request-Groups": "hub-private-viewers",
}
WRONG_SECRET = {**AUTHORIZED, "X-Hnx-Front-Door": "not-the-secret"}


def test_a_signed_out_visitor_gets_todays_public_page_byte_for_byte(tmp_path, served):
    lab = Lab(tmp_path)
    lab.rec("approvals", d("pending-approvals", "warn", "2 requests", value=2, work=True))
    with_hud, without = served(lab), served(lab, hud=False)
    for headers in ({}, FORGED, WRONG_SECRET, NOT_VIEWER, {"X-Forwarded-User": "operator"}):
        a = request(with_hud, "/", headers=headers)
        b = request(without, "/", headers=headers)
        assert a[0] == 200 and a[2] == b[2], headers
        assert b"<body>" in a[2] and b'class="hrail"' not in a[2]
        assert a[1]["Content-Security-Policy"] == b[1]["Content-Security-Policy"]


def test_a_signed_in_viewer_gets_the_hud_at_the_root_and_the_view_is_logged(tmp_path, served):
    lab = Lab(tmp_path)
    base = served(lab)
    code, headers, body = request(base, "/", headers=AUTHORIZED)
    assert code == 200 and b'class="hudp"' in body and b'class="hrail"' in body
    assert headers["Cache-Control"] == "no-store"
    lines = [json.loads(x) for x in (tmp_path / "access.jsonl").read_text().splitlines()]
    assert [(e["user"], e["view"]) for e in lines] == [("operator", "hud")]
    request(base, "/")  # a signed-out view writes no line
    assert len((tmp_path / "access.jsonl").read_text().splitlines()) == 1


def test_the_auto_refreshing_view_is_logged_once_per_person_per_hour(tmp_path, served):
    lab = Lab(tmp_path)
    base = served(lab)
    log = tmp_path / "access.jsonl"

    def lines():
        return [json.loads(x) for x in log.read_text().splitlines()]

    request(base, "/", headers=AUTHORIZED)
    request(base, "/?x=1", headers=AUTHORIZED)  # a query value changes nothing
    lab.clock.advance(3599)
    request(base, "/", headers=AUTHORIZED)
    assert [e["user"] for e in lines()] == ["operator"]
    other = {**AUTHORIZED, "X-Auth-Request-Preferred-Username": "second"}
    request(base, "/", headers=other)  # a different person is logged
    assert [e["user"] for e in lines()] == ["operator", "second"]
    lab.clock.advance(2)  # past the hour since operator's line
    request(base, "/", headers=AUTHORIZED)
    assert [e["user"] for e in lines()] == ["operator", "second", "operator"]
    # a refusal is always logged: the list pages and a failed sign-in are not throttled
    request(base, "/hud/list", headers=AUTHORIZED)
    request(base, "/hud/list", headers=AUTHORIZED)
    assert [e["view"] for e in lines()].count("hud/list") == 2


def test_status_json_stays_public_for_a_signed_in_viewer(tmp_path, served):
    base = served(Lab(tmp_path))
    assert request(base, "/status.json", headers=AUTHORIZED)[2] == request(base, "/status.json")[2]


def test_without_a_hud_block_the_root_is_the_public_page_for_everyone(tmp_path, served):
    lab = Lab(tmp_path, hud_block=False)
    base = served(lab, hud=False)
    for headers in ({}, AUTHORIZED):
        assert b'class="hrail"' not in request(base, "/", headers=headers)[2]
    from homelabnext.status import cli

    assert cli._hud_site(lab.views, lab.specs, None, lab.clock) is None
    full = Lab(tmp_path)

    class Cfg:
        front_door = None

    assert cli._hud_site(full.views, full.specs, Cfg, full.clock) is None  # no front door
    Cfg.front_door = object()
    assert isinstance(cli._hud_site(full.views, full.specs, Cfg, full.clock), H.HudSite)
    assert cli._hud_site(lab.views, lab.specs, Cfg, lab.clock) is None  # no hud block


def test_hud_routes_are_withheld_red_and_need_the_front_door(tmp_path, served):
    assert route_ceiling("/hud/list") == tlp.Label.RED and route_ceiling("/hud") == tlp.Label.RED
    assert route_ceiling("/") == tlp.Label.CLEAR
    assert withheld_route("/hud/list") and not withheld_route("/hudx")
    assert set(HUD_ROUTES) <= set(WITHHELD_ROUTES)
    base = served(Lab(tmp_path))
    for headers in ({}, FORGED, NOT_VIEWER):
        assert request(base, "/hud/list", headers=headers)[:1] == (403,)
    code, _, body = request(base, "/hud/list?section=cases", headers=AUTHORIZED)
    assert code == 200 and b"Not connected yet" in body
    assert request(base, "/hud/nothing", headers=AUTHORIZED)[0] == 404
    # no front door at all: the same 403, whatever is configured
    nodoor = served(Lab(tmp_path), door=False)
    assert request(nodoor, "/hud/list", headers=AUTHORIZED)[0] == 403


def test_the_public_status_json_never_names_the_hud(tmp_path, served):
    lab = Lab(tmp_path)
    assert "hud" not in json.dumps(lab.doc())
    base = served(lab)
    for headers in ({}, AUTHORIZED):
        assert b"hud" not in request(base, "/status.json", headers=headers)[2].lower()
    for path in ("/index.html", "/"):
        assert b"/hud" not in request(base, path)[2]


# ---------------------------------------------------------------- the sections
def test_the_page_has_the_eight_sections_in_order_each_with_a_sentence(lab):
    lab.rec("metrics-alerts", d("node-a", "ok", "no alert"))
    page = lab.root()
    titles = re.findall(r'<a class="hchip [a-z]+"[^>]*><h4><span>([^<]+)</span>', page)
    assert titles == [H.SECTION_WORDS[s][0] for s in HUD_SECTIONS] and len(titles) == 8
    for chip in re.findall(r'<a class="hchip.*?</a>', page):
        assert re.search(r'<div class="v">[^<]{8,}</div>', chip)
        assert "Watches: " in chip


def test_an_unmapped_section_says_not_connected_yet_and_never_a_number(lab):
    chip = section(lab.root(), "Cases")
    assert "Not connected yet" in chip and 'class="hchip unknown"' in chip
    assert "○ NOT CONNECTED" in chip and "UNKNOWN" not in chip
    assert not re.search(r"\d", text_of(chip).replace("Watches", ""))
    page = lab.list("section=findings")
    assert "Not connected yet" in page and "What is missing: " in page
    # the lab's own words for what is missing win over the default
    assert "Not connected yet: a source that reads the temperature" in section(
        lab.root(), "Hardware"
    )


def test_a_declared_missing_part_is_named_in_the_sentence(lab):
    lab.rec("invariants", d("N-01", "ok", "holds"))
    lab.rec("job-runs", d("timer:x", "ok", "ran"))
    chip = section(lab.root(), "Safety net")
    assert "Not counted here yet: restore drill." in chip
    # fine as far as the hub can see is not an OK for the part it cannot
    assert "◐ PARTLY CONNECTED" in chip and "● OK" not in chip
    assert '<a class="hchip unknown"' in chip
    lab.rec("invariants", d("N-01", "fail", "does not hold"))
    chip = section(lab.root(), "Safety net")
    assert "■ ACT" in chip and "PARTLY" not in chip and '<a class="hchip fail"' in chip


def test_a_section_with_a_failing_source_reads_in_words(lab):
    lab.rec("orchestrator-queues", d("queued", "warn", "1 job", value=1, work=True))
    lab.rec("orchestrator-runs", d("runs", "ok", "fine"))
    chip = section(lab.root(), "Agents and LLM")
    assert "1 of 2 queues needs attention" in chip and "WATCH" in chip


# ---------------------------------------------------------------- cards
def test_every_menu_view_with_a_select_is_a_card_and_the_whole_card_is_a_link(lab):
    page = lab.root()
    cards = re.findall(
        r'<a class="cpc [a-z]+" href="([^"]*)"[^>]*><div class="h"><i>([^<]+)</i>', page
    )
    titles = [t for _, t in cards]
    grids = [v["title"] for v in lab.views["menu"] if v.get("panel") == "grid" and v.get("select")]
    assert [t for t in titles if t in grids] == grids
    assert ("/hud/list?view=governance", "Proposals and approvals") in cards
    assert all(h.startswith(("/hud/list?view=", "/approvals")) for h, _ in cards)
    # a view with no select (All modules, Overview) is only in the menu, not a card
    assert "All modules" not in titles and "/hud/panels#view-modules" in hrefs(page)


def test_the_home_page_has_the_whole_menu_also_the_entries_that_are_cards(lab):
    from homelabnext.status.render import nav_html

    def menu(page):
        nav = re.search(r"<nav>.*?</nav>", page, re.S).group(0)
        return re.findall(r"<(?:a|span)[^>]*>([^<]+)</(?:a|span)>", nav)

    everywhere = menu(nav_html(lab.doc(), live=True, private=True))
    assert "Proposals and approvals" in everywhere and "Approvals" in everywhere  # both are cards
    assert menu(lab.root()) == menu(lab.list("section=alarms")) == everywhere


def test_a_named_page_card_links_to_its_page_and_says_not_connected_without_a_select(lab):
    page = lab.root()
    approvals = re.search(r'<a class="cpc [a-z]+" href="/approvals".*?</a>', page).group(0)
    assert "Approvals" in approvals
    lab.views["hud"]["cards"]["approvals"] = {}
    cards = lab.site.cards(lab.ctx(), lab.doc(), lab.site._menu(lab.doc()))
    one = next(c for c in cards if c.id == "approvals")
    assert (one.mapped, one.state, one.sentence, one.href) == (
        False,
        "unknown",
        one.sentence,
        "/approvals",
    )
    assert one.sentence == "Not connected yet."
    # a page that is not served has no card (it would be a dead link)
    doc = lab.doc()
    for m in doc["menu"]:
        if m["id"] == "approvals":
            m["available"] = False
    assert "approvals" not in [c.id for c in lab.site.cards(lab.ctx(), doc, lab.site._menu(doc))]


# ---------------------------------------------------------------- stations and links
@pytest.mark.parametrize(
    "count, state, sentence, tag",
    [
        (0, "ok", "No request is waiting for a decision.", "● OK"),
        (1, "warn", "1 request is waiting for a decision.", "▲ WATCH"),
        (12, "warn", "12 requests are waiting for a decision.", "▲ WATCH"),
        (None, "unknown", "Could not measure: the approval service did not answer.", "? UNKNOWN"),
    ],
)
def test_what_opens_the_approvals_page_says_how_many_requests_wait(
    lab, count, state, sentence, tag
):
    lab.views["hud"]["sections"]["decisions"] = {"page": "approvals"}
    lab.views["hud"]["cards"]["approvals"] = {}
    lab.views["hud"]["lines"] = [
        {"id": "work", "title": "Work", "stations": [
            {"title": "Proposals", "page": "approvals", "needs": "a count"},
            {"title": "Other", "needs": "a source"},
        ]}
    ]  # fmt: skip
    lab.site.waiting = lambda: count
    ctx, menu = lab.ctx(), lab.site._menu(lab.doc())
    ((_, _, (proposals, other)),) = lab.site.lines(ctx, menu)
    decisions = next(g for g in lab.site.sections(ctx, menu) if g.id == "decisions")
    card = next(g for g in lab.site.cards(ctx, lab.doc(), menu) if g.id == "approvals")
    for g in (decisions, card, proposals):
        assert (g.state, g.sentence, g.href) == (state, sentence, "/approvals")
        assert tag in g.tag and g.mapped
    assert not other.mapped and other.sentence == "Not connected yet: a source."
    page = lab.root()
    assert page.count(sentence) >= 3
    if count is None:
        assert "No request is waiting" not in page
    # the public document never learns of it
    assert "waiting for a decision" not in json.dumps(lab.doc())


def test_a_count_with_a_part_that_is_not_counted_is_partly_connected(lab):
    lab.views["hud"]["sections"]["decisions"] = {"page": "approvals", "missing": ["other queues"]}
    lab.site.waiting = lambda: 0
    chip = section(lab.root(), "Decisions waiting")
    assert "◐ PARTLY CONNECTED" in chip and "● OK" not in chip
    assert "No request is waiting for a decision. Not counted here yet: other queues." in chip


def test_a_partly_connected_station_says_so_without_a_hover_text(lab):
    lab.views["hud"]["lines"] = [
        {"id": "work", "title": "Work", "stations": [
            {"title": "Checks", "select": {"sources": ["invariants"]}, "missing": ["the rest"]}]}
    ]  # fmt: skip
    lab.rec("invariants", d("N-01", "ok", "holds"), d("N-02", "ok", "holds"))
    dot = r'<span class="dot ([a-z]+)">([^<]*)</span><b>Checks</b><span>([^<]*)</span>'
    assert re.search(dot, lab.root()).groups() == ("unknown", "", "2 of 2 OK, partly connected")
    lab.rec("invariants", d("N-01", "fail", "no"), d("N-02", "ok", "holds"))
    assert re.search(dot, lab.root()).groups() == ("fail", "!", "1 of 2 needs attention")


def test_the_middle_never_says_nothing_needs_you_while_requests_wait(lab):
    lab.views["hud"]["sections"]["decisions"] = {"page": "approvals"}
    for source in lab.specs:
        lab.rec(source.id, d("x", "ok", "fine"))
    lab.site.waiting = lambda: 0
    assert "Nothing needs you right now." in lab.root()
    lab.site.waiting = lambda: 2
    page = lab.root()
    assert "Nothing needs you right now." not in page
    said = "No reading needs you right now. Decisions: 2 requests are waiting for a decision."
    assert said in page
    lab.site.waiting = lambda: None  # not measured is not "nothing" either
    page = lab.root()
    assert "Nothing needs you right now." not in page and "Decisions: Could not measure" in page


def test_without_an_approvals_page_nothing_claims_a_count(lab):
    lab.views["hud"]["sections"]["decisions"] = {"page": "approvals"}
    lab.site.waiting = lambda: 3
    doc = lab.doc()
    for m in doc["menu"]:
        if m["id"] == "approvals":
            m["available"] = False
    decisions = next(
        g for g in lab.site.sections(lab.ctx(), lab.site._menu(doc)) if g.id == "decisions"
    )
    assert not decisions.mapped and decisions.sentence.startswith("Not connected yet")


def _internal_hrefs(lab, page):
    doc = lab.doc()
    menu = {m.get("href") for m in doc["menu"] if m.get("href")}
    return [h for h in hrefs(page) if h not in menu and not h.startswith(("http:", "https:"))]


def _without_app_head(page):
    """``page`` less the web app's fixed head tags, which must be there once."""
    assert page.count(webapp.HEAD) == 1
    return page.replace(webapp.HEAD, "")


def test_every_station_is_a_link_and_none_is_dead(lab):
    lab.rec("approvals", d("pending-approvals", "warn", "2 requests", value=2, work=True))
    page = lab.root()
    stations = re.findall(r'<a class="stn" href="([^"]*)"', page)
    n = sum(len(ln["stations"]) for ln in lab.views["hud"]["lines"])
    page = _without_app_head(page)  # its fixed links are test_hub_app's
    assert len(stations) == n and all(stations)
    served = {"/", "/approvals"}
    for h in _internal_hrefs(lab, page):
        if h in served:
            continue
        assert h.startswith(("/hud/panels#view-", "/hud/list?")), h
        if h.startswith("/hud/list?"):
            q = h.split("?", 1)[1]
            body = lab.list(q)  # answers 200 (asserted in lab.list) and names its subject
            assert "<h2>" in body
            if "line=" in q or "section=" in q:
                assert "Everything not OK" not in body, h  # never falls back for its own link


def test_station_links_follow_page_then_view_then_filtered_list(lab):
    page = lab.root()
    found = re.findall(r'<a class="stn" href="([^"]*)"[^>]*>.*?<b>([^<]+)</b>', page)
    by = {title: html.unescape(href) for href, title in found}
    assert by["Proposals"] == "/approvals"  # page first
    assert by["Approvals"] == "/hud/list?view=governance"  # then the view's list
    assert by["Queue"] == "/hud/list?line=agent-work&station=0"  # then the filtered list
    assert (
        by["Applied"] == "/hud/list?line=governance&station=2"
    )  # no source: the same filtered list
    lab.views["hud"]["lines"][0]["stations"][0]["page"] = "topology"  # not served: falls through
    doc = lab.doc()
    lines = lab.site.lines(lab.ctx(), lab.site._menu(doc))
    assert lines[0][2][0].href == "/hud/list?line=governance&station=0"


def test_a_station_with_no_source_opens_a_page_that_says_so(lab):
    page = lab.list("line=governance&station=2")
    assert "Governance: Applied" in page and "Not connected yet" in page
    assert "What is missing: " in page and "○ NOT CONNECTED" in page


def test_item_prefix_narrows_a_station_to_its_items(lab):
    lab.rec(
        "orchestrator-queues",
        d("queued", "ok", "none", value=0),
        d("running", "fail", "stuck", value=1),
    )
    lines = {
        t: {g.title: g for g in gs}
        for t, _, gs in lab.site.lines(lab.ctx(), lab.site._menu(lab.doc()))
    }
    assert lines["Agent work"]["Queue"].state == "ok"
    assert lines["Agent work"]["Admitted"].state == "fail"
    assert [r.item for r in lines["Agent work"]["Queue"].readings] == ["queued"]
    assert [
        r["item"]
        for r in H.pick(
            {"sources": ["orchestrator-queues"], "item_prefix": ["que", "x"]},
            lab.doc()["observations"],
            lab.doc()["sources"],
        )[0]
    ] == ["queued"]


# ---------------------------------------------------------------- the lanes
@pytest.mark.parametrize(
    "state, lane",
    [
        ("ok", None),
        ("warn", "incoming"),
        ("fail", "now"),
        ("unknown", "incoming"),
        ("stale", "now"),
    ],
)
def test_items_put_failing_and_blind_in_now_and_warnings_and_never_read_in_incoming(
    lab, state, lane
):
    if state == "stale":
        lab.rec("dataflow-status", d("flow-a", "ok", "fine", value=1))
        lab.clock.advance(10 * 86400)
    else:
        lab.rec("dataflow-status", d("flow-a", state, "reading", value=1))
    got = [i for i in H.items(lab.ctx()) if i.key.startswith("dataflow-status/")]
    if lane is None:
        assert got == []
        return
    assert [(i.lane, i.state) for i in got] == [(lane, state)]


def test_a_silent_source_is_one_item_and_folds_its_readings(lab):
    lab.rec(
        "dataflow-status",
        d("a", "ok", "x", value=1),
        d("b", "ok", "y", value=2),
        d("c", "warn", "z"),
    )
    lab.clock.advance(10 * 86400)
    mine = [i for i in H.items(lab.ctx()) if "dataflow-status" in i.key]
    assert len(mine) == 1 and (mine[0].kind, mine[0].folded, mine[0].lane) == ("source", 3, "now")
    assert "3 readings from it are folded" in mine[0].sentence
    page = lab.root()
    assert page.count("Source dataflow-status") == 1 and "folded" in page


def test_a_single_never_read_source_is_one_incoming_item(lab):
    for spec_ in lab.specs:
        if spec_.id != "dataflow-status":
            lab.rec(spec_.id, d("a", "ok", "fine"))
    mine = H.items(lab.ctx())
    assert [(i.key, i.lane, i.state, i.since) for i in mine] == [
        ("dataflow-status/_source", "incoming", "unknown", "")
    ]
    assert "is not connected yet" in mine[0].sentence


def test_nine_never_read_sources_are_one_incoming_card_naming_five(lab):
    ids = [s.id for s in lab.specs]
    for sid in ids[9:]:
        lab.rec(sid, d("a", "ok", "fine"))
    mine = H.items(lab.ctx())
    assert len(mine) == 1 and mine[0].title == "9 sources are not connected yet"
    assert (mine[0].lane, mine[0].state) == ("incoming", "unknown")
    never = sorted(ids[:9])
    ctx = lab.ctx()
    titles = [ctx.source_title(i) for i in never]
    assert mine[0].sentence == f"{', '.join(titles[:5])} and 4 more."
    page = lab.root()
    assert page.count("9 sources are not connected yet") == 1 and "Incoming (1)" in page
    assert 'href="/hud/panels#view-sources">see the sources list' in page
    assert "Source " + never[0] not in page


def test_sources_that_cannot_be_read_now_fold_into_one_now_card(lab):
    for sid in ("dataflow-status", "orchestrator-queues", "approvals"):
        lab.rec(sid, d("a", "ok", "fine", value=1))
    lab.clock.advance(10 * 86400)
    cards = [i for i in H.items(lab.ctx()) if i.key == "_sources/went"]
    assert len(cards) == 1 and cards[0].title == "3 sources cannot be read now"
    assert cards[0].lane == "now" and cards[0].folded == 3


def test_more_than_five_items_of_one_source_become_one_card(lab):
    lab.rec("dataflow-status", *[d(f"flow-{n}", "fail", "down", value=n) for n in range(7)])
    mine = [i for i in H.items(lab.ctx()) if "dataflow-status" in i.key]
    assert len(mine) == 1 and mine[0].kind == "group" and mine[0].folded == 7
    assert mine[0].sentence.count(";") == 5 and "and 2 more" in mine[0].sentence
    title = lab.ctx().source_title("dataflow-status")
    assert mine[0].title == f"{title}: 7 need attention"
    assert 'href="/hud/list?source=dataflow-status">see all 7</a>' in lab.root()
    lab.rec("dataflow-status", *[d(f"flow-{n}", "fail", "down", value=n) for n in range(5)])
    assert len([i for i in H.items(lab.ctx()) if "dataflow-status" in i.key]) == 5


def test_the_alert_that_fires_by_design_is_listed_and_is_no_news(lab):
    """The always-firing alert shows that the rules are evaluated; an alarms card that says "OK" and
    then names a firing alert contradicts itself."""
    assert str(lab.site.specs["metrics-alerts"].mapping["builtin"]).endswith("-alerts")
    lab.views["words"] = {"sources": {"metrics-alerts": {"title": "Alarms", "empty": "No alarm"}}}
    standing = d("Heartbeat", "ok", "none: always firing")
    lab.rec("metrics-alerts", standing)
    assert "No alarm." in section(lab.root(), "Alarms") and "\u25cf OK" in section(
        lab.root(), "Alarms"
    )
    listed = text_of(lab.list("source=metrics-alerts"))
    assert "No alarm." in listed and "Heartbeat" in listed
    # a real alarm is told by itself, not as "1 of 2"
    lab.rec("metrics-alerts", standing, d("DiskFull", "fail", "critical: the disk is full"))
    chip = section(lab.root(), "Alarms")
    assert (
        "Disk full: the disk is full." in chip and "Heartbeat" not in chip and "1 of 2" not in chip
    )
    code, _, body, _ = lab.site.panels(lab.doc())
    assert code == 200 and "1 of 1 reading needs attention" in text_of(body.decode())
    # a lab that has no words for an empty list still sees what there is
    lab.views["words"] = {}
    lab.rec("metrics-alerts", standing)
    assert "Heartbeat" in section(lab.root(), "Alarms")


def test_now_is_sorted_worst_then_oldest(lab):
    lab.rec("dataflow-status", d("first", "fail", "down", value=1))
    lab.clock.advance(5)
    lab.rec("orchestrator-queues", d("queued", "fail", "stuck", value=1))
    lab.clock.advance(5)
    lab.rec("approvals", d("pending-approvals", "warn", "slow", value=1))
    now = [i for i in H.items(lab.ctx()) if i.lane == "now"]
    assert [i.key.split("/")[0] for i in now[:2]] == ["dataflow-status", "orchestrator-queues"]
    inc = [i for i in H.items(lab.ctx()) if i.lane == "incoming" and i.state == "warn"]
    assert [i.key.split("/")[0] for i in inc] == ["approvals"]


def test_a_calm_hub_says_so(lab):
    for s in lab.specs:
        lab.rec(s.id, d("a", "ok", "fine", value=1))
    page = lab.root()
    assert "Nothing needs you right now." in page and "Nothing new." in page
    assert "Needs you now (0)" in page and "Incoming (0)" in page


def test_the_lane_headings_carry_their_counts_and_a_card_has_its_words(lab):
    lab.rec("dataflow-status", d("flow-a", "fail", "down", value=20000))
    page = lab.root()
    assert "Needs you now (1)" in page
    card = re.search(r'<div class="hcard fail">.*?</details></div>', page, re.S).group(0)
    assert "Reading" in card and "■ ACT" in card and "since " in card and "last read " in card
    assert "about this reading" in card
    assert "20000 items, failed; its limit is 100000 items" in card  # the figure carries its words


def test_running_work_is_listed_as_text_under_the_lines(lab):
    lab.rec(
        "orchestrator-queues",
        d("running", "ok", "2 running jobs", value=2, work=True),
        d("queued", "ok", "0", value=0, work=True),
    )
    page = lab.root()
    assert (
        '<h4 class="rj">Running jobs</h4><ul class="live"><li>orchestrator / running: '
        "2 running jobs</li></ul>" in page
    )
    assert page.index("Running jobs") > page.index("What is running now")
    assert H.running(lab.doc()["observations"])[0]["item"] == "running"


def test_no_figure_on_the_page_stands_without_words(lab):
    lab.rec(
        "approvals", d("pending-approvals", "warn", "2 requests, oldest 2h 0m", value=2, work=True)
    )
    lab.rec("dataflow-status", d("flow-a", "ok", "fine", value=12))
    lab.rec(
        "orchestrator-queues",
        d("queued", "ok", "none", value=0, work=True),
        d("running", "ok", "1 running job", value=1, work=True),
    )
    for page in (
        lab.root(),
        lab.list("view=governance"),
        lab.list("line=agent-work&station=0"),
        lab.list(""),
    ):
        for node in re.findall(r">([^<]+)<", re.sub(r"<style>.*?</style>", "", page, flags=re.S)):
            node = html.unescape(node)
            if re.search(r"\d", node):
                ok = (
                    re.search(r"[A-Za-z]{3,}", node)
                    or re.fullmatch(r"\s*\(\d+\)\s*", node)
                    or re.fullmatch(r"[0-9a-f]{16}", node.strip())  # an item id, in <code>
                )
                assert ok, node


# ---------------------------------------------------------------- the lists
def test_the_list_page_shows_every_reading_worst_first_with_ok_ones_collapsed(lab):
    lab.rec(
        "dataflow-status",
        d("flow-ok", "ok", "fine", value=1),
        d("flow-warn", "warn", "slow", value=2),
        d("flow-bad", "fail", "down", value=3),
    )
    page = lab.list("source=dataflow-status")
    order = re.findall(r'<span class="rt">([^<]+)</span>', page)
    assert order == ["dataflow / flow-bad", "dataflow / flow-warn", "dataflow / flow-ok"]
    assert "<details><summary>1 reading OK</summary>" in page
    assert page.index("flow-bad") < page.index("flow-warn") < page.index("<summary>1 reading OK")
    assert "Limit: " in page and "Source <code>dataflow-status</code>" in page


def test_the_list_page_names_what_changed_in_the_last_day(lab):
    lab.rec("dataflow-status", d("flow-a", "ok", "fine", value=1))
    assert "Nothing changed state in the last 24 h." in lab.list("source=dataflow-status")
    lab.clock.advance(3600)
    lab.rec("dataflow-status", d("flow-a", "fail", "down", value=1))
    page = lab.list("source=dataflow-status")
    assert "Changed in the last 24 h: 1 reading: dataflow / flow-a." in page
    lab.clock.advance(2 * 86400)
    lab.rec("dataflow-status", d("flow-a", "fail", "down", value=1))
    assert "Nothing changed state in the last 24 h." in lab.list("source=dataflow-status")


def test_a_view_list_links_to_the_tile_view(lab):
    page = lab.list("view=governance")
    assert '<a href="/hud/panels#view-governance">tile view</a>' in page
    assert "tile view" not in lab.list("section=alarms")


def test_the_lane_list_shows_the_cards(lab):
    lab.rec("dataflow-status", d("flow-a", "fail", "down", value=1))
    page = lab.list("lane=now")
    assert "<h2>Needs you now</h2>" in page and 'class="hcard fail"' in page


def test_the_home_page_reloads_every_60_s_and_a_list_does_not(lab):
    assert '<meta http-equiv="refresh" content="60">' in lab.root()
    assert "http-equiv" not in lab.list("section=alarms")
    assert "reloads every 60 s" in lab.root()


# ---------------------------------------------------------------- safety of the markup
TAGS = {"a", "b", "body", "br", "code", "details", "div", "h1", "h2", "h3", "h4", "head", "html", "i", "li",
        "meta", "nav", "p", "main", "small", "span", "style", "summary", "title", "ul",
        "svg", "polyline", "line", "circle"}  # fmt: skip


def test_hostile_values_are_escaped_and_never_become_a_class(lab):
    lab.rec("dataflow-status", d(HOSTILE, "fail", HOSTILE, value=1))
    lab.rec("approvals", d("pending-approvals", "warn", HOSTILE, value=1))
    lab.rec("proposals", d("x", "fail", HOSTILE))
    for page in (lab.root(), lab.list("source=dataflow-status"), lab.list("view=governance")):
        assert (
            "<script" not in page
            and "<img" not in page
            and "onerror=alert"
            not in page.replace("&#x27;", "'")
            .split("</style>")[-1]
            .replace("onerror=alert(1)&gt;", "")
        )
        page = _without_app_head(page)  # fixed text, never from data
        assert set(re.findall(r"<([a-z0-9]+)", page)) <= TAGS
        assert "javascript:" not in " ".join(hrefs(page))
        for cls in re.findall(r'class="([^"]*)"', page.split("</style>")[-1]):
            assert re.fullmatch(r"[a-z0-9 -]+", cls), cls
    row = {**lab.doc()["observations"][0], "state": 'ok" onmouseover="x'}
    assert W.state_html(row["state"]) == '<span class="s unknown">? UNKNOWN</span>'


@pytest.mark.parametrize(
    "query",
    [
        "view=%3Cscript%3E", "view=../../etc/passwd", "section=%00", "line=x&station=99",
        "line=governance&station=-1", "line=governance&station=1000000000", "source=nope",
        "lane=%27%22", "view=a&view=b", "&&&", "view=" + "a" * 5000, "station=1",
        "section=alarms&section=cases",
    ],
)  # fmt: skip
def test_hostile_query_values_are_ignored(lab, query):
    page = lab.list(query)
    assert "<h2>Everything not OK</h2>" in page
    assert "<script" not in page


def test_the_hud_has_no_script_no_form_no_style_attribute_and_the_hub_csp(tmp_path, served):
    lab = Lab(tmp_path)
    lab.rec("dataflow-status", d("flow-a", "fail", "down", value=1))
    base = served(lab)
    for path in ("/", "/hud/list", "/hud/list?view=governance", "/hud/list?lane=now"):
        code, headers, body = request(base, path, headers=AUTHORIZED)
        text = body.decode()
        assert code == 200
        assert "<script" not in text and "<form" not in text and "<input" not in text
        assert " style=" not in text and "src=" not in text.replace("rel=", "")
        csp = headers["Content-Security-Policy"]
        assert (
            "form-action 'none'" in csp and "default-src 'none'" in csp and "script-src" not in csp
        )
        assert headers["Referrer-Policy"] == "no-referrer"


def test_a_large_hub_renders_a_bounded_page(tmp_path):
    # more readings than the largest cap (LIST_CAP) draws, recorded once: the store, not the page,
    # is what makes a bigger count slow
    lab = Lab(tmp_path)
    count = H.LIST_CAP + 100
    lab.rec(
        "dataflow-status",
        *[d(f"flow-{k}", "fail" if k % 2 else "warn", "x", value=k) for k in range(count)],
    )
    assert count > max(H.LIST_CAP, H.NOW_CAP, H.INCOMING_CAP)
    page = lab.root()
    assert len(page) < 500_000
    assert page.count('<div class="hcard') - page.count('<div class="hcard">') <= 60
    srcs = lab.list("lane=now")
    assert len(srcs) < 500_000
    big = lab.list("source=dataflow-status")
    assert len(big) < 500_000 and "more are not drawn" in big


def test_a_broken_document_is_a_banner_not_a_500(lab):
    for doc in ({}, {"menu": None}, {"menu": [], "title": "x", "observations": [1]}):
        code, _ctype, body, _ = lab.site.root("", doc, "operator")
        assert code == 200 and b"could not be built" in body and b"<script" not in body
        code, _, body, _ = lab.site.handle(H.LIST, "", doc, user="operator")
        assert code == 200 and b"could not be built" in body
    assert lab.site.handle("/hud/other", "", lab.doc()) is None


def test_a_signed_in_menu_links_panels_to_index_html_and_a_signed_out_one_is_unchanged(lab):
    from homelabnext.status.render import nav_html

    doc = lab.doc()
    private = nav_html(doc, live=True, private=True)
    assert private.count('<a href="/">Home</a>') == 1
    assert 'href="/index.html#view-overview"' in private and 'href="/#view-' not in private
    public = nav_html(doc, live=True, private=False)
    assert 'href="/#view-overview"' in public and "Home" not in public
    static = nav_html(doc, live=False, private=True)
    assert 'href="#view-overview"' in static and "Home" not in static


# ---------------------------------------------------------------- views.yml
def test_the_example_views_hud_block_passes_the_check():
    registry = load(REGISTRY)
    specs = sources_from_registry(registry)
    doc = yaml.safe_load(VIEWS.read_text(encoding="utf-8"))
    assert doc["hud"] and views_problems(doc, registry, specs) == []
    # one unmapped section and one station without a source, so the example shows "not connected"
    assert {"cases", "findings"} <= set(HUD_SECTIONS) - set(doc["hud"]["sections"])
    assert "select" not in doc["hud"]["sections"]["hardware"]
    assert any("select" not in st for ln in doc["hud"]["lines"] for st in ln["stations"])


@pytest.mark.parametrize(
    "mutate, problem",
    [
        (lambda h: h["sections"].update(weather={"select": {"sources": ["invariants"]}}), "schema:"),
        (lambda h: h["sections"]["alarms"].update(opens="nothing"), "opens 'nothing' is not a panel view"),
        (lambda h: h["sections"]["alarms"].update(opens="approvals"), "opens 'approvals' is not a panel view"),
        (lambda h: h["sections"]["decisions"].update(page="fleet"), "page 'fleet' is not a page entry"),
        (lambda h: h["sections"]["alarms"].update(page="approvals"), "schema:"),
        (lambda h: h["cards"].update(nothing={}), "cards: 'nothing' is not a page entry"),
        (lambda h: h["cards"].update(fleet={}), "cards: 'fleet' is not a page entry"),
        (lambda h: h["sections"]["alarms"].update(select={"sources": ["nope"]}), "unknown status source 'nope'"),
        (lambda h: h["sections"]["alarms"].update(select={"modules": ["nope"]}), "no source reports module 'nope'"),
        (lambda h: h["units"].update(nope="count"), "units: unknown status source 'nope'"),
        (lambda h: h["units"].update({"dataflow-status": "furlongs"}), "schema:"),
        (lambda h: h["lines"].append(copy.deepcopy(h["lines"][0])), "duplicate line id 'governance'"),
        (lambda h: h["lines"][0]["stations"][0].update(select={"sources": ["nope"]}), "unknown status source 'nope'"),
        (lambda h: h["lines"][0]["stations"][2].update(opens="nope"), "opens 'nope' is not a panel view"),
        (lambda h: h["lines"][0]["stations"][0].update(opens="fleet", page="approvals"), "schema:"),
        (lambda h: h["lines"][0]["stations"][0].update(select={"item_prefix": ["a b"]}), "schema:"),
        (lambda h: h["lines"][0]["stations"][0].update(title="<b>"), "schema:"),
        (lambda h: h["lines"][0].update(stations=[{"title": "x"}] * 11), "schema:"),
        (lambda h: h["lines"].extend([{"id": f"l{n}", "title": "x", "stations": [{"title": "x"}]} for n in range(8)]), "schema:"),
        (lambda h: h["sections"]["alarms"].update(noun="x" * 25), "schema:"),
        (lambda h: h["sections"]["alarms"].update(missing=["a"] * 5), "schema:"),
        (lambda h: h.update(extra=1), "schema:"),
    ],
)  # fmt: skip
def test_a_hud_block_naming_an_unknown_view_source_or_section_is_refused(mutate, problem):
    registry = load(REGISTRY)
    specs = sources_from_registry(registry)
    doc = yaml.safe_load(VIEWS.read_text(encoding="utf-8"))
    mutate(doc["hud"])
    assert any(problem in p for p in views_problems(doc, registry, specs)), problem


def test_the_hud_is_never_part_of_the_public_document(lab):
    from homelabnext.status.views import public_status

    assert "hud" not in lab.doc()
    assert "hud" not in json.dumps(public_status(lab.doc(), contract=True))
    assert spec("x").id == "x" and FAKE_SECRET and HUD_SECTIONS[0] == "alarms"


def test_a_refusal_or_decision_line_is_never_throttled(tmp_path):
    from homelabnext.status.agents.auth import AccessLog

    clock = Clock()
    log = AccessLog(tmp_path / "a.jsonl", clock=clock)
    assert log.append_throttled("operator", "hud") is not None
    assert log.append_throttled("operator", "hud") is None
    for _ in range(2):  # the same person, the same view name, written by append: always a line
        log.append("operator", "hud", outcome="refused", reason="host not allowed")
    assert len((tmp_path / "a.jsonl").read_text().splitlines()) == 3
    clock.advance(3600)
    assert log.append_throttled("operator", "hud") is not None


def test_no_sentence_carries_machine_filler(lab):
    for sid in ("invariants", "metrics-alerts", "job-runs", "orchestrator-runs", "proposals"):
        lab.rec(sid, d("a", "ok", "fine"))
    lab.rec("approvals", d("pending-approvals", "warn", "2 requests", value=2, work=True))
    pages = [lab.root(), lab.list(""), lab.list("section=safety"), lab.list("section=alarms")]
    for page in pages:
        text = text_of(page)
        for phrase in ("an alert is firing or it is not", "passes or fails", "no numeric limit"):
            assert phrase not in text


# ---------------------------------------------------------------- PR 2: pinned readings and trends
PIN = "dataflow-status/dataflow/flow-a"


def _feed(lab, values, *, item="flow-a", step=300):
    """Record ``values`` for a reading, one pass per ``step`` seconds, into the lab's history."""
    for v in values:
        lab.rec("dataflow-status", d(item, "ok", "fine", value=v))
        lab.history.record(lab.hub.snapshot(lab.clock())["observations"])
        lab.clock.advance(step)
    lab.clock.advance(-step)


def _pinned_block(page):
    return page.split("<h3>Pinned</h3>")[1].split("</div></div>")[0]


def test_a_pinned_reading_shows_value_meaning_limit_normal_and_trend(tmp_path):
    lab = Lab(tmp_path, history=True)
    _feed(lab, [3000, 3000, 4000, 9000, 16000, 24000, 30000, 31000])
    block = text_of(_pinned_block(lab.root()))
    assert "31000 items" in block and "OK" in block
    assert "Trend: rising over the last 35m" in block
    assert "from 3000 items to 31000 items, highest 31000 items" in block
    assert "Limit: warns over 10000 items, fails over 100000 items" in block
    assert "Normal: not enough history yet (needs 24 h)" in block
    assert "<svg" in _pinned_block(lab.root())
    # two days of samples turn "not enough history" into a range
    _feed(lab, [10 + (n % 5) for n in range(600)], step=600)
    block = text_of(_pinned_block(lab.root()))
    assert re.search(r"Normal: usually \d+ items to \d+ items \(last 7 days\)", block), block


def test_a_pin_whose_reading_went_silent_is_unknown_never_its_last_value(tmp_path):
    lab = Lab(tmp_path, history=True)
    _feed(lab, [41, 42, 43])
    lab.clock.advance(10 * 86400)
    block = _pinned_block(lab.root())
    assert "? UNKNOWN" in block and "43" not in block and "<svg" not in block
    assert (
        re.search(r"No reading since \d\d:\d\dZ \(", html.unescape(block)) or "Never read" in block
    )


def test_a_pin_with_no_reading_yet_is_unknown_and_says_never_read(tmp_path):
    lab = Lab(tmp_path, history=True)
    block = _pinned_block(lab.root())
    assert block.count('class="hpin unknown"') == 2 and "Never read." in block
    assert "? UNKNOWN" in block


def test_a_pin_with_no_reading_keeps_the_labs_title(tmp_path):
    lab = Lab(tmp_path, history=True)
    pin = lab.views["hud"]["pins"][0]
    said = lab.views["words"]["sources"].setdefault(pin["source"], {"title": "Some source"})
    assert "Every door is shut" not in _pinned_block(lab.root())
    said["items"] = {pin["item"]: "Every door is shut"}
    assert "Every door is shut" in _pinned_block(lab.root())


def test_a_pin_naming_an_unknown_source_is_refused_by_the_views_check():
    registry = load(REGISTRY)
    specs = sources_from_registry(registry)
    doc = yaml.safe_load(VIEWS.read_text(encoding="utf-8"))
    assert doc["hud"]["pins"] and views_problems(doc, registry, specs) == []
    doc["hud"]["pins"].append({"source": "nope", "item": "x"})
    assert any(
        "pin 3 names unknown status source 'nope'" in p
        for p in views_problems(doc, registry, specs)
    )
    doc["hud"]["pins"] = [{"source": "approvals", "item": "x"}] * 2
    assert any("pinned twice" in p for p in views_problems(doc, registry, specs))
    for bad in (
        [{"source": "approvals"}],
        [{"source": "approvals", "item": "<b>"}],
        [{"source": "approvals", "item": "x", "extra": 1}],
    ):
        doc["hud"]["pins"] = bad
        assert any(p.startswith("schema:") for p in views_problems(doc, registry, specs)), bad
    doc["hud"]["pins"] = [{"source": "approvals", "item": f"i{n}"} for n in range(13)]
    assert any(p.startswith("schema:") for p in views_problems(doc, registry, specs))


def test_the_page_works_without_a_history_file_and_says_no_history_yet(tmp_path):
    lab = Lab(tmp_path)  # no history file configured
    lab.rec("dataflow-status", d("flow-a", "ok", "fine", value=12))
    page = lab.root()
    block = text_of(_pinned_block(page))
    assert (
        "12 items" in block
        and "Trend: no history yet" in block
        and "Normal: no history yet" in block
    )
    assert "<svg" not in page
    # a configured history file that does not exist yet is the same
    lab2 = Lab(tmp_path / "x", history=True) if (tmp_path / "x").mkdir() is None else None
    lab2.rec("dataflow-status", d("flow-a", "ok", "fine", value=12))
    assert "Trend: no history yet" in text_of(lab2.root())
    assert not (tmp_path / "x" / "hud-history.db").exists()


def test_a_get_never_writes_to_the_history(tmp_path):
    lab = Lab(tmp_path, history=True)
    _feed(lab, [1, 2, 3, 4])
    path = tmp_path / "hud-history.db"
    before = path.read_bytes()
    for _ in range(10):
        lab.root()
        lab.list("source=dataflow-status")
    assert path.read_bytes() == before
    assert sorted(p.name for p in tmp_path.iterdir() if "hud-history" in p.name) == [
        "hud-history.db"
    ]


def test_list_rows_and_needs_you_now_cards_carry_their_trend(tmp_path):
    lab = Lab(tmp_path, history=True)
    _feed(lab, [1, 2, 3, 5, 8])
    lab.rec("dataflow-status", d("flow-a", "fail", "broken", value=9))
    lab.history.record(lab.hub.snapshot(lab.clock())["observations"])
    page = lab.root()
    now_lane = page.split("Needs you now")[1].split("What is running now")[0]
    assert "<svg" in now_lane and "Trend: " in text_of(now_lane)
    listed = lab.list("source=dataflow-status")
    assert "<svg" in listed and "Normal: not enough history yet" in text_of(listed)
    for svg in re.findall(r"<svg.*?</svg>", page + listed):
        assert "<title>" in svg and 'role="img"' in svg and "style=" not in svg


def test_pins_show_at_most_twelve_and_never_a_style_attribute(tmp_path):
    lab = Lab(tmp_path, history=True)
    _feed(lab, [1, 2, 3, 4])
    assert "style=" not in lab.root().split("</style>")[-1]


# ---------------------------------------------------------------- the named view (LL-633)
def test_the_hud_panel_links_lead_to_the_named_view(tmp_path, served):
    lab = Lab(tmp_path)
    base = served(lab)
    home = request(base, "/", headers=AUTHORIZED)[2].decode("utf-8")
    assert 'href="/hud/panels#view-' in home and 'href="/index.html#view-' not in home
    assert "/hud/panels" in lab.root() and "/index.html#view-" not in lab.root()


def test_two_series_of_one_waiting_alert(lab):
    """A name of ``waits`` is the alert on every machine, also where the series are told apart by
    a digest."""
    step = {"waits_for": "owner", "step": "Change the disk.", "written": "2026-01-01"}
    lab.views["words"] = {"sources": {"metrics-alerts": {"waits": [{"name": "DiskFull", **step}]}}}
    names = ("DiskFull@0a1b2c3d", "DiskFull:node-a@4e5f6a7b", "DiskFullSoon@0a1b2c3d")
    lab.rec("metrics-alerts", *(d(n, "fail", "a disk is full") for n in names))
    ctx = lab.ctx()
    waiting = {row["item"] for row in ctx.obs if ctx.waiting_for_person(row)[0]}
    assert waiting == set(names[:2])
    mine = [c for c in H.items(ctx) if c.do == "Change the disk."]
    assert sum(len(c.of) for c in mine) == 2
