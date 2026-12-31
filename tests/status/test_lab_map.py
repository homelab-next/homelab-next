# SPDX-License-Identifier: Apache-2.0
"""The lab map page (``homelabnext.status.lab_map``) and which machine a reading is about
(``lab_map_places``).  Every machine here is invented."""

from __future__ import annotations

import html
import json
import math
import re
import threading
import types

import pytest
import yaml
from agent_helpers import AUTHORIZED, front_door, request
from status_helpers import REGISTRY as EXAMPLE
from status_helpers import VIEWS, Clock, spec

from homelabnext.registry.model import loads
from homelabnext.state import StateStore
from homelabnext.status import Draft, SourceResult, StatusHub, build_status, load_views
from homelabnext.status import lab_map as L
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.hud import HudSite
from homelabnext.status.lab_map_places import Places
from homelabnext.status.products import ALERTS_BUILTIN
from homelabnext.status.send_site import Sent
from homelabnext.status.serve import LOOPBACK, make_server
from homelabnext.status.views import ViewsError, _page_available

#: the start of the example registry's second documentation range
NET = "198.51.100."


def _registry():
    """The example registry, three of its hosts under the names this test draws."""
    doc = yaml.safe_load(EXAMPLE.read_text())
    names = {"mon-core": "core-a", "lake-core": "data-b", "bus-core": "node-c"}
    doc["hosts"] = {names.get(k, k): v for k, v in doc["hosts"].items()}
    for svc in doc["services"].values():
        svc["host"] = names.get(svc["host"], svc["host"])
    doc["services"]["lake-catalog"].update(public_hostname="lake.example.test", auth="own")
    return loads(yaml.safe_dump(doc))


SPECS = [
    spec("up", service="metrics", capability="metrics", mapping={"state": "status"}),
    spec("jobs", service="status-hub", capability="status-hub"),
    spec("guests", service="status-hub", capability="status-hub"),
    spec("catalog", service="lake-catalog", capability="lake-catalog"),
    spec("alerts", service="metrics", mapping={"state": "status", "details": {"host": "host"}}),
    spec(
        "named-alerts",
        service="metrics",
        mapping={"builtin": ALERTS_BUILTIN, "item": "instance"},
    ),
    spec(
        "ups",
        service="status-hub",
        capability="status-hub",
        power={"ups": "u1", "feeds": {"devices": ["core-a", "node-c"], "guests": []}},
    ),
    spec("sensor", service="status-hub", capability="status-hub"),
]
MACHINES = ["core-a", "data-b", "node-c", "app-01", "later-01"]
LAYOUT = {
    "schema": "homelabnext.status.lab-map/1",
    "title": "Test map",
    "measured_by": ["up"],
    "groups": [
        {
            "title": "Front",
            "network": "net-a",
            "machines": [
                {"name": "core-a", "programs": ["Broker"]},
                {"name": "app-01", "short": "app", "about": "An app"},
            ],
        },
        {
            "title": "Data",
            "machines": [
                {"name": "data-b"},
                {"name": "node-c"},
                {"name": "later-01", "planned": True},
            ],
        },
    ],
    "places": {"sensor": ["node-c"], "guests/odd": []},
    "notes": [{"machine": "node-c", "without": "jobs", "text": "Reports no scheduled jobs yet"}],
}


@pytest.fixture(scope="module")
def registry():
    return _registry()


@pytest.fixture
def places(registry):
    return Places(registry, SPECS, MACHINES, guests={101: "app-01"}, said=LAYOUT["places"])


@pytest.mark.parametrize(
    "source, item, on",
    [
        ("up", "core-a", ("core-a",)),
        ("up", NET + "40", ("data-b",)),
        ("up", f"{NET}40:{9100}", ("data-b",)),
        ("up", f"http://{NET}50:{8006}/api", ("node-c",)),
        ("up", "https://lake.example.test/health@0123abcd", ("data-b",)),
        ("up", ".".join(("lake-catalog", "svc", "example", "internal")) + ":8181", ("data-b",)),
        ("up", "app-01@0123abcd", ("app-01",)),
        ("jobs", "timer:backup/nightly@data-b", ("data-b",)),
        ("jobs", "timer:backup/nightly@data-b/never-ran", ("data-b",)),
        ("jobs", "cron:x/y@node-c@0123abcd", ("node-c",)),
        ("jobs", "node-c/sda", ("node-c",)),
        ("jobs", "host/app-01", ("app-01",)),
        ("jobs", "vm/101", ("app-01",)),
        ("jobs", "vm/999", ()),  # no guest of that number
        ("jobs", "timer:x@gone-host", ()),  # a machine that is not on the map
        ("guests", "app-01", ("app-01",)),
        ("guests", "odd", ()),  # the layout's word for one reading comes first
        ("catalog", "analytics.table", ("data-b",)),  # the service that declares the source
        ("jobs", "no-machine-in-it", ()),  # the hub's own source says nothing of its machine
        ("named-alerts", "Watchdog", ("core-a",)),
        ("named-alerts", f"DiskFull:{NET}40:{9100}", ("data-b",)),
        ("sensor", "capture-loss", ("node-c",)),
        ("ups", "u1", ("core-a", "node-c")),
        ("not-a-source", "core-a", ()),
    ],
)
def test_where_a_reading_stands(places, source, item, on):
    assert places.of(source, item) == on


def test_an_alert_stands_where_its_event_says_and_nowhere_else(places):
    assert places.of("alerts", "rule-1", {"host": "data-b"}) == ("data-b",)
    assert places.of("alerts", "rule-1", {"host": NET + "50"}) == ("node-c",)
    assert places.of("alerts", "rule-1", {"host": "stranger"}) == ()
    assert places.of("alerts", "rule-1", None) == ()  # never the alerting service's own machine


class Lab:
    def __init__(self, tmp_path, registry, layout=LAYOUT):
        self.clock = Clock()
        self.views = load_views(VIEWS)
        self.registry = registry
        self.hub = StatusHub(
            SPECS, StateStore(tmp_path / "state.json", clock=self.clock), clock=self.clock
        )
        self.hud = HudSite(self.views, SPECS, clock=self.clock)
        self.hud.details = self.hub.details
        path = tmp_path / "layout.yml"
        path.write_text(yaml.safe_dump(layout))
        self.site = L.LabMapSite(path, self.hud, registry, guests={101: "app-01"})

    def rec(self, source, *drafts, error=None):
        self.hub.record(SourceResult(source, tuple(drafts), error=error))

    def doc(self):
        return build_status(
            self.hub.snapshot(), self.views, self.registry, SPECS, approvals=True, lab_map=True
        )

    def healthy(self):
        self.rec("up", *[d(n) for n in ("core-a", "data-b", "node-c", "app-01")])
        for s in ("jobs", "guests", "catalog", "alerts", "named-alerts", "ups", "sensor"):
            self.rec(s, d(f"{s}-ok"))

    def page(self, query=""):
        code, ctype, body, headers = self.site.handle(L.ROUTE, query, self.doc())
        assert (code, ctype) == (200, L.HTML)
        assert headers["Content-Security-Policy"] == L.CSP
        return body.decode("utf-8")

    def lights(self):
        return {n: x.level for n, x in self.site.board(self.doc()).lights.items()}


def d(item, state="ok", summary="fine", **kw):
    return Draft(item, state, summary, **kw)


@pytest.fixture
def lab(tmp_path, registry):
    return Lab(tmp_path, registry)


def words(page):
    bare = re.sub(r"<style>.*?</style>", "", page, flags=re.S)
    return html.unescape(re.sub(r"<[^>]+>", " ", bare))


def drawn(page, machine):
    """The light on the map of one machine: its level, or None."""
    wedge = re.search(rf'<a class="wedge[^>]*data-machine="{machine}".*?</a>', page, re.S)
    assert wedge, machine
    light = re.search(r'data-light="([a-z]*)"', wedge[0])
    return light[1] if light else None


# ---------------------------------------------------------------- the four "done when" points
def test_an_alert_lights_only_the_machine_it_names_and_goes_out_when_it_clears(lab):
    lab.healthy()
    before = lab.lights()
    assert before == {
        "core-a": "fine",
        "app-01": "fine",
        "data-b": "fine",
        "node-c": "fine",
        "later-01": "",
    }
    assert "Nothing is wrong right now." in lab.page()
    lab.rec("alerts", d("t", "fail", "Test alert", details={"host": "data-b"}))
    assert lab.lights() == {**before, "data-b": "alert"}
    page = lab.page()
    assert drawn(page, "data-b") == "alert" and drawn(page, "core-a") == "fine"
    assert page.count('class="light alert"') == 1 and "Test alert" in words(page)
    lab.rec("alerts")  # the alert clears
    assert lab.lights() == before
    assert "Nothing is wrong right now." in lab.page()


def test_a_machine_whose_measurements_stop_becomes_a_question_mark(lab):
    lab.healthy()
    lab.clock.advance(600)  # every reading is now older than it may be
    for s in ("jobs", "guests", "catalog", "alerts", "named-alerts", "ups", "sensor"):
        lab.rec(s, d(f"{s}-ok"))
    lights = lab.lights()
    assert {lights[n] for n in ("core-a", "data-b", "node-c", "app-01")} == {"silent"}
    assert drawn(lab.page(), "data-b") == "silent"


def test_a_series_that_vanishes_is_a_question_mark_though_other_readings_are_fine(lab):
    lab.healthy()
    lab.rec("up", d("core-a"), d("node-c"), d("app-01"))  # data-b is no longer listed
    assert lab.lights()["data-b"] == "silent"
    page = lab.page()
    assert "No measurement of it reaches the hub" in words(page)
    assert "1 without a reading" in words(page)


def test_nothing_is_dropped_every_reading_is_on_a_machine_or_the_whole_lab(lab):
    lab.healthy()
    lab.rec("jobs", d("timer:x@gone-host", "fail", "it failed"), d("vm/101"), d("nothing", "warn"))
    lab.rec("alerts", d("t", "warn", "somewhere", details={"host": "stranger"}))
    doc = lab.doc()
    board = lab.site.board(doc)
    silent = [
        s
        for s in doc["sources"]
        if s["state"] != "ok" and not any(o["source"] == s["id"] for o in doc["observations"])
    ]
    assert len(board.rows) == len(doc["observations"]) + len(silent)
    assert len({r.key for r in board.rows}) == len(board.rows)
    everything = lab.page("readings=all")
    shown = re.findall(r'class="reading [a-z]+" data-key="([^"]*)"', everything)
    assert {html.unescape(k) for k in shown} == {r.key for r in board.rows}
    on = sum(bool(r.machines) for r in board.rows)
    total = f"{len(board.rows)} readings: {on} on machines, {len(board.whole)} under Whole lab."
    assert total in words(lab.page()) and total in words(everything)
    whole = everything.split('<section id="whole">')[1]
    assert "gone-host" in whole or "it failed" in whole


def test_a_source_that_cannot_be_read_is_shown_and_never_healthy(lab):
    lab.rec("up", d("core-a"))
    board = lab.site.board(lab.doc())
    missing = [r for r in board.rows if r.key.endswith("/_source")]
    assert {r.source for r in missing} == {s.id for s in SPECS} - {"up"}
    assert all(r.level == "silent" for r in missing)
    assert lab.lights()["data-b"] == "silent"  # the catalog was never read
    assert lab.lights()["app-01"] == "never"
    assert "Never measured, so nobody knows: app-01." in words(lab.page())


# ---------------------------------------------------------------- the rules of a light
def test_the_worst_light_wins_and_the_list_says_how_many_more(lab):
    lab.healthy()
    lab.rec(
        "jobs",
        d("a@data-b", "warn", "slow"),
        d("b@data-b", "fail", "broke"),
        d("c@data-b", "warn", "slower"),
    )
    assert lab.lights()["data-b"] == "alert"
    assert "broke (+2 more)" in words(lab.page())


def test_unknown_never_looks_healthy_and_a_warning_outranks_it(lab):
    lab.healthy()
    lab.rec("jobs", d("b@data-b", "unknown"))
    assert lab.lights()["data-b"] == "silent"
    lab.rec("jobs", d("a@data-b", "warn", "slow"), d("b@data-b", "unknown"))
    assert lab.lights()["data-b"] == "warning"
    assert drawn(lab.page(), "data-b") == "warning"


def test_a_warning_shows_on_a_machine_that_nothing_measures(lab):
    lab.healthy()
    lab.rec("up", d("core-a"), d("node-c"), d("app-01"))  # data-b's measurement is gone
    lab.rec("jobs", d("a@data-b", "warn", "the clean-up failed"))
    assert lab.lights()["data-b"] == "warning"
    assert "1 warning" in words(lab.page()) and "the clean-up failed" in words(lab.page())


def test_an_alert_that_names_its_subject_stands_there(places):
    """``instance`` is the machine that measures; the ``host`` label is what it is about."""
    item = f"CleanUpFailed:{NET}40:9100"
    assert places.of("named-alerts", item) == ("data-b",)
    assert places.of("named-alerts", item, {"host": "node-c"}) == ("node-c",)
    assert places.of("named-alerts", item, {"host": "stranger"}) == ("data-b",)


def test_the_list_of_what_has_no_reading(lab):
    lab.healthy()
    lab.rec("up", d("core-a"), d("node-c"), d("app-01"))
    code, _ctype, body, _headers = lab.site.handle(L.ROUTE, "readings=silent", lab.doc())
    page = words(body.decode())
    assert code == 200 and "Without a reading" in page
    assert "data-b" in page and "No measurement of it reaches the hub" in page


def test_every_light_has_its_own_shape():
    shapes = {level: L.lamp(level) for level in ("alert", "warning", "silent", "fine")}
    assert len({re.sub(r' class="[^"]*"', "", s) for s in shapes.values()}) == 4
    assert "?" in shapes["silent"] and "?" in L.lamp("never")


def test_a_light_never_covers_the_name_of_its_machine(lab):
    """A red light has a glow of 20 units around its middle; the name begins behind it."""
    lab.healthy()
    lab.rec("alerts", d("t", "fail", "Test alert", details={"host": "data-b"}))
    wedge = re.search(r'<a class="wedge[^>]*data-machine="data-b".*?</a>', lab.page(), re.S)[0]
    spot = r"translate\((-?[\d.]+) (-?[\d.]+)\)"
    name = re.search(r'class="name wide"[^>]*' + spot, wedge)
    light = re.search(r'class="lamp alert[^>]*' + spot, wedge)
    gap = math.dist([float(x) for x in name.groups()], [float(x) for x in light.groups()])
    assert gap > 20


def test_a_new_red_pulses_for_one_minute_and_not_for_reduced_motion(lab):
    lab.healthy()
    lab.rec("jobs", d("b@data-b", "fail"))
    assert 'class="lamp alert fresh p60"' in lab.page()
    lab.clock.advance(33)
    assert 'class="lamp alert fresh p30"' in lab.page()
    lab.clock.advance(30)
    assert "fresh" not in lab.page().split("</style>")[1]
    css = L._CSS
    stop = "@media (prefers-reduced-motion:reduce){.lamp.fresh{animation:none}}"
    assert stop in css and css.index(stop) > css.index(".p60{")


def test_the_page_has_no_form_button_script_or_outside_resource(lab):
    lab.healthy()
    lab.rec("jobs", d("b@data-b", "fail"))
    for page in (lab.page(), lab.page("readings=all"), lab.page("machine=data-b")):
        assert not re.search(r"<(form|button|input|select|textarea|script|img|iframe)\b", page)
        assert " style=" not in page
        assert not re.search(r'(href|src)="(https?:)?//', page)
    assert "default-src 'none'" in L.CSP and "form-action 'none'" in L.CSP
    assert "unsafe" not in L.CSP and "script-src" not in L.CSP


def test_what_a_reading_says_is_escaped(lab):
    lab.healthy()
    lab.rec("jobs", d("<b>x@data-b", "fail", "<script>alert(1)</script>"))
    page = lab.page()
    assert "<script" not in page and "<b>x" not in page


def test_one_machines_page_and_the_note_of_what_is_not_seen(lab):
    lab.healthy()
    page = words(lab.page("machine=app-01"))
    assert "An app" in page and "1 reading, light: no problem read" in page
    assert "Reports no scheduled jobs yet" in words(lab.page())
    lab.rec("jobs", d("a@node-c"))
    assert "Reports no scheduled jobs yet" not in words(lab.page())
    assert "There is no machine nope on the map" in words(lab.page("machine=nope"))


class FakeSender:
    def __init__(self, sent=None, fails=False):
        self.sent = sent or {}
        self.fails = fails

    def ready(self):
        return False

    def look(self, now, viewer=""):
        return lambda key: self.sent[key][0] if key in self.sent else None

    def last_sent(self):
        if self.fails:
            raise OSError("unreadable")
        return {k: at for k, (_sent, at) in self.sent.items()}


def test_an_agent_is_named_only_where_one_was_sent(lab):
    lab.healthy()
    lab.rec("jobs", d("b@data-b", "fail", "broke"), d("c@node-c", "fail", "also"))
    key = next(r.key for r in lab.site.board(lab.doc()).rows if "b@data-b" in r.key)
    assert words(lab.page()).count("No agent on record there") == 2
    lab.hud.sender = FakeSender({key: (Sent("working", "host-health"), lab.clock() - 300)})
    page = words(lab.page())
    assert "host-health was sent, 5 min ago" in page
    assert page.count("No agent on record there") == 1
    assert "repaired" not in page and "fixed" not in page
    lab.hud.sender = FakeSender({key: (Sent("offer", "host-health"), lab.clock() - 300)})
    assert "was sent" not in words(lab.page())  # it went for an earlier failure
    lab.hud.sender = FakeSender(fails=True)
    assert "What was sent cannot be read" in words(lab.page())


# ---------------------------------------------------------------- the layout and the switch
def test_the_example_layout_has_every_host_of_the_example_registry():
    layout = L.load_layout(EXAMPLE.parent / "status" / "lab_map.yml")
    hosts = {h.name for h in loads(EXAMPLE.read_text()).hosts.values()}
    assert {m.name for m in layout.machines if not m.planned} == hosts


@pytest.mark.parametrize(
    "change, said",
    [
        (lambda x: x["groups"][1]["machines"].append({"name": "core-a"}), "more than once"),
        (lambda x: x["places"].update({"sensor": ["nobody"]}), "not on it"),
        (lambda x: x.update(extra=1), "extra"),
    ],
)
def test_a_layout_that_cannot_be_used_is_said_and_draws_nothing(tmp_path, registry, change, said):
    layout = json.loads(json.dumps(LAYOUT))
    change(layout)
    lab = Lab(tmp_path, registry, layout)
    assert lab.site.layout is None and said in lab.site.error
    assert "The map cannot be drawn" in words(lab.page())


def test_without_a_layout_the_page_does_not_exist():
    assert not _page_available(
        "lab-map", agents=None, strategy=False, baselines=False, approvals=True
    )
    assert _page_available(
        "lab-map", agents=None, strategy=False, baselines=False, approvals=True, lab_map=True
    )


def test_the_menu_entry_must_be_private(tmp_path):
    doc = yaml.safe_load(VIEWS.read_text())
    entry = next(m for m in doc["menu"] if m.get("panel") == "lab-map")
    entry.pop("group")
    path = tmp_path / "views.yml"
    path.write_text(yaml.safe_dump(doc))
    with pytest.raises(ViewsError):
        load_views(path)


@pytest.fixture
def served(tmp_path, lab):
    servers = []

    def start(*, with_map=True):
        fd = front_door(tmp_path)
        store = ActivityStore(tmp_path / f"a{len(servers)}.db", clock=lab.clock)
        srv = make_server(
            lab.doc,
            agents=AgentSite(store, front_door=fd, clock=lab.clock),
            hud=lab.hud,
            lab_map=lab.site if with_map else None,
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


def test_a_visitor_who_is_not_signed_in_gets_no_machine_and_no_alert(lab, served):
    lab.healthy()
    lab.rec("alerts", d("t", "fail", "Secret-words", details={"host": "data-b"}))
    base = served()
    forged = {"X-Auth-Request-Preferred-Username": "operator"}
    for headers in ({}, forged, {**AUTHORIZED, "X-Auth-Request-Groups": "staff"}):
        for path in ("/lab-map", "/lab-map?readings=all", "/lab-map?machine=data-b"):
            code, _headers, body = request(base, path, headers=headers)
            assert code in (401, 403, 404), (path, headers, code)
            assert b"data-b" not in body and b"Secret-words" not in body
    code, headers, body = request(base, "/lab-map", headers=AUTHORIZED)
    assert code == 200 and b"Secret-words" in body and b"data-b" in body
    assert headers["Content-Security-Policy"].startswith(L.CSP)
    assert "script-src" not in headers["Content-Security-Policy"]
    assert headers["Cache-Control"] == "no-store"
    assert request(served(with_map=False), "/lab-map", headers=AUTHORIZED)[0] == 404
    assert request(base, "/lab-map", headers=AUTHORIZED, method="POST")[0] in (404, 405, 501)


CHECKS = spec(
    "checks",
    service="status-hub",
    capability="status-hub",
    mapping={"builtin": "invariants-results"},
)


@pytest.mark.parametrize(
    "evidence, on",
    [
        ("1 container off its pin: node-c web-1", ("node-c",)),
        ("job@Data-B and core-a are late.", ("data-b", "core-a")),
        ("late: core-a, data-b, node-c, app-01", ()),  # more than three: the whole lab's
        ("nothing was found", ()),
        ("node-c-02 and /etc/node-c/conf and node-c.yml differ", ()),
        ("core-a differs from data-b, unlike before", ()),
        ("node-c is ok, core-a is not", ()),
        ("node-c is late. Newest row now: core-a 19 min", ("node-c",)),
    ],
)
def test_a_check_stands_on_the_machine_its_finding_names(registry, evidence, on):
    places = Places(registry, [CHECKS], MACHINES)
    assert places.of("checks", "K-1", evidence=evidence) == on


def test_the_sites_word_for_a_check_goes_before_its_finding(registry):
    places = Places(registry, [CHECKS], MACHINES, said={"checks/K-1": ["app-01"]})
    assert places.of("checks", "K-1", evidence="node-c is late") == ("app-01",)


@pytest.mark.parametrize(
    "evidence",
    [
        "2 off: box-a, box-b and 3 more",
        ("off: box-a, box-b " + "x" * 300)[:300],
        # the count is larger than the list: cut without a word
        "8 under 99 of 100 hourly checks: box-a, box-b, c, d, e. Now: 0",
    ],
)
def test_a_list_that_is_not_said_whole_names_no_machine(evidence):
    registry = types.SimpleNamespace(hosts={}, services={}, non_primary={})
    places = Places(registry, (), ("box-a", "box-b"))
    assert places.in_evidence("2 off: box-a, box-b") == ("box-a", "box-b")
    assert places.in_evidence(evidence) == ()
