# SPDX-License-Identifier: Apache-2.0
"""The named view (``homelabnext.status.hud_panels``) at ``/index.html`` and ``/hud/panels``: who
gets it, and that every card says in words what it is, how it stands and why."""

from __future__ import annotations

import html
import json
import re

import pytest
from agent_helpers import AUTHORIZED, request
from status_helpers import REGISTRY, VIEWS
from test_hud import FORGED, NOT_VIEWER, WRONG_SECRET, Lab, d, served, text_of  # noqa: F401

from homelabnext import tlp
from homelabnext.registry.model import load
from homelabnext.status import hud as H
from homelabnext.status import hud_panels as P
from homelabnext.status import hud_words as W
from homelabnext.status import load_views, sources_from_registry, views_problems
from homelabnext.status.model import iso
from homelabnext.status.names import Names, guest_names
from homelabnext.status.views import route_ceiling

#: the documentation range, joined here so that no address stands in the file
NET = ".".join(("192", "0", "2"))
SECRETS = ("node-secret.example", "disk is full of private-words")


@pytest.fixture
def lab(tmp_path):
    return Lab(tmp_path)


def _filled(lab):
    """Two named readings that are not OK, one good source, and the rest never read."""
    lab.rec("metrics-alerts", d(SECRETS[0], "fail", SECRETS[1]), d("node-b", "ok", "fine"))
    lab.rec("invariants", d("X-01", "ok", "pass: holds"))
    return lab


def page(lab):
    code, ctype, body, _ = lab.site.panels(lab.doc())
    assert (code, ctype) == (200, "text/html; charset=utf-8")
    return body.decode("utf-8")


def view(body, vid):
    m = re.search(rf'<section id="view-{vid}" .*?</section>', body, re.S)
    assert m, vid
    return m.group(0)


def cards(part):
    """``{title: card html}`` of a part of the page."""
    out = {}
    for chunk in part.split('<div class="hcard ')[1:]:
        title = re.search(r'<b class="t">(.*?)</b>', chunk).group(1)
        out[html.unescape(re.sub(r"<[^>]+>", "", title))] = chunk
    return out


# ---------------------------------------------------------------- who sees the names
def test_index_html_names_everything_for_an_admitted_viewer_and_logs_it(tmp_path, served):  # noqa: F811
    base = served(_filled(Lab(tmp_path)))
    code, headers, body = request(base, "/index.html", headers=AUTHORIZED)
    text = html.unescape(body.decode("utf-8"))
    assert code == 200 and all(s in text for s in SECRETS)
    assert "Metrics and alarms" in text and "Alarms firing now" in text
    assert "withheld from the public view" not in text
    # the menu stays on the page, so that every section of it is the named one
    assert 'href="/index.html#view-modules"' in text and 'href="/hud/panels#' not in text
    assert headers["Cache-Control"] == "no-store"
    lines = [json.loads(x) for x in (tmp_path / "access.jsonl").read_text().splitlines()]
    assert [(e["user"], e["view"]) for e in lines] == [("operator", "index.html")]


@pytest.mark.parametrize(
    "headers", [{}, FORGED, WRONG_SECRET, NOT_VIEWER, {"X-Forwarded-User": "operator"}]
)
def test_index_html_is_the_same_nameless_page_for_everybody_else(tmp_path, served, headers):  # noqa: F811
    lab = _filled(Lab(tmp_path))
    with_hud, without = served(lab), served(lab, hud=False)
    code, _, body = request(with_hud, "/index.html", headers=headers)
    assert code == 200 and body == request(without, "/index.html", headers=headers)[2]
    text = html.unescape(body.decode("utf-8"))
    for secret in (*SECRETS, "Metrics and alarms", "Alarms firing now", "/hud", "metrics-alerts"):
        assert secret not in text, secret
    assert "withheld from the public view" in text


def test_the_ceilings_and_the_public_document_do_not_move(tmp_path, served):  # noqa: F811
    assert route_ceiling("/index.html") == tlp.Label.CLEAR
    assert route_ceiling(H.PANELS) == tlp.Label.RED
    lab = _filled(Lab(tmp_path))
    assert "words" not in lab.doc() and "Metrics and alarms" not in json.dumps(lab.doc())
    base = served(lab)
    anon = request(base, "/status.json")[2]
    assert request(base, "/status.json", headers=AUTHORIZED)[2] == anon
    for secret in SECRETS:
        assert secret.encode() not in anon
    for headers in ({}, FORGED, NOT_VIEWER):
        code, _, body = request(base, H.PANELS, headers=headers)
        assert code == 403 and not any(s.encode() in body for s in SECRETS)


def test_a_failure_to_draw_says_so_and_never_shows_a_calm_page(lab, monkeypatch):
    monkeypatch.setattr(P, "drawers", lambda *a: 1 / 0)
    body = lab.site.panels(lab.doc())[2].decode("utf-8")
    assert "This page could not be built (ZeroDivisionError)" in body and "■ ACT" in body
    assert "● OK" not in body


# ---------------------------------------------------------------- the cards
def test_a_card_has_a_title_one_line_and_the_failing_readings_with_their_reason(lab):
    card = cards(view(page(_filled(lab)), "modules"))["Metrics and alarms"]
    assert card.startswith("fail") and "■ ACT" in card
    assert "Watches every machine and service" in card
    # "node-b" is an alert that fires by design: in the list, in no count
    assert "1 of 1 reading needs attention." in card and "1 OK" not in card
    assert re.search(rf"<b>[^<]*{SECRETS[0]}[^<]*</b></a>: [^<]*{SECRETS[1]}", card)
    assert "node-b" not in card
    lab.rec("invariants", d("X-01", "ok", "pass: holds"), d("X-02", "fail", "fail: broken"))
    checks = cards(view(page(lab), "modules"))["Standing checks"]
    assert "1 of 2 readings needs attention." in checks and "1 OK" in checks


def test_the_cards_put_first_what_needs_the_person_and_last_what_is_not_connected(lab):
    part = view(page(_filled(lab)), "modules")
    live, gone = part.split('<h3 id="not-connected">')
    assert list(cards(live)) == ["Metrics and alarms", "Standing checks"]
    assert "2 parts of the lab: 1 need you now, 1 OK." in live
    missing = cards(gone)
    assert "Scheduled jobs" in missing and "Hardware" in missing
    assert all("○ NOT CONNECTED" in c and "What is missing: " in c for c in missing.values())
    assert "delivered to the hub." in missing["Scheduled jobs"]
    assert "temperature, power and disk metrics" in missing["Hardware"]
    n = len(missing)
    assert gone.startswith(f"Not connected yet ({n})") and f"{n} things are not connected" in live
    assert "UNKNOWN" not in part and "no items" not in part


def test_many_failing_readings_fold_and_none_is_left_out(lab):
    names = [f"node-{i:02d}" for i in range(P.SHOWN + 3)]
    lab.rec("metrics-alerts", *(d(n, "warn", f"slow {n}") for n in names))
    card = cards(view(page(lab), "modules"))["Metrics and alarms"]
    shown, folded = card.split("<details>")
    assert "and 3 more" in folded and shown.count("<li>") == P.SHOWN
    assert all(f"slow {n}" in card for n in names)


def test_the_overview_names_the_reason_and_what_is_not_connected(lab):
    part = view(page(_filled(lab)), "overview")
    assert "2 of 3 readings are OK." in part and "Needs attention (1)" in part
    assert list(cards(part)) == ["Metrics and alarms"]
    assert "Scheduled jobs" in part.split("Not connected yet (")[1]
    assert 'href="#view-modules"' in part


# ---------------------------------------------------------------- "nothing" is three facts
def _fact(lab, sid):
    ctx = lab.ctx()
    s = next(s for s in ctx.sources if s["id"] == sid)
    tag, said = P.source_fact(ctx, s, sum(1 for r in ctx.obs if r["source"] == sid))
    return text_of(tag).strip(), said


def test_never_read_gone_quiet_and_empty_are_told_apart(lab):
    assert _fact(lab, "dataflow-status") == (
        "○ NOT CONNECTED", "Not connected yet: the hub has not tried to read it yet."
    )  # fmt: skip
    lab.rec("job-runs", error="FileNotFoundError: last-run: No such file or directory")
    assert _fact(lab, "job-runs")[1] == (
        "Not connected yet: the records of each host's last job run, delivered to the hub."
    )
    lab.rec("dataflow-status", error="FileNotFoundError: a/b.json: No such file or directory")
    assert "nothing delivers its file yet (a/b.json)" in _fact(lab, "dataflow-status")[1]
    lab.rec("dataflow-status")
    assert _fact(lab, "dataflow-status") == (
        "? UNKNOWN", "Connected, but no data yet. Last read under 1m ago."
    )  # fmt: skip
    # where the lab says what an empty answer means, it is good news
    lab.rec("metrics-alerts")
    tag, said = _fact(lab, "metrics-alerts")
    assert tag == "● OK" and said.startswith("No alarm is firing.")
    # its sibling source was never read: the part is connected, and says which half is not
    card = cards(view(page(lab), "modules"))["Metrics and alarms"]
    assert "Not connected yet: metrics-targets." in card and "NOT CONNECTED" not in card
    stale = next(s for s in lab.specs if s.id == "metrics-alerts").stale_after_s
    began = lab.clock()
    lab.clock.advance(stale + 60)
    tag, said = _fact(lab, "metrics-alerts")
    assert "UNKNOWN" in tag and said.startswith(
        f"No fresh data since {W.stamp_text(lab.clock(), iso(began))}"
    )


def test_a_source_that_fails_now_says_what_the_last_try_said(lab):
    lab.rec("metrics-alerts", d("node-b", "ok", "fine"))
    lab.rec("metrics-alerts", error="TimeoutError: no answer in 5 s")
    said = _fact(lab, "metrics-alerts")[1]
    assert "no answer in 5 s" in said and "Last good reading" in said


def test_a_probe_that_never_answered_is_a_failure_and_not_a_thing_to_connect(lab):
    """``on_error: fail``: that it cannot be reached is the reading, also on the very first try."""
    lab.rec("orchestrator-queues", error="ConnectionError: refused")
    ctx = lab.ctx()
    group = H.make_group(ctx, "q", "Q", {"sources": ["orchestrator-queues"]}, "/x")
    assert (group.state, group.connected) == ("fail", True)
    assert "■ ACT" in group.tag and "No answer yet from orchestrator-queues" in group.sentence
    assert _fact(lab, "orchestrator-queues") == (
        "■ ACT", "No answer yet, every try has failed: refused."
    )  # fmt: skip
    body = page(lab)
    live, gone = view(body, "modules").split('<h3 id="not-connected">')
    assert "refused" in live and "1 need you now" in live and "rchestrator queues" not in gone
    assert "Needs attention (1)" in view(body, "overview")
    assert "1 do not answer" in view(body, "sources")
    one = next(i for i in H.items(ctx) if i.key == "orchestrator-queues/_source")
    assert (one.lane, one.state) == ("now", "fail") and "not connected" not in one.sentence
    # without on_error: fail the hub cannot tell a dead source from one nobody ever delivered
    lab.rec("dataflow-status", error="ConnectionError: refused")
    assert _fact(lab, "dataflow-status")[0] == "○ NOT CONNECTED"


def test_a_filter_that_matches_nothing_never_borrows_the_good_news_of_an_empty_answer(lab):
    lab.rec("metrics-alerts", d("DiskFull:db1", "fail", "full"))
    select = {"sources": ["metrics-alerts"], "item_prefix": ["NodeDown"]}
    group = H.make_group(lab.ctx(), "a", "A", select, "/x")
    assert group.state == "unknown" and "No alarm" not in group.sentence
    lab.rec("metrics-alerts")  # now the answer itself is empty
    group = H.make_group(lab.ctx(), "a", "A", select, "/x")
    assert (group.state, group.sentence) == ("ok", "No alarm is firing.")


def test_a_red_line_says_since_when_and_prefers_the_alerts_own_time(lab):
    lab.rec("invariants", d("X-01", "fail", "too old"))
    began = lab.clock()
    lab.rec(
        "metrics-alerts", d("DiskFull:db1", "fail", "critical: full (since 2026-01-01T02:03:04Z)")
    )
    lab.clock.advance(120)
    part = view(page(lab), "modules")
    assert f"since {W.stamp_text(lab.clock(), iso(began))}" in part and "(2m ago)" in part
    assert "since 2026-01-01 02:03Z (" in part and "2026-01-01T02:03:04Z" not in part


def test_the_sources_panel_is_a_worded_list_with_no_table(lab):
    part = view(page(_filled(lab)), "sources")
    assert "<table" not in part and "Alarms firing now" in part
    n, never = len(lab.specs), len(lab.specs) - 2
    assert f"The hub reads {n} sources: 2 answer, {never} not connected yet." in part
    assert "id <code>metrics-alerts</code>" in part


# ---------------------------------------------------------------- words are data
def test_a_module_without_words_is_named_from_its_id_and_described_by_its_source(lab):
    lab.views.pop("words")
    lab.rec("invariants", d("X-01", "ok", "fine"))
    card = cards(view(page(lab), "modules"))["Invariants"]
    what = next(s.what for s in lab.specs if s.id == "invariants")
    assert html.escape(what) in card
    assert W.humanize("job-runs_x") == "Job runs x"


def test_words_for_an_unknown_module_or_source_are_refused():
    registry = load(REGISTRY)
    specs = sources_from_registry(registry)
    views = load_views(VIEWS, registry, specs)
    assert views_problems(views, registry, specs) == []
    views["words"]["modules"]["nothing"] = {"title": "t", "what": "w"}
    views["words"]["sources"]["no-such"] = {"title": "t"}
    assert views_problems(views, registry, specs) == [
        "words modules: no source reports module 'nothing'",
        "words sources: unknown status source 'no-such'",
    ]
    views["words"] = {"modules": {"invariants": {"title": "<b>x</b>", "what": "w"}}}
    assert any(p.startswith("schema: words/") for p in views_problems(views, registry, specs))


def test_hostile_text_in_a_reading_is_escaped(lab):
    lab.rec("metrics-alerts", d("node-a", "fail", "<script>alert(1)</script>"))
    assert "<script>" not in page(lab) and "&lt;script&gt;" in page(lab)


# ---------------------------------------------------------------- names for ids
def test_an_item_the_source_names_only_by_id_gets_the_labs_title(lab):
    lab.rec("invariants", d("some-module/one-check", "fail", "2 open"), d("X-02", "fail", "3 open"))
    unnamed = "<b>Check failed: some-module/one-check</b></a>: 2 open"
    assert unnamed in view(page(lab), "modules")
    said = lab.views["words"]["sources"].setdefault("invariants", {"title": "Checks"})
    said["items"] = {"some-module/one-check": "Every door is shut"}
    lab.site.names = Names(criteria=lambda: {"X-02": "From the register"})
    text = text_of(view(page(lab), "modules"))
    assert "Every door is shut (some-module/one-check)" in text
    assert "failed: some-module/one-check" not in text and "From the register (X-02)" in text


def test_names_replace_only_what_they_know():
    names = Names(
        guests={101: "web-01"},
        hosts={f"{NET}.10": "node-a", f"{NET}.1": "gate"},
        criteria=lambda: {"X-01": "Backups are fresh"},
    )
    crit = names.criteria()
    assert names.label("vm/101", crit) == "web-01" and names.label("vm/102", crit) is None
    assert names.label("X-01", crit) == "Backups are fresh"
    assert names.label(f"{NET}.10:9100", crit) == "node-a"
    assert names.label(f"{NET}.10:8080", crit) == "node-a:8080"
    assert names.text(f"{NET}.100 and 1{NET}.1 stay, {NET}.1 goes") == (
        f"{NET}.100 and 1{NET}.1 stay, gate goes"
    )
    assert names.label("plain", crit) is None

    def broken():
        raise OSError("gone")

    assert Names(criteria=broken).criteria() == {} == Names(broken=broken).broken()


def test_serve_hands_the_page_the_names_of_the_registry_and_the_register(tmp_path):
    from homelabnext.status import cli
    from homelabnext.status.registers import RegistersSite

    registry = load(REGISTRY)
    host = next(iter(registry.hosts.values()))
    (tmp_path / "invariants.yml").write_text(
        "criteria:\n- {id: X-01, title: Backups are fresh, statement: s, evidence: manual}\n"
    )
    names = cli._names(registry, None, RegistersSite(tmp_path, clock=lambda: 0.0))
    crit = names.criteria()
    assert names.label("X-01", crit) == "Backups are fresh"
    assert names.label(f"{host.address}:9100", crit) == host.name
    assert cli._names(registry, None, None).criteria() == {}


def test_guest_names_leave_out_a_number_two_guests_share(tmp_path, monkeypatch):
    class G:
        def __init__(self, name, vmid):
            self.id, self.raw = f"guest:{name}", {"placement": {"vmid": vmid}}

    import homelabnext.compute.loader as loader

    guests = [G("a", 101), G("b", 102), G("c", 102), G("d", None)]
    monkeypatch.setattr(loader, "load_guests", lambda _d: (guests, []))
    assert guest_names(tmp_path) == {101: "a"}
    assert guest_names(None) == {}
    monkeypatch.undo()
    assert guest_names(tmp_path / "missing") == {}


def test_an_item_that_is_its_own_text_as_an_id_is_shown_as_the_text(lab):
    lab.site.names = Names(hosts={f"{NET}.10": "node-a"})
    text = f"Two devices use the address {NET}.10, check both."
    item = re.sub(r"[^A-Za-z0-9._:/@-]+", "-", text)
    lab.rec("metrics-targets", d(item, "fail", text))
    part = view(page(lab), "modules")
    assert "<b>Two devices use the address node-a, check both</b>" in part
    assert "Two-devices-use" not in text_of(part)


def test_a_shortened_line_never_names_another_host():
    """Cut after 40 characters, the address of node-b reads as the address of node-a."""
    names = Names(hosts={f"{NET}.1": "node-a", f"{NET}.10": "node-b"})
    pad = "x" * (40 - len(f" {NET}.1"))
    row = {"source": "s", "module": "m", "item": "i", "state": "fail",
           "summary": f"{pad} {NET}.10 today"}  # fmt: skip
    r = W.reading(row, None, W.Limit("count", 1, 2), now=0.0, text=names.text)
    assert "node-a" not in r.short + r.sentence and "node-b today" in r.sentence


def test_a_guest_a_host_and_a_criterion_are_named_on_the_page(lab):
    lab.site.names = Names(
        hosts={f"{NET}.10": "node-a"}, criteria=lambda: {"X-01": "Backups are fresh"}
    )
    lab.rec("invariants", d("X-01", "fail", "fail at 2026-01-01T00:00:00Z: 30 h old"))
    lab.rec("metrics-alerts", d(f"DiskFull:{NET}.10:9100@0a1b2c3d", "fail", "critical: full"))
    part = view(page(lab), "modules")
    assert "<b>Check failed: Backups are fresh (X-01)</b></a>: 30 h old" in part
    assert NET not in text_of(part)  # a link keeps the item's id


@pytest.mark.parametrize(
    "item, name",
    [
        ("DiskFull:db1", "Disk full (db1)"),
        ("NodeDown", "Node down"),
        ("CTIFeedLate:a@0a1b2c3d", "CTI feed late (a)"),
    ],
)
def test_an_alert_is_named_in_words(item, name):
    assert W.alert_name(item) == name


@pytest.mark.parametrize(
    "summary, item, said",
    [
        ("pass at 2026-01-01T00:00:00Z: count = 0", "X-01", "count = 0"),
        ("[exit 1] FAIL m/check 7 of 9", "m/check", "7 of 9"),
        ("critical: disk full", "a", "disk full"),
        ("plain", "a", "plain"),
    ],
)
def test_a_reason_loses_only_the_machine_words(summary, item, said):
    assert W.plain_reason(summary, item) == said


def test_two_sources_that_report_the_same_thing_say_which_one(lab):
    ctx = lab.ctx()
    twin = [
        W.reading({"source": s, "module": "m", "item": "vm/101", "state": "fail", "summary": "old"},
                  None, W.Limit(None), now=ctx.now)
        for s in ("metrics-alerts", "job-runs")
    ]  # fmt: skip
    one, two = P._reasons(ctx, twin, True).split("</li>")[:2]
    assert "Alarms firing now</div>" in one + two and "Scheduled jobs</div>" in one + two
    assert "source=metrics-alerts&amp;" in one and "source=job-runs&amp;" in two
    # the card of one source alone does not name it behind each line
    assert "Alarms firing now" not in P._reasons(ctx, twin[:1], False)


def test_a_check_that_does_not_hold_leads_with_what_is_wrong_on_every_page(lab):
    lab.site.names = Names(
        criteria=lambda: {"X-01": "Every disk has a spare"},
        broken=lambda: {"X-01": "{n} disk(s) without a spare"},
    )
    lab.rec("invariants", d("X-01", "fail", "fail: [exit 1] count(bad) = 3 (want eq 0)"))
    behind = "Check: Every disk has a spare (X-01)"
    assert f"<b>3 disks without a spare</b></a>. {behind}" in view(page(lab), "modules")
    for body in (lab.list("source=invariants"), lab.list("source=invariants&item=X-01")):
        said = text_of(body)
        assert said.index("3 disks without a spare") < said.index(behind)
        assert "found, none expected" not in said
    lab.rec("invariants", d("X-01", "ok", "pass: count(bad) = 0 (want eq 0)"))
    assert "without a spare" not in lab.list("source=invariants")
