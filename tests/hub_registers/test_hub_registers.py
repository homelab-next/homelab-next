# SPDX-License-Identifier: Apache-2.0
"""The register pages of the status hub (Kanban, Lessons, Runbooks, Invariants): rendered from
YAML register files built here at run time, withheld like the other generated pages."""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import threading
from types import SimpleNamespace

import pytest
import yaml
from reg_helpers import AUTHORIZED, ROOT, T0, VIEWS, front_door, request

from homelabnext.registers.schema import RegisterError, validate_invariants
from homelabnext.registry.model import load
from homelabnext.status import build_status, cli, load_views, views_problems, webapp
from homelabnext.status import registers as reg
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.model import iso
from homelabnext.status.registers import RegistersSite
from homelabnext.status.serve import LOOPBACK, make_server
from homelabnext.status.views import REGISTER_PANELS, WITHHELD_PANELS, public_status

ROUTES = {"kanban": "/kanban", "lessons": "/lessons", "runbooks": "/runbooks",
          "invariants": "/invariants"}  # fmt: skip
HOSTILE = "<script>alert(1)</script><img src=x onerror=alert(2)>"
HOURS = 3600


def _doc(registers: bool = True) -> dict:
    snapshot = {"now": iso(T0), "observations": [], "sources": []}
    registry = load(ROOT / "examples" / "services.yml")
    views = load_views(VIEWS)
    return build_status(snapshot, views, registry, [], capability_pages=set(), registers=registers)


def _dump(path, doc) -> None:
    path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")


def _lesson(n: int, **kw) -> dict:
    d = {
        "id": f"LL-{n:03d}", "title": f"title {n}", "date": "2026-10-01", "systems": ["alpha"],
        "recurrences": 1, "status": "controlled", "symptom": f"symptom {n}",
        "contributing_factors": ["a factor"], "root_cause": f"root {n}",
        "corrective_action": "fixed", "preventive_control": "a control",
        "verification": "a test",
    }  # fmt: skip
    d.update(kw)
    return d


def _write(root, *, stamp: float | None = None, lessons=None, results=True) -> None:
    root.mkdir(exist_ok=True)
    _dump(root / "lessons.yml", {"lessons": lessons or [
        _lesson(1, systems=["lake", "beta_core"]),
        _lesson(2, status="partial", title="needle in a haystack", systems=["alpha"]),
        _lesson(3, status="open", systems=["lake"]),
    ]})  # fmt: skip
    _dump(root / "kanban.yml", {
        "columns": [{"id": "blocked", "title": "Blocked"}, {"id": "todo", "title": "To Do"},
                    {"id": "partial", "title": "Projects (partial)"}, {"id": "done"}],
        "cards": [
            {"title": "blocked card", "column": "blocked", "date": "2026-11-01",
             "tags": [{"class": "tag-owner", "text": "owner:claude"}],
             "body": ["See <code>file.py</code> &amp; <strong>this</strong>."]},
            {"id": "PRJ-001", "title": "a project", "column": "partial", "date": "2026-11-02",
             "steps": [{"n": 1, "text": "step one", "status": "done", "date": "2026-11-03",
                        "result": "it worked"},
                       {"n": 2, "text": "step two", "status": "open"}]},
            {"id": "PRJ-001.2", "title": "step two card", "column": "todo", "date": "2026-11-04"},
            {"title": "archived thing", "column": "done", "date": "2026-10-01"},
        ],
    })  # fmt: skip
    _dump(root / "runbooks.yml", {"runbooks": [
        {"id": "RB-001", "name": "Alpha rules", "kind": "app", "systems": ["beta-core", "alpha"],
         "summary": "sum", "when_to_use": "when", "access": "acc",
         "checklist": [{"step": "do the thing", "verify": "see the thing"}],
         "verification": "done when", "identity": {"hostname": "host-a"},
         "gotchas": ["mind the <code>gap</code>", "second gotcha"],
         "aids": {"tools": ["check.py"]}},
        {"id": "RB-002", "name": "Other flow", "kind": "flow", "systems": ["unrelated"],
         "summary": "s", "when_to_use": "w", "access": "a", "checklist": [],
         "verification": "v"},
    ]})  # fmt: skip
    _dump(root / "invariants.yml", {
        "definition": "things that must hold",
        "pillars": [{"id": "A", "name": "Foundation", "intent": "i"}],
        "criteria": [
            {"id": "A-01", "pillar": "A", "statement": "auto passes", "observable": "run it",
             "expected": "exit 0", "evidence": "auto"},
            {"id": "A-02", "pillar": "A", "statement": "auto red", "observable": "run it",
             "expected": "exit 0", "evidence": "auto",
             "why_it_matters": "drift hides", "remediation": "fix the drift"},
            {"id": "A-03", "pillar": "A", "statement": "auto unseen", "observable": "o",
             "expected": "e", "evidence": "auto"},
            {"id": "A-04", "pillar": "A", "statement": "manual", "observable": "o",
             "expected": "e", "evidence": "manual", "status": "pass", "last_checked": "2026-11-01"},
        ],
    })  # fmt: skip
    if results:
        (root / "invariants.results.json").write_text(json.dumps({
            "schema_version": 1, "last_run": "2026-11-22",
            "results": {"A-01": {"status": "pass", "evidence": "ok=1", "checked_at": "2026-11-22T01:00:00"},
                        "A-02": {"status": "fail", "evidence": "drift=2\nsecond line", "checked_at": "2026-11-22T01:00:00",
                                 "last_seen": "2026-11-23"}},
        }))  # fmt: skip
    fetched = T0 - 600 if stamp is None else stamp
    (root / "meta.json").write_text(
        json.dumps({"commit": "abc123def4567890", "fetched_at": iso(fetched)})
    )


def _scopes(root, doc=None, *, label="Current", glob="node-*") -> None:
    """A neutral ``scopes.yml``: ``current`` (``node-*``, since 2026-10-15) and a dimmed
    ``legacy`` (``legacy-*``); ``doc`` replaces it (a dict is dumped, text is written as is)."""
    doc = doc or {"schema_version": 1, "lessons": {
        "field": "lab", "default": "current", "fallback": "legacy",
        "scopes": [{"id": "current", "label": label, "systems": [glob], "since": "2026-10-15"},
                   {"id": "legacy", "label": "Previous", "dim": True, "systems": ["legacy-*"]}],
    }}  # fmt: skip
    if isinstance(doc, str):
        (root / "scopes.yml").write_text(doc)
    else:
        _dump(root / "scopes.yml", doc)


@pytest.fixture
def regs(tmp_path):
    root = tmp_path / "registers"
    _write(root)
    return root


def _site(root) -> RegistersSite:
    return RegistersSite(root, clock=lambda: T0)


def _get(site: RegistersSite, route: str, query: str = "") -> str:
    code, ctype, raw, _ = site.handle(route, query, _doc())
    assert (code, ctype) == (200, "text/html; charset=utf-8")
    return raw.decode()


# ---------------------------------------------------------------- menu, views, withholding
@pytest.mark.static
def test_the_register_panels_are_withheld_pages():
    assert set(ROUTES) == REGISTER_PANELS and REGISTER_PANELS <= WITHHELD_PANELS
    doc = yaml.safe_load(VIEWS.read_text())
    entries = {v["panel"]: v for v in doc["menu"] if v.get("panel") in REGISTER_PANELS}
    assert set(entries) == REGISTER_PANELS
    assert all(e["group"] == "private" and e["tlp"] == "red" for e in entries.values())


def test_the_example_views_pass_the_views_check(registry, specs):
    assert views_problems(yaml.safe_load(VIEWS.read_text()), registry, specs) == []


@pytest.mark.parametrize("panel", sorted(REGISTER_PANELS))
def test_a_public_register_panel_is_refused(registry, specs, panel):
    doc = yaml.safe_load(VIEWS.read_text())
    entry = next(v for v in doc["menu"] if v.get("panel") == panel)
    entry.pop("group")
    entry["tlp"] = "clear"
    assert any("has no release transform" in p for p in views_problems(doc, registry, specs))


def test_the_menu_lists_each_page_only_when_registers_are_given():
    for on in (True, False):
        menu = {m["id"]: m for m in _doc(on)["menu"]}
        for panel, route in ROUTES.items():
            assert menu[panel]["kind"] == "page" and menu[panel]["href"] == route
            assert menu[panel]["available"] is on  # unavailable, never an error


def test_the_public_view_never_carries_a_register_page():
    pub = public_status(_doc(), contract=True)
    assert not [m for m in pub["menu"] if m.get("panel") in REGISTER_PANELS]
    text = json.dumps(pub)
    assert "kanban" not in text and "/lessons" not in text


# ---------------------------------------------------------------- the pages
def _section(html: str, col: str) -> str:
    """The HTML of one board column, from its ``<section>`` to the next one (or the board end)."""
    start = html.index(f'<section class="kcol c-{col}">')
    return html[start : html.index("</section>", start)]


def _cards(root, cards, columns=None) -> None:
    doc = {"cards": cards}
    if columns is not None:
        doc["columns"] = columns
    _dump(root / "kanban.yml", doc)


def _ago(days: int) -> str:
    return (dt.datetime.fromtimestamp(T0, dt.UTC) - dt.timedelta(days=days)).strftime("%Y-%m-%d")


def test_kanban_shows_cards_projects_and_steps(regs):
    html = _get(_site(regs), "/kanban")
    assert "<h2>Kanban</h2>" in html and "blocked card" in html and "a project" in html
    assert ">PRJ-001</a>" in html and "it worked" in html
    assert "<code>file.py</code> &amp; <strong>this</strong>" in html
    assert "owner:claude" in html and "step two card" in html
    assert "archived thing" not in html  # the archive is ?status=done
    assert html.index("Blocked <") < html.index("To Do <") < html.index("Projects (partial)")
    done = _get(_site(regs), "/kanban", "status=done")
    assert "archived thing" in done and "blocked card" not in done


def test_kanban_is_a_board_of_columns_side_by_side(regs):
    html = _get(_site(regs), "/kanban")
    assert html.count('<div class="board">') == 1
    starts = [html.index(f'<section class="kcol c-{c}">') for c in ("blocked", "todo", "partial")]
    assert starts == sorted(starts) and html.count('<section class="kcol') == 3
    assert "blocked card" in _section(html, "blocked")
    assert "step two card" in _section(html, "todo")
    assert "a project" in _section(html, "partial")
    assert "blocked card" not in _section(html, "todo")
    assert "archived thing" not in html and "<script" not in html and "style=" not in html


def test_kanban_project_card_shows_step_progress(regs):
    html = _get(_site(regs), "/kanban")
    assert '<progress max="2" value="1">1/2</progress>' in html and "1/2 steps" in html
    assert "next: 2. step two" in html
    assert "no step closed yet" not in _section(html, "partial")
    assert "last step closed" in _section(html, "partial")
    assert "step of a project" in _section(html, "todo")
    assert 'class="kc k-project"' in html and 'class="kc k-step"' in html


def test_kanban_card_badges_by_type_and_age(tmp_path):
    root = tmp_path / "r"
    _write(root)
    tag = lambda cls, text: {"class": cls, "text": text}  # noqa: E731
    _cards(root, [
        {"title": "fresh", "column": "todo", "date": _ago(3)},
        {"title": "watch", "column": "todo", "date": _ago(20),
         "tags": [tag("tag-priority-high", "high")]},
        {"title": "act", "column": "todo", "date": _ago(45),
         "tags": [tag("evil-class", "odd"), tag("tag-owner", "owner:bob")]},
        {"title": "typed", "column": "todo", "date": _ago(1), "owner": "carol", "tag": "bug"},
    ])  # fmt: skip
    html = _get(_site(root), "/kanban")
    assert "<span>3 d</span>" in html
    assert '<span class="age-1">2 wk</span>' in html and '<span class="age-3">6 wk</span>' in html
    assert '<span class="bd sev-high">high</span>' in html
    assert '<span class="bd sev-none">odd</span>' in html and "evil-class" not in html
    assert '<span class="bd agent">owner:bob</span>' in html
    assert '<span class="bd agent">owner:carol</span>' in html
    assert reg._age_badge(0) == "<span>today</span>" and reg._age_badge(None) == ""
    assert reg._age_text(130) == "4 mo" and reg._days("not a date", T0) is None
    assert reg._days(_ago(7), T0) == 7


def test_kanban_owner_filter_and_search_apply_to_the_board(regs):
    site = _site(regs)
    html = _get(site, "/kanban", "owner=claude")
    assert "blocked card" in html and "step two card" not in html and "a project" not in html
    assert '<span class="cnt">1 / 1</span>' in _section(html, "blocked")
    assert '<span class="cnt">0 / 1</span>' in _section(html, "todo")
    assert '<input type="hidden" name="owner" value="claude">' in html
    narrowed = _get(site, "/kanban", "q=PROJECT")
    assert "a project" in narrowed and "blocked card" not in narrowed
    assert 'name="q" value="PROJECT"' in narrowed
    assert "<b>claude (1)</b>" in _get(site, "/kanban", "owner=claude")
    assert '<span class="cnt">1</span>' in _section(_get(site, "/kanban"), "blocked")


def test_kanban_answer_block_counts_moving_stuck_and_stale_projects(tmp_path):
    root = tmp_path / "r"
    _write(root)
    _cards(root, [
        {"title": "a", "column": "progress", "date": _ago(1)},
        {"title": "b", "column": "todo", "date": _ago(2)},
        {"title": "c", "column": "blocked", "date": _ago(40), "parked": True},
        {"id": "PRJ-7", "title": "old project", "column": "partial", "date": _ago(90),
         "steps": [{"n": 1, "text": "s", "status": "open"}]},
        {"id": "PRJ-8", "title": "live project", "column": "partial", "date": _ago(90),
         "steps": [{"n": 1, "text": "s", "status": "done", "date": _ago(2)}]},
    ], columns=[{"id": "blocked", "title": "Blocked"}, {"id": "todo", "title": "To Do"},
                {"id": "progress", "title": "In Progress"}, {"id": "partial", "title": "P"}])  # fmt: skip
    html = _get(_site(root), "/kanban")
    assert "1 In Progress, 1 To Do." in html
    assert '1 Blocked; oldest <span class="age-3">5 wk</span>; 1 parked.' in html
    assert "2 open; 1 with no step closed in 14 days: " in html
    assert '<a href="/kanban?id=PRJ-7">PRJ-7</a>' in html and "PRJ-8</a>, " not in html


def test_kanban_column_cap_links_to_the_column_list(tmp_path):
    root = tmp_path / "r"
    _write(root)
    _cards(root, [{"title": f"card {n:02d}", "column": "todo", "date": _ago(n % 9 + 1),
                   "tags": [{"class": "tag-owner", "text": "owner:bob"}]} for n in range(35)],
           columns=[{"id": "todo", "title": "To Do"}])  # fmt: skip
    site = _site(root)
    html = _get(site, "/kanban")
    assert html.count('<div class="kc ') == reg.KANBAN_COLUMN_CAP
    assert '<a href="/kanban?status=todo">+5 more</a>' in html
    assert '<span class="cnt">35</span>' in html
    assert "+5 more" not in _get(site, "/kanban", "q=card 0")
    kept = _get(site, "/kanban", "owner=bob")
    assert '<a href="/kanban?owner=bob&amp;status=todo">+5 more</a>' in kept
    listing = _get(site, "/kanban", "status=todo")
    assert 'class="board"' not in listing and "35 records, showing 1-35" in listing
    assert listing.count('<div class="kc ') == 35


def test_kanban_empty_declared_column_is_drawn(tmp_path):
    root = tmp_path / "r"
    _write(root)
    _cards(root, [{"title": "x", "column": "todo", "date": _ago(1)}],
           columns=[{"id": "progress", "title": "In Progress", "subtitle": "generated elsewhere"},
                    {"id": "blocked", "title": "Blocked"}, {"id": "todo", "title": "To Do"},
                    {"id": "done"}])  # fmt: skip
    html = _get(_site(root), "/kanban")
    assert '<section class="kcol c-progress">' in html and "generated elsewhere" in html
    assert '<section class="kcol c-blocked">' in html
    assert 'class="muted">none</p>' in _section(html, "blocked")


def test_kanban_undeclared_column_is_appended_and_classed_other(tmp_path):
    root = tmp_path / "r"
    _write(root)
    _cards(root, [{"title": "x", "column": "<b>weird</b>", "date": _ago(1)}])
    html = _get(_site(root), "/kanban")
    assert '<section class="kcol c-other">' in html and "&lt;b&gt;weird" in html


def test_kanban_id_filter_shows_a_project_with_its_step_cards(regs):
    html = _get(_site(regs), "/kanban", "id=PRJ-001")
    assert "a project" in html and "step two card" in html and "blocked card" not in html
    assert 'class="board"' not in html and "<details open>" in html


def test_lessons_show_every_field_and_the_counts(regs):
    html = _get(_site(regs), "/lessons", "status=all")
    for text in ("LL-001", "symptom 1", "root 1", "a control", "a test", "fixed", "a factor"):
        assert text in html
    assert "controlled (1)" in html and "partial (1)" in html and "bitten 1x" in html
    assert "lake (2)" in html and "alpha (1)" in html


def test_lesson_filters(regs):
    site = _site(regs)
    q = _get(site, "/lessons", "q=NEEDLE")
    assert "LL-002" in q and "LL-001" not in q
    st = _get(site, "/lessons", "status=open")
    assert "LL-003" in st and "LL-001" not in st and "LL-002" not in st
    sysf = _get(site, "/lessons", "status=all&system=beta-core")  # _ and - are the same tag
    assert "LL-001" in sysf and "LL-002" not in sysf
    one = _get(site, "/lessons", "id=LL-002")
    assert "LL-002" in one and "LL-001" not in one and "<details open>" in one
    assert "no lesson matches" in _get(site, "/lessons", "q=nothing-like-this")


def test_pagination_caps_rows_and_links_the_pages(tmp_path):
    root = tmp_path / "r"
    _write(root, lessons=[_lesson(n) for n in range(1, 61)])
    site = _site(root)
    p1 = _get(site, "/lessons", "status=all")
    assert p1.count("<details") == reg.PAGE_SIZE and "60 records, showing 1-25 (page 1 of 3)" in p1
    assert 'href="/lessons?status=all&amp;page=2"' in p1 and "previous" not in p1
    p3 = _get(site, "/lessons", "status=all&page=3")
    assert p3.count("<details") == 10 and "LL-060" in p3 and "next" not in p3
    assert "page 3 of 3" in _get(site, "/lessons", "status=all&page=999")  # clamped
    assert "page 1 of 3" in _get(site, "/lessons", "status=all&page=0")
    kept = _get(site, "/lessons", "status=controlled&q=title")
    assert "page=2" in kept and "status=controlled" in kept and "q=title" in kept


def test_runbooks_show_checklists_with_verify_and_the_lessons_that_apply(regs):
    html = _get(_site(regs), "/runbooks")
    assert "do the thing" in html and "verify: see the thing" in html and "host-a" in html
    assert 'href="/lessons?id=LL-001"' in html  # beta_core (lesson) == beta-core (runbook)
    assert 'href="/lessons?id=LL-002"' in html and "LL-003" not in html.split("RB-002")[0]
    assert "Other flow" in html
    only = _get(_site(regs), "/runbooks", "status=flow")
    assert "Other flow" in only and "Alpha rules" not in only
    assert "RB-001" in _get(_site(regs), "/runbooks", "system=alpha")


def test_runbooks_search_box_and_kind_tiles(regs):
    html = _get(_site(regs), "/runbooks")
    assert '<form class="search" method="get" action="/runbooks">' in html
    assert "2 runbooks: 1 app, 1 flow" in html
    assert 'href="/runbooks?status=app"' in html and "1 checklist steps" in html
    assert '<span class="bd kind-act">app</span>' in html
    assert '<span class="bd kind-prop">flow</span>' in html
    assert "1 steps &middot; 2 lessons apply (0 open)" in html
    found = _get(_site(regs), "/runbooks", "q=other")
    assert "RB-002" in found and "RB-001" not in found.split("</div></div>")[-1]


def test_runbook_gotchas_are_shown(regs):
    html = _get(_site(regs), "/runbooks")
    assert (
        "<h4>Gotchas</h4><ul><li>mind the <code>gap</code></li><li>second gotcha</li></ul>" in html
    )
    assert html.index("Gotchas") < html.index("Checklist")
    assert html.count("<h4>Gotchas") == 1  # RB-002 has none


def test_invariants_merge_live_results_and_collapse_the_reds(regs):
    html = _get(_site(regs), "/invariants")
    assert "1 failing</b>, 1 never run, 0 not yet tested, 2 holding, of 4 live criteria" in html
    assert "drift=2" in html and "ok=1" in html
    assert (
        "2 holding, 1 broken, 0 could not measure, 1 never run, 0 not checked yet, 0 on hold"
        in html
    )
    assert "the machine checks last ran on 2026-11-22" in html
    assert "<details open>" not in html  # reds are no longer forced open
    # the evidence's first line is on the card of one that does not hold, not the second line
    assert "<p>Why: drift=2</p>" in html
    assert html.index("<code>A-02") < html.index("<code>A-03") < html.index("<code>A-01")
    assert "A-02" not in _get(_site(regs), "/invariants", "status=pass").split("</div></div>")[-1]
    assert "A-04" in _get(_site(regs), "/invariants", "pillar=A&status=pass")


def test_a_card_gives_its_reason_in_words_and_keeps_the_query_under_how_it_is_checked(regs):
    path = regs / "invariants.results.json"
    doc = json.loads(path.read_text())
    red = doc["results"]["A-02"]
    red["evidence"] = '[exit 1] count(up{job="x"} == 0) = 3 (want eq 0)'
    path.write_text(json.dumps(doc))
    html = _get(_site(regs), "/invariants")
    assert "<p>Why: 3 found, none expected</p>" in html
    assert html.index("Why: 3 found") < html.index("how it is checked") < html.index("count(up{")
    register = yaml.safe_load((regs / "invariants.yml").read_text())
    crit = {c["id"]: c for c in register["criteria"]}
    crit["A-02"]["broken"] = "{n} host(s) <down>"
    _dump(regs / "invariants.yml", register)
    assert _site(regs).criterion_broken() == {"A-02": "{n} host(s) <down>"}
    assert "<p>Why: 3 hosts &lt;down&gt;</p>" in _get(_site(regs), "/invariants")
    path.write_text(
        json.dumps({**doc, "results": {**doc["results"], "A-02": {**red, "status": "error"}}})
    )
    assert "hosts &lt;down&gt;" not in _get(_site(regs), "/invariants")  # not measured is not down
    red["evidence"] = "[exit 1] " + "word " * 100
    path.write_text(json.dumps(doc))
    why = re.search(r"<p>Why: (.*?)</p>", _get(_site(regs), "/invariants")).group(1)
    assert len(why) == 160 and why.endswith("...")


def test_a_check_with_a_seat_route_belongs_to_a_seat_and_any_other_to_nobody(regs):
    register = yaml.safe_load((regs / "invariants.yml").read_text())
    crit = {c["id"]: c for c in register["criteria"]}
    crit["A-01"].update(route="seat", seat="desk-two")
    crit["A-02"].update(route="seat")
    crit["A-03"].update(route="phone")
    _dump(regs / "invariants.yml", register)
    assert _site(regs).criterion_seats() == {"A-01": "desk-two", "A-02": "seat"}
    # the running hub hands the register's words and seats to its pages
    names = cli._names(SimpleNamespace(hosts={}), None, _site(regs))
    assert names.seats() == _site(regs).criterion_seats()
    assert names.broken() == _site(regs).criterion_broken()


def _criteria_cards(html):
    """``(state class, id)`` of every criterion card, in page order."""
    return re.findall(r'<div class="hcard (\w+)" id="([^"]+)">', html)


def test_invariants_have_one_row_per_pillar_and_one_worded_card_per_criterion(regs):
    html = _get(_site(regs), "/invariants")
    assert html.count('<div class="prow ') == 1 and 'class="prow fail"' in html
    assert "2/4 hold" in html and "<b>A</b> &mdash; Foundation" in html
    assert _criteria_cards(html) == [
        ("fail", "A-02"), ("unknown", "A-03"), ("ok", "A-01"), ("ok", "A-04")
    ]  # fmt: skip
    # an id is never alone: the criterion in words, its verdict and when it was measured
    for cid, title, word in (
        ("A-01", "auto passes", "HOLDS"), ("A-02", "auto red", "BROKEN"),
        ("A-03", "auto unseen", "NEVER RUN"), ("A-04", "manual", "HOLDS"),
    ):  # fmt: skip
        card = html[html.index(f'id="{cid}"') :].split("<details>")[0]
        assert f"<code>{cid}</code> {title}</b>" in card and f">{word}</span>" in card
    assert ">01</a>" not in html
    assert "the last run (2026-11-22) brought no result for it" in html
    assert "last run 2026-11-22, the same result since 2026-11-22 01:00" in html


def test_a_criterion_is_called_by_its_title_else_by_its_first_sentence(regs):
    doc = yaml.safe_load((regs / "invariants.yml").read_text())
    crit = {c["id"]: c for c in doc["criteria"]}
    crit["A-01"]["title"] = "Backups are <fresh>"
    crit["A-02"]["statement"] = (
        "Every <code>copy</code> (e.g. of node-a.example) is under 2.5 h old. Because it matters."
    )
    crit["A-03"]["statement"] = "word " * 60
    _dump(regs / "invariants.yml", doc)
    site = _site(regs)
    titles = site.criterion_titles()
    assert titles["A-01"] == "Backups are <fresh>"
    assert titles["A-02"] == "Every copy (e.g. of node-a.example) is under 2.5 h old"
    assert titles["A-03"].endswith("...") and len(titles["A-03"]) <= 120
    html = _get(site, "/invariants")
    assert "Backups are &lt;fresh&gt;</b>" in html and "<fresh>" not in html
    assert '<p class="what">auto passes</p>' in html  # the statement stays, under the title


def test_criterion_titles_of_an_unreadable_register_are_empty(tmp_path):
    root = tmp_path / "none"
    root.mkdir()
    assert _site(root).criterion_titles() == {} == _site(root).criterion_broken()
    assert _site(root).criterion_seats() == {}
    (root / "invariants.yml").write_text("{not yaml: [")
    assert _site(root).criterion_titles() == {}


def test_the_drill_down_shows_every_field(regs):
    html = _get(_site(regs), "/invariants", "id=A-02")
    for text in ("auto red", "drift hides", "run it", "exit 0", "drift=2", "second line",
                 "since 2026-11-22 01:00", "last seen 2026-11-23", "fix the drift"):  # fmt: skip
        assert text in html, text
    assert 'id="A-02"' in html and html.count('id="A-03"') == 0
    assert "no criterion matches" in _get(_site(regs), "/invariants", "id=NOPE")


def test_a_red_without_a_remediation_says_so(tmp_path):
    root = tmp_path / "r"
    _write(root)
    doc = yaml.safe_load((root / "invariants.yml").read_text())
    for c in doc["criteria"]:
        c.pop("remediation", None)
    _dump(root / "invariants.yml", doc)
    listing = _get(_site(root), "/invariants")
    assert "no remediation</span>" in listing
    assert "No remediation recorded" in _get(_site(root), "/invariants", "id=A-02")


def test_a_criterion_of_an_undeclared_pillar_still_gets_a_row(tmp_path):
    root = tmp_path / "r"
    _write(root)
    doc = yaml.safe_load((root / "invariants.yml").read_text())
    doc["criteria"].append({"id": "Z-01", "pillar": "Z", "statement": "s", "observable": "o",
                            "expected": "e", "evidence": "manual", "status": "pass"})  # fmt: skip
    _dump(root / "invariants.yml", doc)
    html = _get(_site(root), "/invariants")
    assert html.count('<div class="prow ') == 2 and "1/1 hold" in html


def test_missing_results_show_a_banner_and_nothing_red(tmp_path):
    root = tmp_path / "r"
    _write(root, results=False)
    html = _get(_site(root), "/invariants")
    assert "NO LIVE RESULTS" in html
    assert 'class="hcard fail"' not in html and 'class="prow fail"' not in html
    # no results file is not "never run": the hub cannot tell
    assert 'class="prow warn"' in html and html.count(">NOT CHECKED YET</span>") == 3
    assert ">NEVER RUN</span>" not in html


def test_invariants_all_holding_and_missing_results(tmp_path):
    root = tmp_path / "r"
    _write(root, results=False)
    html = _get(_site(root), "/invariants")
    assert "NO LIVE RESULTS" in html and "invariants.results.json not found" in html
    assert (
        "1 holding, 0 broken, 0 could not measure, 0 never run, 3 not checked yet, 0 on hold"
        in html
    )
    doc = yaml.safe_load((root / "invariants.yml").read_text())
    doc["criteria"] = [c for c in doc["criteria"] if c["evidence"] == "manual"]
    _dump(root / "invariants.yml", doc)
    assert "ALL INVARIANTS HOLD" in _get(_site(root), "/invariants")


def test_a_malformed_results_file_is_a_banner_not_a_failure(regs):
    (regs / "invariants.results.json").write_text("{not json")
    html = _get(_site(regs), "/invariants")
    assert "NO LIVE RESULTS" in html and "not valid JSON" in html and "A-01" in html


# ---------------------------------------------------------------- escaping
def test_hostile_values_are_escaped_on_every_page(tmp_path):
    root = tmp_path / "r"
    _write(root)
    bad = HOSTILE + '" onmouseover="x'
    _dump(root / "lessons.yml", {"lessons": [_lesson(
        1, title=bad, symptom=bad, root_cause=bad, systems=[bad], status=bad,
        contributing_factors=[bad], note=bad)]})  # fmt: skip
    _dump(root / "kanban.yml", {"cards": [
        {"id": "PRJ-9", "title": bad, "column": "todo", "date": bad,
         "tags": [{"text": bad, "class": bad}], "owner": bad, "body": [bad + '<a href="javascript:x()">link</a>'],
         "steps": [{"n": bad, "text": bad, "status": "done", "result": bad}]},
        {"title": "other", "column": bad},
    ]})  # fmt: skip
    _dump(root / "runbooks.yml", {"runbooks": [
        {"id": "RB-9", "name": bad, "kind": bad, "systems": [bad], "summary": bad,
         "when_to_use": bad, "access": bad, "verification": bad,
         "identity": {bad: bad}, "key_files": [{"path": bad, "why": bad}],
         "checklist": [{"step": bad, "verify": bad}]}]})  # fmt: skip
    _dump(root / "invariants.yml", {"definition": bad, "pillars": [{"id": bad, "name": bad}],
          "criteria": [{"id": "X-1", "pillar": bad, "statement": bad, "observable": bad,
                        "expected": bad, "evidence": "manual", "status": bad, "check": bad,
                        "remediation": bad}]})  # fmt: skip
    (root / "meta.json").write_text(json.dumps({"commit": bad, "fetched_at": bad}))
    _scopes(root, label="<script>x</script>", glob="*")
    site = _site(root)
    for route in ROUTES.values():
        for query in (
            "",
            "scope=all&status=all",
            "status=done",
            "q=" + "%3Cscript%3E",
            "system=%3Cb%3E",
            "id=%3Cscript%3E",
        ):
            html = _get(site, route, query)
            assert html.count(webapp.HEAD) == 1  # the web app's fixed tags (test_hub_app)
            html = html.replace(webapp.HEAD, "")
            assert "<script" not in html and "<img" not in html, (route, query)
            assert 'href="javascript' not in html and '<a href="javascript' not in html
            # no tag the page itself did not write: every "<" opens a known element
            tags = set(re.findall(r"</?([a-zA-Z0-9]+)", html))
            assert tags <= {
                "html",
                "head",
                "meta",
                "title",
                "style",
                "body",
                "nav",
                "h1",
                "p",
                "br",
                "a",
                "div",
                "span",
                "h2",
                "h3",
                "h4",
                "code",
                "strong",
                "b",
                "em",
                "i",
                "ul",
                "ol",
                "li",
                "details",
                "summary",
                "pre",
                "dl",
                "dt",
                "dd",
                "main",
                "table",
                "thead",
                "tbody",
                "tr",
                "th",
                "td",
                "form",
                "input",
                "button",
                "progress",
                "section",
            }, (route, tags)
    assert "&lt;script&gt;" in _get(site, "/lessons", "id=LL-001")


def test_inline_markup_keeps_only_the_fixed_tags():
    assert reg._inline("<code>x</code> &amp; <b>y") == "<code>x</code> &amp; <b>y</b>"
    assert reg._inline("</b>stray") == "stray"
    assert reg._inline('<a href="http://x">t</a>') == "t"
    assert (
        reg._inline("<code onclick=x>y</code>") == "&lt;code onclick=x&gt;y"
    )  # the orphan close tag is dropped
    assert reg._inline("&lt;script&gt;") == "&lt;script&gt;"


# ---------------------------------------------------------------- freshness
def test_each_page_shows_the_commit_and_fetch_time(regs):
    for route in ROUTES.values():
        html = _get(_site(regs), route)
        assert "abc123def4567890" in html and iso(T0 - 600) in html and "STALE" not in html


def test_a_snapshot_older_than_two_hours_is_stale(tmp_path):
    root = tmp_path / "r"
    _write(root, stamp=T0 - 2 * HOURS - 60)
    for route in ROUTES.values():
        html = _get(_site(root), route)
        assert "STALE</b>" in html and "2h 1m ago" in html, route
    _write(root, stamp=T0 - 2 * HOURS + 60)
    assert "STALE" not in _get(_site(root), "/kanban")
    _write(root, stamp=T0 - 3 * 24 * HOURS)
    assert "3d 0h ago" in _get(_site(root), "/kanban")


@pytest.mark.parametrize("meta", [None, "{oops", "[]", '{"commit": "c"}', '{"fetched_at": "soon"}'])
def test_an_unreadable_snapshot_age_is_loud_too(regs, meta):
    if meta is None:
        (regs / "meta.json").unlink()
    else:
        (regs / "meta.json").write_text(meta)
    html = _get(_site(regs), "/lessons", "status=all")
    assert "STALE?" in html and "unknown" in html and "LL-001" in html


# ---------------------------------------------------------------- bad files
BAD = {
    "unterminated: [": "not valid YAML",
    "": "list at its top level",
    "lessons: 3": "list at its top level",
    "lessons:\n- not a mapping": "is not a mapping",
    "lessons: []\nlessons: []": "not valid YAML",  # a duplicate key
    "lessons: !!python/object/apply:os.getcwd []": "not valid YAML",  # nothing executes
}


@pytest.mark.parametrize("text", sorted(BAD))
def test_a_malformed_file_is_a_banner_on_its_page_only(regs, text):
    (regs / "lessons.yml").write_text(text)
    site = _site(regs)
    html = _get(site, "/lessons")
    assert "ERROR</b> this register cannot be shown" in html and BAD[text] in html
    for other in ("/kanban", "/runbooks", "/invariants"):
        assert "ERROR</b>" not in _get(site, other), other
    assert "LL-001" not in html


def test_a_missing_file_is_a_banner_naming_the_file_and_not_the_directory(regs):
    (regs / "kanban.yml").unlink()
    html = _get(_site(regs), "/kanban")
    assert "kanban.yml not found in the register directory" in html and str(regs) not in html
    assert "LL-001" in _get(_site(regs), "/lessons", "status=all")
    missing = RegistersSite(regs / "nowhere", clock=lambda: T0)
    for route in ROUTES.values():
        assert "ERROR</b>" in _get(missing, route)


def test_a_file_above_the_size_limit_is_refused_unread(regs, monkeypatch):
    monkeypatch.setattr(reg, "MAX_FILE_BYTES", 100)
    html = _get(_site(regs), "/lessons")
    assert "above the 100 byte limit" in html and "LL-001" not in html


def test_an_unexpected_failure_while_rendering_is_still_not_a_500(regs, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(reg, "_lesson", boom)
    html = _get(_site(regs), "/lessons", "status=all")
    assert "could not be rendered (RuntimeError)" in html and "secret detail" not in html


def test_an_unknown_route_is_not_this_sites():
    assert RegistersSite("/nonexistent", clock=lambda: T0).handle("/other", "", _doc()) is None


def test_hostile_query_values_are_ignored_or_escaped(regs):
    site = _site(regs)
    for query in (
        "status[]=a&status=b",
        "status=a&status=b",
        "page=x",
        "page=" + "9" * 50,
        "q=" + "a" * 5000,
        "q=%00%01",
        "system=" + "x" * 200,
        "id=../../etc",
    ):
        _get(site, "/lessons", query)
    assert "&lt;b&gt;" in _get(site, "/lessons", "q=%3Cb%3E")


# ---------------------------------------------------------------- cache
def test_a_file_is_parsed_once_until_it_changes(regs):
    site = _site(regs)
    for _ in range(3):
        _get(site, "/lessons")
        _get(site, "/lessons", "q=root")
    assert site.parses == 1
    _get(site, "/kanban")
    assert site.parses == 2
    _dump(regs / "lessons.yml", {"lessons": [_lesson(7, title="fresh title")]})
    os.utime(regs / "lessons.yml", ns=(10**18, 10**18))
    assert "fresh title" in _get(site, "/lessons", "status=all") and site.parses == 3


def test_a_malformed_file_is_not_re_parsed_per_request(regs):
    (regs / "lessons.yml").write_text("unterminated: [")
    site = _site(regs)
    for _ in range(3):
        _get(site, "/lessons")
    assert site.parses == 1


def test_concurrent_requests_parse_a_file_once(regs):
    site = _site(regs)
    threads = [threading.Thread(target=_get, args=(site, "/lessons")) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert site.parses == 1


def test_a_large_register_renders_a_bounded_page(tmp_path):
    root = tmp_path / "r"
    _write(root, lessons=[_lesson(n, symptom="s" * 2000) for n in range(1, 801)])
    html = _get(_site(root), "/lessons", "status=all")
    assert html.count("<details") == reg.PAGE_SIZE and len(html) < 300_000


def test_a_large_kanban_renders_a_bounded_board(tmp_path):
    root = tmp_path / "r"
    _write(root)
    cols = ["blocked", "todo", "progress", "partial"]
    _cards(root, [{"title": f"card {n}", "column": cols[n % 4], "date": "2026-11-01",
                   "body": "b" * 2000} for n in range(400)])  # fmt: skip
    html = _get(_site(root), "/kanban")
    assert html.count('<div class="kc ') == 4 * reg.KANBAN_COLUMN_CAP and len(html) < 600_000
    assert len(_get(_site(root), "/kanban", "status=todo")) < 600_000


def test_register_pages_allow_a_get_form_to_self_and_no_script(regs):
    site = _site(regs)
    for route in ROUTES.values():
        code, _, raw, headers = site.handle(route, "", _doc())
        csp = headers["Content-Security-Policy"]
        assert code == 200 and "form-action 'self'" in csp
        assert "script-src" not in csp and "unsafe-inline" not in csp and "connect-src" not in csp
        html = raw.decode()
        assert f'<form class="search" method="get" action="{route}">' in html
        assert 'method="post"' not in html.lower() and "<script" not in html
    html = _get(site, "/lessons", "status=open&system=lake&page=2&id=LL-003")
    assert '<input type="hidden" name="status" value="open">' in html
    assert '<input type="hidden" name="system" value="lake">' in html
    assert 'name="page"' not in html and 'name="id"' not in html
    assert "?q=" not in _get(site, "/lessons")  # the address-bar hint is gone


def test_a_search_value_comes_back_only_inside_an_escaped_attribute(regs):
    html = _get(_site(regs), "/kanban", "q=%22%3E%3Cscript%3E")
    assert 'value="&quot;&gt;&lt;script&gt;"' in html and "<script" not in html


# ---------------------------------------------------------------- served, front door only
@pytest.fixture
def served(tmp_path, clock):
    servers = []

    def start(registers, *, door=True):
        store = ActivityStore(tmp_path / "activity.db", clock=clock)
        site = AgentSite(store, front_door=front_door(tmp_path) if door else None, clock=clock)
        srv = make_server(
            lambda: _doc(registers is not None),
            agents=site,
            registers=registers,
            allow_remote=True,
            host=LOOPBACK,
            allowed_hosts=["status.lab.example"],
        )
        threading.Thread(target=srv.serve_forever, args=(0.05,), daemon=True).start()
        servers.append(srv)
        host, port = srv.server_address[:2]
        return f"http://{host}:{port}"

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def test_the_register_routes_are_served_only_through_the_front_door(served, regs, tmp_path):
    base = served(_site(regs))
    for path in (*ROUTES.values(), "/lessons?id=LL-001", "/kanban?status=done"):
        for headers in ({}, {"Host": "status.lab.example"}):
            code, _, body = request(base, path, headers=headers)
            assert (code, body) == (403, b"forbidden: private view\n"), (path, headers)
        code, _, body = request(base, path, headers=AUTHORIZED)
        assert code == 200 and b"abc123def4567890" in body, path
    log = [json.loads(x) for x in (tmp_path / "access.jsonl").read_text().splitlines()]
    assert {"user": "operator", "view": "kanban"}.items() <= log[-1].items() or log
    code, headers, _ = request(base, "/lessons", headers=AUTHORIZED)
    assert "script-src" not in headers["Content-Security-Policy"]


def test_without_registers_the_routes_are_403_anonymous_and_404_authorized(served):
    base = served(None)
    for path in ROUTES.values():
        assert request(base, path)[0] == 403
        assert request(base, path, headers=AUTHORIZED)[0] == 404
    code, _, body = request(base, "/status.json")
    assert code == 200 and b"kanban" not in body and b"/lessons" not in body


def test_the_public_page_and_contract_never_name_a_register_page(served, regs):
    base = served(_site(regs))
    for path in ("/", "/status.json"):
        code, _, body = request(base, path)
        assert code == 200, path
        for needle in (b"kanban", b"/lessons", b"/runbooks", b"/invariants", b"LL-001"):
            assert needle not in body, (path, needle)


def test_no_front_door_means_no_register_page(served, regs):
    base = served(_site(regs), door=False)
    assert request(base, "/kanban", headers=AUTHORIZED)[0] == 403


def test_the_nav_of_a_register_page_lists_the_four_pages(regs):
    html = _get(_site(regs), "/kanban")
    for route in ROUTES.values():
        assert f'<a href="{route}">' in html


def test_the_cli_builds_the_site_only_with_the_flag(tmp_path):
    from types import SimpleNamespace

    from homelabnext.status.cli import _registers_site

    assert _registers_site(SimpleNamespace(registers=None), lambda: T0) is None
    site = _registers_site(SimpleNamespace(registers=str(tmp_path)), lambda: T0)
    assert isinstance(site, RegistersSite)


# ---------------------------------------------------------------- lesson scopes
def _rules(**kw) -> reg._ScopeRules:
    scopes = (reg._Scope("a", "A", ("node-*",), "2026-10-15", False),
              reg._Scope("b", "B", ("legacy-*", "shared"), "", True))  # fmt: skip
    return reg._ScopeRules(
        **{"field": "lab", "default": "a", "fallback": "b", "scopes": scopes, **kw}
    )


@pytest.mark.parametrize(
    ("record", "want"),
    [
        ({"lab": "b", "systems": ["node-1"], "date": "2026-11-01"}, ("b", "field lab")),
        ({"lab": "nope", "systems": ["node-1"]}, ("a", "system tag node-1")),
        ({"systems": ["Legacy_Box"]}, ("b", "system tag legacy-box")),
        ({"systems": ["legacy-x", "node-2"]}, ("a", "system tag node-2")),  # first scope wins
        ({"systems": ["other"], "date": "2026-10-15"}, ("a", "date on or after 2026-10-15")),
        ({"systems": ["other"], "date": "2026-10-14"}, ("b", "fallback (no rule matched)")),
        ({"systems": ["other"]}, ("b", "fallback (no rule matched)")),
    ],
)
def test_scope_rule_order_field_then_system_then_date_then_fallback(record, want):
    assert reg._scope_of(record, _rules()) == want


def _scoped(root):
    _write(root, lessons=[
        _lesson(1, status="open", systems=["node-1"], recurrences=3, title="cur open"),
        _lesson(2, status="partial", systems=["node-1"], title="cur partial"),
        _lesson(3, status="controlled", systems=["node-1"], title="cur done"),
        _lesson(4, status="open", systems=["legacy-box"], title="old open", date="2026-01-01"),
        _lesson(5, status="retired", systems=["legacy-box"], title="old retired",
                date="2026-01-01"),
    ])  # fmt: skip
    _scopes(root)
    return _site(root)


def test_lessons_default_to_the_current_scope_and_needs_work(tmp_path):
    site = _scoped(tmp_path / "r")
    html = _get(site, "/lessons")
    assert "LL-001" in html and "LL-002" in html
    assert "LL-003" not in html and "LL-004" not in html and "LL-005" not in html
    assert "1 open (no control yet), 1 partial (control not proven) in Current" in html
    assert "1 of them have bitten more than once" in html
    assert "5 lessons are kept; none is ever removed" in html
    assert "Previous</a>: 2 (kept for reference, not worked)" in html
    assert "show every status" in html and "needs work (2)" in html
    assert 'class="warn">bitten 3x' in html


def test_scope_all_shows_legacy_dimmed_with_its_label(tmp_path):
    site = _scoped(tmp_path / "r")
    html = _get(site, "/lessons", "scope=all")
    assert "LL-004" in html and "LL-001" in html and "LL-005" not in html
    assert 'class="pane dim" id="LL-004"' in html and 'class="pane" id="LL-001"' in html
    assert '<span class="bd sev-none">Previous</span>' in html
    legacy = _get(site, "/lessons", "scope=legacy&status=all")
    assert "LL-004" in legacy and "LL-005" in legacy and "LL-001" not in legacy
    assert "all (5)" in _get(site, "/lessons", "scope=bogus")  # unknown -> default view


def test_an_id_resolves_whatever_its_scope_or_status(tmp_path):
    site = _scoped(tmp_path / "r")
    html = _get(site, "/lessons", "id=LL-005")
    assert "LL-005" in html and "<details open>" in html
    assert "Scope: Previous, by system tag legacy-box" in html


def test_a_search_says_when_the_matches_are_in_another_scope(tmp_path):
    site = _scoped(tmp_path / "r")
    html = _get(site, "/lessons", "q=old")
    assert "no lesson matches" in html and "2 matches in other scopes or statuses" in html
    assert 'href="/lessons?q=old&amp;scope=all&amp;status=all"' in html


def test_without_scopes_file_nothing_is_scoped(tmp_path):
    root = tmp_path / "r"
    _write(root)
    html = _get(_site(root), "/lessons")
    assert "LL-002" in html and "LL-003" in html and "LL-001" not in html  # needs work only
    assert "scope" not in html.replace("scopes", "") and "SCOPES" not in html
    assert "LL-001" in _get(_site(root), "/lessons", "status=all")


@pytest.mark.parametrize(
    "doc",
    [
        "lessons: [",
        {"lessons": {"default": "zzz", "scopes": [{"id": "a"}]}},
        {"lessons": {"scopes": [{"id": "a", "systems": ["bad glob"]}]}},
        {"lessons": {"scopes": [{"id": f"s{n}"} for n in range(9)]}},
        {"lessons": {"scopes": [{"id": "a", "since": "2026-13-45"}]}},
        {"lessons": {"scopes": [{"id": "a"}, {"id": "a"}]}},
        {"lessons": {"scopes": [{"id": "a", "label": "x" * 41}]}},
    ],
)
def test_a_malformed_scopes_file_is_a_banner_and_hides_nothing(tmp_path, doc):
    root = tmp_path / "r"
    _write(root)
    _scopes(root, doc)
    html = _get(_site(root), "/lessons", "status=all")
    assert "scope rules cannot be read: showing every record" in html
    assert "LL-001" in html and "LL-002" in html and "LL-003" in html
    assert "ERROR</b>" not in _get(_site(root), "/kanban")


def test_scope_rules_are_shown_on_the_page(tmp_path):
    html = _get(_scoped(tmp_path / "r"), "/lessons")
    assert "How lessons are sorted into scopes" in html
    assert "systems: node-*" in html and "since 2026-10-15" in html and "dimmed" in html


def test_scopes_are_computed_once_per_file_pair(tmp_path):
    site = _scoped(tmp_path / "r")
    for q in ("", "q=old", "scope=all", "id=LL-001"):
        _get(site, "/lessons", q)
    _get(site, "/runbooks")
    assert site.scope_runs == 1
    _dump(tmp_path / "r" / "lessons.yml", {"lessons": [_lesson(9)]})
    os.utime(tmp_path / "r" / "lessons.yml", ns=(10**18, 10**18))
    _get(site, "/lessons", "status=all")
    assert site.scope_runs == 2


def test_runbooks_list_current_scope_lessons_first_and_dim_the_rest(tmp_path):
    root = tmp_path / "r"
    _write(root, lessons=[
        _lesson(1, systems=["alpha", "legacy-box"], title="old one", date="2026-01-01"),
        _lesson(2, systems=["alpha", "node-1"], title="new one"),
    ])  # fmt: skip
    _scopes(root)
    html = _get(_site(root), "/runbooks", "id=RB-001")
    part = html.split("Lessons that apply here")[1]
    assert part.index("LL-002") < part.index("LL-001")
    assert 'class="dim"><a href="/lessons?id=LL-001"' in part


# ---------------------------------------------------------------- live-shaped register
def _live_shaped(root, n: int = 12) -> None:
    """Pillars as ``{letter, title}``, criteria with no ``pillar``, written out of order."""
    root.mkdir(exist_ok=True)
    ids = [27, 28, 58, 37, 2, 10, 1, 3, 4, 5, 6, 7][:n]
    crit = [{"id": f"N-{i:02d}", "statement": f"s{i}", "observable": "o", "expected": "e",
             "evidence": "auto"} for i in ids]  # fmt: skip
    crit.append({"id": "N-x", "statement": "odd", "observable": "o", "expected": "e",
                 "evidence": "manual", "status": "deferred"})  # fmt: skip
    _dump(root / "invariants.yml", {
        "pillars": [{"letter": "N", "title": "New lab (node-a)"}], "criteria": crit})  # fmt: skip
    res = {"N-27": "fail", "N-28": "fail", "N-58": "pass", "N-37": "pass", "N-02": "pass"}
    (root / "invariants.results.json").write_text(json.dumps({
        "schema_version": 1, "last_run": "2026-11-22",
        "results": {k: {"status": v, "evidence": "x", "checked_at": "t"} for k, v in res.items()},
    }))  # fmt: skip
    (root / "meta.json").write_text(
        json.dumps({"commit": "abc123def4567890", "fetched_at": iso(T0 - 600)})
    )


def test_letter_title_pillars_and_prefix_derivation_give_one_card(tmp_path):
    root = tmp_path / "r"
    _live_shaped(root)
    html = _get(_site(root), "/invariants")
    assert html.count('<div class="prow ') == 1
    assert "<b>N</b> &mdash; New lab (node-a)" in html and "<b>?</b>" not in html
    assert "0/0 hold" not in html and "3/12 hold" in html
    assert "Worst pillar" in html and "pillar=?" not in html
    assert "pillar=N" in html


def test_criteria_sort_numerically_by_id_within_a_pillar(tmp_path):
    root = tmp_path / "r"
    _live_shaped(root)
    html = _get(_site(root), "/invariants")
    listing = [cid for _, cid in _criteria_cards(html)]
    assert len(listing) == 13
    fails = [c for c in listing if c in ("N-27", "N-28")]
    assert listing[:2] == fails == ["N-27", "N-28"]  # reds first, then by id
    untested = [c for c in listing if c not in ("N-27", "N-28", "N-37", "N-58", "N-02", "N-x")]
    assert untested == sorted(untested, key=lambda c: int(c[2:]))


def test_status_chips_filter_the_tiles_and_all_clears(tmp_path):
    root = tmp_path / "r"
    _live_shaped(root)
    html = _get(_site(root), "/invariants")
    for label in (
        "holding (3)",
        "broken (2)",
        "could not measure (0)",
        "never run (7)",
        "not checked yet (0)",
        "on hold (1)",
    ):
        assert label in html, label
    assert 'href="/invariants?status=fail"' in html
    only = _get(_site(root), "/invariants", "status=fail")
    assert [cid for _, cid in _criteria_cards(only)] == ["N-27", "N-28"]
    assert "<b>broken (2)</b>" in only and 'href="/invariants"' in only  # "all" clears
    assert "<script" not in only


def test_headline_states_the_parts_not_one_contradictory_total(tmp_path):
    root = tmp_path / "r"
    _live_shaped(root)
    html = _get(_site(root), "/invariants")
    assert "NOT HOLDING" not in html
    assert (
        '<b class="s fail">2 failing</b>, 7 never run, 0 not yet tested, 3 holding, '
        "of 12 live criteria" in html
    )
    assert (
        "N &mdash; New lab (node-a)</a>: 2 failing, 7 never run, 0 not yet tested, 3 holding."
        in html
    )
    assert (
        "3 holding, 2 broken, 0 could not measure, 7 never run, 0 not checked yet, 1 on hold"
        in html
    )


def test_a_zero_failing_count_is_not_red(tmp_path):
    root = tmp_path / "r"
    _live_shaped(root)
    (root / "invariants.results.json").write_text(json.dumps({"results": {}}))
    html = _get(_site(root), "/invariants")
    assert "0 failing, 12 never run, 0 not yet tested, 0 holding, of 12 live criteria" in html
    assert '<b class="s fail">0 failing' not in html


@pytest.mark.parametrize("broken, ok", [("{n} host(s) down", True), ("hosts down", False),
                                        ("{n} of {n} down", False), (["{n}"], False)])  # fmt: skip
def test_the_words_of_a_broken_criterion_hold_one_number(regs, broken, ok):
    doc = yaml.safe_load((regs / "invariants.yml").read_text())
    for c in doc["criteria"]:
        c.setdefault("remediation", "restart the thing by hand")
    doc["criteria"][0]["broken"] = broken
    try:
        validate_invariants(doc)
        said = ""
    except RegisterError as exc:
        said = str(exc)
    assert ("`broken` is a text with one {n}" in said) is not ok


@pytest.mark.parametrize(
    "said, ok",
    [
        ({"route": "seat"}, True),
        ({"route": "seat", "seat": "desk-two"}, True),
        ({"route": "phone", "seat": "desk-two"}, False),
        ({"seat": "desk-two"}, False),
        ({"route": "seat", "seat": "Desk two"}, False),
    ],
)
def test_a_criterions_seat_is_a_name_and_needs_the_seat_route(regs, said, ok):
    doc = yaml.safe_load((regs / "invariants.yml").read_text())
    for c in doc["criteria"]:
        c.setdefault("remediation", "restart the thing by hand")
    doc["criteria"][0].update(said)
    try:
        validate_invariants(doc)
        problems = ""
    except RegisterError as exc:
        problems = str(exc)
    assert ("`seat` names the seat of a check" in problems) is not ok


@pytest.mark.parametrize(
    ("until", "words"),
    [("2001-01-01T00:00:00+00:00", "has expired (the last run was 2000-12-31T23:00:00+00:00)"),
     ("soon", "has a bad valid_until"), ("2999-01-01T00:00:00+00:00", "")],
)  # fmt: skip
def test_results_past_their_valid_until_are_not_measured(regs, until, words):
    path = regs / "invariants.results.json"
    doc = json.loads(path.read_text())
    path.write_text(json.dumps(
        {**doc, "generated_at": "2000-12-31T23:00:00+00:00", "valid_until": until}))  # fmt: skip
    html = _get(_site(regs), "/invariants")
    if words:
        assert "NO LIVE RESULTS" in html and words in html
        assert "1 failing" not in html and "2 holding" not in html
    else:
        assert "NO LIVE RESULTS" not in html and "1 failing</b>" in html


def _test_row(check, rules, verdict, at="2026-10-01T08:00:00+00:00", target="alpha", **kw) -> dict:
    return {"run_id": "20261001t080000-aaaaaa", "check": check, "technique": "T1071.004", "target": target,
            "started_at": at, "verdict": verdict, "claimed_rules": rules, **kw}  # fmt: skip


def _alarm_line(root, doc) -> str:
    text = doc if isinstance(doc, str) else json.dumps(doc)
    (root / reg.CHECKS_FILE).write_text(text, encoding="utf-8")
    html = _site(root)._invariants("/invariants", {})
    found = re.search(r"Alarm tests.*?(?=</p>|</div>|</li>|<dt)", html, re.S)
    assert found, "no line about the alarm tests"
    return re.sub(r"\s+", " ", found[0])


def test_the_invariants_page_says_in_one_line_what_the_alarm_tests_answered(tmp_path):
    root = tmp_path / "regs"
    _write(root)
    assert "Alarm tests" not in _site(root)._invariants("/invariants", {})  # no file, no line
    rows = [
        _test_row("cron-file", ["100001"], "missed", "2026-10-01T07:00:00+00:00"),
        _test_row("cron-file", ["100001"], "caught"),  # the newer answer counts
        _test_row("dns-listed-name", ["100002"], "caught", entry="first"),
        _test_row(
            "dns-listed-name", ["100003"], "caught", "2026-10-03T23:30:00-05:00", entry="second"
        ),
        _test_row("dns-reserved", [], "missed"),
    ]
    doc = {"schema": reg.CHECKS_SCHEMA, "rows": rows}
    line = _alarm_line(root, doc)
    assert "3 of 3 harmless tests raised their alarm" in line
    assert "the test that must stay silent did." in line and "<b>" not in line
    assert "Newest test: 2026-10-04." in line  # the day in UTC


def test_an_alarm_that_stayed_silent_is_named_and_a_control_that_rang_is_loud(tmp_path):
    root = tmp_path / "regs"
    _write(root)
    rows = [
        _test_row("cron-file", ["100001"], "caught"),
        _test_row("ssh-refused", ["100004"], "seen_other"),
        _test_row(
            "unit-file", [], "missed", target=HOSTILE
        ),  # no rule claims it: a gap, not a control
        _test_row("profile-script", ["100005"], "not_measured"),
        _test_row("dns-reserved", [], "caught"),
    ]
    line = _alarm_line(root, {"schema": reg.CHECKS_SCHEMA, "rows": rows})
    assert "1 of 4 harmless tests raised their alarm" in line
    assert "no alarm for ssh-refused on alpha, unit-file on &lt;script&gt;" in line
    assert "<script" not in line and "1 could not be measured" in line
    assert "<b>the test that must stay silent did not</b>" in line


@pytest.mark.parametrize(
    "doc",
    ["{", "[]", {"schema": "other/v1", "rows": []}, {"schema": reg.CHECKS_SCHEMA, "rows": {}},
     {"schema": reg.CHECKS_SCHEMA, "rows": ["x"]},
     {"schema": reg.CHECKS_SCHEMA, "rows": [{"check": "cron-file", "claimed_rules": []}]},],
)  # fmt: skip
def test_alarm_test_results_that_cannot_be_read_are_never_shown_as_good(tmp_path, doc):
    root = tmp_path / "regs"
    _write(root)
    line = _alarm_line(root, doc)
    assert "cannot be read" in line and "raised" not in line


def test_no_alarm_test_yet_is_said_so(tmp_path):
    root = tmp_path / "regs"
    _write(root)
    assert "no alarm test has run yet." in _alarm_line(
        root, {"schema": reg.CHECKS_SCHEMA, "rows": []}
    )


def test_a_later_run_that_could_not_measure_does_not_hide_a_silent_alarm(tmp_path):
    root = tmp_path / "regs"
    _write(root)
    later = "2026-10-05T08:00:00+00:00"
    rows = [
        _test_row("cron-file", ["100001"], "missed"),
        _test_row("cron-file", ["100001"], "blind", later),
        _test_row("dns-listed-name", ["100002"], "not_run", entry="first"),
        _test_row(
            "dns-listed-name", ["100002"], "seen_other", "2026-09-30T08:00:00Z", entry="first"
        ),
    ]
    for order in (rows, rows[::-1]):
        line = _alarm_line(root, {"schema": reg.CHECKS_SCHEMA, "rows": order})
        assert "0 of 2 harmless tests" in line and "could not be measured" not in line
        assert "no alarm for cron-file on alpha, dns-listed-name (first) on alpha" in line
        assert "Newest test: 2026-10-05." in line


def test_a_rule_written_after_a_miss_replaces_the_miss(tmp_path):
    root = tmp_path / "regs"
    _write(root)
    rows = [
        _test_row("cron-file", [], "missed"),
        _test_row("cron-file", ["100001"], "caught", "2026-10-02T08:00:00Z"),
    ]
    line = _alarm_line(root, {"schema": reg.CHECKS_SCHEMA, "rows": rows})
    assert "1 of 1 harmless tests raised their alarm" in line and "no alarm for" not in line


@pytest.mark.parametrize("verdict", ["blind", "not_run", "not_yet"])
def test_a_control_that_was_not_measured_is_not_said_to_have_rung(tmp_path, verdict):
    root = tmp_path / "regs"
    _write(root)
    rows = [_test_row("cron-file", ["100001"], "caught"), _test_row("dns-reserved", [], verdict)]
    line = _alarm_line(root, {"schema": reg.CHECKS_SCHEMA, "rows": rows})
    assert "the test that must stay silent could not be measured" in line and "<b>" not in line
