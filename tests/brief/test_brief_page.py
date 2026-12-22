# SPDX-License-Identifier: Apache-2.0
"""The daily brief's page: what it shows in words, who may see it, and what a bad file does."""

from __future__ import annotations

import json
import sys
import threading
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "status"))

from agent_helpers import AUTHORIZED, front_door, request
from brief_rig import END, NOW, D, H, Lake, quiet_week, settings
from status_helpers import ROOT, T0, VIEWS, Clock

from homelabnext.brief import cli, store
from homelabnext.registry.model import load
from homelabnext.status import build_status, load_views
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.brief import ROUTES, BriefSite
from homelabnext.status.model import iso
from homelabnext.status.serve import LOOPBACK, make_server
from homelabnext.status.views import BRIEF_PANELS, WITHHELD_PANELS

DOC = build_status(
    {"now": iso(T0), "observations": [], "sources": []},
    load_views(VIEWS),
    load(ROOT / "examples" / "services.yml"),
    [],
    capability_pages=set(),
    brief=True,
)


def briefs(tmp_path, *ends, lake=None):
    lake = lake or quiet_week()
    conf = settings(tmp_path, blind_spots={"not_covered": ["Router logs are plain."]})
    for end in ends or (END,):
        store.write(conf.briefs_dir, cli.make_document(lake, conf, end, end + H / 2))
    return conf.briefs_dir


def get(root, route="/brief", query="", now=NOW):
    code, ctype, raw, _ = BriefSite(root, clock=lambda: now.timestamp()).handle(route, query, DOC)
    assert (code, ctype) == (200, "text/html; charset=utf-8")
    return raw.decode()


def test_every_section_has_its_heading_and_a_state_in_words(tmp_path):
    html = get(briefs(tmp_path))
    order = [
        "Daily brief, 10 March 2026", "Needs you", "What fired", "Reported in the wild",
        "Cases and response", "Honeypot", "Our own agents", "Blind spots",
    ]  # fmt: skip
    assert [html.index(x) for x in order] == sorted(html.index(x) for x in order)
    assert html.count("NOT CONNECTED") == 4 and html.count("● WORKING") == 2
    assert "Written by code (hnx.brief), no model." in html
    assert "Written by the operator." in html and "Chronic, steady" in html
    assert "<script" not in html and "<form" not in html and "style=" not in html
    assert "STALE" not in html


@pytest.mark.parametrize(
    ("fail", "words"),
    [("raw_archive", "■ FAILED"), ("detection_finding", "Could not be read")],
)
def test_a_failed_source_is_said_in_words(tmp_path, fail, words):
    lake = quiet_week()
    lake.fail = fail
    assert words in get(briefs(tmp_path, lake=lake))


def test_an_empty_lake_is_never_shown_as_all_clear(tmp_path):
    html = get(briefs(tmp_path, lake=Lake()))
    assert "▲ EMPTY" in html and "not the same as all clear" in html
    assert "senders seen this week reported" not in html


def test_a_silent_sender_is_named(tmp_path):
    lake = quiet_week()
    lake.sent("host-gone", END - 3 * D)
    assert "host-gone" in get(briefs(tmp_path, lake=lake))


def test_an_old_newest_brief_shows_stale_and_nothing_is_written(tmp_path):
    root = briefs(tmp_path)
    before = sorted((p.name, p.stat().st_mtime_ns) for p in root.iterdir())
    assert "No brief since 10 March 2026" in get(root, now=END + 3 * D)
    assert sorted((p.name, p.stat().st_mtime_ns) for p in root.iterdir()) == before


def test_days_link_to_each_other_and_the_archive_names_a_missing_day(tmp_path):
    root = briefs(tmp_path, END - 2 * D, END)
    newest = get(root)
    assert "date=2026-03-08" in newest and "later" not in newest
    assert "date=2026-03-10" in get(root, query="date=2026-03-08")
    assert "No brief was written for 2026-03-09" in get(root, query="date=2026-03-09")
    archive = get(root, "/brief/archive")
    assert "9 March 2026: no brief was written" in archive and "need you" in archive


def test_the_archive_is_paginated(tmp_path):
    root = briefs(tmp_path)
    (root / "2025-12-01.json").write_text("{}")
    assert "Page 1 of 2" in get(root, "/brief/archive")
    last = get(root, "/brief/archive", "page=99")
    assert "Page 2 of 2" in last and "This file cannot be read" in last


def test_a_bad_file_is_a_banner_and_no_folder_is_said(tmp_path):
    root = briefs(tmp_path)
    (root / "2026-03-10.json").write_text("{")
    assert "not valid JSON" in get(root)
    assert "No brief has been written yet" in get(tmp_path / "nowhere")


def test_hostile_values_are_escaped_and_queries_ignored(tmp_path):
    lake = quiet_week()
    lake.finding("<img src=x>", END - H, rule="x", title="<script>alert(1)</script>")
    root = briefs(tmp_path, lake=lake)
    html = get(root)
    assert "<script" not in html and "<img" not in html and "&lt;script&gt;" in html
    assert "Daily brief, 10 March" in get(root, query="date=../../etc&page=x")


def test_a_file_is_read_once_until_it_changes(tmp_path):
    site = BriefSite(briefs(tmp_path), clock=lambda: NOW.timestamp())
    site.handle("/brief", "", DOC)
    site.handle("/brief", "", DOC)
    assert site.parses == 1


def test_the_panel_is_withheld_and_private_in_the_example_menu():
    assert BRIEF_PANELS <= WITHHELD_PANELS
    menu = yaml.safe_load(VIEWS.read_text())["menu"]
    [entry] = [v for v in menu if v.get("panel") == "brief"]
    assert entry["group"] == "private" and entry["tlp"] == "red"


def test_nothing_is_called_all_clear_that_was_not_looked_at(tmp_path):
    lake = Lake()
    lake.sent("", END - H)
    lake.finding("h", END - 20 * H, rule="low", sev=1)
    html = get(briefs(tmp_path, lake=lake))
    assert "▲ STALE" in html and "names its sender" in html
    assert "No alert at or above" not in html and "All 0 senders" not in html


def test_a_section_with_no_source_and_a_bad_window_end_do_not_break_the_page(tmp_path):
    root = briefs(tmp_path, END - D, END)
    path = root / "2026-03-10.json"
    doc = json.loads(path.read_text())
    doc["window"]["end"] = "2026-13-01T00:00:00Z"
    path.write_text(json.dumps(doc))
    assert "Daily brief, 9 March" in get(root, query="date=2026-03-09")
    doc["window"]["end"] = "2026-03-10T12:00:00Z"
    doc["sections"]["fired"] = {"status": "no_source"}
    path.write_text(json.dumps(doc))
    assert "Not connected." in get(root)


@pytest.fixture
def served(tmp_path):
    servers = []

    def start(site):
        clock = Clock()
        agents = AgentSite(
            ActivityStore(tmp_path / "activity.db", clock=clock),
            front_door=front_door(tmp_path),
            clock=clock,
        )
        srv = make_server(
            lambda: DOC,
            agents=agents,
            brief=site,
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


def test_the_routes_are_served_only_through_the_front_door(served, tmp_path):
    base = served(BriefSite(briefs(tmp_path), clock=lambda: NOW.timestamp()))
    for path in ROUTES:
        assert request(base, path)[0] == 403
        code, headers, body = request(base, path, headers=AUTHORIZED)
        assert code == 200 and b"Daily brief" in body
        assert "script-src" not in headers["Content-Security-Policy"]
    logged = [json.loads(x) for x in (tmp_path / "access.jsonl").read_text().splitlines()]
    assert logged


def test_without_the_folder_the_routes_are_403_then_404(served):
    base = served(None)
    for path in ROUTES:
        assert request(base, path)[0] == 403
        assert request(base, path, headers=AUTHORIZED)[0] == 404


def test_the_cli_builds_the_site_only_with_the_flag(tmp_path):
    from types import SimpleNamespace

    from homelabnext.status.cli import _brief_site

    assert _brief_site(SimpleNamespace(briefs=None), Clock()) is None
    assert isinstance(_brief_site(SimpleNamespace(briefs=str(tmp_path)), Clock()), BriefSite)
