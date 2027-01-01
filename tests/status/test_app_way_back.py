# SPDX-License-Identifier: Apache-2.0
"""The way from a page of the website back to the phone app (docs/status.md, "The phone app"):
an installed app has no browser bar.  Every page the server's route table (``views``) lets a
signed-in person open holds the link once; nobody else is given it."""

from __future__ import annotations

import re
import urllib.error
import urllib.request

import pytest
import test_app
from agent_helpers import AUTHORIZED, request
from status_helpers import ROOT

from homelabnext.compute.pages import BaselineSite
from homelabnext.orchestration.pages import OrchestrationSite
from homelabnext.orchestration.store import TelemetryStore
from homelabnext.projects.pages import ProjectsSite
from homelabnext.registry.model import load
from homelabnext.status import webapp
from homelabnext.status.agent_runs import CSP as AGENT_RUNS_CSP
from homelabnext.status.agent_runs import AgentRunsSite
from homelabnext.status.approved import ApprovedSite
from homelabnext.status.attack_tests_page import AttackTestsSite
from homelabnext.status.changes import ChangesSite
from homelabnext.status.file_results_page import FileResultsSite
from homelabnext.status.hud import HudSite
from homelabnext.status.lab_map import CSP as LAB_MAP_CSP
from homelabnext.status.lab_map import LabMapSite
from homelabnext.status.maps import MapSite
from homelabnext.status.maps.pages import MAP_ROUTES
from homelabnext.status.memory_page import MemorySite
from homelabnext.status.model import sources_from_registry
from homelabnext.status.person_store import PersonStore
from homelabnext.status.render import render_html, style_hash, write
from homelabnext.status.serve import make_server
from homelabnext.status.settings_page import SettingsSite
from homelabnext.status.views import PRIVATE_ROUTES, RELEASED_ROUTES, WITHHELD_ROUTES, load_views
from homelabnext.status.work_page import WorkSite
from homelabnext.strategy.pages import StrategySite

LINK = webapp.BACK_LINK.encode()
CLASS = b'class="backapp"'
#: what the table declares that is not a page of the website: data, files, the app itself, the
#: roots that have no page of their own, and the page of one session, which needs a session (without
#: one it is a dead end, below)
NOT_PAGES = {
    "/app",
    "/private",
    "/hud",
    "/agents/session",
    "/status.json",
    "/activity.csv",
    "/activity.jsonl",
    "/topology.json",
    "/dataflow.json",
    "/schedule.json",
    "/static/maps.js",
    *webapp.ROUTES,
}
#: pages below a root of the table
BELOW = (
    "/private/sessions",
    "/private/access-log",
    "/hud/list",
    "/hud/panels",
    "/board/",
    *MAP_ROUTES,
)
PAGES = sorted({*RELEASED_ROUTES, *WITHHELD_ROUTES, *PRIVATE_ROUTES, *BELOW} - NOT_PAGES)
BROWSER = {"Sec-Fetch-Mode": "navigate"}


def _rig(tmp_path_factory, **kw):
    """:class:`test_app.Rig` with every site the hub can serve."""
    tmp = tmp_path_factory.mktemp("way-back")
    clock = lambda: test_app.T0  # noqa: E731
    lab = ROOT / "examples" / "lab-topology"
    registry = load(ROOT / "examples" / "services.yml")

    def everything(document, **sites):
        approvals = sites["approvals"]
        views = load_views(ROOT / "examples" / "status" / "views.yml")
        return make_server(
            document,
            strategy=StrategySite(ROOT / "examples" / "strategy", clock=clock),
            projects=ProjectsSite(ROOT / "examples" / "projects", clock=clock),
            orchestration=OrchestrationSite(TelemetryStore(tmp / "t.db"), clock=clock),
            changes=ChangesSite(tmp, clock=clock),
            approved=ApprovedSite(tmp, clock=clock),
            work=WorkSite(tmp, clock=clock),
            file_results=FileResultsSite(tmp, clock=clock),
            attack_tests=AttackTestsSite(tmp, clock=clock),
            agent_runs=AgentRunsSite(ROOT / "examples" / "status" / "agent-runs.json", clock=clock),
            lab_map=LabMapSite(
                ROOT / "examples" / "status" / "lab_map.yml",
                HudSite(views, sources_from_registry(registry), clock=clock),
                registry,
            ),
            baselines=BaselineSite(lab / "guests", lab / "site.yml"),
            maps=MapSite(
                root=ROOT, registry=registry, guests=lab / "guests", guests_site=lab / "site.yml"
            ),
            settings=SettingsSite(
                approvals, PersonStore(tmp / "p.sqlite", clock=clock), views, mode="off"
            ),
            memory=MemorySite(approvals, tmp / "no-reader.sock"),
            **sites,
        )

    patch = pytest.MonkeyPatch()
    patch.setattr(test_app, "make_server", everything)
    try:
        return test_app.Rig(tmp, **kw)
    finally:
        patch.undo()


@pytest.fixture(scope="module")
def hub(tmp_path_factory):
    rig = _rig(tmp_path_factory)
    yield rig
    rig.close()


@pytest.fixture(scope="module")
def bare(tmp_path_factory):
    """A hub without the phone app."""
    rig = _rig(tmp_path_factory, app=False)
    yield rig
    rig.close()


def _get(rig, path, headers=test_app.BOTH):
    # not Rig.raw: the first request of a map builds its whole graph, longer than its 5 s
    req = urllib.request.Request(rig.base + path, headers={**headers, **BROWSER})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:  # a hang guard only
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as err:
        return err.code, err.headers, err.read()


@pytest.mark.parametrize("route", PAGES)
def test_a_page_of_a_signed_in_person_leads_back_to_the_app_once(hub, route):
    code, head, body = _get(hub, route)
    assert code == 200, (code, body[:200])  # a page this rig does not serve proves nothing
    assert head["Content-Type"].startswith("text/html")
    assert body.count(CLASS) == 1
    assert re.search(rb"<body[^>]*>" + re.escape(LINK), body), "not first in the page"
    policy = head["Content-Security-Policy"]
    own = LAB_MAP_CSP in policy and route == "/lab-map"  # a page with a stylesheet of its own
    own = own or (AGENT_RUNS_CSP in policy and route == "/agent-runs")
    assert own or style_hash() in policy or "style-src 'self';" in policy  # its style is allowed
    if route.startswith("/board"):
        assert webapp.BACK_CSS.encode() in _get(hub, "/board/app/own.css")[2]
    else:
        assert webapp.BACK_CSS.encode() in body


@pytest.mark.parametrize("route", PAGES)
def test_a_signed_out_reader_and_a_hub_without_the_app_give_no_link(hub, bare, route):
    assert CLASS not in _get(hub, route, {})[2]
    assert CLASS not in _get(bare, route)[2]


def test_the_app_itself_has_no_such_link(hub):
    for route in ("/app", "/app/requests", "/app/nothing"):
        assert CLASS not in _get(hub, route)[2], route


def test_a_written_file_and_the_public_page_have_no_link(hub, tmp_path):
    doc = hub.document()
    assert CLASS not in render_html(doc).encode()
    for path in write(tmp_path, doc):
        assert CLASS not in path.read_bytes()


@pytest.mark.parametrize(
    ("path", "method", "code"),
    [
        ("/no-such-page", "GET", 404),
        ("/private/session?id=gone", "GET", 404),
        ("/agents/session?id=gone", "GET", 404),
        ("/approvals/decide", "POST", 403),  # a refused form
    ],
)
def test_a_dead_end_leads_back_too(hub, bare, path, method, code):
    def ask(rig, headers):
        return request(rig.base, path, headers=headers, method=method)

    got, head, body = ask(hub, {**AUTHORIZED, **BROWSER})
    assert got == code and head["Content-Type"].startswith("text/html")
    assert body.count(LINK) == 1 and style_hash() in head["Content-Security-Policy"]
    # what a script asks for, a reader who is not let in and a hub without the app: as they were
    for rig, headers in ((hub, AUTHORIZED), (hub, BROWSER), (bare, {**AUTHORIZED, **BROWSER})):
        got, _, body = ask(rig, headers)
        assert got >= 400 and CLASS not in body


def test_only_a_signed_in_page_is_given_the_link():
    page = webapp.way_back(f"<head>{webapp.HEAD}</head><body x>".encode())
    assert page.endswith(b"<body x>" + LINK)
    assert webapp.way_back(b"<body>") == b"<body>"  # no signed-in page: as it is
