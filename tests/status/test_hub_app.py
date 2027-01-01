# SPDX-License-Identifier: Apache-2.0
"""The hub as an installable web app: the manifest, its icons, the head tags of every signed-in
page and the one addition to their Content-Security-Policy (``homelabnext.status.webapp``)."""

from __future__ import annotations

import http.client
import json
import re
import struct
import threading
from pathlib import Path

import pytest
from agent_helpers import AUTHORIZED, front_door, request
from status_helpers import REGISTRY, T0, VIEWS
from test_approvals import SETTINGS, FakeBroker

from homelabnext.compute.pages import BaselineSite
from homelabnext.orchestration.pages import OrchestrationSite
from homelabnext.orchestration.store import TelemetryStore
from homelabnext.projects.pages import ProjectsSite
from homelabnext.registry.model import load
from homelabnext.state import StateStore
from homelabnext.status import (
    StatusHub,
    build_status,
    load_views,
    sources_from_registry,
    webapp,
)
from homelabnext.status.agent_runs import CSP as AGENT_RUNS
from homelabnext.status.agent_runs import AgentRunsSite
from homelabnext.status.agents import ActivityStore, boardpage
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.approvals import ApprovalsSite
from homelabnext.status.approved import ApprovedSite
from homelabnext.status.attack_tests_page import AttackTestsSite
from homelabnext.status.brief import BriefSite
from homelabnext.status.changes import ChangesSite
from homelabnext.status.file_results_page import FileResultsSite
from homelabnext.status.hud import HudSite
from homelabnext.status.lab_map import LabMapSite
from homelabnext.status.maps import MapSite, assets
from homelabnext.status.model import iso
from homelabnext.status.registers import RegistersSite
from homelabnext.status.render import render_html
from homelabnext.status.serve import make_server
from homelabnext.status.views import PAGE_PANELS, WITHHELD_ROUTES
from homelabnext.status.work_page import WorkSite
from homelabnext.strategy.pages import StrategySite

ROOT = Path(__file__).resolve().parents[2]
MANIFEST = "/manifest.webmanifest"
APPLE = "/static/apple-touch-icon.png"
ICONS = {
    "/static/icon-192.png": 192,
    "/static/icon-512.png": 512,
    "/static/icon-maskable-512.png": 512,
}
ASSETS = (MANIFEST, APPLE, *ICONS)
LINK = f'<link rel="manifest" href="{MANIFEST}" crossorigin="use-credentials">'
TAGS = (
    LINK,
    '<link rel="icon" type="image/png" sizes="192x192" href="/static/icon-192.png">',
    f'<link rel="apple-touch-icon" href="{APPLE}">',
    '<meta name="theme-color" content="#09090b">',
    '<meta name="mobile-web-app-capable" content="yes">',
    '<meta name="apple-mobile-web-app-capable" content="yes">',
    '<meta name="apple-mobile-web-app-status-bar-style" content="black">',
)
EXPECTED_MANIFEST = {
    "id": "/app",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "name": "Lab hub",
    "short_name": "Hub",
    "background_color": "#09090b",
    "theme_color": "#09090b",
    "icons": [
        {"src": "/static/icon-192.png", "sizes": "192x192", "type": "image/png"},
        {"src": "/static/icon-512.png", "sizes": "512x512", "type": "image/png"},
        {
            "src": "/static/icon-maskable-512.png",
            "sizes": "512x512",
            "type": "image/png",
            "purpose": "maskable",
        },
    ],
}
# the policies of the signed-in pages before the app, spelled out: the test must not take "before"
# from the code it judges
_END = "frame-ancestors 'none'; base-uri 'none'; form-action "

#: a hang guard for a page, not a speed requirement
PAGE_TIMEOUT_S = 300


@pytest.fixture
def served(tmp_path, clock):
    servers = []
    registry = load(REGISTRY)
    specs = sources_from_registry(registry)
    views = load_views(VIEWS, registry, specs)
    hub = StatusHub(specs, StateStore(tmp_path / "state.json", clock=clock), clock=clock)
    empty = tmp_path / "empty"
    empty.mkdir()

    def start(*, hud=True, door=True, sites=True):
        fd = front_door(tmp_path) if door else None
        store = ActivityStore(tmp_path / f"activity-{len(servers)}.db", clock=clock)
        agents = AgentSite(store, front_door=fd, clock=clock)
        kw = {}
        if sites:
            kw = {
                "approvals": ApprovalsSite(
                    FakeBroker(), SETTINGS, front_door(tmp_path), clock=clock, key=b"k" * 32
                ),
                "strategy": StrategySite(ROOT / "examples" / "strategy", clock=clock),
                "projects": ProjectsSite(ROOT / "examples" / "projects", clock=clock),
                "orchestration": OrchestrationSite(
                    TelemetryStore(tmp_path / "t.db", clock=clock), clock=clock
                ),
                "baselines": BaselineSite(
                    ROOT / "examples" / "minimal" / "guests",
                    ROOT / "examples" / "minimal" / "site.yml",
                ),
                "maps": MapSite(
                    root=ROOT,
                    registry=registry,
                    guests=ROOT / "examples" / "minimal" / "guests",
                    guests_site=ROOT / "examples" / "minimal" / "site.yml",
                ),
                "registers": RegistersSite(empty, clock=clock),
                "brief": BriefSite(empty, clock=clock),
                "changes": ChangesSite(empty, clock=clock),
                "approved": ApprovedSite(empty, clock=clock),
                "work": WorkSite(empty, clock=clock),
                "file_results": FileResultsSite(empty, clock=clock),
                "attack_tests": AttackTestsSite(empty, clock=clock),
                "agent_runs": AgentRunsSite(
                    ROOT / "examples" / "status" / "agent-runs.json", clock=clock
                ),
                "lab_map": LabMapSite(
                    ROOT / "examples" / "status" / "lab_map.yml",
                    HudSite(views, specs, clock=clock),
                    registry,
                ),
            }

        def document():
            return build_status(
                hub.snapshot(), views, registry, specs, approvals=True, registers=True
            )

        srv = make_server(
            document,
            agents=agents,
            hud=HudSite(views, specs, clock=clock) if hud else None,
            **kw,
        )
        # the server cuts a connection after a minute; a map's first drawing (seconds of CPU) can
        # take longer than that on a loaded machine, and these tests are not about that limit
        srv.deadline_s = PAGE_TIMEOUT_S
        threading.Thread(target=srv.serve_forever, args=(0.005,), daemon=True).start()
        servers.append(srv)
        host, port = srv.server_address[:2]
        return f"http://{host}:{port}", agents

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


def _page(base: str, path: str):
    """As :func:`request` for a signed-in reader, with time for a map's first drawing."""
    conn = http.client.HTTPConnection(base.removeprefix("http://"), timeout=PAGE_TIMEOUT_S)
    conn.request("GET", path, headers=AUTHORIZED)
    resp = conn.getresponse()
    out = resp.status, dict(resp.getheaders()), resp.read()
    conn.close()
    return out


def _head(body: bytes) -> str:
    return body.decode("utf-8").split("</head>")[0]


# ---------------------------------------------------------------- the files
def test_the_manifest_holds_exactly_these_values(served):
    base, _ = served()
    code, headers, body = request(base, MANIFEST, headers=AUTHORIZED)
    assert code == 200 and headers["Content-Type"] == "application/manifest+json"
    assert json.loads(body) == EXPECTED_MANIFEST


@pytest.mark.parametrize("path, size", [*ICONS.items(), (APPLE, 180)])
def test_an_icon_is_a_png_of_its_size(served, path, size):
    base, _ = served()
    code, headers, body = request(base, path, headers=AUTHORIZED)
    assert code == 200 and headers["Content-Type"] == "image/png"
    assert body[:8] == b"\x89PNG\r\n\x1a\n" and body[12:16] == b"IHDR"
    assert struct.unpack(">II", body[16:24]) == (size, size)


def test_the_icons_hold_pixels_and_no_text():
    """The leak scan cannot read a PNG and is told to skip these four by name, so none may carry a
    text or metadata chunk."""
    for path in webapp.STATIC.glob("*.png"):
        data, at, chunks = path.read_bytes(), 8, []
        while at < len(data):
            size = struct.unpack(">I", data[at : at + 4])[0]
            chunks.append(data[at + 4 : at + 8])
            at += 12 + size
        assert set(chunks) <= {b"IHDR", b"bKGD", b"IDAT", b"IEND"}, path.name
        assert at == len(data) and chunks[-1] == b"IEND", path.name  # nothing after the end


def test_the_touch_icon_is_the_brands_own(served):
    base, _ = served()
    body = request(base, APPLE, headers=AUTHORIZED)[2]
    assert body == (ROOT / "docs" / "brand" / "apple-touch-icon.png").read_bytes()


# ---------------------------------------------------------------- the routes
def test_the_app_routes_are_withheld_like_the_maps_script():
    assert set(ASSETS) <= set(WITHHELD_ROUTES)


FORGED = {
    "X-Auth-Request-Preferred-Username": "operator",
    "X-Auth-Request-Groups": "hub-private-viewers",
}


@pytest.mark.parametrize("path", ASSETS)
def test_an_app_route_answers_like_the_maps_script(served, path):
    base, _ = served()
    for headers in ({}, FORGED, {**AUTHORIZED, "X-Hnx-Front-Door": "fake-wrong"}):
        got = request(base, path, headers=headers)
        script = request(base, assets.SCRIPT_ROUTE, headers=headers)
        assert (got[0], got[2]) == (403, b"forbidden: private view\n") == (script[0], script[2])
    _, mine, _ = request(base, path, headers=AUTHORIZED)
    _, theirs, _ = request(base, assets.SCRIPT_ROUTE, headers=AUTHORIZED)
    for h in ("Content-Type", "Content-Length", "Date"):
        mine.pop(h, None), theirs.pop(h, None)
    assert mine == theirs  # the same Cache-Control, policy and the rest
    no_door, _ = served(door=False)
    assert request(no_door, path, headers=AUTHORIZED)[0] == 403


def test_the_app_routes_need_no_other_page_and_are_logged_once(served):
    base, agents = served(hud=False, sites=False)
    for _ in range(3):
        assert request(base, MANIFEST, headers=AUTHORIZED)[0] == 200
    assert [e["view"] for e in agents.access_log.entries()] == ["manifest.webmanifest"]


# ---------------------------------------------------------------- the pages and their policy
_STYLE_SCRIPT = re.compile(r"'sha256-[A-Za-z0-9+/=]+'")


def _shape(csp: str) -> str:
    return _STYLE_SCRIPT.sub("H", csp)


HUB = "default-src 'none'; style-src H; img-src 'self' data:; " + _END + "'none'"
APPROVALS = (
    "default-src 'none'; style-src H; script-src H; connect-src 'self'; img-src 'self' data:; "
    + _END + "'self'"
)  # fmt: skip
REGISTERS = "default-src 'none'; style-src H; img-src 'self' data:; " + _END + "'self'"
MAP = (
    "default-src 'none'; style-src H H; script-src 'self'; img-src 'self' data:; " + _END + "'none'"
)
PAGES = (
    "/", "/index.html", "/hud/panels", "/hud/list", "/private/sessions", "/private/access-log",
    "/agents", "/activity", "/agent-analytics",
    *sorted(PAGE_PANELS.values()),
)  # fmt: skip
OWN_POLICY = {
    "/approvals": APPROVALS,
    "/board": boardpage.CSP,
    "/agent-runs": _shape(AGENT_RUNS),
    "/topology": MAP,
    "/dataflow": MAP,
    **dict.fromkeys(("/kanban", "/lessons", "/runbooks", "/invariants"), REGISTERS),
}


@pytest.mark.parametrize("path", sorted(set(PAGES)))
def test_a_signed_in_page_has_the_tags_and_one_more_policy_entry(served, path):
    base, _ = served()
    code, headers, body = _page(base, path)
    assert headers["Content-Type"].startswith("text/html"), (code, body[:200])
    head = _head(body)
    for tag in TAGS:
        assert head.count(tag) == 1, tag
    assert b"serviceWorker" not in body
    csp = _shape(headers["Content-Security-Policy"])
    before = OWN_POLICY.get(path, HUB)
    assert csp == before + "; manifest-src 'self'"


def test_an_approver_who_is_no_viewer_gets_no_tags(served):
    """An approver outside the viewer groups reads /approvals, but the manifest and the icons
    answer them 403: the page must not link what they cannot fetch."""
    base, _ = served()
    approver = {**AUTHORIZED, "X-Auth-Request-Groups": "staff,hub-approvers"}
    for who, tags in ((AUTHORIZED, 1), (approver, 0)):
        status, headers, body = request(base, "/approvals", headers=who)
        assert status == 200 and body.decode().count('rel="manifest"') == tags
        assert headers["Content-Security-Policy"].count("manifest-src 'self'") == tags
        assert request(base, "/manifest.webmanifest", headers=who)[0] == (200 if tags else 403)


def test_the_signed_out_public_pages_are_as_they_were(served):
    base, _ = served()
    for path in ("/", "/index.html", "/agents", "/activity", "/agent-analytics"):
        for headers in ({}, FORGED):
            code, got, body = request(base, path, headers=headers)
            assert code == 200, path
            assert b"manifest" not in body and b"apple-" not in body, path
            assert _shape(got["Content-Security-Policy"]) == HUB, path


def test_a_written_static_page_links_nothing_it_cannot_serve(registry):
    snap = {"now": iso(T0), "observations": [], "sources": []}
    doc = build_status(snap, load_views(VIEWS), registry, [])
    for page in (render_html(doc), render_html(doc, private=True)):
        assert "manifest" not in page and "apple-" not in page
    written = MapSite(root=ROOT).page("links", doc, live=False)
    assert "manifest" not in written and "apple-" not in written
