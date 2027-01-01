# SPDX-License-Identifier: Apache-2.0
"""The pages over a delivered file in the hub: menu entries, flags, and who may see them."""

from __future__ import annotations

import json
import threading
from types import SimpleNamespace

import pytest
import yaml
from agent_helpers import AUTHORIZED, front_door, request
from status_helpers import ROOT, T0, VIEWS, Clock

from homelabnext.registry.model import load
from homelabnext.status import build_status, load_views
from homelabnext.status.agents import ActivityStore
from homelabnext.status.agents.pages import AgentSite
from homelabnext.status.attack_tests_page import AttackTestsSite
from homelabnext.status.cli import (
    _attack_tests_site,
    _delivered_panels,
    _file_results_site,
    _work_site,
)
from homelabnext.status.clocktime import LocalClock
from homelabnext.status.file_results_page import FileResultsSite
from homelabnext.status.model import iso
from homelabnext.status.serve import LOOPBACK, make_server
from homelabnext.status.views import DELIVERED_PANELS, WITHHELD_PANELS, public_status
from homelabnext.status.work_page import WorkSite

ROUTES = ("/work", "/file-results", "/attack-tests", "/attack-tests/never")


def doc(**kw):
    return build_status(
        {"now": iso(T0), "observations": [], "sources": []},
        load_views(VIEWS),
        load(ROOT / "examples" / "services.yml"),
        [],
        capability_pages=set(),
        **kw,
    )


@pytest.fixture
def served(tmp_path):
    servers = []

    def start(on):
        clock = Clock()
        agents = AgentSite(
            ActivityStore(tmp_path / "activity.db", clock=clock),
            front_door=front_door(tmp_path),
            clock=clock,
        )
        srv = make_server(
            lambda: doc(delivered=DELIVERED_PANELS if on else ()),
            agents=agents,
            work=WorkSite(tmp_path, clock=clock) if on else None,
            file_results=FileResultsSite(tmp_path, clock=clock) if on else None,
            attack_tests=AttackTestsSite(tmp_path, clock=clock) if on else None,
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


def test_served_only_through_the_front_door(served):
    base = served(True)
    for path in ROUTES:
        assert request(base, path)[0] == 403
        code, headers, body = request(base, path, headers=AUTHORIZED)
        assert code == 200 and b"No file has arrived." in body
        assert "script-src" not in headers["Content-Security-Policy"]
        assert b"<form" not in body and b"<script" not in body
    for path in ("/", "/status.json"):
        code, _, body = request(base, path)
        assert code == 200
        for trace in (
            b"file-results",
            b'"/work"',
            b"Who works on what",
            b"Files handed in",
            b"attack-tests",
            b"Attack tests",
        ):
            assert trace not in body


def test_without_the_flags_the_routes_are_403_then_404(served):
    base = served(False)
    for path in ROUTES:
        assert request(base, path)[0] == 403
        assert request(base, path, headers=AUTHORIZED)[0] == 404


def test_the_cli_builds_each_site_only_with_its_flag(tmp_path):
    off = SimpleNamespace(fleet_record=None, file_results=None, attack_tests=None)
    assert _attack_tests_site(off, Clock()) is None
    assert _work_site(off, None, Clock()) is None and _file_results_site(off, Clock()) is None
    assert _delivered_panels(off) == frozenset()
    folder = str(tmp_path)
    on = SimpleNamespace(
        fleet_record=folder, file_results=folder, attack_tests=folder, time_zone=LocalClock()
    )
    assert isinstance(_attack_tests_site(on, Clock()), AttackTestsSite)
    assert isinstance(_work_site(on, None, Clock()), WorkSite)
    assert isinstance(_file_results_site(on, Clock()), FileResultsSite)
    assert _delivered_panels(on) == DELIVERED_PANELS


def test_the_menu_entries_are_private_and_available_only_with_the_folder():
    assert DELIVERED_PANELS <= WITHHELD_PANELS
    menu = yaml.safe_load(VIEWS.read_text())["menu"]
    for panel in DELIVERED_PANELS:
        [entry] = [v for v in menu if v.get("panel") == panel]
        assert entry["group"] == "private" and entry["tlp"] == "red"
        for given in (DELIVERED_PANELS, ()):
            made = doc(delivered=given)
            [row] = [m for m in made["menu"] if m.get("panel") == panel]
            assert row["available"] is bool(given)
            public = json.dumps(public_status(made, contract=True))
            assert panel not in [m.get("panel") for m in json.loads(public)["menu"]]


def test_the_role_passes_each_folder_only_when_set():
    role = ROOT / "ansible" / "roles" / "status_hub"
    unit = (role / "templates" / "hnx-hub.service.j2").read_text()
    defaults = yaml.safe_load((role / "defaults" / "main.yml").read_text())
    for var, flag in (
        ("status_hub_fleet_record_dir", "--fleet-record"),
        ("status_hub_file_results_dir", "--file-results"),
        ("status_hub_attack_tests_dir", "--attack-tests"),
    ):
        assert f"{{% if {var} | length > 0 %}} {flag} {{{{ {var} }}}}{{% endif %}}" in unit
        assert defaults[var] == ""
