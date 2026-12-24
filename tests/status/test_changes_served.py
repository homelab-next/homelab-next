# SPDX-License-Identifier: Apache-2.0
"""The What changed page in the hub: its menu entry, its flag, and who may see it."""

from __future__ import annotations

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
from homelabnext.status.changes import ROUTES, ChangesSite
from homelabnext.status.cli import _changes_site
from homelabnext.status.model import iso
from homelabnext.status.serve import LOOPBACK, make_server
from homelabnext.status.views import CHANGES_PANELS, WITHHELD_PANELS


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

    def start(site):
        clock = Clock()
        agents = AgentSite(
            ActivityStore(tmp_path / "activity.db", clock=clock),
            front_door=front_door(tmp_path),
            clock=clock,
        )
        srv = make_server(
            lambda: doc(changes=site is not None),
            agents=agents,
            changes=site,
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


def test_the_page_is_served_only_through_the_front_door(served, tmp_path):
    base = served(ChangesSite(tmp_path, clock=Clock()))
    for path in ROUTES:
        assert request(base, path)[0] == 403
        code, headers, body = request(base, path + "?host=alpha", headers=AUTHORIZED)
        assert code == 200 and b"cannot say what changed" in body
        assert "script-src" not in headers["Content-Security-Policy"]


def test_without_the_folder_the_route_is_403_then_404(served):
    base = served(None)
    for path in ROUTES:
        assert request(base, path)[0] == 403
        assert request(base, path, headers=AUTHORIZED)[0] == 404


def test_the_cli_builds_the_site_only_with_the_flag(tmp_path):
    assert _changes_site(SimpleNamespace(applies=None), Clock()) is None
    assert isinstance(_changes_site(SimpleNamespace(applies=str(tmp_path)), Clock()), ChangesSite)


def test_the_menu_entry_is_private_and_available_only_with_the_folder():
    assert CHANGES_PANELS <= WITHHELD_PANELS
    menu = yaml.safe_load(VIEWS.read_text())["menu"]
    [entry] = [v for v in menu if v.get("panel") == "changes"]
    assert entry["group"] == "private" and entry["tlp"] == "red"
    for given in (True, False):
        [row] = [m for m in doc(changes=given)["menu"] if m.get("panel") == "changes"]
        assert row["available"] is given


def test_the_role_passes_the_folder_to_the_hub_only_when_set():
    role = ROOT / "ansible" / "roles" / "status_hub"
    unit = (role / "templates" / "hnx-hub.service.j2").read_text()
    assert (
        "{% if status_hub_applies_dir | length > 0 %} --applies {{ status_hub_applies_dir }}"
        "{% endif %}" in unit
    )
    assert (
        yaml.safe_load((role / "defaults" / "main.yml").read_text())["status_hub_applies_dir"] == ""
    )
    checks = (role / "tasks" / "validate.yml").read_text()
    assert "not (status_hub_applies_dir ~ '/').startswith(status_hub_state_dir ~ '/')" in checks
