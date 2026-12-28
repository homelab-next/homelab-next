# SPDX-License-Identifier: Apache-2.0
"""With messages on, the hub role gives the collector the files the pages take their words from."""

from __future__ import annotations

from pathlib import Path

from test_control_plane_roles import HUB, _directives, _render

VIEWS = str(Path(__file__).resolve().parents[2] / "examples/status/views.yml")
FILES = {
    **HUB,
    "status_hub_collect": True,
    "status_hub_views_file": VIEWS,
    "status_hub_registers_dir": "/srv/registers",
    "status_hub_guests_src": "/srv/guests",
}


def argv(tmp_path, **extra):
    unit = _render(tmp_path, "status_hub", {**FILES, **extra})["hnx-hub-collect.service"]
    return _directives(unit)["ExecStart"][0].split()


def test_messages_get_the_registers_and_the_guests_of_the_pages(tmp_path):
    on = argv(tmp_path, status_hub_messages="shadow")
    assert on[on.index("--registers") + 1] == "/srv/registers"
    assert on[on.index("--guests") + 1].endswith("/guests")
    off = argv(tmp_path / "off")
    assert "--registers" not in off and "--guests" not in off


def test_without_messages_the_item_store_s_collector_is_as_it_was(tmp_path):
    args = argv(tmp_path, status_hub_item_store=True, status_hub_person_store="/srv/p.sqlite")
    assert "--registers" in args and "--guests" not in args


def test_the_collector_gets_the_days_a_returned_dismissal_is_kept(tmp_path):
    store = {"status_hub_item_store": True, "status_hub_person_store": "/srv/p.sqlite"}
    args = argv(tmp_path, **store)
    assert args[args.index("--dismissal-retention-days") + 1] == "30"
    args = argv(tmp_path / "week", **store, status_hub_dismissal_retention_days=7)
    assert args[args.index("--dismissal-retention-days") + 1] == "7"
    assert "--dismissal-retention-days" not in argv(tmp_path / "off")
