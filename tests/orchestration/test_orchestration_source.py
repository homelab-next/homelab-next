# SPDX-License-Identifier: Apache-2.0
"""The hub reads telemetry through a status source (ADR-0040 decision 2): the store's owner writes
one file, the hub renders the Orchestration page from it, and the old flag is a deprecated alias."""

from __future__ import annotations

import argparse
import json

import pytest
from orch_helpers import T0, FakeSpendLogs, turn_source
from test_orchestration_pages import _doc

from homelabnext.orchestration import cli
from homelabnext.orchestration.gateway import sync_turns
from homelabnext.orchestration.pages import OrchestrationSite
from homelabnext.orchestration.source import SOURCE_SCHEMA, SourceView, snapshot_text
from homelabnext.status import cli as status_cli


@pytest.fixture
def filled_turns(filled):
    with FakeSpendLogs() as gw:
        sync_turns(filled, turn_source(gw), now=T0)
    return filled


@pytest.fixture
def source_file(filled_turns, tmp_path):
    out = tmp_path / "status-source.json"
    out.write_text(snapshot_text(filled_turns, days=30), encoding="utf-8")
    return out


def _html(site, route, query=""):
    code, _, raw = site.handle(route, query, _doc())
    assert code == 200
    return raw.decode()


def test_the_page_renders_from_a_source_as_it_does_from_the_store(filled_turns, source_file):
    from_store = OrchestrationSite(filled_turns, clock=lambda: T0)
    from_source = OrchestrationSite(SourceView(source_file), clock=lambda: T0)
    for route, query in (
        ("/orchestration", ""),
        ("/orchestration", "lane=shadow"),
        ("/orchestration", "days=1"),
        ("/orchestration/job", "run=run-0001"),
        ("/orchestration/job", "run=nope"),
    ):
        assert _html(from_source, route, query) == _html(from_store, route, query)
    assert "4 jobs" in _html(from_source, "/orchestration")


def test_the_source_is_names_and_numbers_and_closed(source_file):
    doc = json.loads(source_file.read_text(encoding="utf-8"))
    assert doc["schema"] == SOURCE_SCHEMA and set(doc) == {
        "schema", "written_at", "days", "jobs", "turns",
    }  # fmt: skip
    assert len(doc["jobs"]) == 4 and doc["days"] == 30


def test_the_view_rereads_a_file_the_owner_replaced(source_file, filled_turns):
    view = SourceView(source_file)
    assert len(view.jobs()) == 4
    doc = json.loads(source_file.read_text(encoding="utf-8"))
    doc["jobs"] = doc["jobs"][:1]
    source_file.write_text(json.dumps(doc), encoding="utf-8")
    assert len(view.jobs()) == 1 and view.job(doc["jobs"][0]["run_id"])


@pytest.mark.parametrize("days", [0, 91, True, "7"])
def test_a_window_outside_one_to_ninety_is_refused(filled, days):
    with pytest.raises(ValueError, match="days"):
        snapshot_text(filled, days=days)


def test_a_missing_or_foreign_file_is_an_error_at_start(tmp_path, capsys):
    with pytest.raises(ValueError, match="no status source"):
        SourceView(tmp_path / "nowhere.json")
    odd = tmp_path / "odd.json"
    odd.write_text('{"schema": "other"}', encoding="utf-8")
    with pytest.raises(ValueError, match="not a status source"):
        SourceView(odd)
    odd.write_text("not json", encoding="utf-8")
    with pytest.raises(ValueError, match="not a status source"):
        SourceView(odd)
    argv = ["serve", "--orchestration-source", str(tmp_path / "nowhere.json"), "--port", "0"]
    assert status_cli.main(argv) == 2 and "no status source" in capsys.readouterr().err


def test_the_owner_writes_the_source_with_its_command(filled, tmp_path):
    out = tmp_path / "out" / "src.json"
    out.parent.mkdir()
    argv = ["status-source", "--db", str(filled.path), "--out", str(out), "--days", "30"]
    assert cli.main(argv, clock=lambda: T0) == 0
    assert len(SourceView(out).jobs()) == 4
    assert sorted(p.name for p in out.parent.iterdir()) == ["src.json"]  # no temp file left
    assert cli.main(["status-source", "--db", str(filled.path), "--out", str(filled.path)]) == 2


def test_the_hub_flag_builds_the_page_from_the_source(source_file, capsys):
    args = argparse.Namespace(orchestration_source=str(source_file))
    site = status_cli._orchestration_site(args, lambda: T0)
    assert isinstance(site.store, SourceView) and capsys.readouterr().err == ""
    assert status_cli._orchestration_site(argparse.Namespace(), lambda: T0) is None


def test_the_old_flag_still_works_for_one_release_and_says_it_is_deprecated(filled, capsys):
    args = argparse.Namespace(orchestration=str(filled.path))
    site = status_cli._orchestration_site(args, lambda: T0)
    assert len(site.store.jobs()) == 4
    assert "--orchestration DB is deprecated" in capsys.readouterr().err


def test_both_flags_together_are_refused(source_file, filled):
    args = argparse.Namespace(orchestration=str(filled.path), orchestration_source=str(source_file))
    with pytest.raises(ValueError, match="alternatives"):
        status_cli._orchestration_site(args, lambda: T0)
