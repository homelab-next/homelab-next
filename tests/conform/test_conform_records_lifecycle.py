# SPDX-License-Identifier: Apache-2.0
"""``records`` 1.2: the reference passes every scenario, and a provider of ``RecordsTarget``
alone is told it was not asked for the lifecycle."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from conformance.fakes import portable, records_lifecycle
from conformance.fakes.records_target import FakeRecordsTarget
from conformance.suites.records import SUITE
from homelabnext.conform.runner import run_capability
from homelabnext.modules.importcheck import ImportRefused

ROOT = Path(__file__).resolve().parents[2]


def test_the_reference_broker_passes_the_records_contract():
    run = run_capability("records", "broker-reference", ROOT)
    assert run.ok, [r for r in run.results if not r.ok]
    ran = {r.check for r in run.results if r.status != "skip"}
    assert {"vault-a-hold-stops-an-approved-item", "export-keeps-every-event"} <= ran


def test_a_provider_without_the_lifecycle_passes_and_says_so():
    for spec in SUITE.specs_at("1.2"):
        if spec.since == "1.2":
            got = SUITE.bind(spec.id)(FakeRecordsTarget())
            assert got.ok and got.status == "skip" and "lifecycle" in got.evidence, got


@pytest.mark.parametrize(
    "start",
    [
        datetime(2026, 2, 28, 12, tzinfo=UTC),
        datetime(2026, 12, 27, 12, tzinfo=UTC),
        datetime(2027, 12, 31, 23, 30, tzinfo=UTC),
    ],
)
def test_no_scenario_depends_on_the_date(monkeypatch, start):
    monkeypatch.setattr(records_lifecycle, "START", start)
    run = run_capability("records", "broker-reference", ROOT)
    assert run.ok, [r for r in run.results if not r.ok]


def _with_a_note():
    r = records_lifecycle.make()
    note = {"type": "proposal", "title": "Raise it", "risk": "low", "rollback": "revert"}
    out = r.act("profile:triage", "proposal.file", {"note": note})
    return r, out["path"].rsplit("/", 1)[-1]


def test_a_decision_during_an_export_refuses_it(tmp_path, monkeypatch):
    r, name = _with_a_note()
    (shown,) = r.person("sso:operator-one", "records-pending", {"ceiling": "red"})["notes"]
    fields = {"name": name, "decision": "approve", "ceiling": "red", "sha256": shown["sha256"]}
    read = portable._read_bytes

    def decide_then_read(path):
        monkeypatch.setattr(portable, "_read_bytes", read)
        r.person("sso:operator-one", "records-decide", fields)
        return read(path)

    monkeypatch.setattr(portable, "_read_bytes", decide_then_read)
    with pytest.raises(ImportRefused):
        r.export(tmp_path, "markdown-tree")


@pytest.mark.parametrize("harm", ["hard link", "symbolic link", "claimed note"])
def test_an_export_takes_the_whole_tree_or_refuses_by_name(tmp_path, harm):
    r, name = _with_a_note()
    task = {
        "type": "task",
        "title": "Answer",
        "assigned_to": "scribe",
        "done_when": "a note answers it",
        "expires": "2099-01-01T00:00:00Z",
    }
    filed = r.act("profile:triage", "task.file", {"note": task})["path"].rsplit("/", 1)[-1]
    update = {"record": filed, "event": "update", "note": "a"}
    r.act("profile:scribe", "task.update", update)
    (event,) = (r._data / "records" / "tasks").rglob("*.yml")
    if harm == "hard link":
        os.link(event, tmp_path / "second-name")
        named = event.name
    elif harm == "symbolic link":
        event.with_name("linked.yml").symlink_to(event)
        named = "linked.yml"
    else:
        claims = r._data / "records" / "decided" / ".claims"
        claims.mkdir(parents=True, exist_ok=True)
        (claims / name).write_bytes(b"")
        named = name
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(ImportRefused) as refused:
        r.export(out, "markdown-tree")
    assert named in str(refused.value)


def test_a_file_swapped_for_a_pipe_during_an_export_refuses_it(tmp_path, monkeypatch):
    r, name = _with_a_note()
    read = portable._read_bytes

    def swap_then_read(path):
        path.unlink()
        os.mkfifo(path)
        return read(path)

    monkeypatch.setattr(portable, "_read_bytes", swap_then_read)
    with pytest.raises(ImportRefused, match=name):
        r.export(tmp_path, "markdown-tree")
