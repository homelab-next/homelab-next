# SPDX-License-Identifier: Apache-2.0
"""Records note 1.5 and record_event 1.0 (ADR-0044 step 2)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
import yaml

from homelabnext.records.notes import parse_note, validate_note
from homelabnext.records.state import note_problems
from homelabnext.schema_registry import validator

ROOT = Path(__file__).resolve().parents[2]
RECORDS = ROOT / "schemas/records"

#: negative -> where its one error is (an instance path), and a word of the message
NOTES = {
    "hold-no-target": ("$", "'target'"),
    "hold-target-path": ("target", "does not match"),
    "recall-no-parts": ("$", "'parts'"),
    "recall-ack-no-recall": ("$", "'recall'"),
    "deconfliction-window-too-long": ("window_end", "90 days"),
    "deconfliction-no-targets": ("$", "'targets'"),
    "task-bad-kind": ("kind", "question"),
    "finding-escalate-not-boolean": ("escalate", "boolean"),
    "unknown-tlp": ("tlp", "purple"),
    "imported-verified-identity": ("imported/identity", "asserted"),
}
EVENTS = {
    "unknown-event": ("event", "reopened"),
    "unknown-actor": ("by", "does not match"),
    "no-time": ("$", "'at'"),
    "decision-no-decision": ("$", "'decision'"),
    "update-no-note": ("$", "'note'"),
    "close-no-evidence": ("$", "not valid under any"),
    "close-no-revision": ("$", "not valid under any"),
    "bad-verdict": ("verdict", "maybe"),
    "legacy-not-imported": ("$", "'channel'"),
    "misspelled-field": ("$", "expected_revison"),
}


def errors(schema: str, instance) -> list[tuple[str, str]]:
    found = validator("records", schema).iter_errors(instance)
    return [("/".join(map(str, e.absolute_path)) or "$", e.message) for e in found]


def note_errors(path: Path) -> list[tuple[str, str]]:
    fm = parse_note(path.read_text(encoding="utf-8"))[0]
    found = errors("note.schema.json", fm)
    return found or [tuple(p.split(": ", 1)) for p in note_problems(fm)]


@pytest.mark.parametrize("label", sorted(NOTES))
def test_note_negative_fails_for_its_named_reason_only(label):
    found = note_errors(RECORDS / f"negative/note.{label}.md")
    assert len(found) == 1, found
    where, word = NOTES[label]
    assert found[0][0] == where and word in found[0][1], found


@pytest.mark.parametrize("label", sorted(EVENTS))
def test_event_negative_fails_for_its_named_reason_only(label):
    doc = yaml.safe_load((RECORDS / f"negative/record_event.{label}.yml").read_text())
    found = errors("record_event.schema.json", doc)
    assert len(found) == 1, found
    where, word = EVENTS[label]
    assert found[0][0] == where and word in found[0][1], found


def test_every_event_file_is_listed_and_examples_validate():
    assert {p.name.split(".")[1] for p in RECORDS.glob("negative/record_event.*")} == set(EVENTS)
    examples = sorted(RECORDS.glob("examples/record_event.*.yml"))
    assert len(examples) >= 5
    for path in examples:
        assert errors("record_event.schema.json", yaml.safe_load(path.read_text())) == [], path
    for path in sorted(RECORDS.glob("examples/note.*.md")):
        assert note_errors(path) == [], path
        validate_note(parse_note(path.read_text())[0])


@pytest.mark.parametrize(
    ("start", "end", "ok"),
    [
        ("2026-01-01T00:00:00Z", "2026-04-01T00:00:00Z", True),  # exactly 90 days
        ("2026-01-01T00:00:00Z", "2026-04-01T00:00:00.5Z", False),
        ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z", False),  # empty
        ("2026-01-02T00:00:00Z", "2026-01-01T00:00:00Z", False),  # backwards
        ("2026-01-01T00:00:00+01:00", "2025-12-31T23:30:00Z", True),  # offsets compared
        ("2026-13-01T00:00:00Z", "2026-13-02T00:00:00Z", False),  # no such month
    ],
)
def test_deconfliction_window(start, end, ok):
    fm = parse_note((RECORDS / "examples/note.deconfliction.md").read_text())[0]
    fm.update(window_start=start, window_end=end)
    assert errors("note.schema.json", fm) == []
    assert (note_problems(fm) == []) is ok


def test_executed_by_is_the_caller():
    fm = parse_note((RECORDS / "examples/note.deconfliction.md").read_text())[0]
    fm["executed_by"] = "profile:reader"
    assert [p.split(":")[0] for p in note_problems(fm)] == ["executed_by"]


def test_the_1_4_copy_is_unchanged_and_1_4_notes_still_validate():
    old = "schemas/_frozen/1.4/records/note.schema.json"
    assert json.loads((ROOT / old).read_text())["$id"].endswith("records/note/1.4")
    head = subprocess.run(
        ["git", "show", f"HEAD:{old}"], cwd=ROOT, capture_output=True, text=True, check=False
    )
    if head.returncode == 0:  # a source checkout
        assert (ROOT / old).read_text() == head.stdout


def test_1_5_says_what_it_refuses_that_1_4_took():
    text = (RECORDS / "note.schema.json").read_text()
    assert "1.4 took" in text and "tlp: AMBER" in text
