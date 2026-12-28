# SPDX-License-Identifier: Apache-2.0
"""``hnx broker import-vault`` (ADR-0044 decision 10) on an invented vault with every kind of item
and every irregularity it knows."""

from __future__ import annotations

import contextlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.broker import importer_vault as iv
from homelabnext.records.decider import Decider
from homelabnext.records.notes import parse_note
from homelabnext.records.state import fold, read_tree
from tests.broker.test_broker_preconditions import (
    ACT,
    AGENT,
    EXAMPLES,
    PARAMS,
    T0,
    document,
    service,
    tree,
)
from tests.broker.test_broker_records_relay import completion, decide, no, people

PROPOSED = "2026-01-02-scout-rotate-log.md"
APPROVED = "2026-01-03-scout-raise-limit.md"
DONE = "2026-01-04-scout-add-disk.md"
CLOSING = "2026-01-05-scout-close-add-disk.md"
RECALL = "2026-01-06T1000-recall"

MAP = {
    "agents": {"scout": "profile:triage", "reader": "profile:reader"},
    "recalls": {RECALL: {"parts": {"all": "drop the cached copy"}, "drill": True}},
}


def put(root: Path, rel: str, text: str | bytes) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode() if isinstance(text, str) else text)
    return path


def note(front: str, body: str = "# A title\n\nWords.\n") -> str:
    return f"---\n{front}---\n{body}"


def proposal(title: str, more: str = "") -> str:
    return note(f"agent: scout\ntitle: {title}\nrisk: low\nrollback: undo it\n{more}")


def queue(*blocks: str) -> str:
    example = "```\n### TASK-<date>-<nn>\n- status: open\n```\n"
    return "---\nkind: queue\n---\n# Queue\n" + example + "## Open\n" + "".join(blocks)


def block(head: str, **fields: str) -> str:
    given = {"status": "open", "created": "2026-01-07", "created_by": "scout"} | fields
    return f"### {head}\n" + "".join(f"- {k}: {v}\n" for k, v in given.items())


TASK = block(
    "TASK-20260107-01",
    assigned_to="reader",
    ltov="2026-03-01",
    action="Count the spare disks",
    done_when="a count is in the finding",
)
RFI = block(
    "RFI-20260107-02",
    status="done",
    assigned_to="scout",
    ltov="2026-02-01",
    action="Ask which port is free",
    done_when="one port is named",
    result="port 4 is free",
)
HOLD = block(
    "HOLD-20260107-03", action="Leave the limit alone", related=f"human/approved/{APPROVED}"
)


def vault(root: Path) -> Path:
    put(root, f"proposed/{PROPOSED}", proposal("Rotate the log"))
    put(
        root,
        f"approved/{APPROVED}",
        proposal("Raise the limit", "status: denied\n").replace("\n", "\r\n"),
    )
    put(root, "denied/2026-01-02-scout-open-port.md", proposal("Open a port", "approved_by: sam\n"))
    put(root, f"completed/{DONE}", proposal("Add a disk"))
    put(
        root,
        f"completed/{CLOSING}",
        note(f"agent: scout\ntype: completion-request\nrelated: [human/completed/{DONE}]\n"),
    )
    put(
        root,
        "findings/network/2026-01-08-0900-scout.md",
        note("agent: scout\nseverity: medium\ndate: 2026-01-08\ntime: 0900Z\n"),
    )
    put(root, "approved/README.md", "About this folder.\n")
    put(root, "approved/__pycache__/x.pyc", b"\x00")
    put(root, "tasking/queue.md", queue(TASK, RFI, HOLD))
    put(root, "tasking/.queue.md.bak", queue(TASK))
    put(
        root,
        "deconfliction/entries/scan.yaml",
        yaml.safe_dump(
            {
                "exercise_id": "EX-1",
                "mode": "live",
                "status": "closed",
                "executed_by": "scout",
                "window_start": "2026-01-09T10:00:00Z",
                "window_end": "2026-01-09T11:00:00Z",
                "attack_techniques": ["T1046"],
                "targets": ["host.example.com"],
                "source_ips": ["sensor.example.com"],
                "expected_telemetry": ["flow records"],
                "expected_detections": ["a scan alert"],
                "blue_instruction": "note it",
                "blind": False,
                "verdict": "DETECTED",
                "mttd_seconds": 42,
                "closed_at": "2026-01-09T12:00:00Z",
                "outcome": "seen in a minute",
            }
        ),
    )
    put(
        root,
        f"incident/{RECALL}.md",
        note("type: incident-recall\nstatus: resolved\ncreated: 2026-01-06T10:00:00Z\n"),
    )
    ack = note(
        "agent: scout\ntype: incident-recall-ack\nacked_at: 2026-01-06T10:05:00Z\n", "Done.\n"
    )
    put(root, f"incident/acks/{RECALL}/scout.md", ack)
    return root


@pytest.fixture
def svc(tmp_path):
    return service(tmp_path)


def run(
    svc,
    tmp_path,
    apply=False,
    map_=MAP,
    accept=None,
    holds=(),
    incremental=False,
    comparing=False,
    **defaults,
):
    file = put(tmp_path, "map.yml", yaml.safe_dump(map_))
    result, report = iv.run(
        svc,
        str(tmp_path / "vault"),
        str(file),
        apply=apply,
        defaults=defaults,
        accept_not_imported=accept,
        accept_holds=holds,
        incremental=incremental,
        comparing=comparing,
    )
    said = json.loads(report.read_text())
    assert comparing or said["applied"] is result.applied
    return result


def rows(result):
    return {i.source: i for i in result.items}


def snapshot(svc):
    root = tree(svc)
    return {p.relative_to(root).as_posix(): p.read_bytes() for p in root.rglob("*") if p.is_file()}


def test_a_dry_run_accounts_for_every_file_and_writes_nothing(svc, tmp_path):
    vault(tmp_path / "vault")
    before = snapshot(svc)
    result = run(svc, tmp_path)
    assert (result.stops, result.problems, result.unaccounted) == ([], [], [])
    assert [i.reason for i in result.items if i.outcome == "not-imported"] == []
    assert result.exit_code == 0 and not result.applied and snapshot(svc) == before
    files = {
        p.relative_to(tmp_path / "vault").as_posix()
        for p in (tmp_path / "vault").rglob("*")
        if p.is_file()
    }
    assert files - {"tasking/queue.md", "tasking/.queue.md.bak"} <= set(rows(result))
    assert [s for s in rows(result) if s.startswith("tasking/queue.md#")] == [
        f"tasking/queue.md#{h}" for h in ("TASK-20260107-01", "RFI-20260107-02", "HOLD-20260107-03")
    ]


def test_the_folder_is_the_state_and_decisions_say_import(svc, tmp_path):
    vault(tmp_path / "vault")
    result = run(svc, tmp_path, apply=True)
    assert result.exit_code == 0 and result.applied, result.as_dict()
    got = rows(result)
    folded = fold(read_tree(tree(svc)), now=svc._now()).records
    states = {source: folded[i.name].state for source, i in got.items() if i.outcome == "imported"}
    assert states == {
        f"proposed/{PROPOSED}": "pending",
        f"approved/{APPROVED}": "approved",
        "denied/2026-01-02-scout-open-port.md": "denied",
        f"completed/{DONE}": "completed",
        f"completed/{CLOSING}": "completed",
        "findings/network/2026-01-08-0900-scout.md": "filed",
        "tasking/queue.md#TASK-20260107-01": "open",
        "tasking/queue.md#RFI-20260107-02": "closed",
        "tasking/queue.md#HOLD-20260107-03": "open",
        "deconfliction/entries/scan.yaml": "closed",
        f"incident/{RECALL}.md": "resolved",
        f"incident/acks/{RECALL}/scout.md": "filed",
    }, {n: r.problems for n, r in folded.items() if r.problems}
    approved = got[f"approved/{APPROVED}"]
    assert "status 'denied' not read: the folder says approved" in approved.remarks
    front = parse_note((tree(svc) / "decided/approved" / approved.name).read_text())[0]
    assert front["imported"]["identity"] == "asserted" and front["vault"]["status"] == "denied"
    denied = got["denied/2026-01-02-scout-open-port.md"].name
    side = json.loads((tree(svc) / "decided/denied" / f"{denied}.decision.json").read_text())
    assert (side["decided_by"], side["channel"]) == ("legacy:sam", "import")
    hold = parse_note(
        (tree(svc) / "holds" / got["tasking/queue.md#HOLD-20260107-03"].name).read_text()
    )
    assert hold[0]["target"] == approved.name
    aliases = yaml.safe_load((tree(svc) / "aliases.yml").read_text())["aliases"]
    assert aliases["HOLD-20260107-03"] == got["tasking/queue.md#HOLD-20260107-03"].name
    assert svc._records.alias("EX-1") == got["deconfliction/entries/scan.yaml"].name
    assert not fold(read_tree(tree(svc)), now=svc._now()).problems
    audit = [r for r in svc.audit_documents() if r["operation"] == "import"]
    assert len(audit) == len([i for i in result.items if i.outcome != "ignored"]) + 1  # "started"


def test_a_second_apply_adds_nothing(svc, tmp_path):
    vault(tmp_path / "vault")
    run(svc, tmp_path, apply=True)
    before = snapshot(svc)
    again = run(svc, tmp_path, apply=True)
    assert again.exit_code == 0, again.as_dict()
    assert {i.outcome for i in again.items} == {"unchanged", "ignored"}
    assert snapshot(svc) == before


def test_what_cannot_be_read_is_named_and_fails_the_run(svc, tmp_path):
    root = vault(tmp_path / "vault")
    put(root, "proposed/no-front.md", "Just words.\n")
    put(root, "proposed/bad-date.md", proposal("Bad date", "date: 2026-13-40\n"))
    put(root, "proposed/latin.md", proposal("x").encode() + b"\xe9\n")
    put(root, "proposed/note.txt", "x")
    os.symlink(root / "proposed" / PROPOSED, root / "proposed" / "link.md")
    put(root, "approved/2026-01-09-scout-twice.md", proposal("One"))
    put(root, "denied/2026-01-09-scout-twice.md", proposal("Two"))
    put(root, "proposed/2026-01-09-scout-bare.md", note("agent: scout\n"))
    gone = "agent: scout\ntype: completion-request\nrelated: [human/approved/none.md]\n"
    put(root, "proposed/2026-01-09-scout-gone.md", note(gone))
    result = run(svc, tmp_path, apply=True, accept=9)
    why = {i.source: i.reason for i in result.items if i.outcome == "not-imported"}
    assert set(why) == {
        *(
            f"proposed/{n}"
            for n in ("no-front.md", "bad-date.md", "latin.md", "note.txt", "link.md")
        ),
        *(
            "approved/2026-01-09-scout-twice.md",
            "denied/2026-01-09-scout-twice.md",
            "proposed/2026-01-09-scout-bare.md",
        ),
        "proposed/2026-01-09-scout-gone.md",
    }
    assert why["proposed/latin.md"] == "not UTF-8"
    assert why["proposed/link.md"] == "a link: not followed"
    assert "approved and denied" in why["approved/2026-01-09-scout-twice.md"]
    assert "--default" in why["proposed/2026-01-09-scout-bare.md"]
    assert result.exit_code == 1 and result.applied and result.unaccounted == []
    assert rows(result)[f"proposed/{PROPOSED}"].outcome == "imported"


def test_a_default_the_operator_states_is_used_and_said(svc, tmp_path):
    root = vault(tmp_path / "vault")
    put(root, "proposed/2026-01-09-scout-bare.md", note("agent: scout\n"))
    result = run(svc, tmp_path, risk="high", rollback="revert")
    bare = rows(result)["proposed/2026-01-09-scout-bare.md"]
    assert bare.outcome == "imported" and bare.front["risk"] == "high"
    assert bare.remarks == [
        "created from the date in its name",
        "risk defaulted to high",
        "rollback defaulted",
    ]


@pytest.mark.parametrize(
    ("rel", "text", "stop"),
    [
        ("proposed/a.md", "agent: nobody\n", "unmapped agent name 'nobody'"),
        ("proposed/a.md", "agent: scout\ntype: hypothesis\n", "unmapped note type 'hypothesis'"),
        (f"incident/{RECALL}-2-recall.md", "status: active\n", "its parts and drill"),
    ],
)
def test_a_name_the_map_does_not_give_stops_the_import(svc, tmp_path, rel, text, stop):
    root = vault(tmp_path / "vault")
    put(root, rel, note(text))
    before = snapshot(svc)
    result = run(svc, tmp_path, apply=True)
    assert result.exit_code == 2 and not result.applied and snapshot(svc) == before
    assert stop in result.stops[0]


def test_a_hold_whose_target_is_gone_stops_until_the_map_names_one(svc, tmp_path):
    root = vault(tmp_path / "vault")
    lost = block("HOLD-20260107-04", action="Do not move it", related="human/approved/lost.md")
    put(root, "tasking/queue.md", queue(TASK, lost))
    result = run(svc, tmp_path, apply=True)
    assert result.exit_code == 2 and "hold HOLD-20260107-04" in result.stops[0]
    given = MAP | {"holds": {"HOLD-20260107-04": ["service.restart", APPROVED]}}
    result = run(svc, tmp_path, apply=True, map_=given)
    assert result.exit_code == 0 and result.applied, result.as_dict()
    holds = [parse_note(p.read_text())[0]["target"] for p in (tree(svc) / "holds").glob("*.md")]
    assert sorted(holds) == sorted(["service.restart", rows(result)[f"approved/{APPROVED}"].name])


def test_a_folder_that_is_not_there_stops_unless_the_map_says_none(svc, tmp_path):
    vault(tmp_path / "vault")
    moved = MAP | {"folders": {"denied": "no/such"}}
    assert "denied: no/such" in run(svc, tmp_path, map_=moved).stops[0]
    assert run(svc, tmp_path, map_=MAP | {"folders": {"denied": None}}).stops == []


def test_it_refuses_while_a_broker_serves_the_state(svc, tmp_path):
    vault(tmp_path / "vault")
    svc.hold_served_lock()
    with pytest.raises(iv.StopImport, match="a broker is serving"):
        run(svc, tmp_path, apply=True)


def test_the_command_is_a_dry_run_and_exits_by_the_report(tmp_path):
    vault(tmp_path / "vault")
    put(tmp_path, "map.yml", yaml.safe_dump(MAP))
    put(tmp_path, "vault/proposed/note.txt", "x")
    manifest = EXAMPLES / "manifest.yml"
    assert document()["manifest_id"] in manifest.read_text()
    state = tmp_path / "state"
    state.mkdir(mode=0o700)
    argv = [
        sys.executable,
        "-m",
        "homelabnext.cli",
        "broker",
        "import-vault",
        str(tmp_path / "vault"),
    ]
    argv += ["--map", str(tmp_path / "map.yml"), "--manifest", str(manifest), "--state", str(state)]
    done = subprocess.run(argv, capture_output=True, text=True, timeout=60)
    assert done.returncode == 1, done.stderr
    assert "not imported  proposed/note.txt" in done.stdout and "dry run" in done.stdout
    assert not list((state / "lanes").rglob("*.md"))


# ---------------------------------------------------------------- --incremental and --compare
def states(svc):
    folded = fold(read_tree(tree(svc)), now=svc._now())
    assert not folded.problems, folded.problems
    return {n: r.state for n, r in folded.records.items()}


def move(root: Path, rel: str, to: str, more: str = "") -> None:
    text = (root / rel).read_bytes().decode().replace("\r\n", "\n")
    (root / rel).unlink()
    put(root, to, text.replace("status: denied\n", "").replace("---\n", f"---\n{more}", 1))


def imported(svc, tmp_path, tasking=None):
    root = vault(tmp_path / "vault")
    if tasking:
        put(root, "tasking/queue.md", tasking)
    first = run(svc, tmp_path, apply=True)
    assert first.applied, first.as_dict()
    return root, {s: i.name for s, i in rows(first).items() if i.outcome == "imported"}


def again(svc, tmp_path):
    result = run(svc, tmp_path, apply=True, incremental=True)
    assert (result.stops, result.problems, result.unaccounted) == ([], [], [])
    assert result.applied, [
        (i.source, i.reason) for i in result.items if i.outcome == "not-imported"
    ]
    return result


def changed(result):
    return {i.source: i.row() for i in result.items if i.outcome == "advanced"}


def events(svc, directory, name):
    where = tree(svc) / directory / f"{name.removesuffix('.md')}.events"
    return (
        [yaml.safe_load(p.read_text()) for p in sorted(where.glob("*"))] if where.is_dir() else []
    )


def test_apply_writes_nothing_while_an_item_cannot_be_imported(svc, tmp_path):
    root = vault(tmp_path / "vault")
    put(root, "proposed/note.txt", "x")
    before = snapshot(svc)
    for given in (None, 0, 2):
        result = run(svc, tmp_path, apply=True, accept=given)
        assert result.exit_code == 2 and not result.applied and snapshot(svc) == before
        assert "--accept-not-imported 1" in result.refused
    result = run(svc, tmp_path, apply=True, accept=1)
    assert result.applied and result.exit_code == 1


def test_a_second_incremental_run_with_nothing_new_adds_nothing(svc, tmp_path):
    imported(svc, tmp_path)
    before = snapshot(svc)
    result = again(svc, tmp_path)
    assert result.exit_code == 0, result.as_dict()
    assert {i.outcome for i in result.items} == {"unchanged", "ignored"}
    assert snapshot(svc) == before


def test_approved_to_completed_is_one_completion_event_on_the_same_record(svc, tmp_path):
    root, names = imported(svc, tmp_path)
    move(root, f"approved/{APPROVED}", f"completed/{APPROVED}", "status: completed\n")
    put(root, "tasking/queue.md", queue(TASK, RFI, HOLD.replace("approved/", "completed/")))
    count = len(states(svc))
    result = again(svc, tmp_path)
    name = names[f"approved/{APPROVED}"]
    assert changed(result)[f"completed/{APPROVED}"]["changes"] == ["decision"], result.as_dict()
    (event,) = events(svc, "decided/approved", name)
    assert (event["decision"], event["channel"]) == ("complete", "import")
    assert states(svc)[name] == "completed" and len(states(svc)) == count
    assert not changed(again(svc, tmp_path))


def test_a_waiting_note_the_vault_decided_is_moved_with_who_decided(svc, tmp_path):
    root, names = imported(svc, tmp_path)
    move(root, f"proposed/{PROPOSED}", f"approved/{PROPOSED}", "approved_by: sam\n")
    result = again(svc, tmp_path)
    name = names[f"proposed/{PROPOSED}"]
    assert changed(result)[f"approved/{PROPOSED}"]["changes"] == ["moved to decided/approved"]
    assert states(svc)[name] == "approved" and not (tree(svc) / "inbox" / name).exists()
    side = json.loads((tree(svc) / "decided/approved" / f"{name}.decision.json").read_text())
    assert (side["decided_by"], side["channel"]) == ("legacy:sam", "import")
    assert not changed(again(svc, tmp_path))


def test_one_edited_queue_item_adds_exactly_one_event(svc, tmp_path):
    root, names = imported(svc, tmp_path)
    name = names["tasking/queue.md#TASK-20260107-01"]
    put(root, "tasking/queue.md", queue(TASK.replace("spare disks", "cold spares"), RFI, HOLD))
    result = again(svc, tmp_path)
    assert list(changed(result)) == ["tasking/queue.md#TASK-20260107-01"], result.as_dict()
    assert [e["event"] for e in events(svc, "tasks", name)] == ["update"]
    assert not changed(again(svc, tmp_path))
    done = TASK.replace("status: open", "status: done")
    put(root, "tasking/queue.md", queue(done, RFI, HOLD))
    again(svc, tmp_path)
    assert [e["event"] for e in events(svc, "tasks", name)] == ["update", "close"]
    assert states(svc)[name] == "closed"


def test_a_released_hold_a_closed_entry_and_a_new_note_come_over(svc, tmp_path):
    root = vault(tmp_path / "vault")
    entry = root / "deconfliction/entries/scan.yaml"
    closed = yaml.safe_load(entry.read_text())
    still = {k: v for k, v in closed.items() if k not in ("verdict", "closed_at", "outcome")}
    entry.write_text(yaml.safe_dump(still | {"status": "open"}))
    first = rows(run(svc, tmp_path, apply=True))
    entry.write_text(yaml.safe_dump(closed))
    released = HOLD.replace("status: open", "status: released")
    put(root, "tasking/queue.md", queue(TASK, RFI, released))
    put(root, "proposed/2026-01-10-scout-new.md", proposal("A new one"))
    result = again(svc, tmp_path)
    assert {s: r["changes"] for s, r in changed(result).items()} == {
        "deconfliction/entries/scan.yaml": ["close"],
        "tasking/queue.md#HOLD-20260107-03": ["released"],
    }, result.as_dict()
    assert rows(result)["proposed/2026-01-10-scout-new.md"].outcome == "imported"
    got = states(svc)
    assert got[first["deconfliction/entries/scan.yaml"].name] == "closed"
    assert got[first["tasking/queue.md#HOLD-20260107-03"].name] == "released"


def test_what_a_person_decided_in_the_broker_is_never_changed(svc, tmp_path):
    root, names = imported(svc, tmp_path)
    name = names[f"proposed/{PROPOSED}"]
    Decider(tree(svc), decided_by="sso:operator-one", clock=svc.clock).deny(name, "no")
    before = snapshot(svc)
    result = again(svc, tmp_path)
    kept = rows(result)[f"proposed/{PROPOSED}"]
    assert (kept.outcome, result.exit_code) == ("kept", 0), result.as_dict()
    move(root, f"proposed/{PROPOSED}", f"approved/{PROPOSED}")
    result = again(svc, tmp_path)
    assert rows(result)[f"approved/{PROPOSED}"].outcome == "kept"
    assert states(svc)[name] == "denied" and snapshot(svc) == before


@pytest.mark.parametrize(
    ("to", "text", "why"),
    [
        (f"approved/{APPROVED}", "Raise it far more", "its text changed"),
        (f"completed/{APPROVED}", "Raise it far more", "its text changed"),
    ],
)
def test_what_the_lifecycle_cannot_hold_is_refused_by_name(svc, tmp_path, to, text, why):
    root, _ = imported(svc, tmp_path)
    move(root, f"approved/{APPROVED}", to)
    if text:
        (root / to).write_text((root / to).read_text().replace("Raise the limit", text))
    before = snapshot(svc)
    result = run(svc, tmp_path, apply=True, incremental=True)
    assert why in rows(result)[to].reason, result.as_dict()
    assert result.exit_code == 2 and snapshot(svc) == before


def differences(svc, tmp_path):
    before = snapshot(svc)
    result = run(svc, tmp_path, comparing=True)
    assert snapshot(svc) == before and result.exit_code == bool(result.differences)
    return result.differences


def test_compare_is_clean_after_an_import_and_names_every_kind_of_difference(svc, tmp_path):
    root, _ = imported(svc, tmp_path)
    assert differences(svc, tmp_path) == []
    move(root, f"approved/{APPROVED}", f"completed/{APPROVED}")
    done = TASK.replace("status: open", "status: done")
    put(root, "tasking/queue.md", queue(done, RFI))
    put(root, "approved/2026-01-11-scout-fresh.md", proposal("Fresh"))
    put(root, "proposed/2026-01-11-scout-waits.md", proposal("Waits"))
    put(root, "approved/blob.txt", "x")
    put(root, f"incident/{RECALL}.md", note("status: active\ncreated: 2026-01-06T10:00:00Z\n"))
    entry = yaml.safe_load((root / "deconfliction/entries/scan.yaml").read_text())
    del entry["verdict"]
    second = entry | {"exercise_id": "EX-2", "status": "open"}
    put(root, "deconfliction/entries/two.yaml", yaml.safe_dump(second))
    found = differences(svc, tmp_path)
    assert found == [
        "not judged: approved/blob.txt is not imported (not a Markdown note)",
        "waiting: 2026-01-11-scout-waits.md only in the vault",
        "approved and not completed: 2026-01-11-scout-fresh.md only in the vault",
        f"approved and not completed: {APPROVED} only in the broker",
        "held: HOLD-20260107-03 only in the broker",
        f"active recalls: {RECALL} only in the vault",
        "open tasks: TASK-20260107-01 only in the broker",
        "open ledger: EX-2 only in the vault",
    ], found


# ---------------------------------------------------------------- nothing vanishes
def refused(result):
    return {i.source: i.reason for i in result.items if i.outcome == "not-imported"}


@pytest.mark.parametrize(
    "hidden",
    [
        "```\nstray\n{hold}```\n",
        "## {bare}",
        "#### {bare}",
        "- {bare}",
    ],
)
def test_a_hold_the_parser_does_not_read_is_named_and_keeps_what_it_holds(svc, tmp_path, hidden):
    root = vault(tmp_path / "vault")
    hold = block("HOLD-20260107-09", action="Not yet", related=f"human/approved/{APPROVED}")
    task = TASK + hidden.format(hold=hold, bare=hold.removeprefix("### "))
    put(root, "tasking/queue.md", queue(task))
    before = snapshot(svc)
    result = run(svc, tmp_path, apply=True)
    why = refused(result)
    assert "not read as an item" in why["tasking/queue.md#HOLD-20260107-09:unread"], why
    assert why[f"approved/{APPROVED}"] == "held by HOLD-20260107-09, which is not imported"
    assert result.exit_code == 2 and snapshot(svc) == before and result.unaccounted == []


def test_every_file_is_named_wherever_it_lies(svc, tmp_path):
    root = vault(tmp_path / "vault")
    for rel in ("top.md", "shared/x.md", "tasking/queue-archive.md", "human/notes/y.md"):
        put(root, rel, "x")
    put(root, ".git/config", "x")
    result = run(svc, tmp_path)
    assert refused(result) == dict.fromkeys(
        ("human/notes/y.md", "shared/x.md", "tasking/queue-archive.md", "top.md"),
        "in no folder the map names",
    )
    assert rows(result)[".git/config"].outcome == "ignored" and result.unaccounted == []


def test_a_folder_that_cannot_be_listed_stops_the_import(svc, tmp_path):
    root = vault(tmp_path / "vault")
    put(root, "shared/sealed/x.md", "x")
    (root / "shared/sealed").chmod(0)
    try:
        with pytest.raises(iv.StopImport, match="cannot be listed"):
            run(svc, tmp_path)
    finally:
        (root / "shared/sealed").chmod(0o700)


def test_no_link_is_followed(svc, tmp_path):
    root = vault(tmp_path / "vault")
    outside = tmp_path / "elsewhere"
    put(outside, "2026-01-02-scout-far.md", proposal("Far away"))
    shutil.rmtree(root / "denied")
    os.symlink(outside, root / "denied")
    result = run(svc, tmp_path)
    assert refused(result) == {"denied": "a link: not followed"}, result.as_dict()
    assert not any("far" in i.source for i in result.items)


def test_a_queue_behind_a_link_stops_the_import(svc, tmp_path):
    root = vault(tmp_path / "vault")
    os.rename(root / "tasking", tmp_path / "moved")
    os.symlink(tmp_path / "moved", root / "tasking")
    assert any("holds are not known" in why for why in run(svc, tmp_path).stops)


def test_two_ledger_files_with_one_id_are_two_named_rows(svc, tmp_path):
    root = vault(tmp_path / "vault")
    entry = (root / "deconfliction/entries/scan.yaml").read_text()
    put(root, "deconfliction/entries/again.yaml", entry)
    why = refused(run(svc, tmp_path, apply=True))
    assert set(why.values()) == {"2 files say exercise_id EX-1"} and len(why) == 2


@pytest.mark.parametrize(
    ("text", "said"),
    [
        ("agents: {a: 'profile:x', a: 'profile:y'}", "cannot be read"),
        ("defaults: {rollbak: undo}", "defaults: rollbak"),
        ("defaults: {risk: huge}", "defaults: risk"),
        ("holds: {HOLD-2026-01: x}", "holds: HOLD-2026-01"),
    ],
)
def test_the_map_is_read_strictly(tmp_path, text, said):
    with pytest.raises(iv.StopImport, match=said):
        iv.load_map(put(tmp_path, "map.yml", text))


def test_a_holds_key_that_names_no_hold_stops(svc, tmp_path):
    vault(tmp_path / "vault")
    given = MAP | {"holds": {"HOLD-20260101-99": "service.restart"}}
    assert "is no hold of the queue" in run(svc, tmp_path, map_=given).stops[0]


def test_a_hold_that_cannot_be_imported_is_accepted_only_by_name(svc, tmp_path):
    root = vault(tmp_path / "vault")
    bad = HOLD.replace("status: open", "status: active")
    put(root, "tasking/queue.md", queue(TASK, bad))
    before = snapshot(svc)
    for number, holds in ((None, ()), (2, ()), (2, ("HOLD-20260107-04",))):
        result = run(svc, tmp_path, apply=True, accept=number, holds=holds)
        assert result.exit_code == 2 and snapshot(svc) == before
        assert "--accept-hold HOLD-20260107-03" in result.refused, result.refused
    result = run(svc, tmp_path, apply=True, accept=2, holds=("HOLD-20260107-03",))
    assert result.applied and rows(result)[f"approved/{APPROVED}"].outcome == "not-imported"


def test_a_hold_on_something_unknown_that_cannot_be_imported_stops(svc, tmp_path):
    root = vault(tmp_path / "vault")
    put(root, "tasking/queue.md", queue(block("HOLD-20260107-08", status="active", action="x")))
    assert "what it holds is not known" in run(svc, tmp_path).stops[0]


@pytest.mark.parametrize(
    "rel",
    ["proposed/2099-01-01-scout-later.md", "denied/2026-01-12-scout-later.md"],
)
def test_a_date_in_the_future_is_a_named_row(svc, tmp_path, rel):
    root = vault(tmp_path / "vault")
    more = "decided_at: 2099-01-01\n" if rel.startswith("denied") else ""
    put(root, rel, proposal("Later", more))
    assert refused(run(svc, tmp_path)) == {rel: "dated in the future"}


def test_a_plain_rerun_over_a_moved_tree_stops(svc, tmp_path):
    root, _ = imported(svc, tmp_path)
    move(root, f"approved/{APPROVED}", f"denied/{APPROVED}")
    put(root, "tasking/queue.md", queue(TASK, RFI))
    before = snapshot(svc)
    result = run(svc, tmp_path, apply=True)
    assert result.exit_code == 2 and "--incremental" in result.stops[0]
    assert snapshot(svc) == before


# ---------------------------------------------------------------- stopped part way
class Stopped(Exception):
    pass


def stop_after(monkeypatch, svc, writes):
    """Let ``writes`` writes of the real tree happen, then stop."""
    left, real = [writes], [False]
    whole = iv._write

    def write(records, items, now, done=None):
        real[0] = records == tree(svc)
        whole(records, items, now, done)
        real[0] = False

    def counted(work):
        def one(*args, **kwargs):
            if real[0]:
                if not left[0]:
                    raise Stopped
                left[0] -= 1
            return work(*args, **kwargs)

        return one

    monkeypatch.setattr(iv, "_write", write)
    for name in ("_put", "_rename", "replace_temp"):
        monkeypatch.setattr(iv, name, counted(getattr(iv, name)))


def stopped_everywhere(tmp_path, monkeypatch, prepare, **how):
    """Run, stopping after every write in turn, then again: each time the same tree."""
    want, writes = None, 0
    while True:
        here = tmp_path / str(writes)
        svc = service(here)
        svc._now = lambda: T0  # one time for every run, so that the trees can be compared
        prepare(svc, here)
        with monkeypatch.context() as patch:
            if want is not None:
                stop_after(patch, svc, writes - 1)
                with contextlib.suppress(Stopped):
                    run(svc, here, apply=True, **how)
                    break  # every write happened
            result = None
        result = run(svc, here, apply=True, **how)
        assert result.exit_code == 0, result.as_dict()
        got = {p: b for p, b in snapshot(svc).items() if not Path(p).name.startswith(".")}
        want = got if want is None else want
        assert got == want, f"after {writes - 1} writes: {set(got) ^ set(want)}"
        writes += 1
    return writes


def test_stopped_after_any_write_a_second_run_finishes(tmp_path, monkeypatch):
    def prepare(svc, here):
        root = vault(here / "vault")
        both = HOLD.replace("related: ", "related: service.restart, ")
        put(root, "tasking/queue.md", queue(TASK, RFI, both))

    assert stopped_everywhere(tmp_path, monkeypatch, prepare) > 20


def test_stopped_after_any_write_a_second_incremental_run_finishes(tmp_path, monkeypatch):
    def prepare(svc, here):
        root, _ = imported(svc, here)
        move(root, f"proposed/{PROPOSED}", f"approved/{PROPOSED}")
        move(root, f"approved/{APPROVED}", f"completed/{APPROVED}")
        done = TASK.replace("status: open", "status: done")
        released = HOLD.replace("status: open", "status: released")
        put(root, "tasking/queue.md", queue(done, RFI, released.replace("approved/", "completed/")))
        put(root, "proposed/2026-01-10-scout-new.md", proposal("A new one"))

    assert stopped_everywhere(tmp_path, monkeypatch, prepare, incremental=True) > 6


# ---------------------------------------------------------------- an imported approval
def test_an_imported_approval_does_not_let_a_request_run(svc, tmp_path):
    _, names = imported(svc, tmp_path)
    name = names[f"approved/{APPROVED}"]
    request = {"action": ACT, "actor": AGENT, "request_id": "req-1", "related": name}
    reason, said = svc._records_refusal(request, PARAMS)
    assert reason == "record-imported" and "a new note that names it" in said
    side = tree(svc) / "decided/approved" / f"{name}.decision.json"
    side.write_text(side.read_text().replace('"import"', '"relay"'))
    os.utime(tree(svc) / "decided/approved" / name)  # as a moved note is: read again
    # decided by the broker it would run, but the imported hold goes on blocking
    assert svc._records_refusal(request, PARAMS)[0] == "record-held"
    Path(tree(svc) / "holds").rename(tmp_path / "holds-away")
    assert svc._records_refusal(request, PARAMS) is None


# ---------------------------------------------------------------- the second round
def holds(svc):
    """target -> "open" when any hold record of it is, else "released"."""
    folded = fold(read_tree(tree(svc)), now=svc._now())
    found = sorted(
        (r for r in folded.records.values() if r.type == "hold"), key=lambda r: r.state == "open"
    )
    return {r.frontmatter["target"]: r.state for r in found}


def test_a_retargeted_hold_holds_its_new_target_and_releases_the_old(svc, tmp_path):
    root, names = imported(svc, tmp_path)
    moved = HOLD.replace(f"human/approved/{APPROVED}", "service.restart")
    put(root, "tasking/queue.md", queue(TASK, RFI, moved))
    result = again(svc, tmp_path)
    old = names[f"approved/{APPROVED}"]
    assert holds(svc) == {"service.restart": "open", old: "released"}, result.as_dict()
    assert result.exit_code == 0 and not changed(again(svc, tmp_path))
    assert differences(svc, tmp_path) == []
    # and a hold on one thing more
    put(
        root,
        "tasking/queue.md",
        queue(TASK, RFI, HOLD.replace("related: ", "related: service.restart, ")),
    )
    again(svc, tmp_path)
    assert holds(svc) == {"service.restart": "open", old: "open"}
    assert differences(svc, tmp_path) == []


def test_an_approval_the_vault_took_back_is_held(svc, tmp_path):
    root, names = imported(svc, tmp_path, queue(TASK, RFI))
    name = names[f"approved/{APPROVED}"]
    move(root, f"approved/{APPROVED}", f"denied/{APPROVED}")
    result = again(svc, tmp_path)
    row = rows(result)[f"denied/{APPROVED}"]
    assert row.outcome == "advanced" and "denied in the vault on" in row.reason
    folded = fold(read_tree(tree(svc)), now=svc._now())
    record = folded.records[name]
    assert record.held_by and not record.clear
    assert any(why.startswith("held by") for why in folded.may_proceed(name))
    assert not changed(again(svc, tmp_path))
    found = differences(svc, tmp_path)
    assert not any(APPROVED in line for line in found), found
    # approved there again: the hold goes
    move(root, f"denied/{APPROVED}", f"approved/{APPROVED}")
    again(svc, tmp_path)
    assert not fold(read_tree(tree(svc)), now=svc._now()).records[name].held_by


def test_an_item_the_vault_denied_is_not_completed(tmp_path):
    svc = service(tmp_path, people())
    root, names = imported(svc, tmp_path, queue(TASK, RFI))
    name = names[f"approved/{APPROVED}"]
    move(root, f"approved/{APPROVED}", f"denied/{APPROVED}")
    again(svc, tmp_path)
    request = completion(svc, name)
    no("record-held", decide, svc, request, "complete")


def test_an_imported_approval_is_said_by_the_fold_too(svc, tmp_path):
    _, names = imported(svc, tmp_path)
    name = names[f"approved/{APPROVED}"]
    (tree(svc) / "holds").rename(tmp_path / "holds-away")
    folded = fold(read_tree(tree(svc)), now=svc._now())
    assert folded.records[name].imported_approval and not folded.records[name].clear
    assert any(w.startswith("record-imported") for w in folded.may_proceed(name))
    side = tree(svc) / "decided/approved" / f"{name}.decision.json"
    side.write_text(side.read_text().replace('"import"', '"relay"'))
    folded = fold(read_tree(tree(svc)), now=svc._now())
    assert folded.records[name].clear and folded.may_proceed(name) == ()


@pytest.mark.parametrize("decision", ["deny", "approve"])
def test_another_note_under_a_decided_name_is_named(svc, tmp_path, decision):
    root, names = imported(svc, tmp_path)
    name = names[f"proposed/{PROPOSED}"]
    decider = Decider(tree(svc), decided_by="sso:operator-one", clock=svc.clock)
    decider.approve(name) if decision == "approve" else decider.deny(name, "no")
    put(root, f"proposed/{PROPOSED}", proposal("Something else entirely"))
    result = run(svc, tmp_path, apply=True, incremental=True)
    assert "file it under another name" in rows(result)[f"proposed/{PROPOSED}"].reason
    assert result.exit_code == 2
    found = differences(svc, tmp_path)
    assert f"text: {PROPOSED} says something else in the vault" in found, found
    assert f"waiting: {PROPOSED} only in the vault" in found


def test_a_hold_rewritten_under_a_released_id_is_named(svc, tmp_path):
    root, _ = imported(svc, tmp_path)
    held = next((tree(svc) / "holds").glob("*.md"))
    released = {"event": "released", "by": "human:operator-one", "at": "2026-01-15T09:00:00Z"}
    put(
        held.parent,
        f"{held.stem}.events/20260115T090000Z-released-human-operator-one.yml",
        yaml.safe_dump(released),
    )
    put(root, "tasking/queue.md", queue(TASK, RFI, HOLD.replace("limit alone", "disks alone")))
    result = run(svc, tmp_path, apply=True, incremental=True)
    row = rows(result)["tasking/queue.md#HOLD-20260107-03"]
    assert row.outcome == "not-imported" and "file it under another" in row.reason, row


def test_a_tasks_assignee_is_not_changed_by_an_event(svc, tmp_path):
    root, _ = imported(svc, tmp_path)
    put(
        root,
        "tasking/queue.md",
        queue(TASK.replace("assigned_to: reader", "assigned_to: scout"), RFI, HOLD),
    )
    result = run(svc, tmp_path, apply=True, incremental=True)
    assert "text changed" in rows(result)["tasking/queue.md#TASK-20260107-01"].reason
    assert any(line.startswith("text: TASK-20260107-01") for line in differences(svc, tmp_path))


def test_what_is_gone_from_the_vault_is_named_and_stays(svc, tmp_path):
    root, names = imported(svc, tmp_path)
    (root / f"approved/{APPROVED}").unlink()
    put(root, "tasking/queue.md", queue(RFI))
    before = snapshot(svc)
    result = run(svc, tmp_path, apply=True, incremental=True)
    gone = {s: why for s, why in refused(result).items() if s.startswith("gone:")}
    assert set(gone) == {
        f"gone:{APPROVED}",
        "gone:TASK-20260107-01",
        "gone:HOLD-20260107-03",
    }, gone
    assert "stays as it is (approved)" in gone[f"gone:{APPROVED}"]
    assert result.exit_code == 2 and snapshot(svc) == before
    result = run(svc, tmp_path, apply=True, incremental=True, accept=3, holds=("HOLD-20260107-03",))
    assert result.applied and states(svc)[names[f"approved/{APPROVED}"]] == "approved"


def test_compare_says_what_it_compared(svc, tmp_path):
    imported(svc, tmp_path)
    result = run(svc, tmp_path, comparing=True)
    assert result.scope[0].startswith("compared: waiting (1 in the vault, 1 here)")
    assert "text of" in result.scope[0] and result.scope[1].startswith("not compared: ")


def test_a_stopped_run_is_finished_and_said(svc, tmp_path, monkeypatch):
    vault(tmp_path / "vault")
    with monkeypatch.context() as patch:
        stop_after(patch, svc, 9)
        with pytest.raises(Stopped):
            run(svc, tmp_path, apply=True)
    imports = tmp_path / "state" / "imports"
    (started,) = imports.glob("*.started.json")
    wrote = (
        len(
            started.with_name(started.name.replace("started.json", "progress"))
            .read_text()
            .split("\n")
        )
        - 1
    )
    assert wrote and not list(imports.glob("*.finished"))
    result = run(svc, tmp_path, apply=True)
    (earlier,) = result.earlier
    assert earlier["written"] == wrote and earlier["of"] == 12
    assert len(list(imports.glob("*.finished"))) == 2
    audit = [r["args"] for r in svc.audit_documents() if r["operation"] == "import"]
    said = {str(a.get("source")) for a in audit}
    assert all(any(i.source in one for one in said) for i in result.items if i.outcome != "ignored")
    assert run(svc, tmp_path, apply=True).earlier == []


def test_stopped_after_any_write_a_retarget_and_a_denial_finish(tmp_path, monkeypatch):
    def prepare(svc, here):
        root, _ = imported(svc, here)
        move(root, f"approved/{APPROVED}", f"denied/{APPROVED}")
        moved = HOLD.replace(f"human/approved/{APPROVED}", "service.restart")
        put(root, "tasking/queue.md", queue(TASK, RFI, moved))

    assert stopped_everywhere(tmp_path, monkeypatch, prepare, incremental=True) > 3


# ---------------------------------------------------------------- the last round
def test_a_later_denial_in_the_vault_holds_what_a_person_approved_at_the_broker(svc, tmp_path):
    root, names = imported(svc, tmp_path, queue(TASK, RFI))
    name = names[f"proposed/{PROPOSED}"]
    person = {"decided_by": "sso:operator-one", "clock": svc.clock, "sidecar": {"channel": "cli"}}
    Decider(tree(svc), **person).approve(name)
    assert rows(again(svc, tmp_path))[f"proposed/{PROPOSED}"].outcome == "kept"
    assert not fold(read_tree(tree(svc)), now=svc._now()).records[name].held_by
    move(root, f"proposed/{PROPOSED}", f"denied/{PROPOSED}")
    row = rows(again(svc, tmp_path))[f"denied/{PROPOSED}"]
    assert row.outcome == "advanced" and "approval given at the broker is kept" in row.reason
    record = fold(read_tree(tree(svc)), now=svc._now()).records[name]
    assert record.state == "approved" and record.held_by
    request = {"action": ACT, "actor": AGENT, "request_id": "req-1", "related": name}
    assert svc._records_refusal(request, PARAMS)[0] == "record-held"
    assert not changed(again(svc, tmp_path))


def test_what_is_gone_is_asked_about_once(svc, tmp_path):
    root, _ = imported(svc, tmp_path)
    (root / f"approved/{APPROVED}").unlink()
    put(root, "tasking/queue.md", queue(TASK, RFI))
    how = {"apply": True, "incremental": True}
    assert run(svc, tmp_path, **how).exit_code == 2
    assert run(svc, tmp_path, accept=2, holds=("HOLD-20260107-03",), **how).applied
    result = run(svc, tmp_path, **how)
    assert result.applied and result.exit_code == 0, result.as_dict()
    gone = [i for i in result.items if i.outcome == "gone"]
    assert len(gone) == 2 and all("accepted in run" in i.reason for i in gone)
    (root / "tasking/queue.md").write_text(queue(RFI))  # one more goes: only that one asks
    result = run(svc, tmp_path, **how)
    assert list(refused(result)) == ["gone:TASK-20260107-01"] and not result.applied


def test_a_half_written_record_of_a_run_is_named(svc, tmp_path):
    vault(tmp_path / "vault")
    run(svc, tmp_path, apply=True)
    put(tmp_path / "state/imports", "x.started.json", '{"planned": [')
    with pytest.raises(iv.StopImport, match=r"x\.started\.json cannot be read.*move the file away"):
        run(svc, tmp_path, apply=True)
