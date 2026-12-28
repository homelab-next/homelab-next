# SPDX-License-Identifier: Apache-2.0
"""The RFI feed: the exporter that turns a vault snapshot into one small JSON file (titles and
metadata only), the loader that judges it, and the CLI.  Every name, date and address is synthetic."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from homelabnext.status import rfi_feed as rf

NOW = 1_800_000_000.0  # a fixed clock
ISO_NOW = "2027-01-15T08:00:00Z"
BODY_MARKER = "BODY-TEXT-THAT-MUST-NEVER-LEAVE-THE-SNAPSHOT"


def _approved(
    snap: Path,
    name: str,
    *,
    title="A title",
    agent="alpha-lead",
    date="2026-12-01",
    kind="proposal",
) -> None:
    d = snap / "human" / "approved"
    d.mkdir(parents=True, exist_ok=True)
    fm = f"---\ntype: {kind}\nagent: {agent}\ndate: {date}\ntitle: {title}\n---\n\n{BODY_MARKER}\n"
    (d / name).write_text(fm, encoding="utf-8")


def _queue(snap: Path, blocks: str) -> None:
    (snap / "tasking").mkdir(parents=True, exist_ok=True)
    (snap / "tasking" / "queue.md").write_text(
        "# Queue\n\n## Format\n\n```\n### TASK-<yyyymmdd>-<nn>\n- status: open\n```\n\n## Open tasks\n\n"
        + blocks,
        encoding="utf-8",
    )


def _task(
    tid: str, *, status="open", created="2027-01-14T08:00:00Z", ltov="", action="Do it", extra=""
) -> str:
    lines = [f"### {tid}", f"- status: {status}", f"- created: {created}"]
    if ltov:
        lines.append(f"- ltov: {ltov}")
    lines += [f"- action: {action}", f"- rationale: {BODY_MARKER}", extra]
    return "\n".join(lines) + "\n\n"


@pytest.fixture
def snap(tmp_path) -> Path:
    s = tmp_path / "snapshot"
    (s / "proposed").mkdir(parents=True)
    (s / "human" / "approved").mkdir(parents=True)
    return s


def _stamp(snap: Path, age: int = 120) -> None:
    """The snapshot's age is its directory's modification time; set it after building it."""
    os.utime(snap, (NOW - age, NOW - age))


def _export(snap: Path, age: int = 120) -> dict:
    _stamp(snap, age)
    return rf.export_feed(snap, NOW)


# ---------------------------------------------------------------- export
def test_export_lists_tasks_soonest_ltov_first_and_approved_oldest_first(snap):
    _queue(
        snap,
        _task("TASK-20270114-01", ltov="2027-01-20T08:00:00Z")
        + _task("TASK-20270114-02", ltov="2027-01-16T08:00:00Z", action="Sooner")
        + _task("TASK-20270110-03", status="done", ltov="2027-01-11T08:00:00Z"),
    )
    _approved(snap, "2026-12-05-b-lead-second.md", title="Second", date="2026-12-05")
    _approved(snap, "2026-11-20-a-lead-first.md", title="First", date="2026-11-20")
    feed = _export(snap)
    assert feed["format"] == rf.FORMAT and feed["generated_at"] == ISO_NOW
    assert [t["id"] for t in feed["tasks"]] == ["TASK-20270114-02", "TASK-20270114-01"]
    assert feed["tasks"][0] == {
        "id": "TASK-20270114-02",
        "title": "Sooner",
        "created": "2027-01-14T08:00:00+00:00",
        "ltov": "2027-01-16T08:00:00+00:00",
    }
    assert [a["title"] for a in feed["approved"]] == ["First", "Second"]
    assert feed["approved"][0] == {
        "file": "2026-11-20-a-lead-first.md",
        "title": "First",
        "agent": "alpha-lead",
        "date": "2026-11-20",
        "kind": "proposal",
        "completion_filed": False,
    }
    assert feed["counts"] == {"tasks": 2, "approved": 2, "total": 4, "completion_filed": 0}
    assert feed["snapshot"]["age_s"] == 120


def test_export_never_carries_a_body(snap):
    _queue(snap, _task("TASK-20270114-01"))
    _approved(snap, "2026-12-05-b-lead-x.md")
    assert BODY_MARKER not in json.dumps(_export(snap))


def test_ltov_follows_the_queue_rules(snap):
    # missing: created + 7 d; too soon: created + 24 h; too far: created + 7 d
    _queue(
        snap,
        _task("TASK-20270114-01")
        + _task("TASK-20270114-02", ltov="2027-01-14T09:00:00Z")
        + _task("TASK-20270114-03", ltov="2027-03-01T00:00:00Z"),
    )
    by = {t["id"]: t["ltov"] for t in _export(snap)["tasks"]}
    assert by["TASK-20270114-01"] == "2027-01-21T08:00:00+00:00"
    assert by["TASK-20270114-02"] == "2027-01-15T08:00:00+00:00"
    assert by["TASK-20270114-03"] == "2027-01-21T08:00:00+00:00"


@pytest.mark.parametrize("status", ["done", "resolved - by the sweep", "answered", "Closed"])
def test_closed_tasks_are_not_open(snap, status):
    _queue(snap, _task("TASK-20270114-01", status=status))
    assert _export(snap)["tasks"] == []


def test_a_task_with_an_unrecognised_status_stays_open(snap):
    # LL-153 shape: never drop an item because its status word is new
    _queue(snap, _task("TASK-20270114-01", status="wibble"))
    assert [t["id"] for t in _export(snap)["tasks"]] == ["TASK-20270114-01"]


def test_approved_title_falls_back_to_the_name_and_a_bad_front_matter_is_survived(snap):
    _queue(snap, "")
    d = snap / "human" / "approved"
    (d / "2026-12-02-x-lead-no-front-matter.md").write_text("# Heading\n" + BODY_MARKER)
    (d / "2026-12-03-x-lead-bad.md").write_text("---\ntitle: a: b: c\n  - [\n---\nbody\n")
    (d / "notes.txt").write_text("not a proposal")
    (d / "__pycache__").mkdir()
    feed = _export(snap)
    got = {a["file"]: a for a in feed["approved"]}
    assert set(got) == {"2026-12-02-x-lead-no-front-matter.md", "2026-12-03-x-lead-bad.md"}
    first = got["2026-12-02-x-lead-no-front-matter.md"]
    assert first["title"] == "x lead no front matter" and first["date"] == "2026-12-02"
    assert first["agent"] == "unknown" and first["kind"] == ""
    assert feed["counts"]["approved"] == 2 and BODY_MARKER not in json.dumps(feed)


def test_completion_filed_is_marked_from_a_completion_request_in_proposed(snap):
    _queue(snap, "")
    _approved(snap, "2026-12-01-a-lead-built.md")
    _approved(snap, "2026-12-02-a-lead-waiting.md")
    (snap / "proposed" / "2026-12-10-claude-completion.md").write_text(
        "---\ntype: completion-request\nrelated:\n  - human/approved/2026-12-01-a-lead-built.md\n"
        "  - human/denied/2026-12-02-a-lead-waiting.md\n---\nbody\n"
    )
    (snap / "proposed" / "2026-12-11-other.md").write_text(
        "---\ntype: proposal\nrelated:\n  - human/approved/2026-12-02-a-lead-waiting.md\n---\n"
    )
    feed = _export(snap)
    filed = {a["file"]: a["completion_filed"] for a in feed["approved"]}
    assert filed == {"2026-12-01-a-lead-built.md": True, "2026-12-02-a-lead-waiting.md": False}
    assert feed["counts"]["completion_filed"] == 1 and feed["counts"]["approved"] == 2


def test_an_unreadable_snapshot_and_a_missing_queue_are_failed_measurements(snap, tmp_path):
    with pytest.raises(rf.FeedError):
        rf.export_feed(tmp_path / "nope", NOW)
    (snap / "human" / "approved").mkdir(parents=True, exist_ok=True)
    # no tasking/queue.md at all: that is a failed measurement, never zero tasks
    with pytest.raises(rf.FeedError, match=r"queue\.md"):
        _export(snap)


def test_an_empty_but_present_approved_folder_is_zero(snap):
    _queue(snap, "")
    (snap / "human" / "approved").mkdir(parents=True, exist_ok=True)
    feed = _export(snap)
    assert feed["counts"]["total"] == 0 and feed["approved"] == [] and feed["tasks"] == []


def test_the_folders_own_readme_is_no_item(snap):
    _queue(snap, "")
    _approved(snap, "2026-12-01-a-lead-x.md")
    (snap / "human" / "approved" / "README.md").write_text("# What this folder is for\n")
    feed = _export(snap)
    assert [a["file"] for a in feed["approved"]] == ["2026-12-01-a-lead-x.md"]
    assert rf.recount(snap)[0] == feed["counts"]["approved"] == 1


def test_a_missing_approved_folder_is_a_failed_measurement(snap):
    _queue(snap, "")
    (snap / "human" / "approved").rmdir()
    with pytest.raises(rf.FeedError, match="approved"):
        _export(snap)


# ---------------------------------------------------------------- recount (the invariant's side)
def test_recount_agrees_with_the_export_and_counts_files_not_folders(snap):
    _queue(
        snap,
        _task("TASK-20270114-01")
        + _task("TASK-20270114-02", status="done")
        + _task("HOLD-20270114-01"),
    )
    for n in range(3):
        _approved(snap, f"2026-12-0{n + 1}-a-lead-x{n}.md")
    (snap / "human" / "approved" / "__pycache__").mkdir()
    assert rf.recount(snap) == (3, 2)
    feed = _export(snap)
    assert (feed["counts"]["approved"], feed["counts"]["tasks"]) == (3, 2)


# ---------------------------------------------------------------- load (the hub's side)
def _write_feed(path: Path, feed: dict) -> None:
    path.write_text(json.dumps(feed), encoding="utf-8")


def test_load_ok_adds_the_snapshots_age_to_the_feeds_age(snap, tmp_path):
    _queue(snap, _task("TASK-20270114-01"))
    p = tmp_path / "rfi-feed.json"
    _write_feed(p, _export(snap))
    st = rf.load_feed(p, NOW + 600, stale_after_s=7200)
    assert st.ok and st.reason == "" and st.age_s == 720 and len(st.tasks) == 1


@pytest.mark.parametrize(
    "mutate,reason",
    [
        (lambda d: d.update(format="other/9"), "format"),
        (lambda d: d.update(counts="x"), "counts"),
        (lambda d: d.update(tasks="x"), "tasks"),
        (lambda d: d.pop("generated_at"), "generated_at"),
        (lambda d: d.update(generated_at="yesterday"), "generated_at"),
        (
            lambda d: d.update(error="the snapshot could not be read"),
            "the snapshot could not be read",
        ),
    ],
)
def test_load_is_not_measured_for_a_bad_document(snap, tmp_path, mutate, reason):
    _queue(snap, "")
    (snap / "human" / "approved").mkdir(parents=True, exist_ok=True)
    feed = _export(snap)
    mutate(feed)
    p = tmp_path / "f.json"
    _write_feed(p, feed)
    st = rf.load_feed(p, NOW, stale_after_s=7200)
    assert not st.ok and reason in st.reason and st.tasks == () and st.approved == ()


def test_load_missing_unreadable_and_not_json(tmp_path):
    st = rf.load_feed(tmp_path / "absent.json", NOW, stale_after_s=7200)
    assert not st.ok and "not found" in st.reason and st.age_s is None
    p = tmp_path / "f.json"
    p.write_text("{nope")
    assert "not valid JSON" in rf.load_feed(p, NOW, stale_after_s=7200).reason
    p.write_text("[]")
    assert "not a JSON object" in rf.load_feed(p, NOW, stale_after_s=7200).reason
    p.write_bytes(b"x" * (rf.MAX_FEED_BYTES + 1))
    assert "too large" in rf.load_feed(p, NOW, stale_after_s=7200).reason
    d = tmp_path / "dir.json"
    d.mkdir()
    assert not rf.load_feed(d, NOW, stale_after_s=7200).ok


def test_load_stale_by_the_feed_and_by_the_snapshot(snap, tmp_path):
    _queue(snap, "")
    (snap / "human" / "approved").mkdir(parents=True, exist_ok=True)
    p = tmp_path / "f.json"
    _write_feed(p, _export(snap))
    old = rf.load_feed(p, NOW + 3 * 3600, stale_after_s=7200)
    assert not old.ok and "older than" in old.reason and old.age_s == 3 * 3600 + 120
    _write_feed(p, _export(snap, 5 * 3600))
    stale = rf.load_feed(p, NOW, stale_after_s=7200)
    assert not stale.ok and "snapshot" in stale.reason and stale.age_s == 5 * 3600


def test_load_bounds_what_it_keeps(tmp_path):
    p = tmp_path / "f.json"
    doc = {
        "format": rf.FORMAT,
        "generated_at": ISO_NOW,
        "snapshot": {"age_s": 1},
        "counts": {"tasks": 1, "approved": 1},
        "tasks": [{"id": "TASK-20270101-01", "title": "t" * 5000}],
        "approved": [{"file": "../../etc/passwd", "title": "<script>x</script>"}],
    }
    _write_feed(p, doc)
    st = rf.load_feed(p, NOW, stale_after_s=7200)
    assert st.ok and len(st.tasks[0]["title"]) <= rf.MAX_TITLE
    assert [a["file"] for a in st.approved] == ["passwd"]
    # the total is the number kept, never a number the file claims
    assert st.total == 2


def test_load_refuses_more_items_than_it_keeps_instead_of_cutting_them(tmp_path, monkeypatch):
    monkeypatch.setattr(rf, "MAX_ITEMS", 3)
    p = tmp_path / "f.json"
    doc = {
        "format": rf.FORMAT,
        "generated_at": ISO_NOW,
        "snapshot": {"age_s": 1},
        "counts": {"tasks": 0, "approved": 4},
        "tasks": [],
        "approved": [{"file": f"{n}.md"} for n in range(4)],
    }
    _write_feed(p, doc)
    st = rf.load_feed(p, NOW, stale_after_s=7200)
    assert not st.ok and "more than" in st.reason


# ---------------------------------------------------------------- the CLI
def test_cli_export_writes_the_feed_and_the_gauges(snap, tmp_path, capsys):
    _queue(snap, _task("TASK-20270114-01"))
    _approved(snap, "2026-12-05-b-lead-second.md")
    _stamp(snap)
    out, prom = tmp_path / "out" / "rfi-feed.json", tmp_path / "p" / "rfi.prom"
    assert (
        rf.main(
            ["--snapshot", str(snap), "--out", str(out), "--prom", str(prom)], clock=lambda: NOW
        )
        == 0
    )
    assert json.loads(out.read_text())["counts"]["total"] == 2
    text = prom.read_text()
    assert "hnx_rfi_feed_items 2\n" in text and "hnx_rfi_feed_snapshot_items 2\n" in text
    assert "hnx_rfi_feed_count_difference 0\n" in text
    assert f"hnx_rfi_feed_check_timestamp_seconds {int(NOW)}\n" in text
    assert "hnx_rfi_feed_snapshot_age_seconds 120\n" in text
    assert not list(out.parent.glob(".*")) and oct(out.stat().st_mode & 0o777) == "0o644"


def test_cli_on_failure_writes_an_error_document_and_no_difference_gauge(snap, tmp_path, capsys):
    out, prom = tmp_path / "rfi-feed.json", tmp_path / "rfi.prom"
    assert (
        rf.main(
            ["--snapshot", str(snap), "--out", str(out), "--prom", str(prom)], clock=lambda: NOW
        )
        == 1
    )
    doc = json.loads(out.read_text())
    assert doc["format"] == rf.FORMAT and "queue.md" in doc["error"] and "tasks" not in doc
    assert "hnx_rfi_feed_count_difference" not in prom.read_text()
    assert "hnx_rfi_feed_check_timestamp_seconds" in prom.read_text()
    assert "rfi-feed" in capsys.readouterr().err


def test_cli_a_stale_snapshot_withholds_the_difference_gauge(snap, tmp_path):
    _queue(snap, "")
    (snap / "human" / "approved").mkdir(parents=True, exist_ok=True)
    _stamp(snap, 9 * 3600)
    out, prom = tmp_path / "rfi-feed.json", tmp_path / "rfi.prom"
    assert (
        rf.main(
            [
                "--snapshot",
                str(snap),
                "--out",
                str(out),
                "--prom",
                str(prom),
                "--stale-after",
                "7200",
            ],
            clock=lambda: NOW,
        )
        == 1
    )
    text = prom.read_text()
    assert "hnx_rfi_feed_count_difference" not in text
    assert "hnx_rfi_feed_snapshot_age_seconds 32400\n" in text


def test_cli_a_difference_is_a_number_not_a_failure(snap, tmp_path, monkeypatch):
    _queue(snap, "")
    (snap / "human" / "approved").mkdir(parents=True, exist_ok=True)
    _stamp(snap)
    out, prom = tmp_path / "rfi-feed.json", tmp_path / "rfi.prom"
    real = rf.recount
    monkeypatch.setattr(rf, "recount", lambda s: (real(s)[0] + 1, real(s)[1]))
    assert (
        rf.main(
            ["--snapshot", str(snap), "--out", str(out), "--prom", str(prom)], clock=lambda: NOW
        )
        == 0
    )
    assert "hnx_rfi_feed_count_difference 1\n" in prom.read_text()


def test_the_hnx_status_command_reaches_the_exporter(snap, tmp_path):
    from homelabnext.status import cli

    _queue(snap, _task("TASK-20270114-01"))
    _stamp(snap)
    out = tmp_path / "rfi-feed.json"
    assert (
        cli.main(["rfi-feed", "--snapshot", str(snap), "--out", str(out)], clock=lambda: NOW) == 0
    )
    assert json.loads(out.read_text())["counts"]["tasks"] == 1
    assert (
        cli.main(["rfi-feed", "--out", str(out)], clock=lambda: NOW) == 2
    )  # --snapshot is required


def test_a_failed_recount_keeps_the_good_feed_and_withholds_the_difference(
    snap, tmp_path, monkeypatch
):
    _queue(snap, _task("TASK-20270114-01"))
    _stamp(snap)
    out, prom = tmp_path / "rfi-feed.json", tmp_path / "rfi.prom"

    def boom(_):
        raise rf.FeedError("gone")

    monkeypatch.setattr(rf, "recount", boom)
    assert (
        rf.main(
            ["--snapshot", str(snap), "--out", str(out), "--prom", str(prom)], clock=lambda: NOW
        )
        == 1
    )
    assert "error" not in json.loads(out.read_text())
    assert "hnx_rfi_feed_count_difference" not in prom.read_text()


def test_a_queue_whose_headings_are_not_recognised_is_a_failed_measurement(snap):
    _queue(snap, "### ITEM-20270114-1\n- status: open\n")
    with pytest.raises(rf.FeedError, match="recognise"):
        _export(snap)


def test_a_feed_dated_in_the_future_is_not_measured(snap, tmp_path):
    _queue(snap, "")
    p = tmp_path / "f.json"
    _write_feed(p, _export(snap))
    st = rf.load_feed(p, NOW - 3600, stale_after_s=7200)
    assert not st.ok and "future" in st.reason


def _doc_with(tmp_path, **change):
    d = {"format": rf.FORMAT, "generated_at": ISO_NOW, "snapshot": {"age_s": 1},
         "counts": {"tasks": 0, "approved": 1, "total": 1}, "tasks": [],
         "approved": [{"file": "a.md", "title": "t"}]}  # fmt: skip
    d.update(change)
    p = tmp_path / "f.json"
    p.write_text(json.dumps(d))
    return p


def test_load_refuses_lists_that_disagree_with_their_counts(tmp_path):
    assert rf.load_feed(_doc_with(tmp_path), NOW, stale_after_s=7200).ok
    for change in ({"counts": {"tasks": 0, "approved": 5, "total": 5}},
                   {"approved": []}, {"counts": {"tasks": True, "approved": 1}}):  # fmt: skip
        st = rf.load_feed(_doc_with(tmp_path, **change), NOW, stale_after_s=7200)
        assert not st.ok and "counts" in st.reason, change
    junk = _doc_with(tmp_path, approved=[{"file": "a.md"}, 7],
                     counts={"tasks": 0, "approved": 2, "total": 2})  # fmt: skip
    st = rf.load_feed(junk, NOW, stale_after_s=7200)
    assert not st.ok and "not items" in st.reason


def test_load_refuses_a_nan_age_and_any_error_key(tmp_path):
    p = _doc_with(tmp_path)
    p.write_text(p.read_text().replace('"age_s": 1', '"age_s": NaN'))
    assert not rf.load_feed(p, NOW, stale_after_s=7200).ok
    assert (
        "feed reports"
        in rf.load_feed(_doc_with(tmp_path, error=""), NOW, stale_after_s=7200).reason
    )


def test_cli_a_feed_the_hub_would_refuse_is_a_failure_with_no_difference_gauge(
    snap, tmp_path, monkeypatch
):
    _queue(snap, "")
    _stamp(snap)
    monkeypatch.setattr(rf, "MAX_ITEMS", -1)
    out, prom = tmp_path / "f.json", tmp_path / "p.prom"
    assert (
        rf.main(
            ["--snapshot", str(snap), "--out", str(out), "--prom", str(prom)], clock=lambda: NOW
        )
        == 1
    )
    assert (
        "hnx_rfi_feed_count_difference" not in prom.read_text()
        and "hnx_rfi_feed_items" not in prom.read_text()
    )


def test_cli_an_unexpected_error_writes_an_error_document(snap, tmp_path, monkeypatch):
    _queue(snap, "")
    _stamp(snap)
    monkeypatch.setattr(rf, "_blocks", lambda t: 1 / 0)
    out, prom = tmp_path / "f.json", tmp_path / "p.prom"
    assert (
        rf.main(
            ["--snapshot", str(snap), "--out", str(out), "--prom", str(prom)], clock=lambda: NOW
        )
        == 1
    )
    assert "ZeroDivisionError" in json.loads(out.read_text())["error"]
    assert "hnx_rfi_feed_count_difference" not in prom.read_text()


@pytest.mark.parametrize("text", ["", "# Queue\n\n## Fo"])
def test_an_empty_or_half_written_queue_is_a_failed_measurement(snap, text):
    (snap / "tasking").mkdir()
    (snap / "tasking" / "queue.md").write_text(text)
    with pytest.raises(rf.FeedError, match="Open tasks"):
        _export(snap)
