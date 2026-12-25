# SPDX-License-Identifier: Apache-2.0
"""The results script of ``modules/cape`` (``cape_results.py``): a finished analysis's report becomes
a results tree and one summary record; nothing but ``report.json`` is read; a snapshot is checked."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import yaml

SCRIPT = Path(__file__).resolve().parents[2] / "modules/cape/roles/cape/files/cape_results.py"
SHA = "ab" * 32


def run(*args):
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), *map(str, args)], capture_output=True, text=True
    )


def analysis(root: Path, task: str, report: dict | None) -> Path:
    d = root / task
    (d / "reports").mkdir(parents=True)
    (d / "binary").write_bytes(b"MZ-a-sample")  # must never be read or copied
    (d / "dump.bin").write_bytes(b"memory")
    if report is not None:
        (d / "reports" / "report.json").write_text(json.dumps(report))
    return d


REPORT = {
    "info": {"started": "2026-12-01 10:00:00", "ended": "2026-12-01 10:05:30"},
    "target": {"file": {"sha256": SHA, "name": "x.exe"}},
    "malscore": 7.5,
    "signatures": [{"name": "a"}, {"name": "b"}, {"name": "c"}],
}


def test_a_finished_report_becomes_a_result_and_a_summary_record(tmp_path):
    ana, res = tmp_path / "analyses", tmp_path / "results"
    analysis(ana, "12", REPORT)
    analysis(ana, "13", None)  # not finished: no report
    out = run("export", ana, res)
    assert out.returncode == 0, out.stderr
    rec = json.loads((res / "summary" / "12.json").read_text())
    assert rec["task_id"] == 12 and rec["sha256"] == SHA
    assert rec["started"] == "2026-12-01T10:00:00Z" and rec["ended"] == "2026-12-01T10:05:30Z"
    assert rec["score"] == 7.5 and rec["signatures"] == 3
    assert json.loads((res / "12" / "report.json").read_text()) == REPORT
    assert not (res / "13").exists()
    assert sorted(p.name for p in res.rglob("*") if p.is_file()) == [
        "12.json", "report.json", "summary.jsonl"
    ]  # fmt: skip  # the sample and the dump were not copied
    assert len((res / "summary.jsonl").read_text().splitlines()) == 1


def test_an_unchanged_report_is_not_rewritten_and_a_changed_one_is(tmp_path):
    ana, res = tmp_path / "analyses", tmp_path / "results"
    d = analysis(ana, "5", REPORT)
    run("export", ana, res)
    first = (res / "5" / "report.json").stat().st_mtime_ns
    assert "0 new" in run("export", ana, res).stdout
    assert (res / "5" / "report.json").stat().st_mtime_ns == first
    (d / "reports" / "report.json").write_text(json.dumps({**REPORT, "malscore": 1.0}))
    assert "1 new" in run("export", ana, res).stdout
    assert json.loads((res / "summary" / "5.json").read_text())["score"] == 1.0


def test_a_missing_field_is_null_and_a_malformed_report_is_refused(tmp_path):
    ana, res = tmp_path / "analyses", tmp_path / "results"
    analysis(ana, "1", {})
    assert run("export", ana, res).returncode == 0
    rec = json.loads((res / "summary" / "1.json").read_text())
    assert rec["sha256"] is None and rec["started"] is None and rec["score"] is None
    assert rec["signatures"] == 0
    d = analysis(ana, "2", None)
    (d / "reports" / "report.json").write_text("{not json")
    out = run("export", ana, res)
    assert out.returncode == 2 and "task 2" in out.stderr


def test_a_snapshot_folder_is_owner_only_under_an_open_umask(tmp_path):
    ana, res, snaps = tmp_path / "analyses", tmp_path / "results", tmp_path / "snaps"
    analysis(ana, "9", REPORT)
    run("export", ana, res)
    before = os.umask(0o022)
    try:
        assert run("snapshot", res, snaps).returncode == 0
    finally:
        os.umask(before)
    (snap,) = list(snaps.iterdir())
    assert stat.S_IMODE(snap.stat().st_mode) == 0o700  # the stage, renamed


def test_a_snapshot_is_checked_and_restores_and_a_tampered_one_is_refused(tmp_path):
    ana, res, snaps = tmp_path / "analyses", tmp_path / "results", tmp_path / "snaps"
    analysis(ana, "9", REPORT)
    run("export", ana, res)
    snaps.mkdir()
    assert run("snapshot", res, snaps).returncode == 0
    (snap,) = list(snaps.iterdir())
    assert run("check", snap).returncode == 0
    fresh = tmp_path / "fresh"
    assert run("restore", snap, fresh).returncode == 0
    assert (fresh / "summary" / "9.json").read_text() == (res / "summary" / "9.json").read_text()
    (snap / "files" / "9" / "report.json").write_text("{}")
    bad = run("check", snap)
    assert bad.returncode == 2 and "differs from the listing" in bad.stderr
    assert run("snapshot", tmp_path / "empty-results", snaps).returncode == 2


def script_module():
    spec = importlib.util.spec_from_file_location("cape_results", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def a_snapshot(tmp_path):
    ana, res, snaps = tmp_path / "analyses", tmp_path / "results", tmp_path / "snaps"
    analysis(ana, "9", REPORT)
    run("export", ana, res)
    assert run("snapshot", res, snaps).returncode == 0
    (snap,) = list(snaps.iterdir())
    return snap


def test_run_as_root_the_restore_reads_as_root_and_writes_as_the_tree_s_owner(
    tmp_path, monkeypatch
):
    snap, tree = a_snapshot(tmp_path), tmp_path / "tree"
    tree.mkdir()
    module, owner = script_module(), tree.stat()
    who = {"uid": 0, "gid": 0}
    seen = []
    monkeypatch.setattr(os, "geteuid", lambda: who["uid"])
    monkeypatch.setattr(os, "seteuid", lambda uid: who.update(uid=uid))
    monkeypatch.setattr(os, "setegid", lambda gid: who.update(gid=gid))
    monkeypatch.setattr(os, "setgroups", lambda groups: seen.append(("groups", groups)))
    read, write = Path.read_bytes, module.atomic_write

    def reading(path):
        if snap in path.parents:
            seen.append(("read", who["uid"], who["gid"]))
        return read(path)

    def writing(path, data):
        seen.append(("write", who["uid"], who["gid"]))
        write(path, data)

    monkeypatch.setattr(Path, "read_bytes", reading)
    monkeypatch.setattr(module, "atomic_write", writing)
    before = os.umask(0o022)
    try:
        assert module.restore(snap, tree) == 0
    finally:
        os.umask(before)
    files = len((snap / "listing.jsonl").read_text().splitlines())
    one = [("read", 0, 0), ("write", owner.st_uid, owner.st_gid)]
    assert seen == [("groups", [owner.st_gid]), *one * files]
    assert who == {"uid": 0, "gid": 0}


def test_a_restored_tree_has_the_export_job_s_modes_whatever_the_umask(tmp_path):
    snap, tree = a_snapshot(tmp_path), tmp_path / "tree"
    tree.mkdir()
    before = os.umask(0o077)
    try:
        assert run("restore", snap, tree).returncode == 0
    finally:
        os.umask(before)
    assert stat.S_IMODE((tree / "9").stat().st_mode) == 0o755
    assert stat.S_IMODE((tree / "9" / "report.json").stat().st_mode) == 0o644


def test_no_restore_step_runs_as_a_user_who_cannot_read_the_snapshot():
    """The export folder and each snapshot are root's alone."""
    tasks = yaml.safe_load((SCRIPT.parents[1] / "tasks" / "restore.yml").read_text())
    steps = [t for t in tasks[0]["block"] if "cape_restore_source" in str(t)]
    assert [s["ansible.builtin.command"]["argv"][3] for s in steps] == ["check", "restore"]
    assert not any("become_user" in s for s in [tasks[0], *steps])
