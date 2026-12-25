# SPDX-License-Identifier: Apache-2.0
"""The results script of ``modules/cape`` (``cape_results.py``): a finished analysis's report becomes
a results tree and one summary record; nothing but ``report.json`` is read; a snapshot is checked."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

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
