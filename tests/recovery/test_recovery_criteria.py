# SPDX-License-Identifier: Apache-2.0
"""The core-recovery module's criteria (ADR-0042 decision 4): each control fails for its own
reason, and what cannot be measured is never a pass."""

from __future__ import annotations

import datetime
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.invariants.controls import run_controls
from homelabnext.invariants.modules import load_module_criteria, schedule
from homelabnext.modules.rules import criterion_problems
from homelabnext.recovery import drills
from homelabnext.scripts.catalog import build, tracked_files
from homelabnext.scripts.reality import discover, load_allow, runner_problems

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "core-recovery"
CHECK = MODULE / "checks" / "recovery-drills.py"
ALL = load_module_criteria(ROOT / "modules", "core-recovery")
CRITERIA = [c for c in ALL if "recovery-drills" in c["observable"]]


def check(*args) -> tuple[int, str]:
    done = subprocess.run(
        [sys.executable, str(CHECK), *map(str, args)],
        capture_output=True,
        text=True,
        cwd=ROOT,
        env={**os.environ, "PYTHONPATH": str(ROOT)},  # this tree's package, not an installed one
    )
    return done.returncode, done.stdout + done.stderr


@pytest.fixture
def good(tmp_path):
    """The missed-rto fixture with a restore fast enough: every criterion passes."""
    shutil.copytree(ROOT / "tests" / "recovery" / "fixtures" / "missed-rto", tmp_path / "good")
    path = tmp_path / "good" / "drills.json"
    doc = json.loads(path.read_text())
    doc["guests"]["guest:app-01"]["duration_s"] = 600
    path.write_text(json.dumps(doc))
    return tmp_path / "good"


def test_the_three_criteria_have_a_cadence_and_a_control_and_are_well_formed():
    assert [c["id"].split("/")[1] for c in CRITERIA] == [
        "restores-proven",
        "recovery-targets-met",
        "exports-exercised",
    ]
    for c in CRITERIA:
        assert not criterion_problems(c, "core-recovery", set())
        assert c["positive_control"]["fixture"]
    assert len(schedule(CRITERIA)) == 1  # one unit, daily


@pytest.mark.parametrize("criterion", ["restores", "targets", "exports"])
def test_every_criterion_passes_on_good_records(good, criterion):
    rc, out = check("--criterion", criterion, "--fixture", good)
    assert rc == 0, out


@pytest.mark.parametrize(
    ("criterion", "fixture", "why"),
    [
        ("restores", "stale-drill", "d ago (limit 90 d)"),
        ("targets", "missed-rto", "the drill took 7200 s (rto 1h)"),
        ("exports", "no-export", "no drill restored an export of tracker"),
    ],
)
def test_each_control_fails_for_its_own_reason(criterion, fixture, why):
    rc, out = check(
        "--criterion", criterion, "--fixture", ROOT / "tests" / "recovery" / "fixtures" / fixture
    )
    assert rc == 1 and why in out, out


def test_the_runner_of_controls_catches_all_three():
    report = run_controls(CRITERIA, build(ROOT), ROOT)
    assert report.exit_code == 0 and len(report.caught) == 3, report.lines()


@pytest.mark.parametrize("missing", ["drills.json", "services.yml", "required-guests.txt", "now"])
def test_a_missing_file_is_could_not_measure(good, missing):
    (good / missing).unlink()
    criterion = "restores" if missing == "required-guests.txt" else "targets"
    rc, out = check("--criterion", criterion, "--fixture", good)
    assert rc == 100, out


def test_an_empty_guest_list_or_unreadable_records_never_pass(good):
    (good / "required-guests.txt").write_text("# none yet\n")
    assert check("--criterion", "restores", "--fixture", good)[0] == 100
    (good / "drills.json").write_text("{")
    assert check("--criterion", "exports", "--fixture", good)[0] == 100


def test_the_lab_paths_that_do_not_exist_are_could_not_measure(tmp_path):
    rc, out = check(
        "--criterion", "exports", "--records", tmp_path / "none.json", "--registry", tmp_path / "r"
    )
    assert rc == 100, out


def test_a_guest_that_was_never_drilled_fails(good):
    (good / "required-guests.txt").write_text("guest:app-01\nguest:app-02\n")
    rc, out = check("--criterion", "restores", "--fixture", good)
    assert rc == 1 and "required and never drilled" in out, out


def test_the_module_is_a_core_module_with_nothing_to_run():
    doc = yaml.safe_load((MODULE / "module.yml").read_text())
    assert doc["kind"] == "core" and doc["requires"] == {} and "data" not in doc


def test_the_criteria_count_as_the_runner_of_the_check():
    """M-04 reads a module's criteria as callers, not only the central registers'."""
    cat = build(ROOT, tracked_files(ROOT))
    allow = load_allow(ROOT, "tools/scripts.allow.yml")
    real = discover(ROOT, cat, tracked_files(ROOT), allow)
    path = CHECK.relative_to(ROOT).as_posix()
    assert real.invariants[path] == {c["id"] for c in CRITERIA}
    assert not [p for p in runner_problems(cat, real, allow) if path in p]


_BELIEVABLE = {
    "last_verified": "2026-12-20T00:00:00Z",
    "last_failure": "2026-12-26T00:00:00+00:00",
}


@pytest.mark.parametrize(
    "row",
    [
        {"last_verified": "2099-01-01T00:00:00Z", "last_failure": "2026-12-26T00:00:00Z"},
        {"last_verified": "2026-12-27T02:00:00Z"},
        {"last_verified": "2026-12-26T00:00:00Z", "last_failure": "2099-01-01T00:00:00Z"},
        _BELIEVABLE,
        {"last_verified": "2026-12-20T00:00:00Z", "last_failure": "yesterday"},
    ],
)
def test_a_record_from_the_future_or_with_an_unread_failure_is_never_ok(row):
    now = datetime.datetime(2026, 12, 27, tzinfo=datetime.timezone.utc)  # noqa: UP017
    week = datetime.timedelta(days=30), datetime.timedelta(days=90)
    assert drills.judge(row, now, *week)[0] == "fail", row
    doc = {"guests": {"g": row}, "services": {"app": row}}
    states = drills.check(doc, now, *week, require_export=1)
    got = {item: state for item, state, _ in states}
    # a stale or failed export is a warning; a record whose times cannot be believed is not
    assert got["g"] == "fail" and got["export-restores"] == "fail"
    assert got["export:app"] == ("warn" if row == _BELIEVABLE else "fail")


def test_a_time_written_with_an_offset_of_zero_reads_and_a_little_skew_is_allowed():
    now = datetime.datetime(2026, 12, 27, tzinfo=datetime.timezone.utc)  # noqa: UP017
    row = {"last_verified": "2026-12-27T00:30:00+00:00"}
    assert (
        drills.judge(row, now, datetime.timedelta(days=30), datetime.timedelta(days=90))[0] == "ok"
    )


DUMPS = MODULE / "checks" / "recovery-dumps.py"
STALE_DUMP = ROOT / "tests" / "recovery" / "fixtures" / "stale-dump"


def dumps_check(folder) -> tuple[int, str]:
    done = subprocess.run(
        [sys.executable, str(DUMPS), "--fixture", str(folder)],
        capture_output=True,
        text=True,
        cwd=ROOT,
    )
    return done.returncode, done.stdout + done.stderr


@pytest.fixture
def dumped(tmp_path):
    """The stale-dump fixture with a young dump: the criterion passes."""
    shutil.copytree(STALE_DUMP, tmp_path / "dumped")
    (tmp_path / "dumped" / "now").write_text("2026-11-20T13:00:00Z\n")
    return tmp_path / "dumped"


def test_the_dumps_criterion_is_well_formed_and_its_control_is_caught():
    (c,) = [c for c in ALL if c["id"] == "core-recovery/dumps-current"]
    assert not criterion_problems(c, "core-recovery", set())
    report = run_controls([c], build(ROOT), ROOT)
    assert report.exit_code == 0 and report.caught == [c["id"]], report.lines()
    rc, out = dumps_check(STALE_DUMP)
    assert rc == 1 and "TOO-OLD" in out, out


def test_a_young_dump_passes(dumped):
    rc, out = dumps_check(dumped)
    assert rc == 0, out


@pytest.mark.parametrize(
    "break_it",
    ["no-folder", "empty-folder", "not-json", "no-registry", "no-entry", "two-manifests"],
)
def test_what_the_dumps_check_cannot_judge_is_never_a_pass(dumped, break_it):
    folder, registry = dumped / "manifests", dumped / "services.yml"
    if break_it in ("no-folder", "empty-folder"):
        shutil.rmtree(folder)
        if break_it == "empty-folder":
            folder.mkdir()
    elif break_it == "not-json":
        (folder / "other.json").write_text("{")
    elif break_it == "no-registry":
        registry.unlink()
    elif break_it == "no-entry":
        doc = yaml.safe_load(registry.read_text())
        del doc["services"]["tracker"]["recovery"]
        registry.write_text(yaml.safe_dump(doc))
    else:
        shutil.copy(folder / "tracker.json", folder / "again.json")
    rc, out = dumps_check(dumped)
    assert rc == 100, out


def test_a_bad_dump_fails_even_beside_an_unreadable_file(dumped):
    (dumped / "now").write_text("2026-11-22T12:00:00Z\n")
    (dumped / "manifests" / "other.json").write_text("{")
    assert dumps_check(dumped)[0] == 1
