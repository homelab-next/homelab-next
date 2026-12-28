# SPDX-License-Identifier: Apache-2.0
"""``core-recovery/end-of-life`` where there is no tree: the pins read at deploy time (ADR-0042
decision 10, ADR-0049 decision 7)."""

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

from homelabnext.recovery import eol

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "core-recovery"
DB = "registry.example.com/example-db"
MADE = datetime.date(2027, 1, 1)


def site(
    tmp: Path,
    *,
    end="2030-01-31",
    accepted=None,
    made=MADE,
    report=True,
    selection=None,
) -> Path:
    """A tree with one pinned engine, and the installed folder made from it."""
    tree = tmp / "tree"
    for folder, image in (("ansible/roles/x", f"{DB}:17.4"), ("modules/y/roles/y", f"{DB}:18.1")):
        (tree / folder / "defaults").mkdir(parents=True)
        digest = "@sha256:" + "a" * 64
        (tree / folder / "defaults" / "main.yml").write_text(f'v_image: "{image}{digest}"\n')
    row = {"product": "example-db", "images": [DB], "end_of_support": end}
    row |= {"source": "https://example.com/support", "looked_up": "2026-12-01"}
    rows = [{**row, "line": "17"}, {**row, "line": "18", "end_of_support": "2035-01-01"}]
    if accepted:
        rows[0]["accepted"] = accepted
    host = tmp / "host" / "modules" / "core-recovery"
    for name in ("checks", "data"):
        (host / name).mkdir(parents=True)
    shutil.copy(MODULE / "checks" / "end-of-life.py", host / "checks")
    table = host / "data" / "end-of-life.yml"
    table.write_text(yaml.safe_dump({"version": 1, "engines": rows, "not_engines": []}))
    freshness = None
    if report:
        pin = {"id": "role:x/x_version", "path": "a.yml", "line": 1, "pinned": "1.0.0"}
        pin |= {"status": "current", "newest_on_line": "v1.0.1", "newest": "v1.0.1"}
        freshness = tmp / "report.json"
        doc = {"schema_version": "1.0", "made": "2027-01-01T05:00:00Z", "pins": [pin]}
        freshness.write_text(json.dumps(doc))
    files = eol.host_files(tree, table, made, site=selection, freshness=freshness)
    for rel, content in files.items():
        (host.parent / "core-recovery" / rel).write_bytes(content)
    shutil.rmtree(tree)
    return tmp / "host"


def run(host: Path, today: str = "2027-01-02", *more: str) -> tuple[int, str]:
    done = subprocess.run(
        [sys.executable, "modules/core-recovery/checks/end-of-life.py", "--today", today, *more],
        capture_output=True,
        text=True,
        cwd=host,
        env={**os.environ, "PYTHONPATH": str(ROOT)},
    )
    return done.returncode, done.stdout + done.stderr


def test_it_passes_and_fails_on_the_pins_it_was_given(tmp_path):
    rc, out = run(site(tmp_path / "a"))
    assert rc == 0 and "as read 2027-01-01" in out and "example-db 18" in out, out
    rc, out = run(site(tmp_path / "b", end="2026-01-31"))
    assert rc == 1 and "support ended 2026-01-31" in out, out


@pytest.mark.parametrize(("today", "why"), [("2027-02-06", "36 d ago"), ("2026-12-31", "-1 d ago")])
def test_pins_too_old_or_from_a_day_to_come_are_not_measured(tmp_path, today, why):
    rc, out = run(site(tmp_path, end="2026-01-31"), today)
    assert rc == 100 and why in out, out


def test_missing_or_unreadable_pins_are_not_measured(tmp_path):
    host = site(tmp_path)
    pins = host / "modules" / "core-recovery" / eol.SITE_DATA
    for text in ("{}", "not json", '{"schema": "hnx.end-of-life-pins/1"}'):
        pins.write_text(text)
        assert run(host)[0] == 100, text
    pins.unlink()
    assert run(host)[0] == 100


def test_without_the_report_or_with_an_old_one_it_never_passes(tmp_path):
    rc, out = run(site(tmp_path / "a", report=False))
    assert rc == 100 and "pin-freshness report" in out, out
    rc, out = run(site(tmp_path / "b"), "2027-01-20")
    assert rc == 100 and "19 d ago" in out, out


def test_an_accepted_row_is_held_to_the_decision_read_at_deploy(tmp_path):
    accepted = {"reason": "until the move", "until": "2027-06-30", "decided_in": "docs/none.md"}
    rc, out = run(site(tmp_path, end="2026-01-31", accepted=accepted))
    assert rc == 1 and "docs/none.md is no file of the tree" in out, out


def test_an_accepted_row_the_pins_never_read_is_refused(tmp_path):
    host = site(tmp_path, end="2026-01-31")
    table = host / "modules" / "core-recovery" / "data" / "end-of-life.yml"
    doc = yaml.safe_load(table.read_text())
    accepted = {"reason": "until the move", "until": "2027-06-30", "decided_in": "docs/none.md"}
    doc["engines"][0]["accepted"] = accepted
    table.write_text(yaml.safe_dump(doc))
    rc, out = run(host)
    assert rc == 1 and "not checked when the pins were read" in out, out


def test_a_selection_narrows_the_pins(tmp_path):
    selection = tmp_path / "modules.yml"
    selection.write_text("profile: example\nhosts: {}\nslots: {}\n")
    _, out = run(site(tmp_path, selection=selection))
    assert "example-db 18" not in out and "the site's modules" in out, out


def test_a_tree_and_a_selection_go_together(tmp_path):
    rc, out = run(site(tmp_path), "2027-01-02", "--site", "x.yml")
    assert rc == 100 and "go with a tree" in out, out


def test_a_table_of_your_own_does_not_go_with_pins_already_read(tmp_path):
    rc, out = run(site(tmp_path), "2027-01-02", "--table", "other.yml")
    assert rc == 100 and "go with a tree" in out, out


def test_the_pins_of_a_git_checkout_name_its_commit(tmp_path):
    def git(*args: str) -> str:
        base = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-C", str(tree)]
        done = subprocess.run([*base, *args], check=True, capture_output=True, text=True)
        return done.stdout.strip()

    tree = tmp_path / "tree"
    folder = tree / "ansible" / "roles" / "x" / "defaults"
    folder.mkdir(parents=True)
    (folder / "main.yml").write_text(f'x_image: "{DB}:17.4@sha256:{"a" * 64}"\n')
    table = MODULE / "data" / "end-of-life.yml"
    assert json.loads(eol.host_files(tree, table, MADE)[eol.SITE_DATA])["commit"] is None
    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", "one")
    pins = tmp_path / "pins.json"
    pins.write_bytes(eol.host_files(tree, table, MADE)[eol.SITE_DATA])
    assert f"from commit {git('rev-parse', 'HEAD')[:12]} of " in eol.load_site_data(pins, MADE)[2]
