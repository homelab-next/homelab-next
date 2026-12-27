# SPDX-License-Identifier: Apache-2.0
"""The end-of-life table and its check (ADR-0042 decision 10)."""

from __future__ import annotations

import datetime
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.recovery import eol

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "core-recovery"
CHECK = MODULE / "checks" / "end-of-life.py"
TABLE = eol.load(MODULE / "data" / "end-of-life.yml")
END = datetime.date(2030, 1, 31)
TODAY = datetime.date(2026, 12, 27)
DB = "registry.example.com/example-db"
DIGEST = "@sha256:" + "a" * 64


def table(end="2030-01-31", looked_up="2026-12-01", not_engines=()):
    row = {"product": "example-db", "line": "17", "images": [DB], "end_of_support": end}
    row |= {"source": "https://example.com/support", "looked_up": looked_up}
    return {"version": 1, "engines": [row], "not_engines": list(not_engines)}


def one(doc, today, tags=("17.4",), image=DB):
    rows = eol.judge(doc, {image: set(tags)}, today, ROOT)
    assert len(rows) == 1, rows
    return rows[0][1], rows[0][2]


@pytest.mark.parametrize(
    ("days_left", "state"), [(91, "ok"), (90, "warn"), (0, "warn"), (-1, "fail")]
)
def test_it_warns_90_days_before_the_end_and_is_red_after_it(days_left, state):
    assert one(table(), END - datetime.timedelta(days=days_left))[0] == state


def test_a_missing_date_says_not_looked_up():
    state, why = one(table(end=None, looked_up=None), END)
    assert state == "unknown" and "not looked up" in why


def test_a_date_nobody_looked_up_never_passes_but_a_past_one_still_fails():
    doc = table(looked_up=None)
    assert one(doc, datetime.date(2027, 1, 1))[0] == "unknown"
    assert one(doc, END)[0] == "unknown"
    assert one(doc, END + datetime.timedelta(days=1))[0] == "fail"


def test_an_unnamed_image_or_version_line_fails():
    today = datetime.date(2027, 1, 1)
    assert one(table(), today, tags=("18.0",))[0] == "fail"
    assert one(table(), today, tags=("170.1",))[0] == "fail"
    assert one(table(), today, image="registry.example.com/new-db")[0] == "fail"
    web = {"r.example.com/web": {"1"}}
    assert eol.judge(table(not_engines=list(web)), web, today, ROOT) == []


@pytest.mark.parametrize("tag", ["17", "17.4", "v17.4", "17-alpine"])
def test_the_tags_of_a_line(tag):
    assert one(table(), datetime.date(2027, 1, 1), tags=(tag,))[0] == "ok"


def test_pins_reads_digest_pins_and_tag_only_image_variables(tmp_path):
    folder = tmp_path / "ansible" / "roles" / "x" / "defaults"
    folder.mkdir(parents=True)
    (folder / "main.yml").write_text(
        f'x_image: "{DB}:17.4{DIGEST}"\n'
        'x_feed_image: "registry.example.com/feed:community"  # floating\n'
        f"images:\n  web: registry.example.com/web:2{DIGEST}\n"
        "# x_old_image: registry.example.com/old:1\n"
    )
    assert eol.pins(tmp_path) == {
        DB: {"17.4"},
        "registry.example.com/feed": {"community"},
        "registry.example.com/web": {"2"},
    }


def test_every_pinned_image_of_this_tree_is_in_the_table_and_no_row_is_unused():
    pinned = eol.pins(ROOT)
    rows = eol.judge(TABLE, pinned, TODAY, ROOT)
    assert not [r for r in rows if "no row" in r[2]], rows
    for row in TABLE["engines"]:
        assert any(f"{row['product']} {row['line']}" == item for item, _, _ in rows), row
    named = {i for r in TABLE["engines"] for i in r["images"]} | set(TABLE["not_engines"])
    assert named == set(pinned), "a row or not_engines names an image nothing pins"


def test_every_answer_of_this_tree_was_looked_up():
    for row in TABLE["engines"]:
        assert row["looked_up"] and row["end_of_support"], row["product"]


def test_the_lines_are_the_vendors_own_so_an_ended_one_cannot_hide():
    """By line only (the names are the table's data): the dated rows, none coarser than the vendor's."""
    dated = [r["line"] for r in TABLE["engines"] if r["end_of_support"] != "none-published"]
    assert sorted(dated) == ["10.11", "17", "2.12", "3.12", "3.15", "4.4", "7.2", "7.2", "8.10"]


def test_the_rows_that_fail_and_warn_today():
    rows = eol.judge(TABLE, eol.pins(ROOT), TODAY, ROOT)
    states = {
        state: {item.split()[-1] for item, s, _ in rows if s == state}
        for state in ("fail", "warn", "unknown")
    }
    assert states == {"fail": {"8.10", "3.12"}, "warn": {"4.4", "2.12", "3.15"}, "unknown": set()}


@pytest.mark.parametrize(
    ("days_past", "state"), [(0, "warn"), (1, "warn"), (180, "warn"), (181, "fail")]
)
def test_a_rolling_line_warns_for_180_days_after_its_end(days_past, state):
    doc = table()
    doc["engines"][0]["rolling"] = True
    assert one(doc, END + datetime.timedelta(days=days_past))[0] == state


def test_an_unread_rolling_date_never_passes():
    doc = table(looked_up=None)
    doc["engines"][0]["rolling"] = True
    assert one(doc, END + datetime.timedelta(days=1))[0] == "unknown"
    assert one(doc, END + datetime.timedelta(days=181))[0] == "fail"


@pytest.mark.parametrize(("age", "state"), [(0, "ok"), (180, "ok"), (181, "unknown")])
def test_none_published_counts_for_180_days_after_it_was_read(age, state):
    read = datetime.date(2026, 12, 1)
    got, why = one(table(end="none-published"), read + datetime.timedelta(days=age))
    assert got == state and (state == "ok" or "look again" in why)


def test_none_published_that_nobody_read_is_unknown():
    assert one(table(end="none-published", looked_up=None), END)[0] == "unknown"


def accepted(root, text="We keep Example-DB 17.", until="2030-06-30", cited="decision.md"):
    (root / "decision.md").write_text(text)
    doc = table()
    doc["engines"][0]["accepted"] = {
        "until": until,
        "reason": "the application supports no newer one",
        "decided_in": cited,
    }
    return doc


def judged(doc, today, root):
    [(_, state, why)] = eol.judge(doc, {DB: {"17.4"}}, today, root)
    return state, why


def test_an_accepted_end_is_a_warning_until_its_day(tmp_path):
    doc = accepted(tmp_path)
    state, why = judged(doc, datetime.date(2030, 6, 30), tmp_path)
    assert state == "warn" and "accepted until 2030-06-30" in why
    state, why = judged(doc, datetime.date(2030, 7, 1), tmp_path)
    assert state == "fail" and "ran out" in why


def test_an_acceptance_changes_nothing_before_the_end(tmp_path):
    assert judged(accepted(tmp_path), datetime.date(2027, 1, 1), tmp_path)[0] == "ok"


@pytest.mark.parametrize(
    ("kwargs", "why"),
    [
        ({"cited": "none.md"}, "is no file of the tree"),
        ({"cited": "../decision.md"}, "is no file of the tree"),
        ({"text": "We keep the old database."}, "does not name example-db"),
    ],
)
def test_an_acceptance_with_no_written_decision_is_refused(tmp_path, kwargs, why):
    root = tmp_path / "tree"
    root.mkdir()
    doc = accepted(root, **kwargs)
    (tmp_path / "decision.md").write_text("example-db")  # outside the tree
    for today in (datetime.date(2027, 1, 1), datetime.date(2030, 3, 1)):
        state, said = judged(doc, today, root)
        assert state == "fail" and why in said


@pytest.mark.parametrize(
    "broken", ["engines: []", "version: 1", "not: [", "version: 2\nengines: []\nnot_engines: []"]
)
def test_a_broken_table_is_refused(tmp_path, broken):
    path = tmp_path / "t.yml"
    path.write_text(broken)
    with pytest.raises((ValueError, yaml.YAMLError)):
        eol.load(path)


def test_a_line_listed_twice_or_an_impossible_date_is_refused(tmp_path):
    path = tmp_path / "t.yml"
    twice = table()
    twice["engines"] *= 2
    for doc in (twice, table(end="2030-02-31"), table(not_engines=[DB])):
        path.write_text(yaml.safe_dump(doc))
        with pytest.raises(ValueError):
            eol.load(path)


def check(*args):
    done = subprocess.run(
        [sys.executable, str(CHECK), *map(str, args)], capture_output=True, text=True, cwd=ROOT
    )
    return done.returncode, done.stdout + done.stderr


def test_the_check_fails_on_its_control():
    rc, out = check("--fixture", ROOT / "tests" / "recovery" / "fixtures" / "end-of-life")
    assert rc == 1 and "support ended 2025-01-31" in out, out


def test_the_checks_exit_codes(tmp_path):
    folder = tmp_path / "ansible" / "roles" / "x" / "defaults"
    folder.mkdir(parents=True)
    (folder / "main.yml").write_text(f'x_image: "{DB}:17.4{DIGEST}"\n')
    path = tmp_path / "t.yml"
    args = ("--pins", tmp_path, "--table", path, "--today", "2027-01-01")
    for doc, rc in ((table(), 0), (table(looked_up=None), 100), (table(end="2026-01-01"), 1)):
        path.write_text(yaml.safe_dump(doc))
        assert check(*args)[0] == rc
    assert check("--pins", tmp_path / "empty", "--table", path)[0] == 100
    assert check("--pins", tmp_path, "--table", tmp_path / "none.yml")[0] == 100
