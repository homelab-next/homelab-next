# SPDX-License-Identifier: Apache-2.0
"""The Kanban page's first column (``rfi``, Open RFIs/Tasks) over the RFI feed: the vault's open
tasks and approved items, the honest "not measured" states, and the count in the head.  Names,
dates and files are synthetic."""

from __future__ import annotations

import json

import pytest
from reg_helpers import T0
from test_hub_registers import _ago, _cards, _dump, _get, _section, _site, _write

from homelabnext.status import registers as reg
from homelabnext.status import rfi_feed as rf

COLUMNS = [{"id": "rfi", "title": "Open RFIs/Tasks (soonest LTOV first)",
            "subtitle": "Live mirror of the task queue and the approved items."},
           {"id": "blocked", "title": "Blocked"}, {"id": "todo", "title": "To Do"},
           {"id": "done"}]  # fmt: skip


def _iso(days_ago: float = 0.0) -> str:
    import datetime as dt

    return (dt.datetime.fromtimestamp(T0, dt.UTC) - dt.timedelta(days=days_ago)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _feed(tasks=(), approved=(), *, age_s=60, generated_ago_s=60, **extra) -> dict:
    gen = T0 - generated_ago_s
    import datetime as dt

    doc = {
        "format": rf.FORMAT,
        "generated_at": dt.datetime.fromtimestamp(gen, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "snapshot": {"age_s": age_s},
        "counts": {"tasks": len(tasks), "approved": len(approved)},
        "tasks": list(tasks),
        "approved": list(approved),
    }
    doc.update(extra)
    return doc


def _task(n: int, *, ltov_days=2, title=None) -> dict:
    return {"id": f"TASK-20270101-{n:02d}", "title": title or f"task {n}",
            "created": _iso(1), "ltov": _iso(-ltov_days)}  # fmt: skip


def _appr(n: int, *, days=10, filed=False, title=None, agent="alpha-lead") -> dict:
    return {"file": f"2026-09-{n:02d}-{agent}-item-{n}.md", "title": title or f"approved {n}",
            "agent": agent, "date": _ago(days), "kind": "proposal", "completion_filed": filed}  # fmt: skip


@pytest.fixture
def root(tmp_path):
    r = tmp_path / "registers"
    _write(r)
    _cards(r, [{"title": "blocked card", "column": "blocked", "date": _ago(3)},
               {"title": "todo card", "column": "todo", "date": _ago(2)},
               {"title": "hand made rfi card", "column": "rfi", "date": _ago(2)}],
           columns=COLUMNS)  # fmt: skip
    return r


def _put(root, doc) -> None:
    (root / "rfi-feed.json").write_text(json.dumps(doc), encoding="utf-8")


def test_the_column_keeps_the_feeds_order_tasks_then_approved(root):
    _put(
        root,
        _feed(
            [_task(1, ltov_days=1), _task(2, ltov_days=5)], [_appr(1, days=40), _appr(2, days=5)]
        ),
    )
    col = _section(_get(_site(root), "/kanban"), "rfi")
    order = [col.index(x) for x in ("task 1", "task 2", "approved 1", "approved 2")]
    assert order == sorted(order)
    assert '<span class="cnt">4</span>' in col
    assert "hand made rfi card" not in _get(_site(root), "/kanban")  # the column is generated


def test_approved_card_shows_its_age_in_days_its_file_and_completion_state(root):
    _put(root, _feed([], [_appr(1, days=40, filed=True), _appr(2, days=3)]))
    col = _section(_get(_site(root), "/kanban"), "rfi")
    assert "Filed " + _ago(40) + ", 40 days ago" in col and "3 days ago" in col
    assert "<code>human/approved/2026-09-01-alpha-lead-item-1.md</code>" in col
    assert "completion filed" in col and col.count("approved, unbuilt") == 1
    assert "agent:alpha-lead" in col and '<span class="age-3">5 wk</span>' in col


def test_task_card_shows_ltov_and_marks_a_passed_one(root):
    _put(root, _feed([_task(1, ltov_days=2), _task(2, ltov_days=-1)], []))
    col = _section(_get(_site(root), "/kanban"), "rfi")
    assert "TASK-20270101-01" in col and "LTOV " + _iso(-2)[:10] in col
    assert "LTOV passed" in col and col.count("LTOV passed") == 1


def test_the_cap_and_the_more_link_apply_and_the_list_keeps_the_feed_order(root):
    n = reg.KANBAN_COLUMN_CAP + 7
    _put(
        root, _feed([], [_appr(i % 28 + 1, days=100 - i, title=f"item {i:03d}") for i in range(n)])
    )
    html = _get(_site(root), "/kanban")
    col = _section(html, "rfi")
    assert col.count('<div class="kc ') == reg.KANBAN_COLUMN_CAP
    assert f'<span class="cnt">{n}</span>' in col
    assert '<a href="/kanban?status=rfi">+7 more</a>' in col
    listing = _get(_site(root), "/kanban", "status=rfi")
    assert f"{n} records, showing 1-{n}" in listing
    titles = [listing.index(f"item {i:03d}") for i in range(n)]
    assert titles == sorted(titles)  # oldest first, as the feed has them


def test_the_answer_line_counts_what_is_waiting(root):
    _put(root, _feed([_task(1)], [_appr(1, filed=True), _appr(2)]))
    html = _get(_site(root), "/kanban")
    assert "Waiting" in html
    assert "3 Open RFIs/Tasks (1 task, 2 approved items, 1 with a completion filed)." in html


def test_search_and_owner_filters_reach_the_feed_cards(root):
    _put(root, _feed([_task(1, title="needle task")], [_appr(1, title="plain")]))
    html = _get(_site(root), "/kanban", "q=needle")
    assert "needle task" in html and "plain" not in html
    assert '<span class="cnt">1 / 2</span>' in _section(html, "rfi")


def test_a_hostile_title_is_text(root):
    bad = "<script>alert(1)</script><img src=x onerror=alert(2)>"
    _put(root, _feed([_task(1, title=bad)], [_appr(1, title=bad, agent="<b>x</b>")]))
    html = _get(_site(root), "/kanban")
    assert "<script" not in html and "<img" not in html and "&lt;script&gt;" in html


def test_a_genuinely_empty_measured_queue_says_none_and_zero(root):
    _put(root, _feed([], []))
    col = _section(_get(_site(root), "/kanban"), "rfi")
    assert '<span class="cnt">0</span>' in col and "not measured" not in col
    assert "0 Open RFIs/Tasks" in _get(_site(root), "/kanban")


# ---------------------------------------------------------------- never look like zero
@pytest.mark.parametrize("setup,why", [
    (lambda r: None, "rfi-feed.json not found"),
    (lambda r: (r / "rfi-feed.json").write_text("{broken"), "not valid JSON"),
    (lambda r: _put(r, _feed(generated_ago_s=3 * 3600)), "older than"),
    (lambda r: _put(r, _feed(age_s=4 * 3600)), "vault snapshot"),
    (lambda r: _put(r, {"format": rf.FORMAT, "generated_at": _iso(0),
                        "error": "tasking/queue.md is missing from the snapshot"}),
     "tasking/queue.md is missing"),
    (lambda r: (r / "rfi-feed.json").mkdir(), "cannot be read"),
])  # fmt: skip
def test_not_measured_is_said_with_its_reason_never_as_zero(root, setup, why):
    setup(root)
    html = _get(_site(root), "/kanban")
    col = _section(html, "rfi")
    assert "not measured" in col and why in col
    assert '<span class="cnt">not measured</span>' in col
    assert '<span class="cnt">0</span>' not in col and "none</p>" not in col
    assert "Open RFIs/Tasks not measured" in html and "0 Open RFIs/Tasks" not in html
    # the rest of the board still renders
    assert "blocked card" in _section(html, "blocked") and "todo card" in _section(html, "todo")
    listing = _get(_site(root), "/kanban", "status=rfi")
    assert "not measured" in listing and why in listing


def test_not_measured_shows_the_age_of_what_it_last_had(root):
    _put(root, _feed(generated_ago_s=3 * 3600, age_s=600))
    col = _section(_get(_site(root), "/kanban"), "rfi")
    assert "3h 10m" in col


def test_no_feed_and_no_rfi_column_changes_nothing(tmp_path):
    r = tmp_path / "registers"
    _write(r)  # its board declares no rfi column
    html = _get(_site(r), "/kanban")
    assert 'class="kcol c-rfi"' not in html and "not measured" not in html


def test_a_board_with_no_declared_columns_gets_the_default_rfi_column(tmp_path):
    r = tmp_path / "registers"
    _write(r)
    _dump(r / "kanban.yml", {"cards": [{"title": "x", "column": "todo", "date": _ago(1)}]})
    _put(r, _feed([_task(1)], []))
    assert "task 1" in _section(_get(_site(r), "/kanban"), "rfi")


def test_a_feed_that_changes_is_read_again(root):
    site = _site(root)
    _put(root, _feed([_task(1)], []))
    assert "task 1" in _get(site, "/kanban")
    _put(root, _feed([_task(2)], []))
    html = _get(site, "/kanban")
    assert "task 2" in html and "task 1" not in html
