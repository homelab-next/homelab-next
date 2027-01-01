# SPDX-License-Identifier: Apache-2.0
"""The page "Attack tests": every state, a hostile file, and what the page computes from runs."""

from __future__ import annotations

import copy
import json
import os
import re

import pytest
from status_helpers import ROOT, VIEWS, Clock

from homelabnext.registry.model import load
from homelabnext.status import build_status, load_views
from homelabnext.status.attack_tests_page import FILE, KEEP, NEVER, ROUTE, AttackTestsSite
from homelabnext.status.clocktime import LocalClock
from homelabnext.status.model import iso, parse_iso
from homelabnext.status.render import _CSS
from homelabnext.status.views import DELIVERED_PANELS

NORMAL = json.loads((ROOT / "schemas/status/examples/attack_tests.normal-day.json").read_text())
NOW = parse_iso("2027-01-15T08:05:00Z")


def run(day, verdict="caught", seconds=None, hour=9):
    at = f"2027-01-{day:02d}T{hour:02d}:00:00Z" if day > 0 else iso(NOW + (day - 15) * 86400)
    if seconds is None and verdict == "caught":
        seconds = 37
    return {"at": at, "verdict": verdict, "seconds_to_alert": seconds}


def case(title="Create a new local account", runs=None, **kw):
    base = {
        "title": title,
        "technique": "T1136.001",
        "target": "test-box-1",
        "rules": [{"number": 900031, "title": "A new account was made"}],
        "runs": runs or [run(14)],
    }
    return {**base, **kw}


def control(verdict="missed", **kw):
    base = {k: v for k, v in case("Look up a made-up name").items() if k != "rules"}
    return {**base, "runs": [run(14, verdict)], **kw}


def of(*tests, controls=(), never=()):
    return {**NORMAL, "tests": list(tests), "controls": list(controls), "never_tested": list(never)}


def write(tmp_path, doc, *, raw=None, delivered=NOW - 60):
    path = tmp_path / FILE
    path.write_text(json.dumps(doc) if raw is None else raw)
    os.utime(path, (delivered, delivered))


def body(tmp_path, doc=NORMAL, *, now=NOW, zone="UTC", never=False, **kw):
    write(tmp_path, doc, **kw)
    site = AttackTestsSite(tmp_path, clock=Clock(now), local=LocalClock(zone))
    return site._never() if never else site._body()


def test_none_missed(tmp_path):
    html = body(tmp_path, of(case(), case("Erase the system logs", [run(13)])))
    assert "All 2 tests were noticed at their last run." in html
    assert "Missed (" not in html and "at-miss" not in html and "Noticed (2)" in html
    assert "Newest test: 14 January, yesterday." in html
    assert "The longest untested one was last run 13 January, 2 days ago." in html
    assert "The one test was noticed" in body(tmp_path, of(case()))
    assert "longest untested" not in body(tmp_path, of(case()))


def test_several_missed_first_the_longest_missed(tmp_path):
    long = case("Give an account full admin rights", [run(2), run(8, "missed"), run(9, "missed")])
    short = case("Plant a page", [run(13), run(14, "missed")], next="A new rule is being written.")
    html = body(tmp_path, of(short, long, case()))
    assert (
        "2 of 3 tests went unnoticed at their last run. The alarms noticed the other one." in html
    )
    assert "Missed (2)" in html and "Noticed (1)" in html
    assert html.index("full admin") < html.index("Plant a page") < html.index("Noticed (1)")
    assert "8 January, 2 runs in a row. Last noticed on 2 January." in html
    assert "14 January, 1 run. Last noticed on 13 January." in html
    assert "A new rule is being written." in html
    assert html.count("Nobody has written down yet what happens next.") == 1
    assert "A new account was made <small>rule 900031</small>" in html
    assert "Last runs on test-box-1" in html
    assert (
        'aria-label="Last runs, oldest first: 2 January noticed, 8 January missed, '
        '9 January missed"'
    ) in html
    assert '<li class="at-no" title="8 January: missed"><b>&#10005;</b><span>8 Jan</span>' in html


def test_never_noticed_and_more_runs_than_are_kept(tmp_path):
    html = body(tmp_path, of(case(runs=[run(8, "missed"), run(9, "missed")])))
    assert "8 January, 2 runs in a row. Never noticed so far." in html
    assert "The one test went unnoticed at its last run." in html and "Noticed (" not in html
    full = case(runs=[run(d, "missed") for d in range(1, KEEP + 1)])
    html = body(tmp_path, of(full, full))
    assert f"Not noticed in any of the last {KEEP} runs, the oldest of them on 1 January." in html
    assert "Never noticed" not in html and "All 2 tests went unnoticed" in html


def test_the_runs_are_put_in_order_and_the_last_one_decides(tmp_path):
    html = body(tmp_path, of(case(runs=[run(14, "missed"), run(2)])))
    assert "Missed (1)" in html and "Last noticed on 2 January." in html


def test_the_rows_newest_first_with_the_time_to_the_alarm(tmp_path):
    times = {"a": 0.3, "b": 37, "c": 63, "d": 120, "e": 3600, "f": 7300}
    rows = [
        case(f"test {k}", [run(14, seconds=v, hour=1 + n)])
        for n, (k, v) in enumerate(times.items())
    ]
    html = body(tmp_path, of(*rows))
    for said in ("under 1 s", "37 s", "1 min 3 s", "2 min", "1 h", "2 h 1 min"):
        assert f'<div class="at-secs">{said}<small> to alarm</small></div>' in html
    assert html.index("test f") < html.index("test a")
    assert "T1136.001 &middot; test-box-1" in html
    none = case(runs=[{**run(14), "seconds_to_alert": None}])
    assert '<div class="at-secs">time not recorded</div>' in body(tmp_path, of(none))


def test_old_only_after_fourteen_days(tmp_path):
    html = body(tmp_path, of(case(runs=[run(1)]), case(runs=[run(0)])))
    assert "<small>14 days ago</small>" in html and "! Old: 15 days ago" in html
    assert html.count("at-old") == 1 and "31 Dec" in html
    old_year = body(tmp_path, of(case(runs=[run(-400)])))
    assert re.search(r"\d+ \w+ 202[45]", old_year)


def test_days_are_the_sites(tmp_path):
    doc = of(case(runs=[run(15, hour=3)]))
    assert "15 January, today" in body(tmp_path, doc)
    assert "14 January, today" not in body(tmp_path, doc, zone="America/Chicago")
    assert "14 January, yesterday" in body(tmp_path, doc, zone="America/Chicago")


def test_a_control_is_never_missed_and_red_only_when_noticed(tmp_path):
    html = body(tmp_path, of(case(), controls=[control()]))
    assert "1 test that must go unnoticed did go unnoticed, as it should." in html
    assert "Missed (" not in html and "hcard fail" not in html and "made-up name" not in html
    assert "All" not in html and "The one test was noticed" in html
    html = body(tmp_path, of(case(), controls=[control("caught")]))
    assert "A test that must go unnoticed was noticed" in html and "Look up a made-up name" in html
    assert "hcard fail" in html and "as it should" not in html and "Noticed (1)" in html
    html = body(tmp_path, of(controls=[control(), control()]))
    assert "2 tests that must go unnoticed did go unnoticed, as they should." in html
    assert "2 tests that must go unnoticed did go unnoticed" in html
    assert "No test has been run yet." in html


def test_the_never_tested_line_and_its_page(tmp_path):
    rules = [
        {"number": 900002, "title": "Lower one", "level": 7},
        {"number": 900001, "title": "Serious one", "level": 12},
    ]
    html = body(tmp_path, of(case(), never=rules))
    assert (
        f'2 alarm rules have never been tested this way. <a href="{NEVER}">See the list</a>' in html
    )
    listed = body(tmp_path, of(case(), never=rules), never=True)
    assert listed.index("Serious one") < listed.index("Lower one")
    assert "<small>rule 900001 &middot; level 12</small>" in listed
    assert f'href="{ROUTE}"' in listed and "2 in all" in listed
    assert "1 alarm rule has never" in body(tmp_path, of(never=rules[:1]))
    assert "never been tested" not in body(tmp_path, of(case()))
    assert "names no such rule" in body(tmp_path, of(), never=True)


def test_missing_linked_old_and_future(tmp_path):
    site = AttackTestsSite(tmp_path, clock=Clock(NOW))
    assert "No file has arrived." in site._body()
    assert "cannot say what the attack tests showed" in site._body()
    real = tmp_path / "real.json"
    real.write_text(json.dumps(NORMAL))
    os.symlink(real, tmp_path / FILE)
    assert "not a plain file" in site._body()
    (tmp_path / FILE).unlink()
    assert "not the present" not in body(tmp_path)
    old = body(tmp_path, now=NOW + 3 * 86400)
    assert "This is not the present" in old and "Add a scheduled job" in old
    assert "brought here on 15 January, 3 days ago" in old
    assert "not the present" in body(tmp_path, delivered=NOW - 3 * 3600)
    assert "not the present" in body(tmp_path, never=True, delivered=NOW - 3 * 3600)
    assert "still to come" in body(tmp_path, now=NOW - 3600)


def test_the_second_page_says_why_it_cannot(tmp_path):
    site = AttackTestsSite(tmp_path, clock=Clock(NOW))
    status, _, page, _ = site.handle(NEVER, "", _doc())
    assert status == 200 and b"No file has arrived." in page
    assert site.handle(NEVER + "/x", "", _doc()) is None


def _doc():
    return build_status(
        {"now": iso(NOW), "observations": [], "sources": []},
        load_views(VIEWS),
        load(ROOT / "examples" / "services.yml"),
        [],
        capability_pages=set(),
        delivered=DELIVERED_PANELS,
    )


@pytest.mark.parametrize(
    ("raw", "said"),
    [
        ("x" * (1100 * 1024), "larger than this page reads"),
        ("{not json", "cannot be read, or is not JSON"),
        ('{"schema": "other/1"}', "does not have the form"),
        (json.dumps({**NORMAL, "HOSTILE": 1}), "does not have the form"),
        (json.dumps({**NORMAL, "tests": "HOSTILE"}), "does not have the form"),
        (json.dumps({**NORMAL, "made_at": "2027-02-30T00:00:00Z"}), "does not have the form"),
        (json.dumps(of(*[case()] * 201)), "does not have the form"),
    ],
    ids=["large", "json", "schema", "key", "tests", "date", "many"],
)
def test_each_bad_file_has_its_own_sentence(tmp_path, raw, said):
    html = body(tmp_path, raw=raw)
    assert said in html and "HOSTILE" not in html


RUN = run(14)
BAD = [
    {"title": "HOSTILE\u202e"},
    {"title": "HOSTILE\ud800"},
    {"title": "HOSTILE" * 40},
    {"title": " "},
    {"technique": "<script>HOSTILE"},
    {"target": "HOSTILE host"},
    {"rules": [{"number": "HOSTILE", "title": "x"}]},
    {"rules": [{"number": 5.0, "title": "x"}]},
    {"rules": [{"number": 1, "title": "HOSTILE\n"}]},
    {"next": "HOSTILE" * 60},
    {"next": None},
    {"command": "HOSTILE"},
    {"runs": []},
    {"runs": [RUN] * (KEEP + 1)},
    {"runs": [{**RUN, "verdict": "HOSTILE"}]},
    {"runs": [{**RUN, "at": "HOSTILE"}]},
    {"runs": [{**RUN, "at": "2027-02-30T00:00:00Z"}]},
    {"runs": [{**RUN, "at": "2999-01-01T00:00:00Z"}]},
    {"runs": [{**RUN, "seconds_to_alert": "HOSTILE"}]},
    {"runs": [{**RUN, "seconds_to_alert": -1}]},
    {"runs": [{**RUN, "seconds_to_alert": float("nan")}]},
]


@pytest.mark.parametrize("patch", BAD)
def test_a_bad_entry_is_left_out_counted_and_never_shown(tmp_path, patch):
    html = body(tmp_path, of(case("Good test"), {**copy.deepcopy(case("Bad test")), **patch}))
    assert "1 entry could not be read" in html and "Good test" in html
    assert "Noticed (1)" in html and "Bad test" not in html
    assert "<script" not in html and "hostile" not in html.lower() and "2999" not in html
    html.encode("utf-8")


def test_entries_that_are_no_object_in_every_list(tmp_path):
    doc = of("HOSTILE", None, controls=[3], never=[[], {"number": 1, "title": "x", "level": 7.0}])
    html = body(tmp_path, doc)
    assert "5 entries could not be read" in html and "HOSTILE" not in html
    assert "No test can be shown." in html and "No test has been run" not in html
    assert "5 entries could not be read" in body(tmp_path, doc, never=True)


def test_text_in_every_field_is_escaped(tmp_path):
    evil = "<img src=x onerror=a()>\"'&"
    doc = of(
        case(evil, next=evil, rules=[{"number": 1, "title": evil}]),
        case(evil, [run(14, "missed")], next=evil, rules=[{"number": 1, "title": evil}]),
        controls=[control("caught", title=evil)],
        never=[{"number": 1, "title": evil, "level": 7}],
    )
    for never in (False, True):
        html = body(tmp_path, doc, never=never)
        assert "<img" not in html and "&lt;img src=x onerror=a()&gt;&quot;&#x27;&amp;" in html
    assert "could not be read" not in html


def test_no_wording_of_the_machine_reaches_the_page(tmp_path):
    html = body(tmp_path)
    for word in ("seconds_to_alert", "never_tested", ".json", "caught", "verdict"):
        assert word not in html


def test_a_phone_gets_no_sideways_scrolling():
    """As far as a test can say: narrow screens stack the row, the boxes wrap, long words break
    and no rule of this page asks for more width than a small phone has."""
    css = _CSS[_CSS.index(".at{max-width") :]
    narrow = css[css.index("@media (max-width:72rem)") :]
    assert ".at-misses{grid-template-columns:minmax(0,1fr)}" in narrow
    assert ".at-item{grid-template-columns:minmax(0,1fr) auto" in narrow
    assert ".at-hist{display:flex;flex-wrap:wrap" in css
    assert css.count("overflow-wrap:anywhere") >= 3
    wide = css[: css.index("@media")]
    assert "min-width:1" not in wide and not re.search(r"(?<![-\w])width:(?!3\.1rem)", wide)
