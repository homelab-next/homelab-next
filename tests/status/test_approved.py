# SPDX-License-Identifier: Apache-2.0
"""The page "Approved, not done yet": its three states, and that a record is only ever data."""

from __future__ import annotations

import copy
import datetime as dt
import html
import json
import os
import re

import pytest
from status_helpers import ROOT

from homelabnext.status import approved
from homelabnext.status.approved import FILE, ApprovedSite

EXAMPLES = ROOT / "schemas" / "status" / "examples"
NORMAL = json.loads((EXAMPLES / "approved_items.normal-day.json").read_text("utf-8"))
NOTHING = json.loads((EXAMPLES / "approved_items.nothing-waits.json").read_text("utf-8"))
READ = dt.datetime(2026, 3, 3, 6, 56, tzinfo=dt.UTC)  # when both examples were written
DOC = {
    "menu": [
        {"kind": "panel", "panel": "approvals", "available": True, "id": "a", "title": "Approvals"}
    ],
    "title": "Status",
    "generated_at": "x",
    "summary": {"ok": 0, "total": 0},
}
SCOPE = (
    "The approved items the builder handles. Items about a person\u2019s account or sign-in are "
    "not part of this list. Items on hold or not yet sorted are not listed. An answer here is "
    "advice: it releases, builds and closes nothing."
)
NOT_SAID = ("Nothing is waiting", "nothing is waiting", "nothing was waiting")


def record(tmp_path, doc):
    (tmp_path / FILE).write_text(json.dumps(doc), "utf-8")
    return tmp_path


def main(root, *, after=dt.timedelta(minutes=5), query="", doc=DOC):
    site = ApprovedSite(root, clock=(READ + after).timestamp)
    code, ctype, body, _ = site.handle("/approved", query, doc)
    assert code == 200 and ctype.startswith("text/html")
    return body.decode().split("<main>")[1].split("</main>")[0]


def text(page):
    return " ".join(html.unescape(re.sub(r"<[^>]*>", " ", page)).split())


def with_item(**over):
    doc = copy.deepcopy(NORMAL)
    item = {k: v for k, v in {**doc["items"][0], **over}.items() if v is not ...}
    return {**doc, "total": 1, "items": [item]}


# ----- the three states -----


def test_a_normal_day_is_the_drawing(tmp_path):
    page = main(record(tmp_path, NORMAL))
    assert page.startswith(f'<h2>Approved, not done yet</h2><p class="muted">{SCOPE}</p>')
    assert re.findall(r"<h3>(.*?)</h3>", page) == [
        "For you",
        "For a Claude session",
        "Nobody has looked yet",
    ]
    assert (
        '<div class="hcard warn"><span class="k"><span class="s warn">\u25b2 YOU DECIDE</span>'
        "<span>waiting since 1 Mar 01:00 UTC</span></span>"
        '<b class="t">Keep web-1\u2019s access log for 90 days</b>'
        "<p>The disk holds 40 days at today\u2019s rate. It works with a bigger disk or with 30 "
        "days.</p><p><b>Next:</b> You choose: a bigger disk, or 30 days.</p>"
        '<p class="meta"><a href="/approvals?request=req-0a1b2c3d4e5f6a7b">What was approved</a>'
        ' \u00b7 <a href="/approved?item=0a1b2c3d4e5f">What the investigator found</a></p></div>'
    ) in page
    assert re.findall(r'<span class="s (\w+)">(.*?)</span>', page) == [
        ("warn", "\u25b2 YOU DECIDE"),
        ("warn", "\u25b2 YOU DECIDE"),
        ("ok", "\u25cf CAN BE BUILT"),
        ("ok", "\u25cf ALREADY DONE"),
        ("unknown", "\u25cb NO ANSWER YET"),
    ]
    said = text(page)
    assert "Next: A session builds it and shows you the result." in said
    assert "Next: A session asks you to close it." in said
    last = page.split('<div class="hcard unknown">')[1]
    assert "The investigator takes one item at a time; this one has its turn later." in last
    assert "Nothing for you to do now." in last
    assert "What was approved" in last and "What the investigator found" not in last
    assert "CANNOT TELL" not in page and not any(s in said for s in NOT_SAID)


def test_nothing_is_waiting(tmp_path):
    page = main(record(tmp_path, NOTHING))
    assert page == (
        f'<h2>Approved, not done yet</h2><p class="muted">{SCOPE}</p>'
        '<p class="lead">Nothing is waiting. Every approved item of the builder is done or being '
        'built.</p><p class="muted">Read 3 Mar 06:56 UTC.</p>'
    )


def test_nothing_waits_but_some_items_are_on_hold_or_not_sorted(tmp_path):
    said = text(main(record(tmp_path, {**NOTHING, "rest_in_work": False})))
    assert "Every approved item" not in said
    assert (
        "Nothing is waiting on this list. Some approved items are on hold or not yet sorted."
        in said
    )


def test_an_old_record_is_the_third_state_with_the_old_cards(tmp_path):
    page = main(record(tmp_path, NORMAL), after=dt.timedelta(hours=10, minutes=4))
    assert (
        '<div class="hcard fail"><span class="k"><span class="s fail">\u25a0 CANNOT TELL</span>'
        "<span>last read 3 Mar 06:56 UTC</span></span>"
        '<b class="t">The builder\u2019s record has not arrived for 10 hours</b>'
        "<p>What is below is the state of 06:56 UTC. It may have changed since.</p></div>"
        '<div class="hcard warn">'
    ) in page
    assert page.count('<div class="hcard') == 6 and "<h3>" not in page


@pytest.mark.parametrize(
    ("minutes", "said"),
    [(60, None), (61, "for 1 hour<"), (119, "for 1 hour<"), (120, "for 2 hours<")],
)
def test_older_than_one_hour_is_old(tmp_path, minutes, said):
    page = main(record(tmp_path, NOTHING), after=dt.timedelta(minutes=minutes))
    if said is None:
        assert "CANNOT TELL" not in page
    else:
        assert "CANNOT TELL" in page and said in page


def test_an_old_record_never_says_that_nothing_is_waiting_now(tmp_path):
    page = main(record(tmp_path, NOTHING), after=dt.timedelta(days=3))
    assert "CANNOT TELL" in page and "for 3 days" in page and "Every approved item" not in page
    assert "state of 3 Mar 06:56 UTC" in page  # the time alone would read as today
    assert "Nothing is waiting" not in page and "Then nothing was waiting on this list." in page


# ----- a record that cannot be believed -----


def cannot_tell(page):
    said = text(page)
    assert "\u25a0 CANNOT TELL" in said and "This page cannot say what is waiting." in said
    assert not any(s in said for s in NOT_SAID)
    assert page.count('<div class="hcard') == 1
    return said


def test_no_record(tmp_path):
    assert "record has not arrived" in cannot_tell(main(tmp_path))
    assert "record has not arrived" in cannot_tell(main(tmp_path / "gone"))


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        json.dumps(NORMAL).encode()[:-40],  # cut on the way
        b"\xff\xfe",
        b"[]",
        b"null",
        b"[" * 100_000,
        json.dumps({**NORMAL, "schema": "homelabnext.approved_items/2"}).encode(),
        json.dumps({**NORMAL, "extra": 1}).encode(),
        json.dumps({**NORMAL, "written_at": "2026-02-31T00:00:00Z"}).encode(),
        json.dumps({**NORMAL, "total": 4}).encode(),  # fewer than it lists
        json.dumps({**NORMAL, "items": NORMAL["items"] * 2, "total": 10}).encode(),
        json.dumps(with_item(waiting_since="2026-13-01T00:00:00Z")).encode(),
        json.dumps(with_item(answer="released")).encode(),
        json.dumps(with_item(request="javascript:alert(1)")).encode(),
        json.dumps(with_item(id="../../etc")).encode(),
    ],
)
def test_a_malformed_record(tmp_path, raw):
    (tmp_path / FILE).write_bytes(raw)
    assert "record cannot be read" in cannot_tell(main(tmp_path))


def test_a_record_from_the_future_is_not_believed(tmp_path):
    record(tmp_path, NOTHING)
    assert "CANNOT TELL" not in main(tmp_path, after=-dt.timedelta(minutes=4))
    assert "record cannot be read" in cannot_tell(main(tmp_path, after=-dt.timedelta(minutes=6)))


def test_a_record_larger_than_the_limit_is_not_read(tmp_path, monkeypatch):
    record(tmp_path, NORMAL)
    monkeypatch.setattr(approved, "MAX_BYTES", (tmp_path / FILE).stat().st_size)
    assert "CANNOT TELL" not in main(tmp_path)
    monkeypatch.setattr(approved, "MAX_BYTES", (tmp_path / FILE).stat().st_size - 1)
    assert "record cannot be read" in cannot_tell(main(tmp_path))


def test_no_link_pipe_or_folder_in_the_place_of_the_record(tmp_path):
    away, here = tmp_path / "away", tmp_path / "here"
    away.mkdir(), here.mkdir()
    record(away, NOTHING)
    (here / FILE).symlink_to(away / FILE)
    cannot_tell(main(here))
    (here / FILE).unlink()
    os.mkfifo(here / FILE)
    cannot_tell(main(here))
    (here / FILE).unlink()
    (here / FILE).mkdir()
    cannot_tell(main(here))


def test_a_cut_record_says_how_much_is_missing(tmp_path):
    page = main(record(tmp_path, {**NORMAL, "total": 30}))
    said = text(page)
    assert "\u25a0 CANNOT TELL" in said and "The builder\u2019s record is not whole" in said
    assert "It counts 30 items and holds 5." in said
    assert page.count('<div class="hcard') == 6


def test_an_error_is_no_500_and_the_log_has_its_type_only(tmp_path, monkeypatch, capsys):
    def fail(*args, **kwargs):
        raise ValueError("a title of the record")

    for name in ("_read", "_card"):
        with monkeypatch.context() as m:
            m.setattr(approved, name, fail)
            cannot_tell(main(record(tmp_path, NORMAL)))
        # not the whole of stderr: a server of an earlier test may still write its last words there
        err = capsys.readouterr().err
        assert "a title of the record" not in err
        assert [x for x in err.splitlines() if "/approved" in x] == [
            "hnx status serve: /approved: ValueError"
        ]


# ----- the record is data -----

EVIL = (
    "<script>alert(1)</script><a href='//x.example'>\u202e\x1b[31m &amp; [a](https://x.example/b) "
    "![c](//x.example/d) <https://x.example/e> https://x.example/f"
)


def test_everything_from_the_record_is_escaped(tmp_path):
    record(tmp_path, with_item(title=EVIL, said=EVIL, step=EVIL, found=EVIL))
    for page in (main(tmp_path), main(tmp_path, query="item=0a1b2c3d4e5f")):
        assert "<script" not in page and "x.example'>" not in page and "&lt;script&gt;" in page
        assert "\u202e" not in page and "\x1b" not in page
        assert set(re.findall(r'href="([^"]*)"', page)) <= {
            "/approved",
            "/approved?item=0a1b2c3d4e5f",
            "/approvals?request=req-0a1b2c3d4e5f6a7b",
        }


def test_words_are_one_line_and_bounded(tmp_path):
    page = main(record(tmp_path, with_item(title="t\n" * 100, said="s " * 200, step="n " * 150)))
    assert "\n" not in page
    assert max(len(line) for line in re.findall(r">([^<]*)<", page)) <= approved.MAX_SAID


@pytest.mark.parametrize(
    "over", [{"title": "x" * 201}, {"said": "x" * 401}, {"step": "x" * 301}, {"found": "x" * 25001}]
)
def test_a_text_over_its_cap_is_a_malformed_record(tmp_path, over):
    cannot_tell(main(record(tmp_path, with_item(**over))))


def test_more_items_than_the_cap_is_a_malformed_record(tmp_path):
    items = [{**NORMAL["items"][4], "id": f"{n:012x}"} for n in range(501)]
    record(tmp_path, {**NORMAL, "total": 501, "items": items})
    cannot_tell(main(tmp_path))
    record(tmp_path, {**NORMAL, "total": 501, "items": items[:500]})
    assert main(tmp_path).count('<div class="hcard unknown">') == 500


def test_the_page_acts_on_nothing(tmp_path):
    record(tmp_path, NORMAL)
    for page in (main(tmp_path), main(tmp_path, query="item=0a1b2c3d4e5f")):
        for tag in ("<form", "<button", "<input", "<script", " on"):
            assert tag not in re.sub(r">[^<]*<", "><", page), tag


# ----- which card says what -----


@pytest.mark.parametrize(
    ("answer", "nxt", "group", "word", "next_words"),
    [
        ("decide", "person", "For you", "\u25b2 YOU DECIDE", "You decide."),
        ("decide", "session", "For you", "\u25b2 YOU DECIDE", "You decide."),
        ("build", "session", "For a Claude session", "\u25cf CAN BE BUILT", "A session builds it"),
        ("build", "person", "For you", "\u25cf CAN BE BUILT", "You say whether"),
        ("done", "nobody", "For a Claude session", "\u25cf ALREADY DONE", "A session asks you"),
        ("done", "person", "For a Claude session", "\u25cf ALREADY DONE", "A session asks you"),
        ("moot", "nobody", "For a Claude session", "\u25cf NO LONGER NEEDED", "A session asks you"),
        ("unknown", "person", "For you", "\u25cb NO ANSWER YET", "You say what is missing"),
        ("unknown", "session", "For a Claude session", "\u25cb NO ANSWER YET", "A session looks"),
    ],
)
def test_the_word_the_group_and_the_next_step(tmp_path, answer, nxt, group, word, next_words):
    record(tmp_path, with_item(answer=answer, next=nxt, said=..., step=..., found=...))
    page = main(tmp_path)
    assert re.findall(r"<h3>(.*?)</h3>", page) == [group]
    assert word in page and f"<b>Next:</b> {next_words}" in page
    assert "<p></p>" not in page and "The investigator" in page
    assert "What the investigator found" not in page  # the record does not carry it


def test_oldest_first_within_a_group(tmp_path):
    items = [
        {**NORMAL["items"][4], "id": f"{n:012x}", "title": f"item {n}", "waiting_since": when}
        for n, when in enumerate(
            ("2026-03-02T00:00:00Z", "2026-03-01T00:00:00Z", "2026-03-03T00:00:00Z")
        )
    ]
    page = main(record(tmp_path, {**NORMAL, "total": 3, "items": items}))
    assert re.findall(r"item \d", page) == ["item 1", "item 0", "item 2"]


def test_what_was_approved_is_a_link_only_where_the_hub_serves_approvals(tmp_path):
    record(tmp_path, NORMAL)
    for menu in ([], [{**DOC["menu"][0], "available": False}]):
        assert "/approvals" not in main(tmp_path, doc={**DOC, "menu": menu})
    record(tmp_path, with_item(request=...))
    page = main(tmp_path)
    assert "/approvals" not in page and "What was approved" not in page


# ----- what the investigator found -----


def test_one_finding_as_plain_text(tmp_path):
    record(tmp_path, NORMAL)
    page = main(tmp_path, query="item=0a1b2c3d4e5f")
    assert '<a href="/approved">' in page and "<h2>What the investigator found</h2>" in page
    assert "Keep web-1\u2019s access log for 90 days" in page and "WHO DECIDES WHAT" in page
    assert '<pre class="md lit">' in page and "Read 3 Mar 06:56 UTC." in page


@pytest.mark.parametrize(
    "item", ["4a1b2c3d4e5f", "ffffffffffff", "<b>x</b>", "../../x", "0" * 9999]
)
def test_no_such_finding(tmp_path, item):
    page = main(record(tmp_path, NORMAL), query=f"item={item}")
    assert "The record holds no finding for this item." in page and "<b>x" not in page
    assert "<pre" not in page and "0" * 99 not in page


def test_a_finding_of_an_old_or_missing_record(tmp_path):
    assert "CANNOT TELL" in main(tmp_path, query="item=0a1b2c3d4e5f")
    page = main(record(tmp_path, NORMAL), query="item=0a1b2c3d4e5f", after=dt.timedelta(hours=3))
    assert "CANNOT TELL" in page and "WHO DECIDES WHAT" in page


def test_only_its_own_route(tmp_path):
    site = ApprovedSite(tmp_path, clock=READ.timestamp)
    for route in ("/approved/", "/approved/x", "/approvals", "/"):
        assert site.handle(route, "", DOC) is None


def test_an_approved_hunt_idea_says_that_its_hunt_has_not_run(tmp_path):
    said = "This is a hunt idea; the hunt has not run yet."
    idea = json.loads((EXAMPLES / "approved_items.hunt-idea.json").read_text("utf-8"))
    assert text(main(record(tmp_path, idea))).count(said) == 1
    for answer in ({}, {"answer": "none", "next": ..., "said": ..., "step": ..., "found": ...}):
        assert said in text(main(record(tmp_path, with_item(waits_for="hunt", **answer))))
        assert said not in text(main(record(tmp_path, with_item(**answer))))
    assert "CANNOT TELL" in text(main(record(tmp_path, with_item(waits_for="a click"))))
