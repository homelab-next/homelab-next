# SPDX-License-Identifier: Apache-2.0
""" "Close this alert" in the phone app: what the hub's answers carry, and the script in jsdom
(``fixtures/app_drive.js``) on those answers.  A reason, press and hold, one POST."""

from __future__ import annotations

import json
import socket

import pytest
from test_app import BOTH as APPROVER
from test_app import VIEWER
from test_app_script import HOME, drive, in_jsdom
from test_closer import ITEM, SID, Rig

from homelabnext.agent.schemas import schema_errors
from homelabnext.status import door

pytestmark = pytest.mark.skipif(
    not hasattr(socket, "SO_PEERCRED"), reason="SO_PEERCRED: Linux only"
)

READING = f"/app/reading.json?source={SID}&item=7"
VIEW = f"/app/reading?source={SID}&item=7"
HOLD = "Hold to close this alert"
OK = {"status": 200, "doc": {"ok": True, "code": "closed", "said": "The alert is closed."}}


@pytest.fixture
def rig(tmp_path, short_sock_dir):
    r = Rig(tmp_path, short_sock_dir)
    yield r
    r.close()


def answer(rig, path, headers=APPROVER):
    code, _head, body = rig.get(path, headers)
    assert code == 200
    return json.loads(body)


def answers(rig):
    return {path: {"status": 200, "doc": answer(rig, path)} for path in (HOME, READING)}


def test_the_reading_carries_the_form_only_for_a_person_who_may(rig):
    doc = answer(rig, READING)
    assert schema_errors("status", "app_reading", doc) == []
    close = doc["readings"][0]["close"]
    assert close["item"] == ITEM and [r["value"] for r in close["reasons"]] == [
        "harmless",
        "own-test",
        "repaired",
    ]
    assert "close" not in answer(rig, READING, VIEWER)["readings"][0]
    in_case = f"/app/reading.json?source={SID}&item=8"
    assert "close" not in answer(rig, in_case)["readings"][0]


def test_a_list_marks_the_alerts_that_can_be_closed(rig):
    def marked(headers):
        doc = answer(rig, HOME, headers)
        assert schema_errors("status", "app_home", doc) == []
        items = [i for lane in doc["lanes"] for i in lane["items"]]
        return [
            one["reading"]["item"]
            for i in items
            for one in (i, *i.get("members", ()))
            if one.get("closable")
        ]

    assert set(marked(APPROVER)) == {"7"} and marked(VIEWER) == []


@in_jsdom
def test_a_reason_then_press_and_hold_posts_once(rig):
    given = {**answers(rig), door.CLOSE: OK}
    form = given[READING]["doc"]["readings"][0]["close"]
    first, typed, tapped, done = drive(
        given,
        "look",
        ["click", "Our own test"],
        ["type", ["closenote", "a drill"]],
        "look",
        ["tap", HOLD],
        "look",
        ["down", "Keep holding to close"],
        ["tick", 900],
        ["tick", 100],
        "look",
        url=VIEW,
    )
    assert first["posted"] == [] and HOLD in first["buttons"]
    assert typed["fields"]["closenote"] == "a drill"
    assert tapped["posted"] == []  # a tap does nothing
    (post,) = done["posted"]
    assert post["to"] == door.CLOSE and post["fields"] == {
        "token": form["token"],
        "item": ITEM,
        "occurrence": form["occurrence"],
        "reason": "own-test",
        "note": "a drill",
    }
    assert "The alert is closed." in done["view"] and HOLD not in done["buttons"]


@in_jsdom
def test_without_a_reason_nothing_can_be_pressed(rig):
    seen = drive(answers(rig), ["down", HOLD], ["tick", 900], "look", url=VIEW)[-1]
    assert seen["posted"] == []
