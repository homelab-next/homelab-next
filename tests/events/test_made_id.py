# SPDX-License-Identifier: Apache-2.0
"""A record somebody needs is kept under an id made from its content (homelabnext.made_id)."""

from __future__ import annotations

import logging

from homelabnext.agent_audit import row_from_event
from homelabnext.events import validate_event
from homelabnext.made_id import MADE_ID, as_unicode, content_id
from homelabnext.scope.guard import Decision, ScopeGuard, guarded
from homelabnext.status.hub import StatusHub
from homelabnext.status.model import Observation


def test_the_same_content_is_one_id_and_a_surrogate_is_not_its_written_out_form():
    assert content_id({"a": 1, "b": "\udcff"}) == content_id({"b": "\udcff", "a": 1})
    assert content_id("\udcff") != content_id("\\udcff")
    assert MADE_ID.fullmatch(content_id({1: 1, "1": 2}))  # keys that do not sort: still an id
    assert as_unicode({"k\udcff": ["\udcff"]}) == {"k\\udcff": ["\\udcff"]}


def _denial(target: str, tool: str | None = "writer") -> dict:
    d = Decision(False, target, None, "unknown-target", f"{target} is not listed")
    return d.as_event(tool=tool, time="2026-12-01T00:00:00Z")


def test_a_denial_is_an_event_whatever_the_target_holds():
    events = [_denial(t) for t in ("host\udcff", "h" * 300, "h" * 300 + "2", "")]
    for ev in events:
        validate_event(ev)
        assert ev["data"]["id_made"] is True and MADE_ID.fullmatch(ev["id"])
    assert len({ev["id"] for ev in events}) == len(events)
    plain = _denial("host-a", tool="not a tool name")
    validate_event(plain)
    assert "id_made" not in plain["data"] and plain["id"].startswith("evt-")


class _Publisher:
    def publish(self, ev):
        validate_event(ev)
        return ev


def test_two_denials_of_one_target_are_two_events_and_a_reference_that_is_no_text_is_named():
    events: list = []

    @guarded(ScopeGuard([]), target_arg="target", sink=events.append)
    def writer(target):
        raise AssertionError("an unlisted target is never written")

    for ref in ("guest:a", "guest:a", 7, None):
        writer(ref)
    assert len({e["id"] for e in events}) == 4
    assert [e["data"]["target"] for e in events] == ["guest:a", "guest:a", "7", "None"]


def test_events_without_an_id_that_would_read_alike_are_two_rows():
    a, b = (row_from_event({"note": n}, "amber")["uid"] for n in ("\udcff", "\\udcff"))
    assert a != b


def test_an_observation_whose_text_is_not_unicode_is_still_published(caplog):
    obs = [
        Observation(
            source="s",
            module="m",
            item=item,
            state="fail",
            summary="\udcff",
            observed_at="2026-12-01T00:00:00Z",
            expires_at="2026-12-02T00:00:00Z",
        )
        for item in ("a", "b")
    ]
    caplog.set_level(logging.WARNING)
    sent = StatusHub.publish(None, _Publisher(), obs, "svc:status")
    assert all(MADE_ID.fullmatch(e["id"]) for e in sent)
    assert sent[0]["id"] != sent[1]["id"] and "not Unicode" in caplog.text
