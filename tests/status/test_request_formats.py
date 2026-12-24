# SPDX-License-Identifier: Apache-2.0
# ruff: noqa: F811  (pytest fixtures imported from test_approvals are used as arguments)
"""The request formats (docs/status.md, "Request formats"), told with a made-up lab whose change
desk files texts: what the hub knows about such a text comes from ``views.yml`` alone."""

from __future__ import annotations

import copy
import hashlib
import re
from pathlib import Path

import pytest
import yaml
from agent_helpers import request
from status_helpers import T0, VIEWS
from test_approvals import APPROVER, RID, _form, broker, served  # noqa: F401 (fixtures)
from test_approvals_inplace import _json
from test_approvals_score import _block, _filed

from homelabnext.status import approvals as A
from homelabnext.status import cli
from homelabnext.status.app import AppSite
from homelabnext.status.request_formats import BUILT_IN, Formats, RequestFormat, header_rest
from homelabnext.status.views import load_views, views_problems

RAW = Path(VIEWS).read_text(encoding="utf-8")
# the example lab says how a program is named, in a comment: named there, it would take the built-in format's place
EXAMPLE = re.search(r"(?m)^# request_formats:\n(?:# .*\n)+", RAW).group()
DOC = yaml.safe_load(RAW) | yaml.safe_load(re.sub(r"(?m)^# ", "", EXAMPLE))
DESK = DOC["request_formats"][0]
FORMATS = Formats.of(DOC)
BY = {"action": "change.release", "actor": "profile:change-desk"}
MARKER = "ab" * 8
BODY = "Move the clock to the other wall.\nThen look at it.\n"


def _text(first=DESK["own_lines"][0], marker=MARKER, answer="Fine, do it.", *, review_line=None):
    review_line = review_line or DESK["review_line"]
    head = [
        first,
        "file: 2026-12-01-clock.md",
        "title: Move the clock",
        "agent: carpenter",
        "type: proposal",
        "sha256: " + hashlib.sha256(BODY.encode()).hexdigest(),
        f"bytes: {len(BODY.encode())}",
        "validator verdict: VALIDATED",
        f"response marker: {marker}",
        DESK["own_lines"][1],
        "-" * 30,
        "",
    ]
    return "\n".join(head) + BODY + f"\n{review_line.replace('{marker}', MARKER)}\n{answer}\n"


def _row(broker, content, **by):
    broker.rows[0].update({**BY, **by}, params={"content": content})
    return broker.rows[0]


def _card(site, broker):
    status, _, body = request(site[0], "/approvals", headers=APPROVER)
    assert status == 200
    return body.decode()


@pytest.fixture
def desk(served):
    base, site = served()
    site.formats = FORMATS
    return base, site


def test_the_hub_reads_the_texts_of_a_program_it_only_knows_from_the_settings(desk, broker):
    f = desk[1].read(_row(broker, _text()))
    assert (f["title"], f["agent"], f["kind"], f["file"], f["verdict"]) == (
        "Move the clock", "carpenter", "proposal", "2026-12-01-clock.md", "VALIDATED")  # fmt: skip
    assert f["body"] == ("content", BODY) and f["review"] == "Fine, do it."
    card = _card(desk, broker)
    assert "change reviewer response" in card and "proposal-validator" not in card
    assert 'title="change reviewer verdict"' in card
    assert "header lines of" not in card  # every line of the header is on the card already
    assert "Approve with changes" in card


def test_a_line_the_settings_do_not_know_is_shown(desk, broker):
    text = _text().replace("agent: carpenter\n", "agent: carpenter\nurgent: before noon\n")
    f = desk[1].read(_row(broker, text))
    assert [e.value for e in A.also_params(broker.rows[0], f)] == ["urgent: before noon"]


@pytest.mark.parametrize("by", [{"actor": "profile:carpenter"}, {"action": "service.restart"}])
def test_the_same_text_from_anyone_else_is_only_text(desk, broker, by):
    row = _row(broker, _text(), **by)
    f = desk[1].read(row)
    assert f["format"] is None and f["verdict"] == f["review"] == ""
    assert f["body"] == ("content", _text()) and f["agent"] == row["actor"]
    assert A.verdict_shown(f["verdict"], "none", f["format"])[1] == "no validator answer"


@pytest.mark.parametrize(
    "text",
    [
        _text(marker="cd" * 8),  # the header declares another marker
        _text(review_line=BUILT_IN[0].review_line),  # another program's line
    ],
)
def test_a_line_that_is_not_the_reviewers_opens_no_answer(desk, broker, text):
    f = desk[1].read(_row(broker, text))
    assert f["review"] == "" and "Fine, do it." in f["body"][1]


def test_a_header_said_twice_locks_the_card(desk, broker):
    text = _text().replace("agent: carpenter\n", "agent: carpenter\nagent: director\n")
    row = _row(broker, text)
    assert A.cannot_approve(row, FORMATS) == A.UNREAD_REASON
    assert A.UNREAD_WORDS in _card(desk, broker)


def test_page_and_phone_app_read_a_request_alike(desk, broker):
    site = desk[1]
    row = _row(broker, _text())
    one = AppSite(None, approvals=site)._one(row, "operator", True, T0)
    assert (one["title"], one["agent"], one["file"]) == (
        "Move the clock", "carpenter", "2026-12-01-clock.md")  # fmt: skip
    assert one["files_a_text"] is True and one["modified_param"] == "content"
    assert one["reviewer"] == "change reviewer"
    site.formats = Formats(())
    bare = AppSite(None, approvals=site)._one(row, "operator", True, T0)
    assert bare["files_a_text"] is False and bare["review_html"] is bare["reviewer"] is None
    assert bare["proposal_text"] == _text() and bare["not_shown"] == []


def test_without_a_format_a_request_is_shown_as_it_is(served, broker):
    _, site = served()
    vault = _text(first="Hermes vault proposal (filed by the bridge)")
    row = _row(broker, vault, action="vault.gate", actor="profile:vault")
    assert site.read(row)["format"] is BUILT_IN[0]  # the hub's own, where the settings say nothing
    site.formats = Formats.of({"request_formats": []})
    f = site.read(row)
    assert f["format"] is None and f["body"] == ("content", vault) and not f["applies_changes"]
    assert A.cannot_approve(row, site.formats) == ""  # all of it is in sight


def test_the_decision_goes_by_the_sites_formats_too(desk, broker):
    base, site = desk
    sent = {}
    broker.approve = lambda *a, **k: sent.update(k) or {}
    # a header said twice is refused by the POST, whatever the card offered
    _row(broker, _text().replace("agent: carpenter\n", "agent: carpenter\nagent: director\n"))
    status, _, body = _json(base, _form(site))
    assert status == 409 and b"cannot be read" in body and not sent
    # an edit is compared with the proposal text, not with the header above it
    _row(broker, _text())
    same = {"decision": "modify", "modified_param": "content", "modified_text": BODY}
    status, _, body = _json(base, _form(site, **same))
    assert status == 400 and b"no changes" in body and not sent
    status, _, body = _json(base, _form(site, **{**same, "modified_text": "Leave the clock.\n"}))
    assert status == 200, body
    assert sent["modified_text"] == "Leave the clock.\n"


@pytest.mark.parametrize("takes", [True, False])
def test_a_score_of_the_filing_is_not_the_score_of_the_proposal(desk, broker, takes):
    base, site = desk
    site.formats = Formats([FORMATS.all[0]._replace(applies_changes=takes)])
    text = _text().replace(BODY, "---\nrisk: critical\n---\n" + BODY)
    row = _row(broker, text)
    broker.audit_rows = [_filed(RID, _block(score=1, tier="auto"))]
    card = _card(desk, broker)
    assert "for filing this proposal, not for what it proposes" in card
    assert '<div class="ap r-critical">' in card and "low, by the broker" not in card
    f = site.read(row)
    assert f["files_a_text"] is True and f["applies_changes"] is takes
    assert ("Edit before approving" in card) is takes
    form = _form(site, decision="modify", modified_param="content", modified_text="other\n")
    assert (_json(base, form)[0] == 409) is not takes


def test_a_site_program_reads_a_bridge_text_as_before():
    row = {"action": A.BRIDGE_ACTION, "actor": A.BRIDGE_ACTOR, "params": {}}
    row["params"]["content"] = f"Hermes vault proposal\nfile: a.md\n{'-' * 20}\n\nThe text.\n"
    assert A._facts(row)["file"] == "a.md" and A._facts(row)["body"] == ("content", "The text.\n")


def test_each_program_speaks_for_itself_about_changes():
    def asks(actor, *said):
        formats = Formats(
            RequestFormat(f"f{n}", "a.b", who, "First line", applies_changes=takes)
            for n, (who, takes) in enumerate(said)
        )
        assert formats.files_texts("a.b") and not formats.files_texts("vault.gate")
        return formats.applies_changes({"action": "a.b", "actor": actor})

    split = (("profile:x", True), ("profile:y", False))
    assert asks("profile:x", *split) is True and asks("profile:y", *split) is False
    assert asks("profile:z", *split) is False  # nobody knows what this one does
    assert asks("profile:z", split[0]) is True and asks("profile:z", split[1]) is False
    assert Formats().applies_changes({"action": ["vault.gate"]}) is False


def test_settings_that_say_nothing_and_an_empty_list_differ():
    assert Formats.of({}).all == Formats.of(None).all == BUILT_IN
    assert Formats.of({"request_formats": []}).all == ()
    (f,) = FORMATS.all
    assert (f.id, f.reviewer, f.own_lines) == (
        "change-desk",
        "change reviewer",
        set(DESK["own_lines"]),
    )


def test_two_formats_never_name_the_same_requests():
    doc = copy.deepcopy(DOC)
    doc["request_formats"].append({**DESK, "id": "again"})
    assert views_problems(doc) == [
        "request_formats: change.release of profile:change-desk is named twice"
    ]
    with pytest.raises(ValueError, match="same action and actor"):
        Formats.of(doc)


@pytest.mark.parametrize(
    "bad",
    [
        {"first_line": "Change"},  # so short that other texts start so too
        {"first_line": "        "},
        {"review_line": "===== the reviewer says ====="},  # a line any text could hold
        {"review_line": "{marker}"},
        {"review_line": "== {marker} == {marker}"},
        {"review_line": "== says {marker} == "},  # compared without the blanks at its ends
        {"review_line": " == says {marker} =="},
        {"own_lines": ["two\nlines"]},
        {"own_lines": [""]},
        {"actor": "Profile Desk"},
        {"reviewer": "<b>me</b>"},
        {"pattern": ".*"},
    ],
)
def test_the_settings_are_checked(bad):
    doc = copy.deepcopy(DOC)
    doc["request_formats"][0].update(bad)
    assert [p for p in views_problems(doc) if p.startswith("schema: request_formats")]


def test_the_hub_starts_with_the_formats_of_its_settings(served, clock, monkeypatch):
    _, site = served()
    cfg = type("Cfg", (), {"approvals": site.settings, "front_door": site.front_door})
    assert views_problems(DOC) == []
    assert cli._approvals_site(cfg, clock, DOC).formats.all == FORMATS.all
    # a hub that is given no views file reads the example's: the built-in format stays
    assert cli._approvals_site(cfg, clock, load_views(VIEWS)).formats.all == BUILT_IN
    assert cli._approvals_site(cfg, clock, {}).formats.all == BUILT_IN


def test_only_the_first_line_may_name_the_program_that_filed():
    fmt, first = BUILT_IN[0], "Hermes vault proposal (filed by some_other_bridge.py)"
    rest = lambda *head: header_rest(fmt, "\n".join([*head, "-" * 30, "", BODY]), {}, "", False)  # noqa: E731
    assert rest(first, "file: a.md") == "file: a.md"
    # said again further down, or with more on the line, it is somebody's text and stays
    assert rest(first, first, "file: a.md") == f"{first}\nfile: a.md"
    assert rest(f"{first} and approved", "file: a.md") == f"{first} and approved\nfile: a.md"
