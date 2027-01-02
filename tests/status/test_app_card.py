# SPDX-License-Identifier: Apache-2.0
"""The phone app beside the Approvals page: every parameter, every note and every refusal of the
card stands in the app too (docs/status.md, "The phone app")."""

from __future__ import annotations

import html
import json
import re

import pytest
from test_app import BOTH, proposal_row
from test_app_decide import LONG_TEXT, form_of, held_down, send, with_reply
from test_app_script import AT_REQUEST, REQUEST, drive, edit, in_jsdom, lab, one, squeeze, told
from test_approvals import OTHER_DIGEST, RID, VIEWER
from test_approvals_grounding import _content

from homelabnext.status import approvals as A
from homelabnext.status import appshell

__all__ = ["lab"]  # the fixture

ROOT = appshell.STATIC.parents[3]
PLAN = "Plan\n\nRotate the keys on sensor-1.example.com.\n"
MANY = {f"p{n:03}": n for n in range(A.MAX_PARAMS + 1)}


def row(params, **kw):
    return proposal_row(**{"action": "lab.act", "actor": "profile:triage", "params": params, **kw})


def bridged(**more):
    content = _content("Checked CVE-2026-0001 and CVE-2026-9999.", **more)
    return proposal_row(params={"name": "a.md", "content": content})


ROWS = {
    "values": row(
        {
            "content": PLAN,
            "force": True,
            "keep": "*",
            "wait_s": 30,
            "none": None,
            "empty": "",
            "blank": " x ",
            "number as text": "30",
            "map": {"b": [1, 2], "a": "é"},
            "note": "one\nline two\n",
        }
    ),
    "odd names and characters": row(
        {
            "content": PLAN,
            "  edge ": "a\tb",
            "a: b": "x\u202ey\u200bz\u00a0w\ufe0f\u2714\ufe0f",
            "": "nameless",
            "e\u0301\u0301": "\u0301 alone",
            "secret": "hmac-sha256:" + "ab" * 32,
        }
    ),
    "a long value": row({"content": PLAN, "long": "word " * 100 + "the end"}),
    "right to left": row({"content": PLAN, "who": "\u05d0\u05d1"}),
    "no text, a secret": row({"key": "hmac-sha256:" + "cd" * 32, "n": 1}),
    "nested too deeply": row({"deep": json.loads("[" * 40 + "]" * 40)}),
    "cut by the bridge": bridged(body="Short.\n[TRUNCATED at 100 bytes: 900 in the vault file]"),
    "a bridge header": bridged(),
}


def page_card(lab, r, user="operator", may=True):
    return lab.approvals._request_block(r, user, lab.lab.clock(), may)


def read_as(fragment):
    return html.unescape(re.sub(r"<[^>]*>", "", fragment))


def asked(lab, r, **kw):
    lab.broker.rows = [r]
    return told(lab, **kw)


@in_jsdom
@pytest.mark.parametrize("which", ROWS)
def test_every_parameter_and_note_of_the_card_stands_in_the_app(lab, which):
    r = ROWS[which]
    card = page_card(lab, r)
    seen = one(asked(lab, r), url=AT_REQUEST)
    lines = [
        read_as(re.sub(r"<summary>.*?</summary>", "", line, flags=re.S))
        for line in re.findall(r'<div class="xp">(.*?)</div>', card, re.S)
    ]
    assert seen["also"] == lines
    notes = re.findall(r'<p class="muted[^"]*">(.*?)</p>', card, re.S)
    for note in notes:
        assert squeeze(read_as(note)) in seen["view"], note
    assert bool(notes) or which == "no text"


@in_jsdom
def test_the_parameters_follow_the_text_and_stand_before_anything_folded(lab):
    answers = asked(lab, ROWS["values"])
    order = one(answers, url=AT_REQUEST)["order"]
    first, last = order.index("also"), len(order) - 1 - order[::-1].index("also")
    assert order[first - 1] == "text" and set(order[first : last + 1]) == {"also"}
    assert "fold" not in order[: last + 1] and "fold" in order
    edited = one(answers, ["click", "=Edit"], url=AT_REQUEST)
    assert edited["also"] == one(answers, url=AT_REQUEST)["also"]  # beside the box too


@in_jsdom
def test_sixty_thousand_blanks_wrap_and_hide_nothing(lab):
    value = "x" + " " * 60000 + "then delete /srv/backup"
    seen = one(asked(lab, row({"content": PLAN, "tail": value, "wait_s": 30})), url=AT_REQUEST)
    assert seen["also"] == ["parameter tail: " + value, "parameter wait_s: 30"]
    css = appshell.cached("app.css").decode()
    (rule,) = re.findall(r"^\.xp \{([^}]*)\}", css, re.M)
    assert "white-space: pre-wrap" in rule and "overflow-wrap: anywhere" in rule
    assert re.search(r"^#view pre, .*unicode-bidi: isolate-override", css, re.M)


# ---------------------------------------------------------------- where the page offers no Approve
def why_on_page(card):
    return read_as(re.search(r'<p class="xmiss">(.*?)</p>', card, re.S)[1])


@in_jsdom
@pytest.mark.parametrize(
    "r",
    [row({"content": PLAN, **MANY}), bridged(verdict="VALIDATED\nfile: again")],
    ids=["too many parameters", "a header that cannot be read"],
)
def test_where_the_page_refuses_an_approval_the_app_offers_none(lab, r):
    card = page_card(lab, r)
    assert 'value="approve"' not in card
    seen = one(asked(lab, r), url=AT_REQUEST)
    assert seen["buttons"] == ["Deny"] and seen["hold"] is None
    assert why_on_page(card) in seen["bar"] and why_on_page(card) not in seen["view"]
    looking = one(asked(lab, r, headers=VIEWER), url=AT_REQUEST)
    assert looking["buttons"] == [] and why_on_page(card) in looking["view"]


def refusing(answers, **more):
    """The same request, the same digest, and the page now shows not all of it."""
    r = answers[REQUEST]["doc"]["request"]
    new = {**r, "not_shown": ["x"], "not_shown_why": "part of this request is not shown here: x",
           "modified_param": None, **more}  # fmt: skip
    return edit(answers, REQUEST, request=new)


@in_jsdom
def test_an_approval_that_stops_being_possible_stops_in_every_state(lab):
    before = asked(lab, proposal_row())
    later = refusing(before, modified_param="content")  # even were a text still offered for edit
    edited, pressed, held, unmarked = (
        drive(before, *steps, url=AT_REQUEST)[-1]
        for steps in (
            (["click", "=Edit"], ["answers", later], ["tick", 61000], "look"),
            (["click", "Hold to approve"], ["tick", 59000], ["answers", later], ["tick", 2000],
             "look"),
            (["tick", 59500], ["answers", later], ["down", "Hold to approve"], ["tick", 900], "up",
             "look"),
            (["answers", refusing(before, not_shown=None)], ["tick", 61000], "look"),
        )
    )  # fmt: skip
    for seen in (edited, pressed, held, unmarked):
        assert seen["posted"] == [] and seen["buttons"] == ["Deny"] and seen["fields"] == {}
    user = before["/app/home.json"]["doc"]["user"]
    r = before[REQUEST]["doc"]["request"]
    draft = json.dumps({"user": user, "mode": "edit", "note": "", "edit": "mine"})
    kept = one(later, url=AT_REQUEST, session={f"hubapp-draft:{RID} {r['digest']}": draft})
    assert kept["buttons"] == ["Deny"] and kept["fields"] == {} and "mine" not in kept["outside"]


@in_jsdom
def test_a_409_for_a_part_not_shown_says_why_and_not_to_try_again(lab):
    before = asked(lab, row({"content": PLAN}))
    lab.broker.rows = [row({"content": PLAN, **MANY})]  # the same digest
    reply = send(lab, form_of(before, "approve"))
    assert reply["status"] == 409 and lab.broker.calls == []
    after = told(lab)
    seen = one(with_reply(before, reply, after), *held_down(), url=AT_REQUEST)
    said = after[REQUEST]["doc"]["request"]["not_shown_why"]
    assert f"The hub refused it (HTTP 409): {said}; nothing was filed." in seen["view"]
    assert "again" not in seen["view"] and seen["buttons"] == ["Deny"]


# ---------------------------------------------------------------- the badges
@in_jsdom
@pytest.mark.parametrize(
    "outcome,cls",
    [("grounded", "good"), ("no-claims", ""), ("review", "amber"), ("error", "amber"),
     ("a new word", "amber"), ("none", None)],
)  # fmt: skip
def test_the_grounding_badge_is_amber_unless_all_was_found_or_nothing_could_be(lab, outcome, cls):
    answers = asked(lab, proposal_row())
    r = answers[REQUEST]["doc"]["request"]
    grounding = {**r["grounding"], "outcome": outcome, "said": "what the check said"}
    seen = one(edit(answers, REQUEST, request={**r, "grounding": grounding}), url=AT_REQUEST)
    badges = [c for c, said in seen["badges"] if said == "what the check said"]
    assert badges == ([] if cls is None else [cls])


@in_jsdom
def test_the_grounding_words_are_the_pages(lab):
    r = proposal_row()
    said = read_as(re.search(r'class="bd gr-[a-z]+"[^>]*>([^<]*)<', page_card(lab, r))[1])
    assert ["amber", said] in one(asked(lab, r), url=AT_REQUEST)["badges"]


@in_jsdom
def test_every_colour_of_a_verdict_has_one_in_the_app(lab):
    answers = asked(lab, proposal_row())
    r = answers[REQUEST]["doc"]["request"]
    css = appshell.cached("app.css").decode()
    for cls in sorted({c.removeprefix("vd-") for c in A._VERDICT_CLASS.values()}):
        verdict = {"said": "a ruling", "look": cls}
        seen = one(edit(answers, REQUEST, request={**r, "verdict": verdict}), url=AT_REQUEST)
        ((shown, _said),) = [b for b in seen["badges"] if b[1] == "a ruling"]
        assert shown and f".tag.{shown}" in css and f".rev.{shown}" in css, cls


@in_jsdom
def test_a_risk_is_the_filers_word_and_low_is_nobodys_green(lab):
    r = row({"content": "---\nrisk: low\n---\nbody"})
    assert "low, the filer's own word" in read_as(page_card(lab, r))
    assert ["", "low risk, the filer's own word"] in one(asked(lab, r), url=AT_REQUEST)["badges"]


@in_jsdom
def test_the_brokers_score_is_the_risk_of_a_program_and_only_a_line_on_a_proposal(lab):
    risk = {"tier": "needs_approval", "mode": "shadow", "gate": "needs-approval", "score": 6}
    risk |= {
        "weights": {"a": 1, "b": 1, "c": 1, "d": 1},
        "gated": True,
        "reasons": [],
        "floors": [],
    }
    risk |= {"attributes": {"reversibility": 3, "blast_radius": 0, "sensitivity": 0, "reach": 0}}
    program = row({"content": "---\nrisk: low\n---\nbody"})
    lab.broker.audit_rows = [
        {"operation": "submit", "outcome": "ok", "request_id": program["request_id"], "risk": risk}
    ]
    seen = one(asked(lab, program), url=AT_REQUEST)
    assert ["high", "high risk, by the broker"] in seen["badges"]
    assert "Broker's score 6 of 12 when filed: would wait for you" in seen["view"]
    assert (
        "Why: cannot be undone." in seen["view"] and "The request calls itself: low" in seen["view"]
    )
    assert "Edit" not in seen["buttons"]  # its program gets the text as filed
    said = one(asked(lab, {**proposal_row(), "request_id": program["request_id"]}), url=AT_REQUEST)
    assert "for filing this proposal, not for what it proposes" in said["view"]
    assert not [b for b in said["badges"] if "by the broker" in b[1]] and "Why:" not in said["view"]


@in_jsdom
def test_a_hub_without_the_score_and_a_kind_of_many_words(lab):
    # the app stays on the phone when the hub is put back to an older version
    answers = asked(
        lab, row({"content": "---\ntype: low risk, by the broker\nrisk: low\n---\nbody"})
    )
    for doc in ({}, None):
        r = {k: v for k, v in answers[REQUEST]["doc"]["request"].items() if k != "broker"}
        old = edit(answers, REQUEST, request=r if doc is None else {**r, "broker": None})
        seen = one(old, url=AT_REQUEST)
        assert seen["h1"] == ["Request"] and "Hold to approve" in seen["buttons"]
        assert ["", "type: low risk, by the broker"] in seen["badges"]
        assert ["", "low risk, the filer's own word"] in seen["badges"]
        assert not [b for b in seen["badges"] if b[1] == "low risk, by the broker"]


# ---------------------------------------------------------------- what changed under an open page
@in_jsdom
def test_a_parameter_that_changes_under_an_open_page_is_marked(lab):
    before = asked(lab, row({"content": PLAN, "wait_s": 30}))
    after = asked(lab, row({"content": PLAN, "wait_s": 900}, digest=OTHER_DIGEST))
    seen = one(before, ["answers", after], ["tick", 90000], url=AT_REQUEST, endAt=LONG_TEXT)
    assert "New: parameter wait_s: 900" in seen["view"]
    assert "Gone: parameter wait_s: 30" in seen["view"]
    assert seen["scroll"] == 0 and seen["about"].endswith("There is more text below.")
    hidden = refusing(before, digest=OTHER_DIGEST)
    hidden["/app/requests.json"]["doc"]["requests"][0]["digest"] = OTHER_DIGEST
    seen = one(before, ["answers", hidden], ["tick", 90000], url=AT_REQUEST)
    assert "New: not shown: parameter x" in seen["view"]


# ---------------------------------------------------------------- every field of request.json
#: properties of a request the app draws nowhere, each with its reason
NOT_DRAWN = {
    "id": "the address of the view and the form's request_id",
    "token": "the key of a decision, never shown",
    "approval_state": "a word of the broker; can_decide and approval say what follows from it",
    "files_a_text": "where action and target stand: test_a_proposals_filing_is_technical_...",
}


def mark(name):
    return f"probe of {name}."


#: property -> (the fields to set, words that must then be on the screen; None: a button goes)
PROBES = {
    **{
        name: ({name: mark(name)}, mark(name))
        for name in (
            "digest",
            "risk",
            "kind",
            "agent",
            "title",
            "summary",
            "created",
            "action",
            "actor",
            "target",
            "file",
            "reviewer",
            "note",
            "proposal_text",
            "params_text",
            "text_param",
        )
    },
    "verdict": ({"verdict": {"said": mark("verdict"), "look": "ok"}}, mark("verdict")),
    "grounding": (
        {"grounding": {"outcome": "review", "said": mark("grounding")}},
        mark("grounding"),
    ),
    "broker": (
        {
            "broker": {
                "state": "judged",
                "said": mark("broker"),
                "score": 6,
                "of": 12,
                "tier": "needs_approval",
                "gate_only_watching": True,
                "gate_applies": True,
                "reasons": ["touches one guest"],
                "risk_by": "broker",
                "claimed_risk": "low",
            }
        },
        mark("broker"),
    ),
    "can_decide": ({"can_decide": False}, None),
    "approval": (
        {"approval": {"kind": "approved", "said": mark("approval"), "why": None}},
        mark("approval"),
    ),
    **{
        name: ({name: f"<pre>{mark(name)}</pre>"}, mark(name))
        for name in ("review_html", "proposal_html")
    },
    "others": (
        {"others": [{"name": "n", "text": "x", "text_html": f"<pre>{mark('others')}</pre>"}]},
        mark("others"),
    ),
    "also": (
        {"also": [{"name": "n", "value": mark("also"), "is_json": False, "header_lines": False}]},
        mark("also"),
    ),
    "not_shown": ({"not_shown": ["n"]}, "It cannot be approved here"),
    "not_shown_why": (
        {"not_shown": ["n"], "not_shown_why": mark("not_shown_why")},
        "Probe of not_shown_why.",
    ),
    "notes": ({"notes": [mark("notes")]}, mark("notes")),
    "form": (
        {
            "form": {
                "lines": [{"label": "Asks to", "value": mark("form"), "missing": False}],
                "touch": [],
                "missing": "",
                "more": [],
                "more_missing": "",
            }
        },
        mark("form"),
    ),
    "modified_param": ({"modified_param": None}, None),
}


@in_jsdom
def test_every_property_of_a_request_is_drawn_or_named_with_a_reason(lab):
    schema = json.loads((ROOT / "schemas/status/app_request.schema.json").read_text("utf-8"))
    names = set(schema["$defs"]["request"]["properties"])
    assert names == set(PROBES) | set(NOT_DRAWN)
    answers = asked(lab, proposal_row(), headers=BOTH)
    r = answers[REQUEST]["doc"]["request"]
    plain = one(answers, url=AT_REQUEST)
    before = f"{plain['view']} {plain['bar']}"

    def screen_with(fields):
        seen = one(edit(answers, REQUEST, request={**r, **fields}), url=AT_REQUEST)
        return seen, f"{seen['view']} {seen['bar']}"

    # every property that is drawn as words, each with words of its own, on one screen
    together = {}
    for name, (fields, words) in PROBES.items():
        if words is None:  # it takes a button away: a screen of its own
            assert screen_with(fields)[0]["buttons"] != plain["buttons"], name
            continue
        assert words not in before, name
        for key, value in fields.items():
            if key in together:
                assert key == "not_shown", key  # the one both probes of the refusal set
            together[key] = value
    screen = screen_with(together)[1]
    for name, (_fields, words) in PROBES.items():
        assert words is None or words in screen, name


@in_jsdom
def test_the_hubs_quiet_marks_and_headings_are_kept_and_the_edit_view_has_the_notes(lab):
    r = row({"content": "## Head \u200b**bold**\n", "who": "\u05d0"})
    answers = asked(lab, r)
    seen = one(answers, url=AT_REQUEST)
    assert {"mk", "hid"} <= set(seen["classes"]) and "b" in seen["tags"]
    edited = one(answers, ["click", "=Edit"], url=AT_REQUEST)
    assert A.RTL_WORDS in edited["view"]


# ---------------------------------------------------------------- the proposal form
SAMPLE_FORM = {
    "lines": [
        {"label": "Asks to", "value": "change print queue port 631", "missing": False},
        {"label": "What is wrong", "value": "Labels stopped printing.", "missing": False},
        {"label": "System", "value": "The status hub", "missing": False},
    ],
    "touch": [
        {"label": "Changes access", "value": "yes", "yes": True, "missing": False},
        {"label": "Deletes", "value": "no", "yes": False, "missing": False},
        {"label": "Other systems", "value": "not filled in", "yes": False, "missing": True},
    ],
    "missing": "Not filled in: way back",
    "more": [
        {"label": "Kind of thing", "value": "a program that runs", "missing": False},
        {"label": "New or known", "value": "not filled in", "missing": True},
    ],
    "more_missing": "not filled in: New or known",
}


@in_jsdom
def test_the_proposal_form_draws_above_the_text_and_without_key_looks_as_today(lab):
    answers = asked(lab, row({"content": PLAN}))
    r = answers[REQUEST]["doc"]["request"]
    assert r["form"] is None
    plain = one(answers, url=AT_REQUEST)
    older = one(
        edit(answers, REQUEST, request={k: v for k, v in r.items() if k != "form"}),
        url=AT_REQUEST,
    )
    assert plain["view"] == older["view"] and plain["buttons"] == older["buttons"]
    assert "apform" not in plain["classes"] and "afnote" not in plain["classes"]

    shown = one(edit(answers, REQUEST, request={**r, "form": SAMPLE_FORM}), url=AT_REQUEST)
    assert {"apform", "afmore", "aftouch"} <= set(shown["classes"])
    view = shown["view"]
    order = [
        "Asks to",
        "change print queue port 631",
        "What is wrong",
        "Labels stopped printing.",
        "System",
        "The status hub",
        "Changes access: yes",
        "Not filled in: way back",
        "more",
        "not filled in: New or known",
        "Rotate the keys",
    ]
    at = [view.index(part) for part in order]
    assert at == sorted(at)
    assert shown["badges"] == plain["badges"]
    assert "Hold to approve" in shown["buttons"]

    noted = one(
        edit(
            answers,
            REQUEST,
            request={**r, "form": {"note": "No form fields: written before the form."}},
        ),
        url=AT_REQUEST,
    )
    assert "afnote" in noted["classes"] and "apform" not in noted["classes"]
    assert "No form fields: written before the form." in noted["view"]
    assert "Hold to approve" in noted["buttons"]

    hostile_val = '"><script>alert(1)</script>\x07\u202e'
    hostile_form = {
        "lines": [{"label": "Asks to", "value": hostile_val, "missing": False}],
        "touch": [],
        "missing": "",
        "more": [],
        "more_missing": "",
    }
    safe = one(edit(answers, REQUEST, request={**r, "form": hostile_form}), url=AT_REQUEST)
    assert "script" not in safe["tags"]
    assert '"><script>alert(1)</script>' in safe["view"]
    assert "[U+0007]" in safe["view"] and "[U+202E]" in safe["view"]
    assert "hid" in safe["classes"]


@in_jsdom
def test_a_changed_form_with_the_same_text_keeps_approves_rules(lab):
    answers = asked(lab, row({"content": PLAN}))
    r = answers[REQUEST]["doc"]["request"]
    first = edit(answers, REQUEST, request={**r, "form": SAMPLE_FORM})
    second_form = {
        **SAMPLE_FORM,
        "lines": [{"label": "Asks to", "value": "change another line", "missing": False}],
    }
    second = edit(answers, REQUEST, request={**r, "form": second_form})
    seen = one(first, ["answers", second], ["tick", 61000], url=AT_REQUEST)
    assert "change another line" in seen["view"]
    assert "change print queue port 631" not in seen["view"]
    assert "This request changed" not in seen["view"]
    assert "Approve opens in a moment" not in seen["bar"]
    assert "Hold to approve" in seen["buttons"] and seen["hold"] is not None
