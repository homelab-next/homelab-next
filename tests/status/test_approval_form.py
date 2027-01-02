# SPDX-License-Identifier: Apache-2.0
"""The proposal form on the Approvals card (``homelabnext.status.approval_form``): the labels
file, a note's front matter (quotes, and a value that is not JSON), every part of the block, the
fields a note left out being said, hostile text in a value and in a label, a note of before the
form, the board's list of what the agents could not say, and a card that stays decidable when the
form code fails.  And the page without a form is the page as it was."""

from __future__ import annotations

import html as html_lib
import json
import re

import pytest
from agent_helpers import front_door, request  # noqa: F401
from status_helpers import T0, VIEWS  # noqa: F401
from test_app_review import BRIDGE
from test_approvals import APPROVER, SETTINGS, broker, served  # noqa: F401

from homelabnext.status import approval_form as af
from homelabnext.status.app import AppSite
from homelabnext.status.approvals import UNJUDGED, ApprovalsSite, rated
from homelabnext.status.model import iso

HOSTILE = '"><script>alert(1)</script>'
OLD_NOTE = "2026-12-30-example-agent-open-port-631.md"


def labels():
    """The labels file of these tests: a few of the drawing's fields, each with what it needs."""
    return {
        "schema_version": 1,
        "fields": [
            {
                "name": "action",
                "label": "Action",
                "options": {"update": "change what exists", "delete": "remove it for good"},
            },
            {"name": "thing", "label": "The thing", "max_chars": 120},
            {"name": "system", "label": "System", "options": {"hub": "The status hub"}},
            {"name": "problem", "label": "What is wrong"},
            {
                "name": "kind",
                "label": "Kind of thing",
                "options": {"service": "a program that runs", "machine": "a guest or a host"},
            },
            {
                "name": "known",
                "label": "New or known",
                "options": {
                    "new": "nothing about the same thing",
                    "denied_before": "denied, with news",
                },
            },
            {
                "name": "known_ref",
                "label": "The earlier note",
                "max_chars": 200,
                "needed_when": {"known": ["denied_before", "adds_to_open"]},
            },
            {
                "name": "new_evidence",
                "label": "New since the denial",
                "max_chars": 300,
                "needed_when": {"known": ["denied_before"]},
            },
            {"name": "undo", "label": "Way back", "max_chars": 200},
            {
                "name": "done_when",
                "label": "Done when",
                "max_chars": 200,
                "needed_when": {"action": ["delete"]},
            },
        ],
    }


@pytest.fixture
def form(tmp_path):
    path = tmp_path / "form.json"
    path.write_text(json.dumps(labels()), encoding="utf-8")
    return af.load(str(path))


def note(**fields):
    """One note with front matter."""
    head = "\n".join(
        f'{k}: "{v}"' if isinstance(v, str) else f"{k}: {v}" for k, v in fields.items()
    )
    return f"---\n{head}\n---\n\nThe body.\n"


# ---------------------------------------------------------------- the labels file
def test_load_keeps_only_what_the_card_uses(tmp_path):
    doc = labels()
    doc["mode"], doc["alike"] = "report", {"max": 5}
    doc["fields"][0].update({"help": "not shown", "pattern": "x", "max_chars": 3})
    path = tmp_path / "form.json"
    path.write_text(json.dumps(doc, sort_keys=True), encoding="utf-8")
    form = af.load(str(path))
    assert [f.name for f in form.fields][:2] == ["action", "thing"]
    assert form["action"].label == "Action"
    assert form.words_of("action", "update") == "change what exists"
    assert not hasattr(form["action"], "help")


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "[1, 2]",
        '{"fields": []}',
        '{"fields": {}}',
        '{"fields": [{"name": "x"}]}',
        '{"fields": [{"label": "X"}]}',
        '{"fields": [{"name": "x", "label": "X", "options": [1]}]}',
    ],
)
def test_a_wrong_shape_raises_value_error_with_a_short_reason(tmp_path, text):
    path = tmp_path / "form.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        af.load(str(path))
    assert 0 < len(str(exc.value)) < 80


def test_a_file_larger_than_the_limit_is_not_read(tmp_path):
    path = tmp_path / "form.json"
    path.write_text(json.dumps(labels()) + " " * af.MAX_FILE_BYTES, encoding="utf-8")
    with pytest.raises(ValueError, match="larger than"):
        af.load(str(path))


def test_a_missing_file_is_an_os_error(tmp_path):
    with pytest.raises(OSError):
        af.load(str(tmp_path / "nope.json"))


# ---------------------------------------------------------------- the note's front matter
def test_a_quoted_value_is_json_and_a_broken_one_stands_as_it_is():
    fields = af.fields_of(
        '---\nthing: "print-example-01 port 631"\nproblem: "Labels have '
        'not printed since the rule was tightened."\nsystem: unknown\n'
        'kind: "broken\n---\nbody\n',
        frozenset({"thing", "problem"}),
    )
    assert fields["thing"] == "print-example-01 port 631"
    assert fields["problem"] == "Labels have not printed since the rule was tightened."
    assert fields["system"] == "unknown" and fields["kind"] == '"broken'


def test_a_note_before_the_form_has_no_fields():
    """A note of before the form has front matter too (``type``, ``agent``, ``title``); what says
    it carries the form is a field of the labels file, or ``form_problems`` on its own."""
    known = frozenset({"action", "thing"})
    assert (
        af.fields_of("---\ntype: proposal\nagent: example-agent\ntitle: Old\n---\nbody\n", known)
        is None
    )
    assert af.fields_of("# no front matter at all\n", known) is None
    assert af.fields_of("", known) is None
    assert af.fields_of("---\nform_problems: 0\n---\nbody\n", known) == {"form_problems": "0"}
    assert af.fields_of('---\naction: "update"\n---\nbody\n', known) == {"action": "update"}
    assert af.fields_of('\n\n---\naction: "update"\n---\nbody\n', known) == {"action": "update"}
    assert af.fields_of('Body.\n---\naction: "update"\n---\n', known) is None
    # a note whose front matter is not a mapping of the form's is not read as one
    assert af.fields_of("---\n- one\n- two\n---\nbody\n", known) is None


def test_a_list_under_a_key_is_joined():
    fields = af.fields_of('---\nfires_on: "a"\n  - "b"\n---\nbody\n', frozenset({"fires_on"}))
    assert fields["fires_on"] == "a, b"


# ---------------------------------------------------------------- the block
def block_of(form, fields, link=None):
    """One note's block: ``fields`` a note's text (its front matter is read) or the answers."""
    known = form.names
    return af.block(form, af.fields_of(fields, known) if isinstance(fields, str) else fields, link)


def test_the_order_of_the_block_and_each_part_of_it(form):
    html = block_of(
        form,
        note(
            action="update",
            thing="print-example-01 port 631",
            problem="Labels have not printed.",
            system="hub",
            modifies_access="yes",
            deletes_existing="no",
            affects_other_systems="yes",
            kind="service",
            known="new",
            undo="Remove the one rule again.",
            done_when="A test label prints.",
            title="A proposal",
        ),
    )
    order = [
        "Asks to",
        "What is wrong",
        'class="fl">System',
        "Changes access",
        "Deletes",
        "Other systems",
        "Way back",
        "more",
        "Done when",
        "Title of the note",
    ]
    at = [html.index(part) for part in order]
    assert at == sorted(at) and html.startswith('<div class="apform">')
    assert "change print-example-01 port 631" in html
    assert "change what exists" not in html
    assert '<span class="tc yes">' in html and "Other systems" in html
    assert '<details class="fmore"><summary>more</summary>' in html
    assert "not filled in" not in html  # nothing was left out


def test_a_missing_field_is_said_and_never_dropped(form):
    html = block_of(form, note(problem="Nothing prints.", system="hub"))
    assert "Not filled in: action, the thing, way back" in html
    assert "not filled in" in html  # each of them, where its row would stand
    assert "· not filled in:" in html  # and the folded list says how many are missing
    assert "Way back" not in html.split("</summary>")[0]  # said as missing, not as a row
    assert "Done when" not in html  # a field of another action's is not asked for at all
    # what the note left out of a field the form needs is said twice: in its row, and in the summary
    said = block_of(
        form,
        note(action="update", thing="t", system="hub", problem="p", undo="u", known="adds_to_open"),
    )
    assert "The earlier note" in said and "not filled in" in said
    assert "New since the denial" not in said  # a field of another answer's is not asked for
    assert "Not filled in: action, what is wrong, the thing, system, way back" in block_of(
        form, note(kind="service")
    )
    assert "Not filled in: what is wrong, the thing, system, way back" in block_of(
        form, note(action="update")
    )


def test_asks_to_uses_the_short_verbs_and_keeps_an_unlisted_action(form):
    expected = {
        "create": "make new",
        "read": "only look at",
        "update": "change",
        "delete": "remove for good",
        "operate": "run or switch",
        "decide": "decide about",
    }
    assert expected == af.VERB
    for action, verb in expected.items():
        assert f"{verb} rule 4711" in block_of(form, note(action=action, thing="rule 4711"))
    assert "change what exists" not in block_of(form, note(action="update", thing="rule 4711"))
    assert "remove it for good" not in block_of(form, note(action="delete", thing="rule 4711"))
    assert "inspect rule 4711" in block_of(form, note(action="inspect", thing="rule 4711"))


def test_no_system_item_in_the_touch_line_when_system_is_missing(form):
    html = block_of(form, note(action="update", thing="t", problem="p", undo="u"))
    assert 'class="dsk sys"' not in html
    assert 'class="fl">System' not in html
    assert "Not filled in: system" in html
    assert "Changes access" in html and "Deletes" in html and "Other systems" in html


def test_a_denial_before_comes_first_and_links_the_older_note(form):
    html = block_of(
        form,
        note(
            action="update",
            thing="t",
            known="denied_before",
            known_ref=OLD_NOTE,
            new_evidence="Only one machine needs the port.",
            undo="Remove it.",
            problem="Labels.",
            system="hub",
        ),
        link=lambda name: ("/approvals?request=req-older", "Open port 631", "3d ago"),
    )
    assert html.index("Denied before") < html.index("Asks to")
    assert '<a href="/approvals?request=req-older">Open port 631</a>, 3d ago' in html
    assert "<b>New since:</b> Only one machine needs the port." in html
    assert "The earlier note" not in html  # its row is the denial line, not the folded list


def test_an_older_note_that_is_not_here_stands_as_plain_text(form):
    html = block_of(
        form,
        note(
            action="update",
            thing="t",
            known="denied_before",
            known_ref="a note of last month.md",
            new_evidence="News.",
            problem="p",
            system="s",
            undo="u",
        ),
    )
    assert "a note of last month.md" in html and "<a href=" not in html


def test_an_unknown_says_what_is_missing(form):
    html = block_of(
        form,
        note(
            action="update",
            thing="t",
            system="unknown",
            gap_system="the print server is not on the list",
            problem="p",
            undo="u",
        ),
    )
    assert '<i class="nf">unknown</i> (the print server is not on the list)' in html
    assert "The status hub" not in html  # a value that is not listed stands as it is


def test_a_long_value_is_cut_with_an_ellipsis(form):
    html = block_of(
        form, note(action="update", thing="t" * 700, system="hub", problem="p", undo="u")
    )
    assert "…" in html and "t" * 601 not in html and "t" * 100 in html


def test_the_labels_are_shown_and_the_keys_never(form):
    html = block_of(form, note(thing="t", system="hub", problem="p", undo="u"))
    assert "What is wrong" in html and "Way back" in html and "The thing" in html
    assert ">problem<" not in html and ">undo<" not in html and ">thing<" not in html
    assert "The earlier note" not in html  # no denial was said, so its field is not there


def test_a_hostile_value_never_becomes_markup_or_an_attribute(form):
    html = block_of(
        form,
        note(
            action="update",
            system="hub",
            known="denied_before",
            **dict.fromkeys(
                (
                    "thing",
                    "problem",
                    "undo",
                    "known_ref",
                    "new_evidence",
                    "title",
                    "done_when",
                    "kind",
                    "modifies_access",
                ),
                HOSTILE,
            ),
        ),
    )
    assert "<script>" not in html and f">{HOSTILE}<" not in html
    assert "&lt;script&gt;" in html
    # every value stands in text: no attribute of the block holds one
    for part in re.findall(r"<[a-z]+ [^>]*>", html):
        assert HOSTILE not in part and "script" not in part
        assert "javascript:" not in part


def test_a_hostile_label_is_escaped_too(tmp_path):
    path = tmp_path / "form.json"
    path.write_text(
        json.dumps(
            {
                "fields": [
                    {"name": "action", "label": HOSTILE},
                    {"name": "thing", "label": "The thing"},
                ]
            }
        ),
        encoding="utf-8",
    )
    form = af.load(str(path))
    html = block_of(form, note(action="update"))
    assert "<script>" not in html and f">{HOSTILE}<" not in html
    assert "&lt;script&gt;" in html
    for part in re.findall(r"<[a-z]+ [^>]*>", html):
        assert HOSTILE not in part and "script" not in part


def test_a_note_without_a_form_gets_no_block(form):
    assert block_of(form, "---\ntype: proposal\nagent: example-agent\n---\nbody\n") == ""
    assert af.NO_FORM == "No form fields: written before the form."


# ---------------------------------------------------------------- the board's list
def test_the_unknown_list_names_what_the_note_could_not_say(form):
    html = af.unknowns(
        form,
        {
            "req-0a": (
                note(kind="unknown", gap_kind="a printer queue fits none of the kinds", title="T"),
                "T",
                "",
            ),
        },
    )
    assert "What the agents could not say" in html and "Kind of thing" in html
    assert "a printer queue fits none of the kinds" in html
    assert af.unknowns(form, {"req-0b": (note(action="update"), "T", "")}) == ""


def test_the_unknown_list_covers_every_unknown_field_except_title(form):
    """Every field answered ``unknown`` is listed (also action, thing, problem, system and undo);
    the ``title`` field is never one."""
    html = af.unknowns(
        form,
        {
            "req-1": (
                note(
                    kind="unknown",
                    gap_kind="none fits",
                    system="unknown",
                    gap_system="not on the list",
                    title="T",
                ),
                "T",
                "",
            )
        },
    )
    assert "What the agents could not say: Kind of thing, System" in html
    assert "not on the list" in html and "none fits" in html
    top = af.unknowns(
        form,
        {
            "req-2": (
                note(
                    action="unknown",
                    thing="unknown",
                    problem="unknown",
                    system="unknown",
                    undo="unknown",
                    title="unknown",
                ),
                "T",
                "",
            )
        },
    )
    for label in ("Action", "The thing", "What is wrong", "System", "Way back"):
        assert label in top
    assert "title" not in top.lower()
    assert af.unknowns(form, {"req-3": (note(action="update", title="unknown"), "T", "")}) == ""


# ---------------------------------------------------------------- the card
class Broker:
    def __init__(self, rows):
        self.rows = rows

    def pending(self):
        return [dict(r) for r in self.rows]

    def audit(self, **match):
        return []


def row(n, text, *, approved=False, action="proposal.file"):
    """One broker row, as the page reads it: the note's text in the ``content`` param."""
    return {
        "request_id": f"req-{n:016x}",
        "action": action,
        "actor": "profile:example",
        "target": "lane:proposals",
        "params": {"name": f"p{n}.md", "content": text},
        "created": iso(T0 - 300 * n),
        "digest": "sha256:" + f"{n:02x}" * 32,
        "approved": approved,
    }


def filed(n, fname, text, *, title="", approved=False):
    """One broker row carrying a note with the bridge's filing header."""
    lines = ["Hermes vault proposal (filed by the bridge)", f"file:   {fname}"]
    if title:
        lines.append(f"title:   {title}")
    content = "\n".join(lines) + "\n" + "-" * 60 + "\n" + text
    return {**row(n, content, approved=approved), **BRIDGE}


@pytest.fixture
def site_of(served):  # noqa: F811
    """An ``ApprovalsSite`` over ``rows``, with the test front door's access log and the
    earlier notes of the form's "denied before" lines looked up in the requests in hand."""
    _, base_site = served()

    def _make(form, rows):
        return ApprovalsSite(
            Broker(rows), SETTINGS, base_site.front_door, form=form, clock=lambda: T0
        )

    return _make


@pytest.fixture
def card(site_of):
    """One card as the page draws it, without a server."""

    def _draw(form, rows, **kw):
        site = site_of(form, rows)
        r = rows[0]
        f, j = rated(r, site.read(r), UNJUDGED)
        known = site._known_refs(rows) if form is not None else {}
        return site._request_block(r, "operator", T0, True, (f, j), 300, True, {}, False, known)

    return _draw


def test_without_a_form_the_card_is_what_it_is_today(form, card):
    """The same note, drawn with and without ``form``: only the block is added."""
    text = note(action="update", thing="t", system="hub", problem="p", undo="u")
    plain = card(None, [row(1, text)])
    assert "apform" not in plain and "Asks to" not in plain
    assert 'value="deny"' in plain and 'value="approve"' in plain
    with_form = card(form, [row(1, text)])
    assert "apform" in with_form and "Asks to" in with_form
    assert 'value="deny"' in with_form and 'value="approve"' in with_form


def test_a_note_before_the_form_says_so_on_the_card(form, card):
    html = card(form, [row(1, note(type="proposal", agent="example-agent"))])
    assert af.NO_FORM in html and '<p class="oldform">' in html
    assert html.index(af.NO_FORM) < html.index('value="deny"')
    assert 'value="deny"' in html and 'value="approve"' in html  # still decidable


def test_the_form_stands_right_after_the_head_of_the_card(form, card):
    html = card(
        form, [row(1, note(action="update", thing="t", system="hub", problem="p", undo="u"))]
    )
    head = html.index("</summary></details>")
    assert html.index('<div class="apform">') > head
    assert html.index('<div class="apform">') < html.index('value="deny"')


def test_an_exception_in_the_form_leaves_the_card_and_says_why(form, card, monkeypatch):
    monkeypatch.setattr(af, "block", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    html = card(form, [row(1, note(action="update", thing="t"))])
    assert af.UNREADABLE in html and "The form of this note could not be read." in html
    assert '<div class="apform">' not in html
    assert 'value="deny"' in html and 'value="approve"' in html  # the card is still decidable


def test_the_page_without_a_form_is_the_page_it_was(served, broker):  # noqa: F811
    """``form`` is None: the page carries no block and no line of one, and the buttons of a card
    still stand above its text, as they do today."""
    broker.rows = [row(1, note(action="update", thing="t", system="hub", problem="p", undo="u"))]
    base, _ = served()
    status, _headers, body = request(base, "/approvals", headers=APPROVER)
    page = body.decode()
    assert status == 200 and 'data-total="1">1</span>' in page
    assert "apform" not in page and "oldform" not in page and 'class="unk"' not in page
    assert page.index('value="deny"') < page.index('<div class="aptext">')


def test_the_page_with_a_form_adds_only_the_block(served, broker, form):  # noqa: F811
    """The same page with a ``form``: only the block is added -- the buttons are still above the
    text and the count of the waiting cards is as it is without one."""
    broker.rows = [row(1, note(action="update", thing="t", system="hub", problem="p", undo="u"))]
    base, site = served()
    site.form = form
    status, _headers, body = request(base, "/approvals", headers=APPROVER)
    page = body.decode()
    assert status == 200 and 'data-total="1">1</span>' in page
    assert "apform" in page and "Asks to" in page
    assert page.index('value="deny"') < page.index('<div class="aptext">')


def test_the_older_note_is_looked_up_among_the_requests_in_hand(form, card):
    """The name of the earlier note is looked up among the requests this page has in hand: the
    card links to that request, and its own card is never its own link."""
    older = filed(
        2,
        OLD_NOTE,
        "---\ntype: proposal\nagent: example-agent\n---\nbody\n",
        title="Open port 631 (invented)",
    )
    html = card(
        form,
        [
            filed(
                1,
                OLD_NOTE,
                note(
                    action="update",
                    thing="t",
                    known="denied_before",
                    known_ref=OLD_NOTE,
                    new_evidence="News.",
                    problem="p",
                    system="hub",
                    undo="u",
                ),
            ),
            older,
        ],
    )
    assert 'href="/approvals?request=req-0000000000000002"' in html
    assert "Open port 631 (invented)" in html
    assert 'href="/approvals?request=req-0000000000000001"' not in html


@pytest.mark.parametrize(
    "ref,expected",
    [
        (OLD_NOTE, "Example agent open port 631, 2026-12-30"),
        ("open-port-631.md", "Open port 631"),
        ("a note of last month.md", "a note of last month.md"),
        ("ticket-42", "ticket-42"),
    ],
)
def test_a_name_that_is_not_here_stands_in_plain_words(form, card, ref, expected):
    """No request in hand carries that name: a file name is shown in plain words (with its date
    when it starts with one), anything else as written, and never as a link."""
    html = card(
        form,
        [
            row(
                1,
                note(
                    action="update",
                    thing="t",
                    known="denied_before",
                    known_ref=ref,
                    new_evidence="News.",
                    problem="p",
                    system="hub",
                    undo="u",
                ),
            )
        ],
    )
    assert f"{expected}. <b>New since:</b> News." in html and "<a href=" not in html


def test_the_board_lists_the_unknowns_at_the_end_for_the_waiting_cards_only(form, site_of):
    rows = [
        row(1, note(kind="unknown", gap_kind="none fits", title="Waiting")),
        row(
            2,
            note(kind="unknown", gap_kind="none fits", title="Approved", approved=True),
            approved=True,
        ),
    ]
    html = site_of(form, rows)._board(rows, "operator", T0, True, None, {}, {}, {})
    assert html.index("What the agents could not say") > html.index('id="req-0000000000000001"')
    assert html.rstrip().endswith("</div>")
    unk = html[html.index('<details class="unk">') :]
    assert unk.count("none fits") == 1  # only the card that still waits
    assert "req-0000000000000001" in unk and "req-0000000000000002" not in unk


def test_an_exception_in_the_form_leaves_the_board_as_it_is(form, site_of, monkeypatch):
    monkeypatch.setattr(af, "unknowns", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    rows = [row(1, note(kind="unknown", gap_kind="none fits", title="Waiting"))]
    html = site_of(form, rows)._board(rows, "operator", T0, True, None, {}, {}, {})
    assert "What the agents could not say" not in html
    assert af.UNKNOWNS_UNREADABLE in html
    assert html.rstrip().endswith("</div>")
    assert 'value="deny"' in html  # the card is still decidable


def test_file_in_front_matter_or_body_gives_a_request_no_name(form, site_of, card):
    in_fm = {**row(2, f"---\nfile: {OLD_NOTE}\naction: update\n---\nbody\n"), **BRIDGE}
    in_body = {**row(3, f"---\naction: update\n---\nfile: {OLD_NOTE}\n"), **BRIDGE}
    assert site_of(form, [in_fm, in_body])._known_refs([in_fm, in_body]) == {}
    html = card(
        form,
        [
            row(
                1,
                note(
                    action="update",
                    thing="t",
                    known="denied_before",
                    known_ref=OLD_NOTE,
                    new_evidence="News.",
                    problem="p",
                    system="hub",
                    undo="u",
                ),
            ),
            in_fm,
            in_body,
        ],
    )
    assert 'href="/approvals?request=req-0000000000000002"' not in html
    assert 'href="/approvals?request=req-0000000000000003"' not in html
    assert "<a href=" not in html


def test_unknowns_lists_only_names_the_form_knows(form):
    html = af.unknowns(
        form,
        {
            "req-1": (
                note(
                    kind="unknown",
                    gap_kind="none fits",
                    bogus="unknown",
                    gap_bogus="should not appear",
                ),
                "T" * 700,
                "",
            )
        },
    )
    assert "Kind of thing" in html and "none fits" in html
    assert "bogus" not in html and "should not appear" not in html
    assert "…" in html and "T" * 601 not in html
    assert af.unknowns(form, {"req-2": (note(action="update", bogus="unknown"), "T", "")}) == ""


def test_quoted_values_have_outer_spaces_stripped(form):
    html = block_of(
        form,
        note(
            action="update",
            thing="t",
            problem="p",
            system="hub",
            modifies_access="yes ",
            known="denied_before ",
            known_ref="old.md",
            new_evidence="News.",
            undo=" ",
        ),
    )
    assert '<span class="tc yes">' in html
    assert "Denied before" in html
    assert "Not filled in: way back" in html
    assert "Way back" not in html.split("</summary>")[0]


def test_known_refs_skips_a_failing_row_and_keeps_no_state_on_self(
    form, site_of, monkeypatch, capsys
):
    good = filed(2, OLD_NOTE, note(action="update"), title="Good")
    bad = row(1, note(action="update", thing="t", problem="p", system="hub", undo="u"))
    site = site_of(form, [bad, good])
    assert not hasattr(site, "_known")
    real_read = site.read

    def flaky(r):
        if r["request_id"] == bad["request_id"]:
            raise RuntimeError("secret body text")
        return real_read(r)

    monkeypatch.setattr(site, "read", flaky)
    refs = site._known_refs([bad, good])
    assert OLD_NOTE in refs and refs[OLD_NOTE][0][0].endswith(good["request_id"])
    err = capsys.readouterr().err
    assert bad["request_id"] in err and "RuntimeError" in err
    assert "secret body text" not in err and len(err.splitlines()) == 1


def test_unknowns_block_guards_per_card_and_keeps_nameless_cards(form, site_of, capsys):
    site = site_of(form, [])
    items = [
        {
            "row": {"request_id": "req-0000000000000001"},
            "armed": False,
            "f": {"body": ("content",), "title": "One"},
        },
        {
            "row": {"request_id": "req-0000000000000002"},
            "armed": False,
            "f": {"body": ("content", None), "title": "None"},
        },
        {"row": {"request_id": "req-0000000000000003"}, "armed": False, "f": None},
        {
            "row": {},
            "armed": False,
            "f": {"body": ("content", note(kind="unknown", gap_kind="gap one")), "title": "First"},
        },
        {
            "row": {},
            "armed": False,
            "f": {"body": ("content", note(kind="unknown", gap_kind="gap two")), "title": "Second"},
        },
        {
            "row": {"request_id": "not a valid id"},
            "armed": False,
            "f": {
                "body": ("content", note(kind="unknown", gap_kind="gap three")),
                "title": "BadId",
            },
        },
    ]
    html = site._unknowns_block(items)
    assert "First" in html and "gap one" in html
    assert "Second" in html and "gap two" in html
    assert "BadId" in html and "gap three" in html and "<a href=" not in html
    err = capsys.readouterr().err
    assert "req-0000000000000003" in err and "AttributeError" in err


def test_form_errors_log_one_line_to_stderr_without_note_text(form, site_of, monkeypatch, capsys):
    secret = "CONFIDENTIAL_NOTE_TEXT"
    r = row(1, note(action="update", thing=secret))
    site = site_of(form, [r])
    f, _ = rated(r, site.read(r), UNJUDGED)

    monkeypatch.setattr(af, "block", lambda *a, **k: (_ for _ in ()).throw(RuntimeError(secret)))
    site._form_block(r, f, {})
    err1 = capsys.readouterr().err
    assert len(err1.splitlines()) == 1
    assert "RuntimeError" in err1 and r["request_id"] in err1 and secret not in err1

    monkeypatch.setattr(af, "unknowns", lambda *a, **k: (_ for _ in ()).throw(ValueError(secret)))
    site._unknowns_block([{"row": r, "armed": False, "f": f}])
    err2 = capsys.readouterr().err
    assert len(err2.splitlines()) == 1
    assert "ValueError" in err2 and secret not in err2

    monkeypatch.setattr(site, "read", lambda _r: (_ for _ in ()).throw(KeyError(secret)))
    site._known_refs([r])
    err3 = capsys.readouterr().err
    assert len(err3.splitlines()) == 1
    assert "KeyError" in err3 and r["request_id"] in err3 and secret not in err3


def test_load_checks_byte_limit_duplicate_names_options_and_needed_when(tmp_path):
    big = tmp_path / "big.json"
    doc = labels()
    doc["fields"][0]["label"] = "é" * (af.MAX_FILE_BYTES // 2 + 100)
    text = json.dumps(doc, ensure_ascii=False)
    assert len(text) < af.MAX_FILE_BYTES < len(text.encode("utf-8"))
    big.write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="larger than"):
        af.load(str(big))

    bad_docs = [
        {"fields": [{"name": "x", "label": "X"}, {"name": "x", "label": "X2"}]},
        {"fields": [{"name": "x", "label": "X", "options": []}]},
        {"fields": [{"name": "x", "label": "X", "options": ""}]},
        {"fields": [{"name": "x", "label": "X", "options": None}]},
        {"fields": [{"name": "x", "label": "X", "needed_when": []}]},
        {"fields": [{"name": "x", "label": "X", "needed_when": {"a": "b"}}]},
        {"fields": [{"name": "x", "label": "X", "needed_when": {"a": [1]}}]},
    ]
    for idx, bad in enumerate(bad_docs):
        p = tmp_path / f"bad{idx}.json"
        p.write_text(json.dumps(bad), encoding="utf-8")
        with pytest.raises(ValueError) as exc:
            af.load(str(p))
        assert 0 < len(str(exc.value)) < 80


# ---------------------------------------------------------------- plain() and the phone app
def plain_of(form, fields, link=None):
    """One note's plain data: ``fields`` a note's text or the answers."""
    got = af.fields_of(fields, form.names) if isinstance(fields, str) else fields
    return af.plain(form, got, link)


def _block_words(markup: str) -> str:
    """The desktop text of ``block()`` (without the phone-only short chip labels)."""
    no_short = re.sub(r'<span class="phn">.*?</span>', "", markup, flags=re.S)
    spaced = re.sub(r"</(?:div|summary)>", " ", no_short)
    return " ".join(html_lib.unescape(re.sub(r"<[^>]*>", "", spaced)).split())


def _is_plain_data(value) -> bool:
    if isinstance(value, (str, bool)):
        return True
    if isinstance(value, list):
        return all(_is_plain_data(v) for v in value)
    if isinstance(value, dict):
        return all(isinstance(k, str) and _is_plain_data(v) for k, v in value.items())
    return False


def _plain_parts(data: dict) -> list[str]:
    parts: list[str] = []
    for item in data["lines"]:
        parts.extend([item["label"], item["value"]])
    for chip in data["touch"]:
        parts.extend([chip["label"], chip["value"]])
    if data["missing"]:
        parts.append(data["missing"])
    if data["more_missing"]:
        parts.append(data["more_missing"])
    for item in data["more"]:
        parts.extend([item["label"], item["value"]])
    return parts


@pytest.mark.parametrize(
    "case,link",
    [
        (
            note(
                action="update",
                thing="print-example-01 port 631",
                problem="Labels have not printed.",
                system="hub",
                modifies_access="yes",
                deletes_existing="no",
                affects_other_systems="yes",
                kind="service",
                known="new",
                undo="Remove the one rule again.",
                done_when="A test label prints.",
                title="A proposal",
            ),
            None,
        ),
        (note(problem="Nothing prints.", system="hub"), None),
        (
            note(
                action="update",
                thing="t",
                known="denied_before",
                known_ref=OLD_NOTE,
                new_evidence="Only one machine needs the port.",
                undo="Remove it.",
                problem="Labels.",
                system="hub",
            ),
            lambda _n: ("/approvals?request=req-older", "Open port 631", "3d ago"),
        ),
        (
            note(
                action="update",
                thing="t",
                known="denied_before",
                known_ref="a note of last month.md",
                new_evidence="",
                problem="p",
                system="unknown",
                gap_system="not on the list",
                undo="u",
            ),
            None,
        ),
        (note(action="delete", known="adds_to_open"), None),
    ],
    ids=["full", "missing", "denied-linked", "unknown-and-unlinked", "fallback-action"],
)
def test_plain_matches_block_for_the_same_inputs(form, case, link):
    markup = block_of(form, case, link)
    data = plain_of(form, case, link)
    assert data is not None and _is_plain_data(data)
    assert json.loads(json.dumps(data)) == data
    words = _block_words(markup)
    # every sentence of plain() stands in block()
    for part in _plain_parts(data):
        assert " ".join(part.split()) in words
    # every visible piece of block() stands in plain()
    plain_words = " ".join(_plain_parts(data))
    for cls, chunk in re.findall(r'<div class="(fi[^"]*)">(.*?)</div>', markup, flags=re.S):
        if "touch" in cls:
            sys_part, *tc_parts = chunk.split('<span class="tc')
            if sys_text := _block_words(sys_part):
                assert sys_text in plain_words
            chips = [_block_words('<span class="tc' + p) for p in tc_parts]
            assert chips == [f"{c['label']}: {c['value']}" for c in data["touch"]]
            continue
        assert _block_words(chunk) in plain_words
    summary = _block_words(re.search(r"<summary>(.*?)</summary>", markup, flags=re.S).group(1))
    expected_summary = f"more · {data['more_missing']}" if data["more_missing"] else "more"
    assert summary == expected_summary
    assert block_of(form, "---\ntype: proposal\n---\nbody\n") == ""
    assert plain_of(form, "---\ntype: proposal\n---\nbody\n") is None


def test_plain_keeps_hostile_values_as_text_and_cuts_them_like_block(form):
    long_val = "x" * (af.MAX_VALUE + 120)
    ctrl_val = "head\x00bell\x07esc\x1b[31m"
    rtl_val = "left\u202eright\u200fend"
    fields = {
        "action": "update",
        "thing": HOSTILE,
        "problem": long_val,
        "system": ctrl_val,
        "undo": rtl_val,
        "kind": HOSTILE,
        "modifies_access": HOSTILE,
        "title": "y" * (af.MAX_VALUE + 50),
    }
    data = af.plain(form, fields)
    markup = af.block(form, fields)
    assert data is not None and _is_plain_data(data)
    by_label = {item["label"]: item["value"] for item in data["lines"] + data["more"]}
    assert by_label["Asks to"] == f"change {HOSTILE}"
    assert by_label["What is wrong"] == "x" * af.MAX_VALUE + "…"
    assert by_label["System"] == ctrl_val
    assert by_label["Way back"] == rtl_val
    assert by_label["Kind of thing"] == HOSTILE
    assert by_label["Title of the note"] == "y" * af.MAX_VALUE + "…"
    assert data["touch"][0]["value"] == HOSTILE and data["touch"][0]["yes"] is False
    # cut lengths match block()
    assert "x" * af.MAX_VALUE + "…" in markup and "x" * (af.MAX_VALUE + 1) not in markup
    assert "y" * af.MAX_VALUE + "…" in markup and "y" * (af.MAX_VALUE + 1) not in markup
    assert "&lt;script&gt;" in markup and "&lt;script&gt;" not in json.dumps(data)


def test_app_one_with_without_and_raising_form(form, site_of, monkeypatch, capsys):
    secret = "PRIVATE_FORM_BODY"
    r = row(
        1,
        note(
            action="update",
            thing=secret,
            problem="Labels stopped.",
            system="hub",
            modifies_access="yes",
            undo="Revert rule.",
        ),
    )
    app_none = AppSite(None, approvals=site_of(None, [r]))
    one_none = app_none._one(r, "operator", True, T0)
    assert one_none["form"] is None

    app_with = AppSite(None, approvals=site_of(form, [r]))
    one_with = app_with._one(r, "operator", True, T0)
    assert one_with["form"] is not None
    # each site signs with a key of its own, so the tokens differ with or without a form
    own = {"form", "token"}
    assert {k: v for k, v in one_with.items() if k not in own} == {
        k: v for k, v in one_none.items() if k not in own
    }
    labels_shown = [item["label"] for item in one_with["form"]["lines"]]
    assert labels_shown == ["Asks to", "What is wrong", "System", "Way back"]
    # the list answer stays as it is (no form key)
    code, listed = app_with._requests(True, "operator")
    assert code == 200 and "form" not in listed["requests"][0]

    # a note written before the form gets NO_FORM
    old_r = row(2, note(type="proposal", agent="example-agent"))
    one_old = AppSite(None, approvals=site_of(form, [old_r]))._one(old_r, "operator", True, T0)
    assert one_old["form"] == {"note": af.NO_FORM}
    assert one_old["can_decide"] is True and one_old["token"]

    # a form that raises inside never breaks _one() and logs one line without note text
    monkeypatch.setattr(af, "plain", lambda *a, **k: (_ for _ in ()).throw(RuntimeError(secret)))
    one_err = app_with._one(r, "operator", True, T0)
    assert one_err["form"] == {"note": af.UNREADABLE}
    assert one_err["digest"] == one_none["digest"] and one_err["token"]
    err = capsys.readouterr().err
    assert len(err.splitlines()) == 1
    assert "RuntimeError" in err and r["request_id"] in err and secret not in err

    class BrokenForm:
        @property
        def names(self):
            raise ValueError(secret)

    one_broken = AppSite(None, approvals=site_of(BrokenForm(), [r]))._one(r, "operator", True, T0)
    assert one_broken["form"] == {"note": af.UNREADABLE}
    err2 = capsys.readouterr().err
    assert len(err2.splitlines()) == 1 and "ValueError" in err2 and secret not in err2
