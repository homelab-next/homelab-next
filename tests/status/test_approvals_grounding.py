# SPDX-License-Identifier: Apache-2.0
"""The grounding badge on the Approvals page (ADR-0061, observe mode): the validator's response is
checked against the proposal text it was given and the result sits beside the verdict.  It never
changes the verdict, the buttons or the decision, and a missing or failed measurement is never a
score and never a pass.  Synthetic data only."""

from __future__ import annotations

import json

import pytest
from test_approvals import APPROVER, broker, request, served  # noqa: F401
from test_approvals_board import _card, _get, _vget, _vrow, board  # noqa: F401

from homelabnext import grounding
from homelabnext.status import approvals
from homelabnext.status.approvals import grounding_note
from homelabnext.status.request_formats import BUILT_IN

FMT = BUILT_IN[0]
MARKER = "0123456789abcdef"
PROPOSAL = (
    "---\ntype: proposal\nagent: j7-lead\ntitle: Rotate keys\n---\n"
    "Rotate the keys on sensor-1.example.com after CVE-2026-0001.\n"
)


@pytest.fixture(autouse=True)
def _fresh_cache():
    approvals._grounding_check.cache_clear()
    yield
    approvals._grounding_check.cache_clear()


def _content(review, body=PROPOSAL, verdict="VALIDATED"):
    return (
        "Hermes vault proposal (filed by the bridge)\n"
        f"file:   2026-12-01-j7-lead-rotate.md\nresponse marker: {MARKER}\n"
        f"sha256: {'ab' * 32}\nbytes:  {len(body)}\nvalidator verdict: {verdict}\n"
        "approve = x, deny = y\n"
        + "-" * 60
        + "\n\n"
        + body
        + "\n"
        + FMT.review_line.format(marker=MARKER)
        + "\n"
        + review
    )


def _meta(c):
    return c.split("</summary>")[0]


def test_fully_grounded_response_shows_the_score():
    html = grounding_note("Checked sensor-1.example.com and CVE-2026-0001.", PROPOSAL)
    assert "gr-ok" in html and "grounding 2 of 2" in html


def test_one_ungrounded_indicator_is_named_by_kind_and_value():
    html = grounding_note("Checked CVE-2026-0001 and CVE-2026-9999.", PROPOSAL)
    assert "gr-bad" in html and "grounding 1 of 2" in html
    assert "cve" in html and "cve-2026-9999" in html.lower() and "gr-ok" not in html


def test_response_with_no_indicators_is_not_a_pass():
    html = grounding_note("Looks fine to me.", PROPOSAL)
    assert "cites nothing checkable" in html and "gr-ok" not in html and " of " not in html


@pytest.mark.parametrize("evidence", [None, "", "   \n"])
def test_missing_evidence_is_not_measured_never_a_score(evidence):
    html = grounding_note("Checked CVE-2026-0001.", evidence)
    assert "grounding not measured" in html
    assert "gr-ok" not in html and "gr-bad" not in html and " of " not in html and "0%" not in html


def test_a_failing_check_is_not_measured_and_does_not_raise(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret detail zq-leak-marker")

    monkeypatch.setattr(approvals.grounding, "check", boom)
    html = grounding_note("Checked CVE-2026-0001.", PROPOSAL)
    assert "grounding not measured" in html and "RuntimeError" in html
    assert "gr-ok" not in html and "zq-leak-marker" not in html


def test_an_empty_response_gives_no_badge():
    assert grounding_note("", PROPOSAL) == "" and grounding_note("  \n", PROPOSAL) == ""


def test_the_page_shows_the_score_beside_the_verdict_and_leaves_the_verdict_alone(served, board):  # noqa: F811
    ok = _card(_vget(served, board, [_vrow(1, _content("Seen on CVE-2026-0001."))]), 1)
    bad = _card(_vget(served, board, [_vrow(1, _content("Seen on CVE-2026-9999."))]), 1)
    for c, cls, said in (
        (ok, "gr-ok", "validated"),
        (bad, "gr-bad", "validated, not all grounded"),
    ):
        head = _meta(c)
        assert cls in head and f'title="proposal-validator verdict">{said}</span>' in head
        assert head.index(f"{said}</span>") < head.index(cls)
        assert "Approve" in c and "Deny" in c  # observe only: the decision is still a person's
    assert "cve-2026-9999" in bad.lower()


def test_a_card_without_a_validator_response_has_no_grounding_badge(served, board):  # noqa: F811
    body = PROPOSAL
    plain = (
        "Hermes vault proposal (filed by the bridge)\nfile:   2026-12-01-j7-lead-x.md\n"
        f"sha256: {'ab' * 32}\nbytes:  {len(body)}\nvalidator verdict: validated\n"
        "approve = x\n" + "-" * 60 + "\n\n" + body
    )
    c = _card(_vget(served, board, [_vrow(1, plain)]), 1)
    head = _meta(c)
    assert "gr-" not in head and "validated, grounding not recorded</span>" in head
    assert "vd-ok" not in head


def test_hostile_indicator_values_and_kinds_are_escaped(monkeypatch):
    # the extractors stop at quotes and angle brackets, so hand the badge a result that has them
    hostile = '"><i>x'
    result = grounding.Result(
        "review", 0.0, 2, 0,
        (grounding.Indicator(hostile, hostile), grounding.Indicator("attack", hostile, "unknown-technique")),
    )  # fmt: skip
    monkeypatch.setattr(approvals.grounding, "check", lambda *a, **k: result)
    html = grounding_note("anything", PROPOSAL)
    assert "&quot;&gt;&lt;i&gt;x" in html and "<i>" not in html


def test_an_unknown_technique_id_is_not_called_absent_from_the_proposal():
    html = grounding_note("Maps to T9999.", "The proposal names T9999.")
    assert "gr-bad" in html and "unknown technique id" in html
    assert "not in the proposal" not in html


def test_a_large_text_is_not_measured_and_not_checked(monkeypatch):
    def never(*a, **k):
        raise AssertionError("the check ran on a large text")

    monkeypatch.setattr(approvals.grounding, "check", never)
    html = grounding_note("CVE-2026-0001 ", "x" * approvals.GROUNDING_MAX_CHARS)
    assert "grounding not measured" in html and "too large" in html and "gr-ok" not in html


# ---------------------------------------------------------------- the record


def _rows():
    plain = (
        "Hermes vault proposal (filed by the bridge)\nfile:   2026-12-01-j7-lead-x.md\n"
        f"sha256: {'ab' * 32}\nbytes:  {len(PROPOSAL)}\nvalidator verdict: unvalidated\n"
        "approve = x\n" + "-" * 60 + "\n\n" + PROPOSAL
    )
    return [
        _vrow(1, _content("Seen on CVE-2026-0001.")),
        _vrow(2, _content("Seen on CVE-2026-9999 and secret-host.example.com.")),
        _vrow(3, _content("Looks fine to me.")),
        _vrow(4, plain),
    ]


def _json(base, headers=APPROVER):
    status, _, body = request(base, "/approvals/grounding.json", headers=headers)
    return status, body.decode()


def test_the_record_counts_every_waiting_card_and_holds_no_value_or_text(served, board, tmp_path):  # noqa: F811
    board.rows = _rows()
    base, site = served()
    status, body = _json(base)
    doc = json.loads(body)
    w = doc["waiting"]
    assert status == 200 and doc["schema"] == "homelabnext.grounding-record/1"
    assert (w["answers"], w["grounded"], w["review"], w["no-claims"], w["error"]) == (3, 1, 1, 1, 0)
    # the score is over measured answers only: 1 of 1 plus 0 of 2
    assert (w["grounded_indicators"], w["cited"], w["without_answer"]) == (1, 3, 1)
    assert {c["model"] for c in w["cards"]} == {"not recorded"}
    assert doc["recorded"]["answers"] == 3 and doc["recorded"]["review"] == 1
    for text in (body, site.ledger.path.read_text()):
        assert "2026-9999" not in text and "secret-host" not in text and "Looks fine" not in text
    assert site.ledger.path.stat().st_mode & 0o777 == 0o600


def test_the_record_outlives_the_card_and_is_not_written_twice(served, board):  # noqa: F811
    board.rows = _rows()
    base, site = served()
    _json(base)
    _get(base)
    assert len(site.ledger.path.read_text().splitlines()) == 3
    board.rows = []
    doc = json.loads(_json(base)[1])
    assert doc["waiting"]["answers"] == 0 and doc["recorded"]["answers"] == 3
    # a restart reads the record back, and a half-written line does not eat the next one
    with site.ledger.path.open("a") as f:
        f.write('{"request_id": "half')
    base2, site2 = served()
    board.rows = [_vrow(5, _content("Seen on CVE-2026-0001."))]
    doc = json.loads(_json(base2)[1])
    assert doc["recorded"]["answers"] == 4 and doc["recorded"]["grounded"] == 2
    assert len(site2.ledger.path.read_text().splitlines()) == 5


def test_the_page_shows_the_score_and_says_no_score_when_nothing_was_measured(served, board):  # noqa: F811
    html = _vget(served, board, _rows())
    assert "Grounding check (watching only, it changes nothing)" in html
    assert "1 of 3 cited values checked out" in html
    assert "Cards without a validator answer: 1." in html and "model: not recorded" in html
    board.rows = [_vrow(9, _content("Looks fine to me."))]
    base, site = served()
    site.ledger.path.unlink()
    html = _get(base)[0]
    assert "(no score)" in html and "cited values checked out" not in html


def test_an_unwritable_record_says_so_and_never_shows_zero_totals(served, board, tmp_path):  # noqa: F811
    board.rows = _rows()
    base, site = served()
    site.ledger.path.mkdir(parents=True)
    html = _get(base)[0]
    assert "there are no totals" in html and "Recorded since" not in html
    assert json.loads(_json(base)[1])["recorded"] is None


def test_the_record_is_behind_the_front_door(served, board):  # noqa: F811
    board.rows = _rows()
    base, site = served()
    status, body = _json(base, headers={})
    assert status == 403 and "answers" not in body and not site.ledger.path.exists()


@pytest.mark.parametrize(
    ("review", "body"),
    [
        ("Seen on CVE-2026-0001.\n\n[TRUNCATED at 9 bytes: 99 in the file]", PROPOSAL),
        ("Looks fine.\n\n[TRUNCATED at 9 bytes: 99 in the file]", PROPOSAL),
        ("Seen on CVE-2026-9999.", PROPOSAL + "\n[TRUNCATED at 9 bytes: 99 in the vault file]\n"),
    ],
)
def test_a_cut_text_is_not_measured_where_the_cut_could_change_the_answer(review, body):
    html = grounding_note(review, body)
    assert "grounding not measured" in html and "cut short" in html
    assert "gr-ok" not in html and "gr-bad" not in html


def test_a_value_missing_from_a_cut_response_is_still_reported():
    html = grounding_note("CVE-2026-9999\n[TRUNCATED at 9 bytes: 99]", PROPOSAL)
    assert "gr-bad" in html


def test_an_unknown_technique_is_never_worded_as_missing_from_the_proposal(served, board):  # noqa: F811
    board.rows = [_vrow(1, _content("See T9999 and CVE-2026-0001.", PROPOSAL + "T9999\n"))]
    base, _ = served()
    html = _get(base)[0]
    assert "1 cite something that is not (or an unknown technique id)" in html
    assert "1 of 2 cited values checked out" in html


def test_the_score_follows_a_poll_and_a_filter(served, board):  # noqa: F811
    html = _vget(served, board, _rows())
    page, _, script = html.partition("<script>")
    assert '<p class="muted" id="grounding">' in page
    # both ways the script swaps the board also swap the score
    assert script.count('"#grounding"') == 2


FRONT = (
    '---\ntype: finding\nagent: "proposal-validator"\ntitle: "2026-12-01-j7-lead-rotate.md"\n'
    f'proposal_sha256: "{"cd" * 32}"\nmodifies_access: "no"\n---\n\n'
)


def test_the_front_matter_of_the_verdict_note_is_not_a_claim():
    html = grounding_note(FRONT + "Checked CVE-2026-0001.", PROPOSAL)
    assert "gr-ok" in html and "grounding 1 of 1" in html


@pytest.mark.parametrize(
    "review",
    [
        "---\nChecked CVE-2026-9999.\n---\nCVE-2026-0001 holds.",
        "CVE-2026-0001 holds.\n\n---\nnote: CVE-2026-9999\n---\n",
        "---\nnote: CVE-2026-9999",
    ],
)
def test_only_a_leading_front_matter_block_is_left_out(review):
    html = grounding_note(review, PROPOSAL)
    assert "gr-bad" in html and "cve-2026-9999" in html.lower()


@pytest.mark.parametrize(
    "lines",
    [
        'new_items:\n  - "also CVE-2026-9999"\n',
        'superseded_by:\n  - "2026-12-01-other.md"\n  - "event: CVE-2026-9999 was fixed"\n',
        'duplicate_of:\n  - "2026-12-01-other.md"\nnote: CVE-2026-9999 is open\n',
        "- CVE-2026-9999 claimed\n",
    ],
)
def test_what_the_validator_wrote_in_the_front_matter_is_still_a_claim(lines):
    block = FRONT.replace("\n---\n\n", "\n" + lines + "---\n\n")
    html = grounding_note(block + "CVE-2026-0001 holds.", PROPOSAL)
    assert "gr-bad" in html and "cve-2026-9999" in html.lower() and "grounding 1 of 2" in html


def test_an_unclosed_block_of_indented_lines_returns_at_once():
    text = "---\nnew_items:\n" + "  - x\n" * 400 + "# CVE-2026-9999"
    assert "cve-2026-9999" in grounding_note(text, PROPOSAL).lower()


@pytest.mark.parametrize(
    "review, cls, said",
    [
        ("Seen on CVE-2026-0001.", "vd-ok", "validated"),
        ("Seen on CVE-2026-9999.", "vd-stale", "validated, not all grounded"),
        ("Looks fine to me.", "vd-stale", "validated, nothing to check"),
        (None, "vd-stale", "validated, grounding not measured"),
    ],
)
def test_a_validated_verdict_is_green_only_with_everything_found(review, cls, said):
    outcome = approvals.grounding_of(review or "x" * 30_000, PROPOSAL)
    assert approvals.verdict_badge("VALIDATED", outcome, FMT) == (
        f'<span class="bd {cls}" title="proposal-validator verdict">{said}</span>'
    )
    assert "vd-ok" not in approvals.verdict_badge("VALIDATED")
    assert "vd-bad" in approvals.verdict_badge("CONTRADICTED", outcome)
