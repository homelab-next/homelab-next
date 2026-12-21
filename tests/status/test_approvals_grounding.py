# SPDX-License-Identifier: Apache-2.0
"""The grounding badge on the Approvals page (ADR-0061, observe mode): the validator's response is
checked against the proposal text it was given and the result sits beside the verdict.  It never
changes the verdict, the buttons or the decision, and a missing or failed measurement is never a
score and never a pass.  Synthetic data only."""

from __future__ import annotations

import pytest
from test_approvals import broker, served  # noqa: F401
from test_approvals_board import _card, _vget, _vrow, board  # noqa: F401

from homelabnext import grounding
from homelabnext.status import approvals
from homelabnext.status.approvals import REVIEW_LINE, grounding_note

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
        + REVIEW_LINE.format(marker=MARKER)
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
    for c, cls in ((ok, "gr-ok"), (bad, "gr-bad")):
        head = _meta(c)
        assert cls in head and 'title="proposal-validator verdict">validated</span>' in head
        assert head.index("validated</span>") < head.index(cls)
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
    assert "grounding" not in c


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
