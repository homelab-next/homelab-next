# SPDX-License-Identifier: Apache-2.0
"""Names a report rules out itself are left out of a case: ``observables`` skips them with the
reason "the report itself rules it out", for the whole lead, and no draft holds one.  Reserved
names only (``.example`` and a documentation address)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from homelabnext.lake.blue_planner import Case, Observable, observables, template_draft

DOC_ADDR = ".".join(str(o) for o in (192, 0, 2, 50))  # a documentation address


def _lead(*texts: str) -> dict:
    return {"lead_id": "abc12345def67890", "detection_logic": list(texts)}


def _kept(text: str) -> tuple[list[Observable], list[str]]:
    return observables(_lead(text))


def _values(lead: dict) -> list[str]:
    return [o.value for o in observables(lead)[0]]


# --------------------------------------------------------------- the report rules it out itself
def test_a_sentence_that_says_do_not_build_a_detection_rules_the_name_out():
    found, skipped = _kept(
        "Do not build detections on r4[.]example: these belong to another campaign."
    )
    assert [o.value for o in found] == []
    assert [line for line in skipped if "r4.example" in line] == [
        "r4.example: the report itself rules it out"
    ]


def test_a_name_in_another_sentence_too_is_still_left_out():
    lead = _lead(
        "Cobalt Strike traffic to r4[.]example was seen in three networks.",
        "Do not write a rule on r4[.]example, it belongs to another campaign.",
    )
    assert _values(lead) == []


def test_a_list_of_four_names_in_one_sentence_is_wholly_left_out():
    lead = _lead(
        "Do not build detections on a1[.]example, a2[.]example, a3[.]example or "
        "a4[.]example: other campaigns."
    )
    assert _values(lead) == []
    _, skipped = observables(lead)
    for name in ("a1.example", "a2.example", "a3.example", "a4.example"):
        assert f"{name}: the report itself rules it out" in skipped


def test_an_address_in_a_ruling_out_sentence_is_left_out():
    found, skipped = _kept(f"Never hunt on {DOC_ADDR}, it is our own scanner.")
    assert [o.value for o in found] == []
    assert [line for line in skipped if DOC_ADDR in line] == [
        f"{DOC_ADDR}: the report itself rules it out"
    ]


# --------------------------------------------------------------- what is NO ruling out
def test_do_not_open_an_attachment_leaves_the_name_an_indicator():
    found, _ = _kept("Do not open attachments from evil[.]example.")
    assert [o.value for o in found] == ["evil.example"]


def test_do_not_ignore_alerts_leaves_the_name_an_indicator():
    found, _ = _kept("Do not ignore alerts on evil[.]example.")
    assert [o.value for o in found] == ["evil.example"]


def test_do_not_wait_then_block_leaves_the_name_an_indicator():
    found, _ = _kept("Do not wait: block evil[.]example.")
    assert [o.value for o in found] == ["evil.example"]


def test_never_seen_before_a_rule_leaves_the_name_an_indicator():
    found, _ = _kept("Never seen before: a rule on evil[.]example is below.")
    assert [o.value for o in found] == ["evil.example"]


def test_what_stands_after_instead_is_not_ruled_out():
    found, _ = _kept("Do not hunt on r4[.]example, hunt on a7[.]example instead.")
    assert [o.value for o in found] == ["a7.example"]


def test_what_stands_after_but_is_not_ruled_out():
    found, _ = _kept("Do not build a rule on r4[.]example, but on a8[.]example.")
    assert [o.value for o in found] == ["a8.example"]


def test_what_stands_after_rather_and_before_do_not():
    found, skipped = _kept("Do not hunt on r4[.]example, rather on a8[.]example.")
    assert [o.value for o in found] == ["a8.example"]
    assert "r4.example: the report itself rules it out" in skipped
    found2, skipped2 = _kept("r4[.]example: do not hunt on it.")
    assert found2 == []
    assert "r4.example: the report itself rules it out" in skipped2


def test_ruling_out_in_a_later_field_removes_earlier_field_mentions():
    lead = {
        "lead_id": "abc12345def67890",
        "attack_techniques": [
            {
                "observable": "beacons to www.R4.example, drops `stage_two.ps1`, "
                "hits `/gate/v1/beacon` and runs `--bad-switch`"
            }
        ],
        "detection_logic": [
            "Do not hunt on r4[.]example, `stage_two.ps1`, `/gate/v1/beacon` or `--bad-switch`."
        ],
    }
    found, skipped = observables(lead)
    assert found == []
    for val in ("r4.example", "stage_two.ps1", "/gate/v1/beacon", "--bad-switch"):
        assert f"{val}: the report itself rules it out" in skipped


def test_direct_verbs_rule_out_without_build_or_write():
    cases = [
        ("Do not hunt on a1[.]example.", "a1.example"),
        ("Never alert on a2[.]example.", "a2.example"),
        ("Avoid blocking a3[.]example.", "a3.example"),
        ("Do not detect on a4[.]example.", "a4.example"),
        ("Should not search for a5[.]example.", "a5.example"),
    ]
    for text, name in cases:
        found, skipped = _kept(text)
        assert found == [], text
        assert f"{name}: the report itself rules it out" in skipped, text


def test_a_cve_id_is_never_ruled_out():
    lead = _lead("Do not hunt on CVE-2026-0001 or r4[.]example.")
    lead["cves"] = ["CVE-2026-0001"]
    found, skipped = observables(lead)
    assert [(o.kind, o.value) for o in found] == [("cve", "CVE-2026-0001")]
    assert "r4.example: the report itself rules it out" in skipped


# --------------------------------------------------------------- the draft
def test_the_draft_rule_holds_no_ruled_out_name():
    case = Case(
        lead_id="abc12345def67890",
        topic="Cobalt Strike",
        category="c2",
        cves=[],
        techniques=[],
        lead_generated_at=None,
        graph_build_id="b1",
    )
    found, _ = observables(
        _lead(
            "Do not build a detection on r4[.]example, it belongs to another campaign.",
            "Cobalt Strike beacons to a9[.]example over http.",
        )
    )
    case.observables = list(found)
    draft = template_draft(case)
    assert draft is not None
    held = " ".join(
        x
        for v in draft["detection"]["selection"].values()
        for x in (v if isinstance(v, list) else [v])
    )
    assert "r4.example" not in held
    assert "a9.example" in held
