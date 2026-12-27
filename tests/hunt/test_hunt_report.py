# SPDX-License-Identifier: Apache-2.0
"""A card from a research record; every record, id and page here is invented."""

import json
import time
from pathlib import Path

import pytest

from homelabnext.detections.attack import load_snapshot
from homelabnext.hunt import cli, model
from homelabnext.hunt.report import KIND, build_report_card, build_report_cards

ROOT = Path(__file__).resolve().parents[2]
KNOWN = load_snapshot(ROOT / "examples/hunt/attack-ids.yml")
A, B = "https://reports.example.org/a", "https://cert.example.net/b"


def record(body, **more):
    report = (
        f"## How it is observed\n\n{body}\n\n## Sources\n\nA list.\n\n## Sources\n\n"
        "[1] One T1486 (source nr: 1)\n"
        f"   URL: {A}\n\n[2, 3] Two (source nr: 2, 3)\n   URL: {B}\n"
    )
    return {
        "schema": "hnx-cti-research/1",
        "run_id": "ab" * 16,
        "job": "threat-weekly",
        "status": "ok",
        "tlp": "amber",
        "finished": "2031-03-04T18:59:00Z",
        "report": report,
        "sources": [{"url": A, "title": "one"}, {"url": B, "title": "two"}],
        **more,
    }


def test_the_example_report_makes_one_card():
    card, why = build_report_card(
        json.loads((ROOT / "examples/hunt/report.json").read_text()), KNOWN
    )
    assert why == "" and model.check_card(card) == card
    assert card["techniques"] == ["T1078"]
    assert card["source"]["kind"] == KIND and card["source"]["job"] == "threat-weekly"
    assert card["source"]["urls"] == [A, B]
    assert card["confidence"]["level"] == "low"
    assert any("unreviewed report" in r for r in card["confidence"]["reasons"])
    assert card["plan"]["observable_reads"] == []


@pytest.mark.parametrize(
    "body",
    [
        "A first use of T1078 [2].",
        "A first use of T1078. [3]",
        "A first use of T1078 [1-3].",
        f"A first use of T1078 [[2]]({B}).",
    ],
)
def test_citation_forms(body):
    card, why = build_report_card(record(body), KNOWN)
    assert why == "" and B in card["source"]["urls"]
    assert card["what_to_look_for"] == ["> A first use of T1078."]


@pytest.mark.parametrize(
    "body",
    [
        "It may use T1078 without a source. njRAT was seen elsewhere [1].",
        "The group might use T1078. 2024 saw other news [1].",
        "They use T1078 on host B. The advisory says more [1].",
        "They use T1078 (so it says.) the advisory says more [1].",
    ],
)
def test_a_claim_does_not_borrow_the_next_sentences_page(body):
    card, why = build_report_card(record(body), KNOWN)
    assert card is None and why == "no technique in a sentence that cites a listed page"


@pytest.mark.parametrize(
    "line",
    [
        "Sources" + " " * 100_000 + "x",
        " " * 100_000,
        "## Sources (" + ") (" * 30_000,
        "." * 100_000,
    ],
)
def test_no_line_of_a_report_costs_minutes(line):
    started = time.process_time()
    card, _ = build_report_card(record(f"A first use of T1078 [1].\n{line}"), KNOWN)
    assert card is not None and time.process_time() - started < 5


def test_only_a_cited_known_id_counts_and_the_rest_is_said():
    card, _ = build_report_card(
        record(
            "Valid accounts (T1078) [1]. A script (T1059.001). An odd one T9999 [1]. "
            "Never searched: bad.example [1]."
        ),
        KNOWN,
    )
    assert card["techniques"] == ["T1078"]
    assert card["dropped"] == [
        "technique T1059.001: no listed page in its sentence",
        "technique T9999: not a known ATT&CK id",
    ]
    assert "bad.example" not in json.dumps(card)


def test_an_id_in_a_source_title_or_an_address_is_no_statement():
    body = "See https://attack.mitre.org/techniques/T1078 [1]."
    assert build_report_card(record(body), KNOWN) == (None, "no technique id in the text")


def test_free_text_is_escaped():
    card, _ = build_report_card(record("`<script>` ran T1078 [x](y) [1]."), KNOWN)
    [line] = card["what_to_look_for"]
    assert line.startswith("> ") and "<" not in line and "`" not in line and "[" not in line


def test_attack_pages_alone_are_marked():
    url = "https://attack.mitre.org/techniques/T1078"
    doc = record("This maps to T1078 [1].", sources=[{"url": url}])
    doc["report"] = doc["report"].replace(A, url)
    card, _ = build_report_card(doc, KNOWN)
    assert any("MITRE ATT&CK itself" in r for r in card["confidence"]["reasons"])


@pytest.mark.parametrize(
    ("changes", "why"),
    [
        ({"schema": "other/1"}, "not a report record"),
        ({"status": "private-source"}, "the run did not end ok"),
        ({"run_id": "../x"}, "no usable run id, job or date"),
        ({"job": "a\nb"}, "no usable run id, job or date"),
        ({"tlp": "red"}, "marked above amber"),
        ({"sources": None}, "not a report record"),
        ({"sources": []}, "no technique in a sentence that cites a listed page"),
    ],
)
def test_no_card(changes, why):
    assert build_report_card(record("T1078 [1].", **changes), KNOWN) == (None, why)


def test_no_card_is_counted_by_reason():
    cards, without = build_report_cards(
        [record("T1078 [1]."), record("T1078 [1]."), record("nothing"), record("T9999 [1]."), 7],
        KNOWN,
    )
    assert len(cards) == 1
    assert without == {
        "no technique id in the text": 1,
        "no known technique id": 1,
        "not a report record": 1,
    }


def test_the_command_takes_report_files(capsys):
    argv = [
        "propose",
        "--report-file",
        str(ROOT / "examples/hunt/report.json"),
        "--attack-snapshot",
        str(ROOT / "examples/hunt/attack-ids.yml"),
        "--json",
    ]
    assert cli.main(argv) == 0
    out = json.loads(capsys.readouterr().out)
    assert len(out["cards"]) == 1 and out["reports_without_a_card"] == {}
    assert cli.main(["propose", "--attack-snapshot", argv[4], "--json"]) == 2
