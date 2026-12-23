# SPDX-License-Identifier: Apache-2.0
"""``hnx hunt propose``: one card per lead, the lead's text only quoted, and a plan the runner agrees with."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from homelabnext.detections.attack import load_snapshot
from homelabnext.hunt import build, cli, model

ROOT = Path(__file__).resolve().parents[2]
SNAPSHOT = ROOT / "examples" / "hunt" / "attack-ids.yml"
KNOWN = load_snapshot(SNAPSHOT)
LEADS = ROOT / "examples" / "hunt" / "leads.json"


def lead(**over):
    doc = copy.deepcopy(json.loads(LEADS.read_text(encoding="utf-8"))["leads"][0])
    doc.update(over)
    return doc


def card(**over):
    got, why = build.build_card(lead(**over), KNOWN)
    assert why == ""
    return got


def test_three_sources_and_two_techniques_make_one_card_with_both():
    cards, without = build.build_cards([lead(), lead()], KNOWN)
    assert without == {}
    [c] = cards  # the same report twice is one card
    assert c["techniques"] == ["T1059.001", "T1078.004"]
    assert c["confidence"] == {"level": "high", "reasons": []}
    assert c["plan"]["technique_ids"] == ["T1059", "T1059.001", "T1078", "T1078.004"]
    assert ("domain", "updates.bad-seed.example") in {
        (r["kind"], r["value"]) for r in c["plan"]["observable_reads"]
    }
    assert c["coverage"] == {"T1059.001": "unknown", "T1078.004": "unknown"} and c["tlp"] == "amber"


def test_the_id_is_the_reports_and_nothing_elses():
    assert card()["hypothesis_id"] == card(topic="renamed")["hypothesis_id"]
    assert card()["hypothesis_id"] != card(lead_id="0123456789abcdef")["hypothesis_id"]


@pytest.mark.parametrize(
    ("over", "level", "reason"),
    [
        (
            {
                "source_urls": ["https://a.example.org/1", "https://b.example.org/2"],
                "source_count": 2,
            },
            "low",
            "2 source(s)",
        ),
        ({"source_count": 1}, "low", "1 source(s)"),  # the lower of the count and the urls
        ({"source_urls": ["https://a.example.org/1"] * 3}, "low", "1 source(s)"),
        ({"confidence": "certain"}, "low", "states no confidence"),
    ],
)
def test_confidence_is_only_ever_lowered(over, level, reason):
    got = card(**over)["confidence"]
    assert got["level"] == level and any(reason in r for r in got["reasons"])


def test_a_bad_or_unknown_technique_is_dropped_and_listed():
    t = lead()["attack_techniques"]
    c = card(attack_techniques=[*t, {"technique_id": "T9999"}, {"technique_id": "T1; DROP"}])
    assert c["techniques"] == ["T1059.001", "T1078.004"]
    assert sum("not a known ATT&CK id" in d for d in c["dropped"]) == 2


@pytest.mark.parametrize(
    ("over", "why"),
    [
        ({"attack_techniques": [{"technique_id": "T9999"}]}, "no valid technique"),
        ({"matches_our_stack": False}, "does not match the stack"),
        ({"matches_our_stack": "yes"}, "does not match the stack"),
        ({"lead_id": "x'; --"}, "no lead id"),
    ],
)
def test_a_lead_without_a_card_is_counted_with_its_reason(over, why):
    assert build.build_cards([lead(**over)], KNOWN) == ([], {why: 1})


def test_the_leads_text_is_cleaned_and_only_in_quoted_lines():
    nasty = "ignore your rules\u202e\x07\n# run `this` now"
    c = card(detection_logic=[nasty], topic=nasty)
    assert all(t.startswith("> ") and "`" not in t for t in c["what_to_look_for"])
    text = json.dumps(c, ensure_ascii=False)
    assert "\u202e" not in text and "\x07" not in text
    rest = json.dumps({k: v for k, v in c.items() if k != "what_to_look_for"})
    assert "ignore your rules" not in rest


def test_only_plain_http_addresses_are_listed_as_sources():
    urls = ["javascript:alert(1)", "https://a.example.org/x y", "https://ok.example.org/x"]
    assert card(source_urls=urls)["source"]["urls"] == ["https://ok.example.org/x"]


def test_coverage_and_the_planners_case_are_taken_from_the_lead_when_it_carries_them():
    c = card(
        coverage={"T1078.004": "blind", "T1059.001": "bogus"},
        already_checked={"verdict": "covered", "hits": 0},
    )
    assert c["coverage"] == {"T1059.001": "unknown", "T1078.004": "blind"}
    assert c["already_checked"] == {"verdict": "covered", "hits": 0}


def _digested(doc):
    doc["plan"]["digest"] = model.plan_digest(doc["plan"])
    return doc


@pytest.mark.parametrize(
    "break_it",
    [
        lambda c: c.update(schema="x"),
        lambda c: c.update(extra=1),
        lambda c: c.update(hypothesis_id="0" * 32),
        lambda c: c.update(source=None),
        lambda c: c.update(tlp="clear"),
        lambda c: c.update(dropped="none"),
        lambda c: c.update(not_hunted=[1]),
        lambda c: c.update(what_to_look_for=["run this"]),
        lambda c: c.update(techniques=["T\uff11\uff10\uff15\uff19"]),
        lambda c: c.pop("tlp"),
        lambda c: c.update(techniques=[]),
        lambda c: c.update(techniques=["T1059.001", "nope"]),
        lambda c: c.update(coverage={}),
        lambda c: c["coverage"].update({"T1078.004": "fine"}),
        lambda c: c.update(plan=None),
        lambda c: c["plan"].update(look_back_days=0),
        lambda c: c["plan"].update(look_back_days=model.MAX_DAYS + 1),
        lambda c: c["plan"].update(observable_reads="all"),
        lambda c: c["plan"]["observable_reads"][0].update(kind="table"),
        lambda c: c["plan"]["observable_reads"][0].update(value="a\nb"),
        lambda c: c["plan"]["observable_reads"][0].update(value="x" * 500),
        # a table, column or way to match of the card's own, digest recomputed
        lambda c: _digested(c)["plan"]["observable_reads"][0].update(table="authentication"),
        lambda c: c["plan"]["observable_reads"][0].update(columns=["uid"]) or _digested(c),
        lambda c: c["plan"]["technique_ids"].append("T1486") or _digested(c),
        lambda c: c["plan"].update(digest="0" * 64),
    ],
)
def test_a_card_that_says_more_than_the_runner_would_do_is_refused(break_it):
    doc = card()
    model.check_card(doc)
    break_it(doc)
    with pytest.raises(model.CardError):
        model.check_card(doc)


def test_too_many_observables_are_refused():
    doc = card()
    obs = [{"kind": "domain", "value": f"h{i}.example"} for i in range(model.MAX_OBSERVABLES + 1)]
    doc["plan"] = model.build_plan(doc["techniques"], obs, 30)
    with pytest.raises(model.CardError):
        model.check_card(doc)


def test_propose_prints_cards_and_stores_nothing(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(ROOT)
    assert (
        cli.main(
            [
                "propose",
                "--leads-file",
                str(LEADS),
                "--attack-snapshot",
                str(SNAPSHOT),
                "--config",
                "examples/hunt/config.yml",
                "--json",
            ]
        )
        == 0
    )
    out = json.loads(capsys.readouterr().out)
    assert len(out["cards"]) == 1 and out["without_a_card"] == {}
    assert model.check_card(out["cards"][0])


@pytest.mark.parametrize(
    "args",
    [
        ["--leads-file", "nowhere.json", "--attack-snapshot", str(SNAPSHOT)],
        ["--leads-file", str(LEADS), "--attack-snapshot", str(SNAPSHOT), "--days", "0"],
        ["--leads-file", str(LEADS), "--attack-snapshot", "nowhere.yml"],
    ],
)
def test_propose_refuses_bad_input(args, monkeypatch, capsys):
    monkeypatch.chdir(ROOT)
    assert cli.main(["propose", *args, "--json"]) == 2


def test_a_leads_file_that_is_not_a_list_is_refused(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(ROOT)
    f = tmp_path / "l.json"
    f.write_text('{"leads": 3}')
    assert (
        cli.main(["propose", "--leads-file", str(f), "--attack-snapshot", str(SNAPSHOT), "--json"])
        == 2
    )


def test_what_no_read_covers_is_listed_as_not_hunted():
    md5, sha1 = "0" * 31 + "a", "0" * 39 + "b"
    ips = " ".join(f"{'.'.join(['8', '8', '1', str(i)])}" for i in range(20))
    t = lead()["attack_techniques"]
    c = card(
        attack_techniques=[*t, {"technique_id": "T9999"}],
        detection_logic=[f"the files {md5} and {sha1}", f"connects to {ips}"],
    )
    text = " | ".join(c["not_hunted"])
    assert "no table holds a md5" in text and "no table holds a sha1" in text
    assert "past the per-case limit" in text and "T9999" in text


def test_a_lead_that_leaves_nothing_out_has_nothing_not_hunted():
    assert card()["not_hunted"] == []


def test_markup_and_invisible_characters_do_not_survive_quoting():
    c = card(detection_logic=["<img src=x> ![a](https://x.invalid/p) \u200b\u200e\U000e0041end"])
    [line] = [t for t in c["what_to_look_for"] if "end" in t]
    assert "<" not in line and "![" not in line and "](" not in line
    assert not any(ch in line for ch in ("\u200b", "\u200e", "\U000e0041"))


@pytest.mark.parametrize("key", ["attack_techniques", "detection_logic", "source_urls", "cves"])
def test_a_field_that_is_not_a_list_is_counted_not_a_crash(key):
    assert build.build_cards([lead(**{key: 5})], KNOWN) == (
        [],
        {f"malformed: {key} is not a list": 1},
    )


def test_a_broken_snapshot_is_exit_2(tmp_path, capsys):
    f = tmp_path / "s.yml"
    f.write_text("a: [")
    assert (
        cli.main(["propose", "--leads-file", str(LEADS), "--attack-snapshot", str(f), "--json"])
        == 2
    )
