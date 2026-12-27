# SPDX-License-Identifier: Apache-2.0
"""The sentence match of cti-research: each cited claim against the text of the pages it cites,
the passage copied by code, the list the job writes for the page reader, and the commands."""

from __future__ import annotations

import hashlib
import json
import os

import pytest

from tests.modules.cti_research_front import Front
from tests.modules.test_cti_research_script import (
    GOOD,
    make_config,
    mod,
    record,
    report,
    run,
)

PAGE = (
    "Example Agency bulletin\n"
    "The Example Group copied mail from 14 servers of the Northern Port Authority in March 2026.\n"
    "Investigators said the intruders did not reach the control network of the port.\n"
    'A spokesperson said "we found no evidence of\ndata being sold" after the review.\n'
    "The entry point was an unpatched gateway, tracked as CVE-2026-12345.\n"
)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CREDENTIALS_DIRECTORY", str(tmp_path / "creds"))
    monkeypatch.delenv("HNX_RUN_ID", raising=False)
    return tmp_path


OTHER = "A recipe for bread.\nMix flour, water, salt and yeast, then leave the dough to rise.\n"
URL, ELSE = "https://agency.example.com/bulletin", "https://kitchen.example.com/bread"


def source(text=PAGE, url=URL, kind="page", status="ok", number=1):
    return mod.Source(url, [number], status, kind if text else "none", text)


def one(sentence, text=PAGE, **kw):
    return mod.judge_claim(sentence, [source(text, **kw)], lambda _f: 1.0)


@pytest.mark.parametrize(
    ("sentence", "outcome"),
    [
        ('A spokesperson said "we found no evidence of data being sold" [1].', "matched"),
        ('A spokesperson said "we found no evidence of data being stolen" [1].', "not-found"),
        ("The intruders did reach the control network of the port [1].", "weak"),
        ("The Example Group copied mail from 40 servers of the Northern Port Authority [1].", "not-found"),
        ("In March 2026 mail on 14 Northern Port Authority servers was copied by Example Group [1].", "matched"),
        ("The flaw used was CVE-2026-99999, an unpatched gateway [1].", "not-found"),
    ],
)  # fmt: skip
def test_each_sentence_gets_its_outcome(sentence, outcome):
    row = one(sentence)
    assert row["outcome"] == outcome, row
    if outcome == "matched":
        assert row["passage"] and row["passage"] == PAGE[row["start"] : row["end"]]
        assert len(row["passage"]) <= mod.PASSAGE_CHARS


@pytest.mark.parametrize(
    ("claim", "outcome"),
    [
        ("The Example Group copied mail from forty (40) servers of the Northern Port Authority [1].", "not-found"),
        ("The Example Group copied mail from forty servers of the Northern Port Authority [1].", "weak"),
        ("The Example Group copied mail from forty-two servers of the Northern Port Authority [1].", "not-found"),
        ("The Example Group copied 12345 mails from 14 servers of the Northern Port Authority [1].", "not-found"),
        ("The Example Group, calling it 'the biggest haul in port history', copied mail from 14 servers [1].", "not-found"),
        ("The port's and the agency's mail on 14 servers was copied by the Example Group [1].", "matched"),
        ("(1) The Example Group copied mail from 14 servers of the Northern Port Authority [1].", "matched"),
    ],
)  # fmt: skip
def test_what_no_source_says_is_not_matched(claim, outcome):
    row = one(claim)
    assert row["outcome"] == outcome, row


@pytest.mark.parametrize(
    ("claim", "page", "outcome"),
    [
        ("The Example Group had stolen $2 billion from the Northern Port [1].",
         "The Example Group had stolen $2 million from the Northern Port.", "not-found"),
        ("The Example Group had stolen $2.1M from the Northern Port [1].",
         "The Example Group had stolen 2,100,000 dollars from the Northern Port.", "matched"),
        ("The Example Group used CVE-2026-1002 against the Northern Port [1].",
         "The Example Group used CVE-2026-1001, -1002 and -1003 against the Northern Port.", "matched"),
        ("The Example Group used CVE-2026-1002 and CVE-2027-2001 against the Northern Port [1].",
         "The Example Group used CVE-2026-1001, -1002, -2027-2001 against the Northern Port.", "matched"),
        ("The Example Group used 1001 flaws against the Northern Port [1].",
         "The Example Group used CVE-2026-1001, -1002 and -1003 against the Northern Port.", "not-found"),
    ],
)  # fmt: skip
def test_a_number_is_compared_by_its_value(claim, page, outcome):
    row = one(claim, page)
    assert row["outcome"] == outcome, row


def test_what_follows_the_last_citation_is_judged_too():
    text = (
        "The Example Group copied mail from 14 servers of the Northern Port Authority [1], destroying"
        " 900 backups and leaking CVE-2026-55555."
    )
    claims = mod.cited_claims(text)
    assert [c[1] for c in claims] == [[1], [1]]
    rows = [mod.judge_claim(c[0], [source()], lambda _f: 1.0, c[3]) for c in claims]
    assert [r["outcome"] for r in rows] == ["matched", "not-found"]
    comment = mod.judge_claim("a sign of how weak ports are", [source()], lambda _f: 1.0, "after")
    assert comment["outcome"] == "not-judged"


def test_a_claim_whose_parts_stand_in_several_sources_is_weak():
    claim = "Harbour cranes stopped, bakery ovens cooled, railway signals failed [1][2][3]."
    parts = ("Harbour cranes stopped.", "Bakery ovens cooled.", "Railway signals failed.")
    pages = [source(text, f"{URL}/{i}", number=i) for i, text in enumerate(parts, 1)]
    row = mod.judge_claim(claim, pages, lambda _f: 1.0)
    assert (row["outcome"], row["why"]) == ("weak", "spread over several sources")
    assert mod.judge_claim(claim, pages[:1], lambda _f: 1.0)["outcome"] == "not-found"


def test_a_page_that_was_cut_does_not_show_that_a_claim_is_missing():
    claim = "The Example Group sold the mail of 77 harbours [1]."
    cut = mod.Source(URL, [1], "ok", "page", PAGE, whole=False)
    row = mod.judge_claim(claim, [cut], lambda _f: 1.0)
    assert (row["outcome"], one(claim)["outcome"]) == ("source-unreadable", "not-found")


def test_a_page_of_tiny_lines_is_searched_in_few_passages():
    page = source("A\n" * 100_000 + PAGE)
    assert len(page.spans) <= 200_000 // mod.SPAN_CHARS + 10
    row = mod.judge_claim("CVE-2026-12345 was an unpatched gateway [1].", [page], lambda _f: 1.0)
    assert row["outcome"] == "matched" and len(row["passage"]) <= mod.PASSAGE_CHARS


def test_a_dropped_not_in_a_quotation_is_not_the_sources_words():
    row = one('The bulletin says "the intruders did reach the control network" [1].')
    assert row["outcome"] == "not-found" and row["quotes_missing"] == 1


def test_a_quotation_is_found_over_a_line_break_and_other_quote_marks_but_only_whole_words():
    assert source().find("we found no evidence of data being sold")
    assert source("He said it wasn\u2019t over yet.").find("it was") is None
    assert source("They called it \u2018the long game\u2019 then.").find(
        'called it "the long game"'
    )


def test_a_wrong_citation_number_is_not_found():
    text = "Mail from 14 servers of the Northern Port Authority was copied [2]."
    assert one(text, OTHER, url=ELSE)["outcome"] == "not-found"
    assert one("The group moved carefully through the port network [2].", OTHER)["outcome"] == (
        "not-found"
    )


def test_a_snippet_is_weak_at_best_and_never_settles_an_absence():
    snippet = "The Example Group copied mail from 14 servers of the Northern Port Authority"
    sentence = "The Example Group copied mail from 14 Northern Port Authority servers [1]."
    assert one(sentence, snippet, kind="snippet", status="blocked")["outcome"] == "weak"
    row = one("The dough was left to rise overnight [1].", snippet, kind="snippet")
    assert row["outcome"] == "source-unreadable" and not row["passage"]


def test_no_source_text_is_never_a_pass():
    row = one("The Example Group copied mail [1].", "", status="empty")
    assert row["outcome"] == "source-unreadable" and row["source"] is None


def test_the_best_of_the_cited_sources_is_shown():
    sources = [source(OTHER, ELSE), source()]
    row = mod.judge_claim(
        "The Example Group copied mail from 14 servers [1][2].", sources, lambda _f: 1.0
    )
    assert row["outcome"] == "matched" and row["source"] == 1


def test_offsets_re_cut_the_same_bytes_in_text_that_is_not_ascii():
    text = "Ünïcode héadline — „ß“ 🚀.\n" * 30 + "Żółć Group blocked 7 sérvers in Łódź.\n"
    row = one("The Żółć Group blocked 7 sérvers in Łódź [1].", text)
    assert row["outcome"] == "matched"
    assert text[row["start"] : row["end"]].encode() == row["passage"].encode()
    assert row["sha256"] == hashlib.sha256(text.encode()).hexdigest()


def test_a_long_sentence_of_a_source_is_cut_between_words_into_passages():
    text = "word " * 500 + "Example Group copied 14 servers " + "tail " * 100
    spans = mod.segments(text)
    assert max(b - a for a, b in spans) <= mod.PASSAGE_CHARS
    row = one("The Example Group copied 14 servers [1].", text)
    assert row["outcome"] == "matched" and len(row["passage"]) <= mod.PASSAGE_CHARS


def test_a_full_stop_inside_a_quotation_keeps_the_sentence_whole():
    text = 'They wrote "We saw it. Then we left." [1] Another sentence [2].'
    claims = [s for s, *_ in mod.cited_claims(text)]
    assert claims == ['They wrote "We saw it. Then we left [1]', "Another sentence [2]"]


def test_a_sentence_is_judged_part_by_part_each_against_its_own_source():
    text = "It copied mail from 14 servers [1], and the dough rose [2][3]; nobody noticed."
    assert mod.cited_claims(text) == [
        ("It copied mail from 14 servers [1]", [1], [], ""),
        ("and the dough rose [2][3]", [2, 3], [], ""),
        ("nobody noticed", [2, 3], [], "after"),
    ]


@pytest.mark.parametrize(
    ("quote", "found"),
    [
        ("We found no evidence, of data being SOLD,", True),
        ("no evidence \u2026 being sold", True),
        ("no evidence of [customer] data being sold", True),
        ("no evidence being sold of data", False),
        ("no evidence of data being sol", False),
    ],
)
def test_a_quotation_is_its_words_in_their_order(quote, found):
    assert bool(source().find(quote)) is found


def test_a_quotation_with_a_gap_is_shown_at_its_first_part():
    text = "One. They said we will not stop here today, and then more."
    at = source(text).find("we will ... then more")
    assert text[at[0] : at[1]] == "we will"


def test_a_date_outside_the_passage_is_weak_and_a_day_is_no_number_to_look_for():
    row = one("The intruders did not reach the control network of the port on 3 May 2026 [1].")
    assert (row["outcome"], row["why"]) == ("weak", "a date or a count is outside the passage")


def test_a_short_sum_is_the_long_one_and_a_spelled_count_is_no_number_to_look_for():
    text = "The group has stolen $2B+ from lending sites, the tracker says.\n"
    assert (
        one("The tracker says the group has stolen over $2 billion from lending sites [1].", text)[
            "outcome"
        ]
        == "matched"
    )
    row = one(
        "Five things follow: the group has stolen $2B from lending sites, says the tracker [1].",
        text,
    )
    assert (row["outcome"], row["why"]) == ("weak", "a date or a count is outside the passage")


def test_a_teaser_is_no_page_that_was_read(tmp_path):
    kept(tmp_path)
    deliver(tmp_path, {URL: PAGE})
    assert mod.load_sources(str(tmp_path / "data"), "shadow", "r1")[URL].kind == "snippet"


def test_an_unread_source_is_never_a_fault_of_the_report():
    claim = "The Example Group copied mail from 40 servers [1][2]."
    both = [source(), source("", ELSE, status="blocked")]
    row = mod.judge_claim(claim, both, lambda _f: 1.0)
    assert row["outcome"] == "source-unreadable" and "could not be read" in row["why"]
    assert not row["passage"]


@pytest.mark.parametrize(
    ("line", "outcome"),
    [
        ("**What to watch or do.** Rotate gateway credentials and rehearse recovery plans [1]", "not-judged"),
        ("**What to watch or do.** Patch CVE-2026-99999 on every gateway before anything else [1]", "not-found"),
        ("**Who is involved.** Coastal shipping insurers and freight brokers [1]", "not-judged"),
        ("**Who is involved.** Coastal shipping insurers in 77 countries and freight brokers [1]", "not-found"),
        ("**What is happening.** Coastal shipping insurers raised premiums for freight brokers [1]", "not-found"),
        ("Reported there [1]", "not-judged"),
    ],
)  # fmt: skip
def test_advice_and_listings_are_no_claims_of_a_source(line, outcome):
    [(claim, _numbers, _urls, part)] = mod.cited_claims(line)
    assert mod.judge_claim(claim, [source()], lambda _f: 1.0, part)["outcome"] == outcome


def test_a_list_mark_and_a_shortened_id_are_no_missing_numbers():
    row = one(
        "(2) The entry points were gateways: CVE-2026-12345, -12346 and -12347 [1].",
        "The entry points were gateways: CVE-2026-12345, CVE-2026-12346 and CVE-2026-12347.",
    )
    assert row["outcome"] == "matched", row


# ----------------------------------------------------------------------------- the list and the run


def listing(n, url):
    return f"[{n}] Title (source nr: {n})\n   URL: {url}\n\n"


REPORT = (
    "## Summary\n"
    "The Example Group copied mail from 14 servers of the Northern Port Authority [1].\n"
    "The group sold the data on a forum [2].\n"
    "Internal notes agree [3]. A library digest agrees [4].\n"
    "## Sources\n\n"
    + listing(1, URL)
    + listing(2, ELSE)
    + listing(3, "https://localhost/notes")
    + listing(4, "/library/document/abc")
)


def a_record(**over):
    return {
        "schema": mod.SCHEMA, "run_id": "r1", "job": "weekly-brief", "lane": "shadow",
        "status": "ok", "research_status": "ok", "tlp": "green", "report": REPORT,
        "report_sha256": hashlib.sha256(REPORT.encode()).hexdigest(), **over,
    }  # fmt: skip


def listed(tmp, run_id="r1", lane="shadow"):
    return json.loads((tmp / "data" / "pages" / lane / "in" / f"{run_id}.json").read_text())


def test_the_list_names_public_cited_pages_only(tmp_path):
    n = mod.queue_pages(a_record(), str(tmp_path / "data"), {}, {URL: "a snippet"})
    doc = listed(tmp_path)
    assert n == 2 and [p["url"] for p in doc["pages"]] == [URL, ELSE]
    assert doc["pages"][0] == {"numbers": [1], "url": URL, "snippet": "a snippet"}
    assert doc["tlp"] == "green"
    path = tmp_path / "data" / "pages" / "shadow" / "in" / "r1.json"
    assert path.stat().st_mode & 0o777 == 0o640


def test_a_sites_own_pages_and_a_refused_report_are_never_listed(tmp_path):
    settings = {"private_domains": ["kitchen.example.com"], "pages_max": 5}
    assert mod.queue_pages(a_record(), str(tmp_path / "data"), settings, {}) == 1
    for over in ({"status": "private-source"}, {"research_status": "private-source"}):
        assert mod.queue_pages(a_record(run_id="r2", **over), str(tmp_path / "data"), {}, {}) == 0
    assert mod.queue_pages(a_record(), str(tmp_path / "data"), {"pages_max": 1}, {}) == 1
    assert listed(tmp_path)["left_out"] == 1


def deliver(tmp, texts: dict, lane="shadow", run_id="r1"):
    """What the page reader would leave for the list."""
    got = tmp / "data" / "pages" / lane / "got"
    (got / run_id).mkdir(parents=True, exist_ok=True)
    rows = []
    for i, page in enumerate(listed(tmp, run_id, lane)["pages"]):
        text = texts.get(page["url"])
        row = {"url": page["url"], "status": "blocked", "sha256": ""}
        if text is not None:
            (got / run_id / f"{i}.txt").write_text(text)
            row = {**row, "status": "ok", "sha256": hashlib.sha256(text.encode()).hexdigest()}
        rows.append(row)
    (got / f"{run_id}.json").write_text(json.dumps({"pages": rows}))


def kept(tmp, **over):
    """A record in its lane, its list, and its pages as the reader leaves them."""
    rec = a_record(**over)
    path = tmp / "data" / "shadow" / "out" / "weekly-brief" / f"{rec['run_id']}.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rec))
    mod.queue_pages(rec, str(tmp / "data"), {}, {ELSE: "The group sold the data on a forum."})
    deliver(tmp, {URL: PAGE + "Read more bulletins.\n" * 40}, run_id=rec["run_id"])
    state = tmp / "data" / "shadow" / "state"
    state.mkdir(exist_ok=True)
    (state / "weekly-brief.last.json").write_text(json.dumps({"run_id": rec["run_id"]}))
    return path


def match(tmp):
    return mod.main(
        ["match", "--data-root", str(tmp / "data"), "--lane", "shadow", "--lane", "real"]
    )


def test_match_writes_beside_the_record_the_same_file_twice(tmp_path, capsys):
    path = kept(tmp_path)
    assert match(tmp_path) == 0
    beside = path.with_name("r1.match.json")
    first = beside.read_bytes()
    doc = json.loads(first)
    assert [r["outcome"] for r in doc["claims"]] == [
        "matched", "weak", "source-unreadable", "source-unreadable",
    ]  # fmt: skip
    assert doc["counts"]["claims"] == 4 and doc["counts"]["snippet_only"] == 1
    assert doc["marked"]["weak"] == [2] and doc["note"] == mod.MATCH_NOTE and doc["tlp"] == "green"
    assert path.read_text() == json.dumps(a_record())  # the record is never rewritten
    state = json.loads((tmp_path / "data/shadow/state/weekly-brief.match.json").read_text())
    assert state["counts"] == doc["counts"]
    assert "example.com" not in capsys.readouterr().out
    os.utime(beside, (0, 0))
    match(tmp_path)
    assert beside.read_bytes() == first


def test_a_text_that_is_not_the_one_hashed_or_is_a_link_is_not_used(tmp_path):
    kept(tmp_path)
    text = tmp_path / "data/pages/shadow/got/r1/0.txt"
    good = text.read_bytes()
    text.write_text("something else")
    assert mod.load_sources(str(tmp_path / "data"), "shadow", "r1")[URL].kind == "none"
    text.write_bytes(good)
    assert mod.load_sources(str(tmp_path / "data"), "shadow", "r1")[URL].kind == "page"
    text.rename(tmp_path / "secret")  # the very text that was hashed, behind a link
    text.symlink_to(tmp_path / "secret")
    assert mod.load_sources(str(tmp_path / "data"), "shadow", "r1")[URL].kind == "none"


def test_a_run_whose_match_was_killed_goes_last_and_is_given_up(tmp_path, monkeypatch, capsys):
    path = kept(tmp_path)
    beside = path.with_name("r1.match.json")
    tried = tmp_path / "data/shadow/state/r1.match-tries"

    def killed(*_a, **_k):
        raise KeyboardInterrupt

    with monkeypatch.context() as m:
        m.setattr(mod, "match_report", killed)
        for n in range(1, mod.MATCH_TRIES + 1):
            with pytest.raises(KeyboardInterrupt):
                match(tmp_path)
            assert tried.read_text() == str(n) and not beside.exists()
    assert match(tmp_path) == 1 and "given up" in capsys.readouterr().out
    counts = json.loads(beside.read_bytes())["counts"]
    assert counts["matched"] == counts["not-found"] == 0 and counts["pages"] == {
        "blocked": 1,
        "not-read": 1,
    }
    assert not tried.exists() and match(tmp_path) == 0


def test_more_text_than_is_held_for_a_report_is_not_read(tmp_path, monkeypatch):
    kept(tmp_path)
    monkeypatch.setattr(mod, "REPORT_TEXT_CHARS", 100)
    assert mod.load_sources(str(tmp_path / "data"), "shadow", "r1")[URL].status == "not-read"


def test_show_and_replay_print_sentence_outcome_passage_and_address(env, capsys):
    path = kept(env)
    make_config(env)
    argv = ["match-replay", "--config-dir", str(env / "cfg"), "--data-root", str(env / "data")]
    assert mod.main([*argv, str(path), "--sample", "5", "--seed", "3"]) == 0
    out = capsys.readouterr().out
    assert "== matched: 1 of 1 (seed 3)" in out and "== marked: 1 of 1" in out
    assert mod.main(["match-show", str(path)]) == 0
    out = capsys.readouterr().out
    assert mod.MATCH_NOTE in out and "[matched] The Example Group" in out and URL in out


def test_replay_lists_the_pages_of_a_record_that_has_none(env, capsys):
    make_config(env)
    path = env / "old.json"
    path.write_text(json.dumps(a_record(run_id="old")))
    argv = ["match-replay", "--config-dir", str(env / "cfg"), "--data-root", str(env / "data")]
    assert mod.main([*argv, str(path)]) == 0
    assert "old: 2 pages listed" in capsys.readouterr().out
    assert mod.main([*argv, str(path)]) == 0
    assert "waiting for the page reader" in capsys.readouterr().out
    assert not (env / "old.match.json").exists()


@pytest.mark.parametrize("enabled", [False, True])
def test_a_run_lists_its_pages_only_when_pages_are_on(env, enabled):
    with Front(report=report(GOOD)) as f:
        make_config(env, f.url, pages_enabled=enabled)
        assert run(env, lane="shadow") == 0
    assert (env / "data" / "pages").exists() is enabled
    if enabled:
        run_id = record(env, lane="shadow")["run_id"]
        assert len(listed(env, run_id)["pages"]) == 4


def test_a_list_that_cannot_be_written_does_not_change_the_run(env, monkeypatch, capsys):
    monkeypatch.setattr(mod, "queue_pages", lambda *a: 1 / 0)
    with Front(report=report(GOOD)) as f:
        make_config(env, f.url, pages_enabled=True)
        assert run(env) == 0
    assert record(env)["status"] == "ok"
    assert "not listed: ZeroDivisionError" in capsys.readouterr().out
