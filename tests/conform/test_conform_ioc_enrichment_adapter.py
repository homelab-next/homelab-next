# SPDX-License-Identifier: Apache-2.0
"""The ``ioc-enrichment`` adapter on its stand-in: what it sends, what it refuses and
what it makes of replies the contract does not cover.  Synthetic values only."""

from __future__ import annotations

import ipaddress
import time
from pathlib import Path

import pytest
import yaml

from conformance.fakes.ioc_enrichment_api import TOKEN, RecordedEnrichment
from conformance.protocols.ioc_enrichment import (
    AboveMaximum,
    EnrichmentError,
    JobNotFinished,
    JobRefused,
    TooMany,
    read_jsonl,
)
from homelabnext.conform.adapters.ioc_enrichment import PlatformEnrichment, make
from tests.conform.dripping import drip

NAME = "secretvalue.example.com"


def _nested(depth: int) -> list:
    """A list in a list, ``depth`` of them: deeper than a marker is looked for."""
    out: list = []
    for _ in range(depth):
        out = [out]
    return out


@pytest.fixture
def platform():
    made = []

    def build(**settings):
        made.append(RecordedEnrichment(**settings))
        made[-1].ceiling(settings.get("submitter_ceiling", "clear"))
        made[-1].analyzer("Open_One", "domain", "red")
        return made[-1]

    yield build
    for p in made:
        p.close()


def test_the_request_names_the_label_the_analyzers_no_connector_and_a_new_job(platform):
    p = platform()
    p.analyse(NAME, "domain", tlp="clear")
    result = p.analyse(NAME, "domain", tlp="green")
    assert p.api.bodies[-1] == {
        "observable_name": NAME,
        "observable_classification": "domain",
        "tlp": "GREEN",
        "analyzers_requested": ["Open_One"],
        "connectors_requested": [],
        "scan_mode": 1,
    }
    assert result.job == 2  # not the earlier job's answer


def test_amber_strict_goes_as_red_and_never_to_an_amber_analyzer(platform):
    p = platform()
    p.analyzer("Up_To_Amber", "domain", "amber")
    result = p.analyse(NAME, "domain", tlp="amber+strict")
    assert p.api.bodies[-1]["tlp"] == "RED" and result.withheld == ("Up_To_Amber",)
    assert result.job_tlp == "red"  # what the platform says: never looser
    (line,) = read_jsonl(p.export_jsonl().text)
    assert line.job_tlp == "red"


@pytest.mark.parametrize("maximum", ["amber", "WHITE", "PURPLE", 3])
def test_a_maximum_the_platform_spells_otherwise_admits_nothing(platform, maximum):
    p = platform()
    p.api.analyzers["Open_One"]["maximum_tlp"] = maximum
    with pytest.raises(AboveMaximum):
        p.analyse(NAME, "domain", tlp="clear")
    assert not p.api.bodies


def test_an_analyzer_the_platform_drops_is_named(platform):
    p = platform()
    p.analyzer("Elsewhere", "domain", "red")
    p.api.analyzers["Elsewhere"]["observable_supported"] = ["ip"]
    result = p.analyse(NAME, "domain", tlp="clear")
    assert result.not_run == ("Elsewhere",) and [r.analyzer for r in result.reports] == ["Open_One"]


def test_a_name_the_platform_does_not_have_sends_nothing(platform):
    p = platform()
    del p.api.analyzers["Open_One"]
    with pytest.raises(EnrichmentError, match="no analyzer"):
        p.analyse(NAME, "domain", tlp="clear")
    assert not p.api.bodies


@pytest.mark.parametrize(
    "change",
    [
        {"status": "failed"},
        {"status": "killed"},
        {"status": None},
        {"analyzer_reports": None},
        {"pivots_to_execute": None},
        {"observable_name": "other.example.com"},
        {"analyzer_reports": [{"name": "Never_Asked", "status": "SUCCESS"}]},
    ],
)
def test_a_job_that_is_no_answer_is_an_error_that_quotes_nothing(platform, change):
    p = platform()
    answer = p.api.answer

    def changed(path, query, headers):
        status, doc = answer(path, query, headers)
        return status, {**doc, **change} if path.startswith("/api/jobs/") else doc

    p.api.answer = changed
    with pytest.raises(EnrichmentError) as err:
        p.analyse(NAME, "domain", tlp="clear")
    assert "secretvalue" not in str(err.value) and TOKEN not in str(err.value)


def test_an_unfinished_job_names_its_id(platform):
    p = platform()
    p.stall()
    with pytest.raises(JobNotFinished) as err:
        p.analyse(NAME, "domain", tlp="clear", seconds=1)
    assert err.value.job == 1 and "secretvalue" not in str(err.value)


def test_an_export_the_platform_cuts_short_is_refused(platform):
    p = platform()
    for _ in range(3):
        p.analyse(NAME, "domain", tlp="clear")
    p.api.short = True
    with pytest.raises(EnrichmentError, match="in part"):
        p.export_jsonl()
    with pytest.raises(TooMany):
        p.export_jsonl(limit=2)


def test_an_export_leaves_out_unfinished_and_file_jobs(platform):
    p = platform()
    for _ in range(3):
        p.analyse(NAME, "domain", tlp="clear")
    p.api.jobs[0]["status"] = "running"
    p.api.jobs[1]["is_sample"] = True
    assert [r.job for r in read_jsonl(p.export_jsonl().text)] == [3]


def test_more_jobs_than_a_page_are_walked_newest_first_and_whole(platform):
    p = platform()
    for n in range(150):
        p.api.keep(f"h{n}.example.com", "domain", "CLEAR", ["Open_One"], [])
    assert [r.job for r in read_jsonl(p.export_jsonl().text)] == list(range(1, 151))
    asked = [(r["page"], r["page_size"]) for r in p.api.requests if r["path"] == "/api/jobs"]
    assert asked == [("1", "100"), ("2", "100")]


def test_too_many_jobs_are_refused_before_any_is_read(platform):
    p = platform()
    for n in range(3):
        p.api.keep(f"h{n}.example.com", "domain", "CLEAR", ["Open_One"], [])
    with pytest.raises(TooMany):
        p.export_jsonl(limit=2)
    assert [r["path"] for r in p.api.requests] == ["/api/jobs"]


@pytest.mark.parametrize(("every_time", "ok"), [(False, True), (True, False)])
def test_a_job_added_between_two_pages_is_walked_again(platform, every_time, ok):
    p = platform()
    for n in range(150):
        p.api.keep(f"h{n}.example.com", "domain", "CLEAR", ["Open_One"], [])
    added = []

    def add(page):
        if page == 2 and (every_time or not added):
            added.append(p.api.keep("late.example.com", "domain", "CLEAR", ["Open_One"], []))

    p.api.on_page = add
    if ok:
        assert len(read_jsonl(p.export_jsonl().text)) == 151
    else:
        with pytest.raises(EnrichmentError, match="kept changing"):
            p.export_jsonl()
        assert len(added) == 2


@pytest.mark.parametrize("name", ["a[.]example.com", "a\\.example.com"])
def test_what_the_platform_would_rewrite_is_not_sent(platform, name):
    p = platform()
    with pytest.raises(ValueError, match="printable") as err:
        p.analyse(name, "domain", tlp="clear")
    assert "example" not in str(err.value) and not p.api.bodies


# documentation, loopback and multicast, as numbers: none is public
@pytest.mark.parametrize("number", [0xC0000201, 0x7F000001, 0xE0000001])
def test_an_address_the_platform_will_not_take_is_a_refusal(platform, number):
    address = str(ipaddress.ip_address(number))
    p = platform()
    p.analyzer("For_Ip", "ip", "red")
    with pytest.raises(JobRefused, match="refused the job") as err:
        p.analyse(address, "ip", tlp="clear")
    assert address not in str(err.value)


@pytest.mark.parametrize(
    ("data", "want"),
    [
        ({"a": [["TLP:RED"]]}, "red"),
        ({"a": "x" * (1024 * 1024)}, "red"),
        (_nested(40), "red"),
        ({"a": "nothing to see"}, "clear"),
    ],
)
def test_report_data_that_cannot_be_cleared_is_red(platform, data, want):
    p = platform()
    p.declare("Open_One", "clear")
    p.reports("Open_One", data)
    assert p.analyse(NAME, "domain", tlp="clear").tlp == want


def test_analyzers_that_ran_and_left_nothing_are_failed_reports(platform):
    p = platform()
    p.silent("Open_One")
    (report,) = p.analyse(NAME, "domain", tlp="clear").reports
    assert (report.status, report.data) == ("failed", None)
    p.api.keep("x.example.com", "domain", "CLEAR", [], [])  # no analyzer ran: not exported
    assert [r.job for r in read_jsonl(p.export_jsonl().text)] == [1]


def test_a_reply_that_drips_its_headers_ends_with_the_time():
    with drip() as url:
        other = PlatformEnrichment(url, token=lambda: TOKEN, analyzers={"domain": ["A"]})
        start = time.monotonic()
        with pytest.raises(EnrichmentError, match="time given"):
            other.analyse(NAME, "domain", tlp="clear", seconds=1)
    assert time.monotonic() - start < 3


def test_a_job_whose_analyzers_all_failed_is_an_error_not_a_result(platform):
    s = platform()
    s.analyzer("Only_One", "domain", "red")
    s.fail("Only_One")
    s.fail("Open_One")  # the fixture's own
    with pytest.raises(EnrichmentError, match="did not produce a result"):
        s.analyse("a.example.com", "domain", tlp="red")
    assert s.export_jsonl().records == 0


def test_the_kind_is_the_one_the_platform_keeps_the_job_under(platform):
    s = platform()
    s.analyzer("Any", "domain", "red")
    assert s.analyse("trail.example.com.", "domain", tlp="red").kind == "generic"


def test_settings_that_are_wrong_or_missing_are_refused(monkeypatch):
    monkeypatch.delenv("HNX_ENDPOINT_ENRICHMENT", raising=False)
    with pytest.raises(LookupError):
        make()
    base = "https://enrich.example.com"
    with pytest.raises(ValueError, match="unknown setting"):
        make(base_url=base, colour="red")
    with pytest.raises(ValueError, match="analyzers maps"):
        make(base_url=base, analyzers={"domain": ["../jobs"]})
    with pytest.raises(ValueError):
        make(base_url=base, submitter_ceiling="no-such")
    with pytest.raises(ValueError, match="plaintext"):
        PlatformEnrichment("http://enrich.example.com", token=lambda: TOKEN)
    with pytest.raises(EnrichmentError, match="token"):
        make(base_url=base, analyzers={"domain": ["A"]}).analyse(NAME, "domain", tlp="clear")


def test_the_modules_target_passes_the_suite_with_nothing_skipped():
    from homelabnext.conform import run_capability

    (manifest,) = [
        m
        for m in (Path(__file__).parents[2] / "modules").glob("*/module.yml")
        if "ioc-enrichment" in yaml.safe_load(m.read_text()).get("provides", {}).get("slots", {})
    ]
    target = str(manifest.parent / "conformance" / "target.yml")
    run = run_capability("ioc-enrichment", target)
    assert run.results and all(r.status == "pass" for r in run.results), [
        r.to_dict() for r in run.results if r.status != "pass"
    ]
