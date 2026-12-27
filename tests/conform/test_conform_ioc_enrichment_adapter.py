# SPDX-License-Identifier: Apache-2.0
"""The ``ioc-enrichment`` adapter on its hand-made stand-in: what it sends, what it refuses and
what it makes of replies the contract does not cover.  Synthetic values only."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from conformance.fakes.ioc_enrichment_api import TOKEN, RecordedEnrichment
from conformance.protocols.ioc_enrichment import (
    AboveMaximum,
    EnrichmentError,
    JobNotFinished,
    TooMany,
    read_jsonl,
)
from homelabnext.conform.adapters.ioc_enrichment import PlatformEnrichment, make

NAME = "secretvalue.example.com"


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
    assert result.job_tlp == "amber+strict"
    (line,) = read_jsonl(p.export_jsonl().text)
    assert line.job_tlp == "red"  # what the platform says: never looser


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
        {"analyzer_reports": []},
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
    p.api.page_cap = 2
    with pytest.raises(EnrichmentError, match="a part"):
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
