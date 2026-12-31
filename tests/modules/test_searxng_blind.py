# SPDX-License-Identifier: Apache-2.0
"""A blind web search is visible (modules/searxng): the health hook refuses an answer made of
encyclopaedia pages only, and the canary counts the results outside them into metrics."""

from __future__ import annotations

import json
import runpy
import subprocess
from pathlib import Path

import pytest
import yaml

from tests.modules.web_search_front import Server
from tests.modules.web_search_module import ROLE_DIR, P, defaults, var

CANARY = ROLE_DIR / "files" / "hnx-search-canary"
ENCYCLOPAEDIA = [{"url": f"https://en.wikipedia.org/wiki/{i}", "engines": ["a"]} for i in range(5)]
WEB = [{"url": f"https://docs{i}.example.com/", "engines": ["b", "c"]} for i in range(3)]


def run_canary(tmp_path: Path, body: dict | None, queries=("one", "two")) -> dict:
    out = tmp_path / "x.prom"
    main = runpy.run_path(str(CANARY))["main"]
    with Server(body=body) as srv:
        argv = ["--url", "http://{}:{}".format(*srv.addr), "--out", str(out), "--pause", "0"]
        assert main(argv + [a for q in queries for a in ("--query", q)]) == 0
    assert out.stat().st_mode & 0o777 == 0o644
    return dict(line.rsplit(" ", 1) for line in out.read_text().splitlines())


def metric(m: dict, name: str) -> int:
    return int(m[f"searxng_canary_{name}"])


def test_encyclopaedia_pages_alone_are_blind_and_the_refusing_engines_are_named(tmp_path):
    body = {
        "results": ENCYCLOPAEDIA,
        "unresponsive_engines": [["brave", "too many requests"], ["duckduckgo", "CAPTCHA"]],
    }
    m = run_canary(tmp_path, body)
    assert metric(m, "blind_queries") == 2 and metric(m, "engines_answering") == 0
    assert metric(m, 'engine_unresponsive{engine="brave"}') == 1
    assert metric(m, 'engine_unresponsive{engine="duckduckgo"}') == 1


def test_web_results_are_not_blind_and_no_query_text_is_written(tmp_path):
    m = run_canary(tmp_path, {"results": ENCYCLOPAEDIA + WEB}, queries=("secret words",))
    assert metric(m, "blind_queries") == 0 and metric(m, "engines_answering") == 2
    assert metric(m, 'results{query="1"}') == 3
    assert "secret" not in (tmp_path / "x.prom").read_text()


def test_an_engine_whose_links_name_no_host_is_named_and_its_links_do_not_count(tmp_path):
    broken = [
        {"url": u, "engines": ["b"]} for u in ("http:///go/v1/abc", "/go/v1/abc", "http://[x")
    ]
    m = run_canary(tmp_path, {"results": broken}, queries=("one",))
    assert (metric(m, "engines_without_host"), metric(m, "blind_queries")) == (1, 1)
    assert m['searxng_canary_engine_without_host{engine="b"}'] == "1"
    whole = run_canary(tmp_path, {"results": WEB}, queries=("one",))
    assert metric(whole, "engines_without_host") == 0
    assert not [k for k in whole if "engine_without_host{" in k]


@pytest.mark.parametrize("body", ["not json", {"x": 1}])
def test_no_result_document_counts_as_blind(tmp_path, body):
    m = run_canary(tmp_path, body)
    assert metric(m, "blind_queries") == 2 and metric(m, "failed_requests") == 2


def health_assert() -> dict:
    tasks = yaml.safe_load((ROLE_DIR / "tasks" / "health.yml").read_text())[0]["block"]
    name = "The search found something outside the encyclopaedias"
    return next(t for t in tasks if t["name"] == name)["ansible.builtin.assert"]


@pytest.mark.requires_tool("ansible-playbook")
@pytest.mark.parametrize("results,healthy", [(ENCYCLOPAEDIA, False), (ENCYCLOPAEDIA + WEB, True)])
def test_health_needs_a_result_outside_the_encyclopaedias(tmp_path, results, healthy):
    pattern = yaml.safe_load((ROLE_DIR / "vars" / "main.yml").read_text())
    play = [
        {
            "hosts": "localhost",
            "gather_facts": False,
            "vars": {
                var("encyclopaedia_pattern"): pattern[var("encyclopaedia_pattern")],
                var("search"): {"json": {"results": results}},
            },
            "tasks": [{"ansible.builtin.assert": {"that": health_assert()["that"]}}],
        }
    ]
    book = tmp_path / "play.yml"
    book.write_text(yaml.safe_dump(play, width=1000))
    r = subprocess.run(
        ["ansible-playbook", "-i", "localhost,", "-c", "local", str(book)],
        capture_output=True,
        text=True,
    )
    assert (r.returncode == 0) is healthy, r.stdout + r.stderr


def test_the_canary_is_off_by_default_and_runs_a_few_times_a_day():
    d = defaults()
    assert d[P + "canary_textfile_dir"] == ""
    runs = d[P + "canary_oncalendar"].split()[1].split(":")[0].split(",")
    assert len(runs) * len(d[P + "canary_queries"]) <= 10
    json.dumps(d[P + "canary_queries"])


@pytest.mark.requires_tool("ansible-playbook")
def test_switching_the_canary_off_removes_it_and_a_host_without_it_is_left_alone(tmp_path):
    units, bins = tmp_path / "units", tmp_path / "bin"
    units.mkdir()
    bins.mkdir()
    play = [
        {
            "hosts": "localhost",
            "gather_facts": False,
            "vars": {
                var("unit_dir"): str(units),
                var("canary_program"): str(bins / "hnx-search-canary"),
                var("logical_id"): "web-search",
            },
            "tasks": [
                {"ansible.builtin.include_tasks": str(ROLE_DIR / "tasks" / "canary_off.yml")}
            ],
        }
    ]
    book = tmp_path / "play.yml"
    book.write_text(yaml.safe_dump(play, width=1000))
    argv = ["ansible-playbook", "-i", "localhost,", "-c", "local", str(book)]
    r = subprocess.run(argv, capture_output=True, text=True)
    assert r.returncode == 0 and "changed=0" in r.stdout, r.stdout + r.stderr
    # no timer file: nothing is asked of systemd, and what is left of an install goes
    (bins / "hnx-search-canary").write_text("x")
    r = subprocess.run([*argv, "--check"], capture_output=True, text=True)
    assert r.returncode == 0 and (bins / "hnx-search-canary").exists(), r.stdout + r.stderr


def test_the_canarys_timeout_covers_its_slowest_run():
    unit = (ROLE_DIR / "templates" / "canary.service.j2").read_text()
    assert "(searxng_canary_queries | length) * (30 + searxng_canary_pause_s | int) + 60" in unit
