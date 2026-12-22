# SPDX-License-Identifier: Apache-2.0
"""tools/ci_flakes.py: the rerun rule and the flake register (an issue per flaky test id)."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("ci_flakes", ROOT / "tools" / "ci_flakes.py")
assert spec and spec.loader
ci_flakes = importlib.util.module_from_spec(spec)
sys.modules["ci_flakes"] = ci_flakes
spec.loader.exec_module(ci_flakes)


def job(name, conclusion="failure", jid=1):
    return {"name": name, "conclusion": conclusion, "id": jid}


def test_a_failed_shard_and_its_aggregates_are_rerun():
    jobs = [
        job("test (3.13, 5/96)"),
        job("test-ok"),
        job("coverage (3/17)"),
        job("coverage"),
        job("precheck", "success"),
    ]
    assert ci_flakes.rerun_decision(jobs) == (True, "2 shard(s) failed")


def test_a_red_that_is_not_a_shard_is_never_rerun():
    go, why = ci_flakes.rerun_decision([job("test (3.13, 5/96)"), job("secret-scan")])
    assert not go and "secret-scan" in why
    assert not ci_flakes.rerun_decision([job("precheck")])[0]


def test_an_aggregate_alone_or_nothing_failed_is_not_rerun():
    assert not ci_flakes.rerun_decision([job("test-ok")])[0]
    assert not ci_flakes.rerun_decision([job("test (3.13, 1/96)", "success")])[0]


def test_failed_tests_and_budgets_are_read_from_a_shard_log():
    log = (
        "2026-12-21T10:00:00.0000000Z FAILED tests/lake/test_x.py::test_a - assert 1 == 2\n"
        "2026-12-21T10:00:01.0000000Z FAILED tests/lake/test_x.py::test_a - again\n"
        "2026-12-21T10:00:02.0000000Z tests/workflows: 185.0s > budget 180s (suite_budgets in pyproject.toml)\n"
    )
    assert ci_flakes.flaky_ids("test (3.13, 5/96)", log) == ["tests/lake/test_x.py::test_a"]
    assert ci_flakes.flaky_ids("test (3.13, 5/96)", "nothing") == ["job:test"]


def test_ids_with_spaces_and_colour_codes_are_read():
    log = "\x1b[31mFAILED tests/a.py::test_x[a b] - boom\x1b[0m\n"
    assert ci_flakes.flaky_ids("test (3.13, 1/96)", log) == ["tests/a.py::test_x[a b]"]


def test_a_cancelled_non_shard_job_blocks_the_rerun():
    go, why = ci_flakes.rerun_decision([job("test (3.13, 5/96)"), job("precheck", "cancelled")])
    assert not go and "precheck" in why


def test_jobs_beyond_the_first_page_are_all_read():
    lines = "\n".join(json.dumps(job(f"test (3.13, {i}/96)", "success", i)) for i in range(150))
    assert len(ci_flakes.jobs_of("p", lambda *a, **k: lines)) == 150


class FakeGh:
    def __init__(self, existing):
        self.calls = []
        self.existing = existing

    def __call__(self, *args, check=True):
        self.calls.append(args)
        if args[0] == "api" and "attempts/1/jobs" in args[-1]:
            return "\n".join(
                json.dumps(j) for j in [job("test (3.13, 5/96)", jid=77), job("test-ok", jid=78)]
            )
        if args[0] == "api" and args[-1].endswith("/jobs/77/logs"):
            return "FAILED tests/a.py::test_one - boom\nFAILED tests/b.py::test_two\n"
        if args[:2] == ("issue", "list"):
            return "[]"  # the search, which can know nothing of issues that exist
        if args[:2] == ("api", "graphql"):
            return "\n".join(json.dumps(i) for i in self.existing)
        return ""


def test_the_first_sighting_opens_an_issue_and_a_repeat_comments():
    fake = FakeGh([{"number": 9, "title": "flake: tests/b.py::test_two", "state": "CLOSED"}])
    ids = ci_flakes.record(
        "o/r", "5", "https://example.test/run/5", run=fake, now="2026-12-21 10:00Z"
    )
    assert ids == ["tests/a.py::test_one", "tests/b.py::test_two"]
    kinds = [c[:2] for c in fake.calls]
    assert (
        ("issue", "create") in kinds
        and ("issue", "reopen") in kinds
        and ("issue", "comment") in kinds
    )
    create = next(c for c in fake.calls if c[:2] == ("issue", "create"))
    assert "flake: tests/a.py::test_one" in create and "flake" in create
    body = create[create.index("--body") + 1]
    assert (
        "Owner: unassigned" in body and "First seen: 2026-12-21 10:00Z" in body and "run/5" in body
    )


def test_a_known_flake_is_found_without_the_search_and_in_any_state():
    fake = FakeGh(
        [
            {"number": 3, "title": "flake: tests/a.py::test_one", "state": "OPEN"},
            {"number": 8, "title": "flake: tests/a.py::test_one", "state": "OPEN"},
            {"number": 9, "title": "flake: tests/b.py::test_two", "state": "CLOSED"},
        ]
    )
    ci_flakes.record("o/r", "5", "https://example.test/run/5", run=fake)
    assert ("issue", "create") not in [c[:2] for c in fake.calls]
    assert [c[2] for c in fake.calls if c[:2] == ("issue", "comment")] == ["3", "9"]  # the oldest
    (read,) = [c for c in fake.calls if c[:2] == ("api", "graphql")]
    query = next(a for a in read if a.startswith("query="))
    assert "--paginate" in read and "states: [OPEN, CLOSED]" in query and "search" not in query


def test_the_workflow_reruns_only_main_pushes_and_merge_groups_once():
    text = (ROOT / ".github" / "workflows" / "ci-rerun.yml").read_text()
    assert (
        "workflow_run.run_attempt == 1" in text and "workflow_run.conclusion == 'failure'" in text
    )
    assert "head_branch == 'main'" in text and "merge_group" in text
    assert "actions: write" in text and "issues: write" in text
