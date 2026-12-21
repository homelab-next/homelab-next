# SPDX-License-Identifier: Apache-2.0
"""tools/ci_unowned_red.py: which red pull requests are listed, and what the issue says."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location(
    "ci_unowned_red", ROOT / "tools" / "ci_unowned_red.py"
)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules["ci_unowned_red"] = mod
spec.loader.exec_module(mod)

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=UTC)


def pr(n, *checks):
    return {
        "number": n,
        "title": f"t{n}",
        "url": f"https://example.test/{n}",
        "statusCheckRollup": list(checks),
    }


def chk(name, conclusion, done):
    return {"name": name, "conclusion": conclusion, "completedAt": done}


def test_required_contexts_come_from_the_ruleset_file():
    ctx = mod.required_contexts(
        json.loads((ROOT / ".github" / "rulesets" / "main.json").read_text())
    )
    assert "precheck" in ctx and "test-ok" in ctx


def test_only_a_required_check_red_for_thirty_minutes_lists_the_pr():
    req = {"test-ok"}
    prs = [
        pr(1, chk("test-ok", "FAILURE", "2026-12-21T11:20:00Z")),  # 40 min: listed
        pr(2, chk("test-ok", "FAILURE", "2026-12-21T11:45:00Z")),  # 15 min: too fresh
        pr(3, chk("experimental", "FAILURE", "2026-12-21T09:00:00Z")),  # not required
        pr(4, chk("test-ok", "SUCCESS", "2026-12-21T09:00:00Z")),
        pr(5, chk("test-ok", "CANCELLED", "2026-12-21T09:00:00Z")),
        pr(6, {"name": "test-ok", "conclusion": None, "completedAt": None}),  # still running
    ]
    assert [p["number"] for p in mod.red_prs(prs, req, NOW)] == [1]


def test_the_body_names_checks_not_ages_and_round_trips_the_list():
    red = mod.red_prs([pr(7, chk("test-ok", "FAILURE", "2026-12-21T11:00:00Z"))], {"test-ok"}, NOW)
    body = mod.render(red)
    assert "#7 t7: `test-ok` (2026-12-21 11:00Z)" in body and "ago" not in body.splitlines()[-1]
    assert mod.listed_in(body) == {7}
    assert mod.render(red) == body  # stable: no churn between runs
    assert mod.listed_in("no marker") == set()


def test_the_workflow_runs_every_ten_minutes_and_takes_the_secret_by_name():
    text = (ROOT / ".github" / "workflows" / "ci-unowned-red.yml").read_text()
    assert (
        'cron: "*/10 * * * *"' in text
        and "secrets.ALERT_PUSH_URL" in text
        and "issues: write" in text
    )


def test_a_commit_status_failure_counts_by_its_start_time():
    status = {"context": "test-ok", "state": "FAILURE", "startedAt": "2026-12-21T11:00:00Z"}
    assert [p["number"] for p in mod.red_prs([pr(8, status)], {"test-ok"}, NOW)] == [8]


def test_a_pr_is_marked_seen_only_when_the_marker_says_so():
    red = mod.red_prs([pr(7, chk("test-ok", "FAILURE", "2026-12-21T11:00:00Z"))], {"test-ok"}, NOW)
    assert mod.listed_in(mod.render(red, [])) == set()
    assert mod.listed_in(mod.render(red, red)) == {7}
    assert mod.listed_in("<!-- ci-unowned-red:x,,3 -->") == {3}


def test_a_failed_page_leaves_the_pr_unmarked_and_exits_nonzero(monkeypatch, tmp_path):
    calls = []

    def fake_gh(*args):
        calls.append(args)
        if args[:2] == ("pr", "list"):
            return json.dumps([pr(7, chk("test-ok", "FAILURE", "2026-12-21T09:00:00Z"))])
        return "[]"

    def boom(url, red):
        raise OSError("down")

    rules = tmp_path / "r.json"
    rules.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "type": "required_status_checks",
                        "parameters": {"required_status_checks": [{"context": "test-ok"}]},
                    }
                ]
            }
        )
    )
    monkeypatch.setattr(mod, "RULESET", rules)
    monkeypatch.setattr(mod, "gh", fake_gh)
    monkeypatch.setattr(mod, "page", boom)
    monkeypatch.setenv("REPO", "o/r")
    monkeypatch.setenv("ALERT_PUSH_URL", "https://push.example.test/t")
    assert mod.main() == 1
    create = next(c for c in calls if c[:2] == ("issue", "create"))
    assert mod.listed_in(create[create.index("--body") + 1]) == set()


def test_no_check_data_at_all_is_an_error_not_a_clean_list(monkeypatch, tmp_path):
    rules = tmp_path / "r.json"
    rules.write_text(
        json.dumps(
            {
                "rules": [
                    {
                        "type": "required_status_checks",
                        "parameters": {"required_status_checks": [{"context": "test-ok"}]},
                    }
                ]
            }
        )
    )
    monkeypatch.setattr(mod, "RULESET", rules)
    monkeypatch.setattr(mod, "gh", lambda *a: json.dumps([pr(1)]))
    monkeypatch.setenv("REPO", "o/r")
    assert mod.main() == 1
    rules.write_text("{}")
    assert mod.main() == 1  # no required checks in the ruleset file
