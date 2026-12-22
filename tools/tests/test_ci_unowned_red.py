# SPDX-License-Identifier: Apache-2.0
"""tools/ci_unowned_red.py: which red pull requests are listed, and what the issue says."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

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


def test_the_body_names_checks_not_ages():
    red = mod.red_prs([pr(7, chk("test-ok", "FAILURE", "2026-12-21T11:00:00Z"))], {"test-ok"}, NOW)
    body = mod.render(red)
    assert "#7 t7: `test-ok` (2026-12-21 11:00Z)" in body and "ago" not in body.splitlines()[-1]
    assert mod.render(red) == body  # stable: no churn between runs


def workflow(name):
    data = yaml.safe_load((ROOT / ".github" / "workflows" / f"{name}.yml").read_text())
    return data, data[True]  # YAML 1.1 reads the key `on` as true


def test_the_list_is_made_when_a_required_check_workflow_ends_not_only_on_the_schedule():
    """GitHub drops scheduled runs: the event trigger is the one that counts."""
    _, on = workflow("ci-unowned-red")
    assert set(on) == {"workflow_run", "schedule", "workflow_dispatch"}
    assert on["workflow_run"]["types"] == ["completed"]
    ruleset = json.loads((ROOT / ".github" / "rulesets" / "main.json").read_text())
    required = mod.required_contexts(ruleset)
    producers = set()
    for path in (ROOT / ".github" / "workflows").glob("*.yml"):
        data = yaml.safe_load(path.read_text())
        for key, job in data["jobs"].items():
            name = str(job.get("name", key))
            if any(c == name or c.startswith(f"{name} (") for c in required):
                producers.add(data["name"])
    assert {"ci", "codeql"} <= producers
    assert producers <= set(on["workflow_run"]["workflows"])


def test_a_fresh_failure_is_waited_for_and_nobody_is_paged():
    data, _ = workflow("ci-unowned-red")
    wait, alert = data["jobs"]["wait"], data["jobs"]["alert"]
    for red in mod.RED:  # every conclusion the tool lists is waited for
        assert f'"{red.lower()}"' in wait["if"]
    seconds = int(wait["steps"][0]["run"].split()[1])
    assert mod.AGE.total_seconds() < seconds < wait["timeout-minutes"] * 60
    assert alert["needs"] == "wait" and alert["if"].startswith("always() && github.ref ==")
    assert alert["permissions"]["issues"] == "write"
    text = (ROOT / ".github" / "workflows" / "ci-unowned-red.yml").read_text()
    assert "secrets." not in text


def test_a_commit_status_failure_counts_by_its_start_time():
    status = {"context": "test-ok", "state": "FAILURE", "startedAt": "2026-12-21T11:00:00Z"}
    assert [p["number"] for p in mod.red_prs([pr(8, status)], {"test-ok"}, NOW)] == [8]


def test_the_issue_is_opened_for_a_red_pr_without_any_push_address(monkeypatch, tmp_path):
    calls = []

    def fake_gh(*args):
        calls.append(args)
        if args[:2] == ("pr", "list"):
            return json.dumps([pr(7, chk("test-ok", "FAILURE", "2026-12-21T09:00:00Z"))])
        return ""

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
    monkeypatch.setenv("REPO", "o/r")
    assert mod.main() == 0
    create = next(c for c in calls if c[:2] == ("issue", "create"))
    assert "#7 t7" in create[create.index("--body") + 1]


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


def rules_file(tmp_path, monkeypatch):
    rules = tmp_path / "r.json"
    check = {"required_status_checks": [{"context": "test-ok"}]}
    rules.write_text(
        json.dumps({"rules": [{"type": "required_status_checks", "parameters": check}]})
    )
    monkeypatch.setattr(mod, "RULESET", rules)
    monkeypatch.setenv("REPO", "o/r")


def node(n, login="github-actions", kind="Bot", title=mod.TITLE, body="old"):
    author = {"__typename": kind, "login": login}
    return {"number": n, "title": title, "body": body, "author": author}


class Repo:
    """A repository whose search knows nothing (``issue list`` answers []), whose own list is full."""

    def __init__(self, nodes, red=True, broken=False):
        self.nodes, self.broken, self.calls = nodes, broken, []
        self.prs = [pr(7, chk("test-ok", "FAILURE" if red else "SUCCESS", "2026-01-01T00:00:00Z"))]

    def __call__(self, *args):
        self.calls.append(args)
        if args[:2] == ("pr", "list"):
            return json.dumps(self.prs)
        if args[:2] == ("issue", "list"):
            return "[]"
        if args[:2] == ("api", "graphql"):
            if self.broken:
                raise RuntimeError("gh api graphql: HTTP 502")
            return "\n".join(json.dumps(n) for n in self.nodes)
        return ""

    def did(self, verb):
        return [c for c in self.calls if c[:2] == ("issue", verb)]


def run_main(tmp_path, monkeypatch, repo):
    rules_file(tmp_path, monkeypatch)
    monkeypatch.setattr(mod, "gh", repo)
    return mod.main()


def test_an_issue_the_search_does_not_know_is_edited_not_opened_again(monkeypatch, tmp_path):
    repo = Repo([node(n, "someone", "User", "x") for n in range(1, 150)] + [node(200)])
    assert run_main(tmp_path, monkeypatch, repo) == 0
    assert not repo.did("create") and not repo.did("list")
    assert [c[2] for c in repo.did("edit")] == ["200"]
    (read,) = [c for c in repo.calls if c[:2] == ("api", "graphql")]
    query = next(a for a in read if a.startswith("query="))
    assert "--paginate" in read and "hasNextPage endCursor" in query and "search" not in query


def test_of_several_issues_the_oldest_is_kept_and_the_others_closed(monkeypatch, tmp_path):
    repo = Repo([node(12), node(11), node(13)])
    assert run_main(tmp_path, monkeypatch, repo) == 0
    assert [c[2] for c in repo.did("edit")] == ["11"]
    assert [c[2] for c in repo.did("close")] == ["12", "13"] and not repo.did("create")


@pytest.mark.parametrize("red", [True, False])
def test_a_strangers_issue_with_our_title_is_left_alone(monkeypatch, tmp_path, red):
    repo = Repo([node(3, "github-actions", "User"), node(4, "other", "Bot")], red=red)
    assert run_main(tmp_path, monkeypatch, repo) == 0
    assert not repo.did("edit") and not repo.did("close")
    assert len(repo.did("create")) == (1 if red else 0)


def test_a_list_that_cannot_be_read_fails_and_opens_nothing(monkeypatch, tmp_path):
    repo = Repo([], broken=True)
    with pytest.raises(RuntimeError):
        run_main(tmp_path, monkeypatch, repo)
    assert not repo.did("create")
