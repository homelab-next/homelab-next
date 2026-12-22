# SPDX-License-Identifier: Apache-2.0
"""queue-janitor.yml (LL-816): which merge-group runs it cancels.  The workflow's own script runs against invented
API answers; no GitHub is called."""

from __future__ import annotations

import json
import os
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import yaml

WORKFLOW_PATH = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "queue-janitor.yml"
WORKFLOW = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
JOB = WORKFLOW["jobs"]["cancel-replaced"]
SCRIPT = JOB["steps"][0]["run"]
LIVE = "gh-readonly-queue/main/pr-12-" + "a" * 40
DEAD = "gh-readonly-queue/main/pr-11-" + "b" * 40


def run(number: int, branch: str, event: str = "merge_group", sha: str = "c" * 40) -> dict:
    return {"id": number, "name": "ci", "event": event, "head_branch": branch, "head_sha": sha}


class FakeGh:
    def __init__(
        self,
        runs,
        refs=("refs/heads/" + LIVE,),
        ref_answer="(HTTP 404)",
        compare="diverged",
        cancel_error="",
    ):
        self.runs, self.refs, self.ref_answer = runs, refs, ref_answer
        self.compare, self.cancel_error = compare, cancel_error
        self.cancelled: list[int] = []
        self.paths: list[str] = []

    def __call__(self, argv, **kwargs):
        def answer(rows=(), error=""):
            return subprocess.CompletedProcess(
                argv, 1 if error else 0, "".join(json.dumps(r) + "\n" for r in rows), error
            )

        if argv[2] == "-X":
            self.cancelled.append(int(argv[4].split("/")[-2]))
            return answer(error=self.cancel_error)
        path = argv[2]
        self.paths.append(path)
        if "/actions/runs?" in path:
            return answer(self.runs if "status=in_progress" in path else [])
        if "/git/matching-refs/" in path:
            return (
                answer(error="gh: Server Error (HTTP 502)")
                if self.refs is None
                else answer(self.refs)
            )
        if "/git/ref/heads/" in path:
            return answer(error=f"gh: failed {self.ref_answer}" if self.ref_answer else "")
        if "/compare/" in path:
            if "--paginate" in argv:
                raise AssertionError("compare must be one request")
            if self.compare is None:
                return answer(error="gh: failed (HTTP 500)")
            return subprocess.CompletedProcess(argv, 0, self.compare + "\n", "")
        raise AssertionError(path)


def janitor(fake: FakeGh) -> int:
    env = {"REPO": "example/repo", "RUN_ID": "99", "PATH": os.environ.get("PATH", "")}
    with (
        mock.patch.dict(os.environ, env),
        mock.patch.object(subprocess, "run", fake),
        mock.patch("builtins.print"),
    ):
        try:
            exec(compile(SCRIPT, "queue-janitor.yml", "exec"), {"__name__": "queue_janitor"})
        except SystemExit as exc:
            return exc.code
    raise AssertionError("the script did not exit")


class Selection(unittest.TestCase):
    def test_dead_group_is_cancelled_and_live_group_kept(self):
        fake = FakeGh([run(1, LIVE), run(2, DEAD)])
        assert janitor(fake) == 0
        assert fake.cancelled == [2]

    def test_unreadable_branch_list_cancels_nothing(self):
        fake = FakeGh([run(2, DEAD)], refs=None)
        assert janitor(fake) == 1
        assert fake.cancelled == []

    def test_other_events_and_other_branches_are_never_touched(self):
        fake = FakeGh(
            [
                run(3, "claude/topic", event="pull_request"),
                run(4, "main", event="push"),
                run(5, "main", event="schedule"),
                run(6, DEAD, event="pull_request"),
                run(7, "claude/topic"),
            ]
        )
        assert janitor(fake) == 0
        assert fake.cancelled == []
        assert all("event=merge_group" in p for p in fake.paths if "/actions/runs?" in p)

    def test_a_branch_that_still_answers_or_cannot_be_asked_is_kept(self):
        for ref_answer in ("", "(HTTP 502)", "(HTTP 403)"):
            fake = FakeGh([run(2, DEAD)], ref_answer=ref_answer)
            janitor(fake)
            assert fake.cancelled == [], ref_answer

    def test_a_merged_or_unreadable_commit_is_kept(self):
        for compare in ("ahead", "identical", None):
            fake = FakeGh([run(2, DEAD)], compare=compare)
            janitor(fake)
            assert fake.cancelled == [], compare

    def test_a_commit_the_base_does_not_hold_is_cancelled(self):
        for compare in ("behind", "diverged"):
            fake = FakeGh([run(2, DEAD)], compare=compare)
            assert janitor(fake) == 0
            assert fake.cancelled == [2], compare

    def test_its_own_run_is_kept(self):
        fake = FakeGh([run(99, DEAD)])
        janitor(fake)
        assert fake.cancelled == []

    def test_a_refused_cancel_fails_but_an_ended_run_does_not(self):
        assert janitor(FakeGh([run(2, DEAD)], cancel_error="gh: no (HTTP 403)")) == 1
        assert janitor(FakeGh([run(2, DEAD)], cancel_error="gh: done (HTTP 409)")) == 0

    def test_the_runs_are_listed_before_the_branches(self):
        fake = FakeGh([run(2, DEAD)])
        janitor(fake)
        first_refs = next(i for i, p in enumerate(fake.paths) if "/git/matching-refs/" in p)
        assert not [p for p in fake.paths[first_refs:] if "/actions/runs?" in p]


class Shape(unittest.TestCase):
    def test_merge_group_only_hosted_no_checkout_and_two_permissions(self):
        assert WORKFLOW[True] == {
            "merge_group": {"types": ["checks_requested"]}
        }  # YAML 1.1 reads `on` as True
        assert WORKFLOW["permissions"] == {}
        assert JOB["permissions"] == {"actions": "write", "contents": "read"}
        assert JOB["runs-on"] == "ubuntu-latest"
        assert JOB["continue-on-error"] is True
        assert not [s for s in JOB["steps"] if "uses" in s]


if __name__ == "__main__":
    unittest.main()
