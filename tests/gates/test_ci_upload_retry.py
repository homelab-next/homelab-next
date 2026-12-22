# SPDX-License-Identifier: Apache-2.0
"""A result upload in ci.yml (an artifact another job of the run downloads) has a second try: one
lost upload otherwise costs the whole job that made it, again.  Red when it has none, or when the
second try is not the same upload or can be lost silently."""

from __future__ import annotations

import fnmatch
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
JOBS = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())["jobs"]


def _uses(step: dict, action: str) -> bool:
    return step.get("uses", "").startswith(f"actions/{action}-artifact@")


def _downloaded() -> list[str]:
    """The names and patterns a job of ci.yml downloads."""
    return [
        step.get("with", {}).get("pattern") or step.get("with", {}).get("name") or "*"
        for job in JOBS.values()
        for step in job.get("steps", [])
        if _uses(step, "download")
    ]


def _result(step: dict) -> bool:
    # a name's ${{ ... }} parts stand for anything
    name = step.get("with", {}).get("name", "artifact").split("${{")[0]
    return any(fnmatch.fnmatch(name, p) or p.startswith(name) for p in _downloaded())


def problems(jobs: dict) -> list[str]:
    out = []
    for job_name, job in jobs.items():
        uploads = [s for s in job.get("steps", []) if _uses(s, "upload") and _result(s)]
        done: list[dict] = []
        for step in uploads:
            if step in done:
                continue
            at = f"{job_name}: upload of {step.get('with', {}).get('name')}"
            ident = step.get("id")
            again = [
                s
                for s in uploads
                if s is not step and f"steps.{ident}.outcome == 'failure'" in s.get("if", "")
            ]
            if not ident or step.get("continue-on-error") is not True or len(again) != 1:
                out.append(f"{at} has no second try")
                continue
            (second,) = again
            done.append(second)
            if second.get("with") != step.get("with") or second.get("uses") != step.get("uses"):
                out.append(f"{at}: the second try is not the same upload")
            if "continue-on-error" in second:
                out.append(f"{at}: losing both tries would not fail the job")
            if second["if"] != f"always() && steps.{ident}.outcome == 'failure'":
                out.append(f"{at}: the second try's condition can skip it")
    return out


def test_every_result_upload_has_a_second_try():
    assert any(_result(s) for s in JOBS["test"]["steps"] if _uses(s, "upload"))
    assert problems(JOBS) == []


def _second(jobs: dict) -> dict:
    return [s for s in jobs["test"]["steps"] if _uses(s, "upload")][1]


@pytest.mark.parametrize(
    "edit",
    [
        lambda jobs: jobs["test"]["steps"].remove(_second(jobs)),
        lambda jobs: _second(jobs).update({"continue-on-error": True}),
        lambda jobs: _second(jobs).update({"if": "steps.report.outcome == 'failure'"}),
        lambda jobs: _second(jobs).update({"with": {"name": "shard-x", "path": "other"}}),
    ],
    ids=["no second try", "both may be lost", "skipped after a red shard", "another upload"],
)
def test_a_weaker_retry_is_caught(edit):
    jobs = yaml.safe_load(yaml.safe_dump(JOBS))
    edit(jobs)
    assert problems(jobs)
