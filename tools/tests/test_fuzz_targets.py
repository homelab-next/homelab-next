# SPDX-License-Identifier: Apache-2.0
"""tools/fuzz_targets.py: which targets a change reaches, what a failing run keeps, and what
.github/workflows/fuzz.yml promises (least permissions, no secrets, a path filter)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from tools import fuzz_targets as ft

ROOT = Path(__file__).resolve().parents[2]
A = ft.Target("orchestrator/internal/a", "FuzzA")
B = ft.Target("orchestrator/internal/b", "FuzzB")
#: a imports lib; b imports only itself
REACHES = {A.package: {A.package, "orchestrator/internal/lib"}, B.package: {B.package}}


@pytest.mark.parametrize(
    "changed,want",
    [
        (["orchestrator/internal/a/a.go"], [A]),
        (["orchestrator/internal/lib/lib.go"], [A]),
        (["orchestrator/internal/b/testdata/fuzz/FuzzB/seed"], [B]),
        (["orchestrator/internal/a/README.md", "docs/x.md"], []),
        (["orchestrator/internal/other/o.go"], []),
        (["orchestrator/internal/lib/embedded.json"], [A]),
        (["orchestrator/go.sum"], [A, B]),
        ([".github/workflows/fuzz.yml"], [A, B]),
        (["orchestrator/internal/lib/l.go", "orchestrator/internal/b/b.go"], [B, A]),
    ],
)
def test_a_change_selects_the_targets_it_reaches(changed, want):
    assert ft.select([A, B], REACHES, changed) == want


def test_every_committed_target_is_found():
    found = {(t.package.removeprefix("orchestrator/internal/"), t.name) for t in ft.targets(ROOT)}
    assert {("safefs", "FuzzOps"), ("events", "FuzzDeriveID")} <= found
    declared = sum(
        p.read_text(encoding="utf-8").count("*testing.F)")
        for p in (ROOT / "orchestrator").rglob("*_test.go")
    )
    assert len(found) == declared, "a fuzz function the pattern does not read"


def _repo(tmp_path: Path, fails: bool) -> Path:
    """A repository with one target and a `go` that fails as go test does, or passes."""
    pkg = tmp_path / "orchestrator" / "p"
    pkg.mkdir(parents=True)
    (pkg / "p_test.go").write_text("func FuzzP(f *testing.F) {\n}\n")
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    go = bin_dir / "go"
    writes = (
        "d = pathlib.Path('p/testdata/fuzz/FuzzP'); d.mkdir(parents=True)\n"
        "(d / 'abc123').write_text('go test fuzz v1\\n')\n"
        "sys.exit(1)\n"
    )
    go.write_text(f"#!{sys.executable}\nimport pathlib, sys\n" + (writes if fails else ""))
    go.chmod(0o755)
    return tmp_path


@pytest.mark.parametrize("fails", [True, False])
def test_a_failing_input_is_kept_and_the_message_says_how_to_run_it(
    tmp_path, monkeypatch, capsys, fails
):
    repo = _repo(tmp_path, fails)
    monkeypatch.setenv("PATH", f"{repo / 'bin'}{os.pathsep}{os.environ['PATH']}")
    out = tmp_path / "kept"
    code = ft.main(["--seconds", "1", "--artifacts", str(out)], root=repo)
    printed = capsys.readouterr().out
    name = "orchestrator/p/testdata/fuzz/FuzzP/abc123"
    assert code == int(fails)
    assert (out / name).is_file() is fails
    assert ("go test -run 'FuzzP/abc123' ./p" in printed) is fails


def test_the_bound_names_what_it_left_out(tmp_path, capsys):
    repo = _repo(tmp_path, False)
    assert ft.main(["--list", "--max-targets", "0"], root=repo) == 0
    assert "not run here (the time bound): orchestrator/p FuzzP" in capsys.readouterr().out


def test_no_target_at_all_is_an_error_not_a_pass(tmp_path):
    assert ft.main([], root=tmp_path) == 2


def _workflow() -> dict:
    return yaml.safe_load((ROOT / ".github" / "workflows" / "fuzz.yml").read_text())


def test_the_workflow_takes_no_secret_and_only_the_report_writes():
    text = (ROOT / ".github" / "workflows" / "fuzz.yml").read_text()
    assert "secrets." not in text and "pull_request_target" not in text
    wf = _workflow()
    assert wf["permissions"] == {}
    assert wf["jobs"]["fuzz"]["permissions"] == {"contents": "read"}
    assert wf["jobs"]["report"]["permissions"] == {"issues": "write"}
    assert "github.event_name != 'pull_request'" in wf["jobs"]["report"]["if"]


def test_a_pull_request_without_go_code_starts_no_job():
    on = _workflow()[True]  # PyYAML reads the key "on" as a boolean
    assert on["pull_request"]["paths"] == [
        "orchestrator/**",
        "tools/fuzz_targets.py",
        ".github/workflows/fuzz.yml",
    ]
    assert set(on["pull_request"]["paths"][1:]) <= ft.EVERY


FAKE_GH = """#!{python}
import json, os, subprocess, sys
args = sys.argv[1:]
open(os.environ["CALLS"], "a").write(json.dumps(args) + "\\n")
if args[:2] == ["api", "graphql"]:
    page = {{"data": {{"repository": {{"issues": {{"nodes": json.loads(os.environ["NODES"])}}}}}}}}
    jq = args[args.index("--jq") + 1]
    sys.exit(subprocess.run(["jq", "-rc", jq], input=json.dumps(page), text=True).returncode)
"""


def _node(number: int, login: str = "github-actions", kind: str = "Bot") -> dict:
    author = {"__typename": kind, "login": login}
    return {"number": number, "body": "<!-- hnx:fuzz-nightly -->\nold", "author": author}


@pytest.mark.requires_tool("jq")
@pytest.mark.parametrize(
    "result,nodes,want",
    [
        ("failure", [], [["create"]]),
        ("cancelled", [_node(4)], [["comment", "4"]]),
        ("failure", [_node(4, "someone", "User")], [["create"]]),
        ("success", [_node(4)], [["close", "4"]]),
        ("success", [], []),
    ],
)
def test_a_red_night_keeps_one_issue(tmp_path, result, nodes, want):
    (step,) = _workflow()["jobs"]["report"]["steps"]
    gh = tmp_path / "gh"
    gh.write_text(FAKE_GH.format(python=sys.executable))
    gh.chmod(0o755)
    calls = tmp_path / "calls"
    env = {
        "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}",
        "REPO": "o/r",
        "RESULT": result,
        "RUN": "https://example.com/run/1",
        "CALLS": str(calls),
        "NODES": json.dumps(nodes),
    }
    subprocess.run(["bash", "-e", "-c", step["run"]], env=env, check=True)
    made = [json.loads(line) for line in calls.read_text().splitlines()]
    got = [["create"] if c[1] == "create" else c[1:3] for c in made if c[0] == "issue"]
    assert got == want
