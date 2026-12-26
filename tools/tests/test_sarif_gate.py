# SPDX-License-Identifier: Apache-2.0
"""tools/sarif_gate.py on small SARIF files: a new result fails, a baselined one passes, what cannot
be read is an error; and the codeql workflow runs the base commit's copy of it."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import sarif_gate as sg

REPO = Path(__file__).resolve().parents[2]
ENTRY = {"rule": "py/r", "path": "a/b.py", "fingerprint": "abc:1", "reason": "a false positive"}


def _result(*, rule="py/r", path="a/b.py", line=3, fingerprint="abc:1", **more):
    return {
        "ruleId": rule,
        "message": {"text": "first line\nsecond line"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": path, "uriBaseId": "%SRCROOT%"},
                    "region": {"startLine": line},
                }
            }
        ],
        "partialFingerprints": {"primaryLocationLineHash": fingerprint},
        **more,
    }


def _rule(rule="py/r", level=None, severity=None):
    out = {"id": rule}
    if level:
        out["defaultConfiguration"] = {"level": level}
    if severity:
        out["properties"] = {"security-severity": severity}
    return out


def _sarif(results, rules=None, *, extension=False, **run):
    rules = [_rule(level="error")] if rules is None else rules
    tool = {"driver": {"name": "CodeQL", "rules": [] if extension else rules}}
    if extension:
        tool["extensions"] = [{"name": "codeql/python-queries", "rules": rules}]
    return {"version": "2.1.0", "runs": [{"tool": tool, "results": results, **run}]}


def _gate(tmp_path, capsys, sarif, baseline=(), *args) -> tuple[int, str]:
    directory = tmp_path / "sarif"
    directory.mkdir(exist_ok=True)
    if sarif is not None:
        text = sarif if isinstance(sarif, str) else json.dumps(sarif)
        (directory / "python.sarif").write_text(text)
    path = tmp_path / "baseline.json"
    path.write_text(json.dumps({"results": list(baseline)}))
    rc = sg.main([str(directory), "--baseline", str(path), *args])
    return rc, capsys.readouterr().out


def test_a_new_error_result_fails_and_is_named(tmp_path, capsys):
    rc, out = _gate(tmp_path, capsys, _sarif([_result()]))
    assert rc == 1
    assert "new: py/r [error] a/b.py:3: first line [fingerprint abc:1]\n" in out
    assert "second line" not in out


def test_a_baselined_result_passes_and_a_moved_line_is_not_new(tmp_path, capsys):
    for line in (3, 300):
        rc, out = _gate(tmp_path, capsys, _sarif([_result(line=line)]), [ENTRY])
        assert rc == 0, out


@pytest.mark.parametrize(
    "change", [{"rule": "py/other"}, {"path": "c.py"}, {"fingerprint": "def:1"}]
)
def test_rule_path_and_fingerprint_each_identify_a_result(tmp_path, capsys, change):
    rc, out = _gate(tmp_path, capsys, _sarif([_result()]), [ENTRY | {"rule": "py/r"} | change])
    assert rc == 1
    assert "new: " in out and "stale: " in out


@pytest.mark.parametrize(
    ("level", "severity", "rc"),
    [
        ("warning", "6.9", 1),
        ("warning", "4.0", 1),
        ("warning", "3.9", 0),
        ("note", None, 0),
        (None, None, 0),  # no level anywhere reads as warning
        ("error", "1.0", 1),
    ],
)
def test_the_level_and_severity_that_fail(tmp_path, capsys, level, severity, rc):
    sarif = _sarif([_result()], [_rule(level=level, severity=severity)])
    assert _gate(tmp_path, capsys, sarif)[0] == rc


def test_the_severity_is_read_from_an_extensions_rule(tmp_path, capsys):
    sarif = _sarif([_result()], [_rule(level="warning", severity="7.8")], extension=True)
    rc, out = _gate(tmp_path, capsys, sarif)
    assert rc == 1
    assert "[warning, security-severity 7.8]" in out


def test_the_severity_and_level_on_the_result_count(tmp_path, capsys):
    rules = [_rule(level="note")]
    severe = _sarif([_result(properties={"security-severity": "5.0"})], rules)
    assert _gate(tmp_path, capsys, severe)[0] == 1
    assert _gate(tmp_path, capsys, _sarif([_result(level="error")], rules))[0] == 1
    low = _sarif([_result(level="note")], [_rule(level="error")])
    assert _gate(tmp_path, capsys, low)[0] == 0


@pytest.mark.parametrize(
    ("suppression", "noted"),
    [({"kind": "inSource"}, True), ({"status": "accepted"}, True), ({"status": "rejected"}, False)],
)
def test_a_suppressed_result_counts_and_is_said_to(tmp_path, capsys, suppression, noted):
    rc, out = _gate(tmp_path, capsys, _sarif([_result(suppressions=[suppression])]))
    assert rc == 1
    assert ("suppressed in the SARIF" in out) is noted


def test_a_stale_entry_fails_only_for_the_language_read(tmp_path, capsys):
    rc, out = _gate(tmp_path, capsys, _sarif([]), [ENTRY], "--language", "python")
    assert rc == 1
    assert "stale: py/r a/b.py [fingerprint abc:1]" in out
    assert _gate(tmp_path, capsys, _sarif([]), [ENTRY], "--language", "go")[0] == 0
    assert _gate(tmp_path, capsys, _sarif([]), [ENTRY])[0] == 1


def _without(key):
    result = _result()
    del result[key]
    return result


BROKEN = {
    "no SARIF file": None,
    "not JSON": "{",
    "nested too deep": "[" * 100_000,
    "not an object": [],
    "another version": _sarif([]) | {"version": "2.0.0"},
    "no runs": {"version": "2.1.0"},
    "empty runs": {"version": "2.1.0", "runs": []},
    "no results": {"version": "2.1.0", "runs": [{"tool": {"driver": {}}}]},
    "results null": _sarif(None),
    "no tool": {"version": "2.1.0", "runs": [{"results": []}]},
    "a failed analysis": _sarif([], invocations=[{"executionSuccessful": False}]),
    "an invocation that says nothing": _sarif([], invocations=[{}]),
    "a result that is no object": _sarif(["x"]),
    "no rule id": _sarif([_without("ruleId")]),
    "a rule nobody describes": _sarif([_result()], []),
    "no location": _sarif([_without("locations")]),
    "no fingerprint": _sarif([_without("partialFingerprints")]),
    "an empty fingerprint": _sarif([_result(fingerprint="")]),
    "an unknown level": _sarif([_result(level="fatal")]),
    "a severity that is no number": _sarif([_result()], [_rule(severity="high")]),
    "a severity that is not finite": _sarif([_result()], [_rule(severity="nan")]),
}


@pytest.mark.parametrize("name", BROKEN)
def test_what_cannot_be_judged_is_an_error(tmp_path, capsys, name):
    rc, out = _gate(tmp_path, capsys, BROKEN[name], [ENTRY])
    assert rc == 2, out
    assert out.startswith("sarif_gate: error: ")


def test_a_missing_directory_is_an_error(tmp_path, capsys):
    baseline = tmp_path / "b.json"
    baseline.write_text('{"results": []}')
    assert sg.main([str(tmp_path / "none"), "--baseline", str(baseline)]) == 2
    assert "no SARIF to judge" in capsys.readouterr().out


@pytest.mark.parametrize(
    "baseline",
    [
        [{k: v for k, v in ENTRY.items() if k != "reason"}],
        [ENTRY | {"reason": "  "}],
        [ENTRY | {"rule": "js/r"}],
        [ENTRY, ENTRY],
        ["py/r"],
    ],
)
def test_a_bad_baseline_is_an_error(tmp_path, capsys, baseline):
    rc, out = _gate(tmp_path, capsys, _sarif([_result()]), baseline)
    assert rc == 2, out


def test_the_committed_baseline_is_well_formed():
    sg.read_baseline(REPO / "tools" / "codeql.baseline.json")


def _step():
    doc = yaml.safe_load((REPO / ".github/workflows/codeql.yml").read_text())
    steps = doc["jobs"]["analyze"]["steps"]
    (step,) = [s for s in steps if "sarif_gate.py" in s.get("run", "")]
    return doc, steps, step


def test_the_workflow_gates_what_the_analysis_wrote():
    doc, steps, step = _step()
    analyze = steps[-2]
    assert analyze["uses"].startswith("github/codeql-action/analyze@")
    assert steps[-1] is step
    assert step["env"]["SARIF_DIR"] == analyze["with"]["post-processed-sarif-path"]
    assert analyze["with"]["output"] != analyze["with"]["post-processed-sarif-path"]
    assert doc["jobs"]["analyze"]["env"]["CODEQL_ACTION_DIFF_INFORMED_QUERIES"] == "false"
    assert steps[0]["with"]["fetch-depth"] == 0
    assert "${{" not in step["run"]


def _run_step(tmp_path, *, base_has_script: bool, event="pull_request", base=None):
    """The workflow's own shell in a repository whose head's script always passes."""
    repo, temp = tmp_path / "repo", tmp_path / "temp"
    (repo / "tools").mkdir(parents=True)
    temp.mkdir()
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "PYTHONPATH": str(REPO),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GITHUB_EVENT_NAME": event,
        "RUNNER_TEMP": str(temp),
        "LANGUAGE": "python",
        "SARIF_DIR": str(temp / "sarif"),
    }
    env |= {f"GIT_{who}_{what}": "t@example.com" for who in ("AUTHOR", "COMMITTER")
            for what in ("NAME", "EMAIL")}  # fmt: skip

    def git(*args: str) -> str:
        done = subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)
        return done.stdout.decode().strip()

    git("init", "-q")
    if base_has_script:
        (repo / "tools/sarif_gate.py").write_text((REPO / "tools/sarif_gate.py").read_text())
        git("add", "-A")
    git("commit", "-q", "--allow-empty", "-m", "base")
    first = git("rev-parse", "HEAD")
    (repo / "tools/sarif_gate.py").write_text("raise SystemExit(0)\n")
    (repo / "tools/codeql.baseline.json").write_text('{"results": []}\n')
    git("add", "-A")
    git("commit", "-q", "-m", "change")
    (temp / "sarif").mkdir()
    (temp / "sarif/python.sarif").write_text(json.dumps(_sarif([_result()])))
    env["HNX_PR_BASE"] = env["HNX_PUSH_BEFORE"] = first if base is None else base
    return subprocess.run(
        ["bash", "-e", "-c", _step()[2]["run"]], cwd=repo, env=env, capture_output=True, text=True
    )


@pytest.mark.parametrize("event", ["pull_request", "merge_group", "push"])
def test_the_base_commits_script_judges_not_the_changes(tmp_path, event):
    done = _run_step(tmp_path, base_has_script=True, event=event)
    assert done.returncode == 1, done.stdout + done.stderr
    assert "new: py/r" in done.stdout


def test_the_first_run_without_a_base_script_says_so_and_passes(tmp_path):
    done = _run_step(tmp_path, base_has_script=False)
    assert done.returncode == 0, done.stderr
    assert "has no tools/sarif_gate.py yet: nothing is gated" in done.stdout


def test_the_weekly_run_gates_main_with_its_own_script(tmp_path):
    done = _run_step(tmp_path, base_has_script=True, event="schedule", base="")
    assert done.returncode == 0, done.stderr  # HEAD's script, which always passes here
    assert "nothing is gated" not in done.stdout


def test_an_unreadable_base_fails(tmp_path):
    done = _run_step(tmp_path, base_has_script=True, base="1" * 40)
    assert done.returncode != 0
    assert "nothing is gated" not in done.stdout


def test_a_result_about_a_whole_file_has_a_fixed_fingerprint(tmp_path, capsys):
    """The action computes no line hash for a result without a line; it can still be accepted."""
    whole = _without("partialFingerprints")
    del whole["locations"][0]["physicalLocation"]["region"]
    rc, out = _gate(tmp_path, capsys, _sarif([whole]))
    assert rc == 1
    assert "[fingerprint file]" in out
    entry = dict(ENTRY, fingerprint="file")
    assert _gate(tmp_path, capsys, _sarif([whole]), [entry])[0] == 0


def test_a_result_with_a_line_cannot_pass_as_a_whole_file(tmp_path, capsys):
    assert _gate(tmp_path, capsys, _sarif([_result(fingerprint="file")]))[0] == 2


def test_the_repositorys_own_list_can_be_read():
    entries = sg.read_baseline(REPO / "tools/codeql.baseline.json")
    missing = [e["path"] for e in entries if not (REPO / e["path"]).is_file()]
    assert not missing, f"accepted results of files that are gone: {missing}"
