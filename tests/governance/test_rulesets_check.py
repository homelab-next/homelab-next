# SPDX-License-Identifier: Apache-2.0
"""``hnx governance check --rulesets`` against recorded API responses (a fake ``gh`` on PATH)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from homelabnext.cli import main

FIX = Path(__file__).resolve().parent.parent / "fixtures" / "rulesets"
REPO_RULESETS = Path(__file__).resolve().parents[2] / ".github" / "rulesets"

FAKE_GH = """#!/bin/sh
# answers `gh api PATH` from the recorded files in $FAKE_GH_DIR; a file named fail.txt makes it fail
if [ -f "$FAKE_GH_DIR/fail.txt" ]; then cat "$FAKE_GH_DIR/fail.txt" >&2; exit 1; fi
case "$2" in
  */rulesets) cat "$FAKE_GH_DIR/list.json" ;;
  */rulesets/7) cat "$FAKE_GH_DIR/live.json" ;;
  *) echo "unexpected $2" >&2; exit 1 ;;
esac
"""


@pytest.fixture
def gh(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    exe = bindir / "gh"
    exe.write_text(FAKE_GH)
    exe.chmod(exe.stat().st_mode | stat.S_IEXEC)
    data = tmp_path / "data"
    data.mkdir()
    (data / "list.json").write_text((FIX / "list.json").read_text())
    monkeypatch.setenv("PATH", f"{bindir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setenv("FAKE_GH_DIR", str(data))

    def use(live: str | None = None, fail: str | None = None) -> None:
        if live:
            (data / "live.json").write_text((FIX / live).read_text())
        if fail:
            (data / "fail.txt").write_text(fail)

    return use


def run(capsys, directory=FIX / "git"):
    code = main(
        ["governance", "check", "--rulesets", "--repo", "example/repo", "--dir", str(directory)]
    )
    out = capsys.readouterr()
    return code, out.out.splitlines(), out.err


def test_equal_to_git_exits_0(gh, capsys):
    gh(live="live_equal.json")
    code, lines, _ = run(capsys)
    assert code == 0
    assert len(lines) == 1 and "equal git" in lines[0]


def test_three_differences_print_three_lines_and_exit_1(gh, capsys):
    gh(live="live_drifted.json")
    code, lines, _ = run(capsys)
    assert code == 1
    assert len(lines) == 3, lines
    assert any("enforcement changed" in ln and "evaluate" in ln for ln in lines)
    assert any("required check missing live: gamma" in ln for ln in lines)
    assert any("bypass actor present live: OrganizationAdmin 5" in ln for ln in lines)


def test_rule_added_and_removed_and_extra_check(gh, capsys):
    d = json.loads((FIX / "live_equal.json").read_text())
    d["rules"] = [r for r in d["rules"] if r["type"] != "deletion"] + [
        {"type": "required_signatures"}
    ]
    d["rules"][-2]["parameters"]["required_status_checks"].append(
        {"context": "delta", "integration_id": 1234}
    )
    gh(live="live_equal.json")
    (Path(os.environ["FAKE_GH_DIR"]) / "live.json").write_text(json.dumps(d))
    _, lines, _ = run(capsys)
    assert sorted(ln.split(": ", 1)[1].split(":")[0] for ln in lines) == [
        "required check extra live",
        "rule added live, not in git",
        "rule removed live, in git",
    ]


def test_403_is_could_not_measure(gh, capsys):
    gh(fail="gh: Resource not accessible (HTTP 403)")
    code, lines, err = run(capsys)
    assert code == 2
    assert lines == []
    assert "could not measure" in err and "403" in err


def test_missing_git_files_is_could_not_measure(gh, capsys, tmp_path):
    gh(live="live_equal.json")
    code, _, err = run(capsys, directory=tmp_path)
    assert code == 2 and "could not measure" in err


def test_no_flag_is_usage_error(capsys):
    assert main(["governance", "check"]) == 2


def test_recorded_git_files_carry_no_bypass_and_only_defining_fields():
    main_json = json.loads((REPO_RULESETS / "main.json").read_text())
    assert set(main_json) == {
        "name",
        "target",
        "enforcement",
        "conditions",
        "rules",
        "bypass_actors",
    }
    assert main_json["bypass_actors"] == []
    org = json.loads((REPO_RULESETS / "org-required-workflows.json").read_text())
    assert org["bypass_actors"] == []
    assert org["rules"][0]["type"] == "workflows"
