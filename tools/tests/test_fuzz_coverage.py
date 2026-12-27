# SPDX-License-Identifier: Apache-2.0
"""Every entry point of the ledger has a fuzz target or a waiver (tools/fuzz_coverage.py)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import fuzz_coverage
import in_house_check as ledger

from tools.tests.test_in_house_check import ALPHA_ENTRY, good_rows, put, tree  # noqa: F401


def said(root: Path, rows: list[dict]) -> str:
    return "\n".join(fuzz_coverage.problems(root, rows))


def test_covered_entry_points_pass(tree):  # noqa: F811
    assert said(tree, good_rows()) == ""


def test_an_entry_point_with_no_target_or_waiver_fails(tree):  # noqa: F811
    rows = good_rows()
    rows[0]["fuzz"] = []
    assert f"{ALPHA_ENTRY} has no fuzz target and no waiver" in said(tree, rows)
    rows[0]["waived"] = [{"entrypoint": ALPHA_ENTRY, "reason": "not yet"}]
    assert said(tree, rows) == ""


def test_a_target_that_does_not_exist_covers_nothing(tree):  # noqa: F811
    rows = good_rows()
    rows[0]["fuzz"][0]["target"] = "orchestrator/internal/alpha:FuzzGone"
    out = said(tree, rows)
    assert "no such target" in out and "has no fuzz target" in out


def test_an_entry_point_that_does_not_exist_fails(tree):  # noqa: F811
    rows = good_rows()
    rows[1]["entrypoints"] = ["orchestrator/internal/beta/beta.go:Gone"]
    assert "no such function" in said(tree, rows)


def test_the_name_heuristic_only_reports(tree, capsys):  # noqa: F811
    put(tree, "orchestrator/internal/beta/beta.go", "package beta\n\nfunc Decode(b []byte) {}\n")
    put(tree, ledger.LEDGER, yaml.safe_dump({"rows": good_rows()}))
    assert fuzz_coverage.main([str(tree)]) == 0
    assert "beta/beta.go:Decode" in capsys.readouterr().out


def test_the_repository_ledger_is_covered(capsys):
    assert fuzz_coverage.main([str(ROOT)]) == 0


def test_a_ledger_that_cannot_be_read_is_not_a_pass(tmp_path):
    assert fuzz_coverage.main([str(tmp_path)]) == 2


@pytest.mark.parametrize("rows", [[], "x"])
def test_an_empty_ledger_is_not_a_pass(tmp_path, rows):
    put(tmp_path, ledger.LEDGER, yaml.safe_dump({"rows": rows}))
    assert fuzz_coverage.main([str(tmp_path)]) == 2
