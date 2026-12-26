# SPDX-License-Identifier: Apache-2.0
"""The shared vectors of the prompt check: the rule passes every one, every class that a prompt can
be in has an allowed and a refused one, and the check fails when the file and the rule disagree."""

import importlib.util
import json
from pathlib import Path

import pytest

from homelabnext import prompt_egress as pe

ROOT = Path(__file__).resolve().parents[2]
_SPEC = importlib.util.spec_from_file_location(
    "prompt_egress_vectors", ROOT / "tools" / "prompt_egress_vectors.py"
)
tool = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(tool)

VECTORS = json.loads(tool.FIXTURE.read_text(encoding="utf-8"))["vectors"]


@pytest.mark.parametrize("vector", VECTORS, ids=[v["name"] for v in VECTORS])
def test_the_rule_gives_each_vectors_verdict_and_classes(vector):
    got = pe.check(tool.prompt_of(vector), pe.Settings.from_mapping(vector.get("settings", {})))
    assert got.verdict == vector["verdict"]
    assert sorted(got.classes) == vector["classes"]


def test_every_class_of_a_prompt_has_an_allowed_and_a_refused_vector():
    wanted = {(c, v) for c in pe.CLASSES if c not in ("call-shape", "error")
              for v in (pe.ALLOWED, pe.REFUSED)}  # fmt: skip
    assert wanted <= {(v["class"], v["verdict"]) for v in VECTORS}


def test_the_check_passes_on_the_committed_file(capsys):
    assert tool.main(["--check"]) == 0


def test_the_check_fails_when_a_recorded_answer_is_not_the_rules(tmp_path, capsys):
    doc = json.loads(tool.FIXTURE.read_text(encoding="utf-8"))
    doc["vectors"][0]["verdict"] = pe.ALLOWED
    path = tmp_path / "v.json"
    path.write_text(json.dumps(doc, indent=2) + "\n")
    assert tool.main(["--check", "--file", str(path)]) == 1
    assert "the rule says refused" in capsys.readouterr().err


def test_the_check_fails_when_the_rule_changes_under_the_file(monkeypatch, capsys):
    monkeypatch.setattr(pe, "DETECTORS", pe.DETECTORS[:-1])  # no raw-log detector
    assert tool.main(["--check"]) == 1
    assert "log lines past the share" in capsys.readouterr().err


def test_the_check_fails_on_a_missing_file(tmp_path, capsys):
    assert tool.main(["--check", "--file", str(tmp_path / "none.json")]) == 1


def test_write_refuses_a_table_the_rule_disagrees_with(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(pe, "DETECTORS", ())
    path = tmp_path / "v.json"
    assert tool.main(["--write", "--file", str(path)]) == 1
    assert not path.exists()
