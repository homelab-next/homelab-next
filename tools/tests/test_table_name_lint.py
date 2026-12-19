# SPDX-License-Identifier: Apache-2.0
"""tools/table_name_lint.py: a lake table's name comes from schemas/, not from a hand-written
literal (ADR-0001 decision 2); the reviewed hand-written names only shrink."""

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import table_name_lint as lint

REPO = Path(__file__).resolve().parents[2]
NAME = "widget_events"  # an invented table; the lint reads its names from the tree's schemas


def _tree(tmp_path: Path, files: dict[str, str], allow: str = "allow: []\n") -> Path:
    schema = {"x-lake": {"table": NAME}}
    frozen = {"x-lake": {"table": "retired_events"}}
    files = {
        "schemas/ocsf/widget.v1.json": json.dumps(schema),
        "schemas/_frozen/ocsf/old.v1.json": json.dumps(frozen),
        **files,
    }
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    (tmp_path / "tools").mkdir(exist_ok=True)
    (tmp_path / "tools" / "table_name.allow.yml").write_text(allow)
    return tmp_path


@pytest.mark.static
def test_the_repository_holds_its_baseline():
    assert lint.main([str(REPO)]) == 0


def test_a_hand_written_name_is_refused(tmp_path, capsys):
    root = _tree(tmp_path, {"homelabnext/a.py": f'T = "ocsf.{NAME}"\n'})
    assert lint.main([str(root)]) == 1
    assert "homelabnext/a.py: 1 line(s)" in capsys.readouterr().err


@pytest.mark.parametrize(
    "line",
    [f"id: table:ocsf.{NAME}", f"SELECT 1 FROM lake.ocsf.{NAME} LIMIT 1", f"'ocsf.{NAME}'"],
)
def test_the_qualified_forms_count(tmp_path, line):
    root = _tree(tmp_path, {"ansible/x.yml": line + "\n"})
    assert lint.counts(root) == {"ansible/x.yml": 1}


@pytest.mark.parametrize(
    "line", [f"x = ocsf_{NAME}", f"x = xocsf.{NAME}", f"x = ocsf.{NAME}_other", "x = ocsf.other"]
)
def test_other_text_does_not_count(tmp_path, line):
    assert lint.counts(_tree(tmp_path, {"homelabnext/a.py": line + "\n"})) == {}


def test_schemas_docs_frozen_and_prose_are_not_scanned(tmp_path):
    text = f"ocsf.{NAME}\n"
    root = _tree(
        tmp_path,
        {"docs/a.py": text, "notes.md": text, "schemas/ocsf/ex.json": text, "README": text},
    )
    assert lint.counts(root) == {}


def test_a_frozen_schemas_table_is_history_not_a_name(tmp_path):
    assert lint.counts(_tree(tmp_path, {"homelabnext/a.py": "x = 'ocsf.retired_events'\n"})) == {}


def test_a_new_schema_is_covered_the_day_it_lands(tmp_path):
    root = _tree(tmp_path, {"homelabnext/a.py": "x = 'ocsf.fresh_table'\n"})
    assert lint.counts(root) == {}
    (root / "schemas/ocsf/fresh.v1.json").write_text(
        json.dumps({"x-lake": {"table": "fresh_table"}})
    )
    assert lint.counts(root) == {"homelabnext/a.py": 1}


def test_an_allowed_file_at_its_count_passes(tmp_path):
    allow = "allow:\n  - path: tests/t.py\n    count: 2\n    reason: fixture\n"
    root = _tree(tmp_path, {"tests/t.py": f"a = 'ocsf.{NAME}'\nb = 'ocsf.{NAME}'\n"}, allow)
    assert lint.main([str(root)]) == 0


def test_above_the_count_fails_and_below_it_fails_too(tmp_path, capsys):
    allow = "allow:\n  - path: tests/t.py\n    count: 2\n    reason: fixture\n"
    above = _tree(tmp_path / "a", {"tests/t.py": f"a = 'ocsf.{NAME}'\n" * 3}, allow)
    below = _tree(tmp_path / "b", {"tests/t.py": f"a = 'ocsf.{NAME}'\n"}, allow)
    assert lint.main([str(above)]) == 1
    assert "3 line(s)" in capsys.readouterr().err
    assert lint.main([str(below)]) == 1
    assert "lower its count" in capsys.readouterr().err


@pytest.mark.parametrize(
    "allow",
    [
        "allow:\n  - path: a.py\n    count: 0\n    reason: x\n",
        "allow:\n  - path: a.py\n    count: 1\n",
        "allow:\n  - {path: a.py, count: 1, reason: x}\n  - {path: a.py, count: 1, reason: y}\n",
    ],
)
def test_a_malformed_allowlist_is_a_usage_error(tmp_path, allow):
    assert lint.main([str(_tree(tmp_path, {}, allow))]) == 2
