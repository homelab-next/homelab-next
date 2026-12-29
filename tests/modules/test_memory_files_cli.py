# SPDX-License-Identifier: Apache-2.0
"""memory-files: the three commands, their exit codes, and that no text of a memory gets out: a
canary planted in every kind of block and in file and folder names."""

from __future__ import annotations

import json
import logging
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "modules/memory-files/python"))

from hnx_modules.memory_files import index as index_mod
from hnx_modules.memory_files.blocks import split_blocks
from hnx_modules.memory_files.cli import main

from tests.modules.memory_files_tree import NOW, make_config, make_tree, snapshot, write

CANARY = "zqxcanary"
DOC = f"""---
name: {CANARY} front matter
description: {CANARY}
---

# {CANARY} title

A paragraph about {CANARY} that is long enough to be a copy.

- an item about {CANARY} that is long enough to be a copy

| {CANARY} | a table row long enough to be a copy |

```{CANARY}
echo {CANARY} in a fenced block
```
"""


@pytest.fixture
def lab(tmp_path):
    config = make_tree(tmp_path)
    t = tmp_path / "tree"
    write(t, f"session/{CANARY}-topic.md", DOC)
    write(t, f"agents/{CANARY}-agent/{CANARY}.md", DOC)
    write(t, f"skills/{CANARY}-skill/SKILL.md", DOC)
    write(t, f"notes/{CANARY}-folder/{CANARY}.md", DOC)
    write(t, f"notes/{CANARY}-huge.md", CANARY * 300_000)
    (t / f"notes/{CANARY}-binary.md").write_bytes(CANARY.encode() + b"\0")
    (t / f"notes/{CANARY}-latin.md").write_bytes(CANARY.encode() + b" \xe9")
    (t / f"notes/{CANARY}-link.md").symlink_to(t / f"session/{CANARY}-topic.md")
    return config


def run(config, *argv):
    return main([argv[0], "--config", str(config), *argv[1:]], now=NOW)


def test_no_output_log_or_state_byte_carries_the_canary(lab, tmp_path, capsys, caplog):
    caplog.set_level(logging.DEBUG)
    assert run(lab, "scan") == 0
    assert run(lab, "report") == 0
    assert run(lab, "report", "--json") == 0
    assert run(lab, "copies") == 0
    said = capsys.readouterr()
    assert "not-utf-8" in said.out
    assert "too-large" in said.out
    assert "binary" in said.out
    everything = (said.out + said.err + caplog.text).lower()
    assert CANARY not in everything
    plain = [b.hash for b in split_blocks(DOC)]
    assert not [h for h in plain if h[:12] in everything]
    for p in (tmp_path / "state").iterdir():
        assert CANARY.encode() not in p.read_bytes().lower(), p.name


def test_the_report_counts(lab, capsys):
    run(lab, "scan")
    capsys.readouterr()
    assert run(lab, "report", "--json") == 0
    got = json.loads(capsys.readouterr().out)
    assert "names" not in got
    assert got["sources"]["skills"]["files"] == 2
    assert got["in_several_places"]["entries"] >= 4
    assert got["links_not_followed"] == 1


def test_names_are_shown_only_on_request(lab, capsys):
    run(lab, "scan")
    capsys.readouterr()
    assert run(lab, "report", "--names") == 0
    out = capsys.readouterr().out
    assert "(--names)" in out
    assert f"{CANARY}-topic.md" in out
    assert "front matter" not in out


def test_an_unforeseen_error_shows_its_type_only(lab, capsys, monkeypatch):
    def broken(text):
        raise ValueError(text)

    monkeypatch.setattr(index_mod, "split_blocks", broken)
    assert run(lab, "scan") == 2
    said = capsys.readouterr()
    assert said.err == "memory-files: failed (ValueError)\n"
    assert said.out == ""


@pytest.mark.parametrize(
    "text",
    [
        DOC,
        f"# {CANARY}\n\nkey: [unclosed {CANARY}\n",
        f"{CANARY}: 1\n",
        f"sources:\n- id: {CANARY}!\n  kind: {CANARY}\n",
        f"{CANARY}: 1\n{CANARY}: 2\n",
    ],
)
def test_a_wrong_file_as_config_is_not_quoted(tmp_path, capsys, text):
    wrong = write(tmp_path, "wrong.md", text)
    assert run(wrong, "scan") == 2
    said = capsys.readouterr()
    assert said.err.startswith("memory-files: ")
    assert CANARY not in said.out + said.err


def test_exit_2_without_config_or_index_and_for_a_missing_folder(tmp_path, capsys):
    assert run(tmp_path / "none.yml", "scan") == 2
    config = make_tree(tmp_path)
    assert run(config, "report") == 2
    assert run(config, "copies") == 2
    assert "run scan first" in capsys.readouterr().err
    sources = [{"id": "gone", "kind": "markdown_dir", "path": str(tmp_path / "gone")}]
    assert run(make_config(tmp_path, sources=sources), "scan") == 2
    assert "source gone" in capsys.readouterr().err


def test_state_inside_a_scanned_folder_exits_2(tmp_path, capsys):
    make_tree(tmp_path)
    config = make_config(tmp_path, state_dir=str(tmp_path / "tree/notes/state"))
    assert run(config, "scan") == 2
    assert "inside a folder" in capsys.readouterr().err
    assert not (tmp_path / "tree/notes/state").exists()


def test_no_command_changes_the_tree(lab, tmp_path):
    before = snapshot(tmp_path / "tree")
    for argv in (("scan",), ("report",), ("report", "--names"), ("copies",)):
        assert run(lab, *argv) == 0
        assert snapshot(tmp_path / "tree") == before, argv
