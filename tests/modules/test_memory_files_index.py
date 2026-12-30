# SPDX-License-Identifier: Apache-2.0
"""memory-files: the index on the made-up tree. What is read and how often it is loaded, copies,
refusals, links, odd files, and that nothing in the tree changes."""

from __future__ import annotations

import os
import sqlite3
import sys
from datetime import timedelta
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "modules/memory-files/python"))

from hnx_modules.memory_files import index as index_mod
from hnx_modules.memory_files.config import ConfigError, load_config
from hnx_modules.memory_files.index import block_text, open_index, scan
from hnx_modules.memory_files.state import StateError

from tests.modules.memory_files_tree import (
    NIGHTLY,
    NOW,
    STEPS,
    make_config,
    make_tree,
    snapshot,
    write,
)


@pytest.fixture
def cfg(tmp_path):
    return load_config(make_tree(tmp_path))


def rows(config, table):
    db = sqlite3.connect(config.index_file)
    try:
        return sorted(db.execute(f"SELECT * FROM {table}").fetchall())
    finally:
        db.close()


def report(config):
    with open_index(config) as idx:
        return idx.report()


def test_sources_kinds_and_what_is_always_loaded(cfg):
    result = scan(cfg, NOW)
    assert result.complete
    assert result.skipped == ()
    got = report(cfg)["sources"]
    assert {k: v["files"] for k, v in got.items()} == {
        "session": 2,
        "agents": 11,
        "instructions": 1,
        "deployed": 1,
        "skills": 1,
        "notes": 2,
    }
    # the session's MEMORY.md is always loaded, its topic file is not
    assert got["session"]["always_loaded"] == 2
    assert got["skills"]["always_loaded"] == 1
    assert got["notes"]["always_loaded"] == 0
    assert got["instructions"]["always_loaded"] == got["instructions"]["blocks"] == 2
    assert got["deployed"]["deployed_copies"] == got["deployed"]["blocks"] == 2
    assert got["agents"]["deployed_copies"] == 0
    assert got["notes"]["by_block_kind"]["code"] == 1
    assert got["notes"]["by_block_kind"]["row"] == 3


def test_copies_across_files(cfg):
    scan(cfg, NOW)
    with open_index(cfg) as idx:
        groups = idx.copies()
    nightly = [g for g in groups if g["chars"] == len(NIGHTLY)]
    assert [g["files"] for g in nightly] == [5]
    steps = [g for g in groups if g["chars"] == len(STEPS)]
    assert [(g["files"], len(g["blocks"])) for g in steps] == [(3, 3)]
    assert all(g["kind"] != "heading" and g["chars"] >= 20 for g in groups)


def test_the_index_has_no_column_for_text(cfg):
    scan(cfg, NOW)
    db = sqlite3.connect(cfg.index_file)
    columns = {r[1] for r in db.execute("PRAGMA table_info(blocks)")}
    columns |= {r[1] for r in db.execute("PRAGMA table_info(files)")}
    db.close()
    assert not columns & {"text", "title", "preview", "section", "path", "name"}


def test_text_is_read_from_the_file_only_while_the_hash_fits(cfg, tmp_path):
    scan(cfg, NOW)
    with open_index(cfg) as idx:
        group = next(g for g in idx.copies() if g["chars"] == len(STEPS))
    block = group["blocks"][0]["block"]
    assert block_text(cfg, block) == STEPS
    for p in (tmp_path / "tree/agents").rglob("kestrel.md"):
        p.write_text("# Kestrel\n\nRewritten since the scan.\n", encoding="utf-8")
    assert block_text(cfg, block) is None
    assert block_text(cfg, "no:such:0") is None


def test_state_and_key_are_private(cfg):
    scan(cfg, NOW)
    assert cfg.state_dir.stat().st_mode & 0o777 == 0o700
    assert cfg.index_file.stat().st_mode & 0o777 == 0o600
    assert cfg.key_file.stat().st_mode & 0o777 == 0o600
    assert sorted(p.name for p in cfg.state_dir.iterdir()) == ["index.sqlite", "site.key"]


@pytest.mark.parametrize("which", ["state_dir", "key_file"])
def test_a_state_readable_by_others_is_refused(cfg, which):
    scan(cfg, NOW)
    getattr(cfg, which).chmod(0o755 if which == "state_dir" else 0o644)
    with pytest.raises(StateError, match="group and others"):
        scan(cfg, NOW)


def test_the_key_stays_and_another_key_means_another_scan(cfg):
    scan(cfg, NOW)
    first = cfg.key_file.read_text()
    scan(cfg, NOW)
    assert cfg.key_file.read_text() == first
    cfg.key_file.write_text("0" * 64 + "\n")
    with pytest.raises(StateError, match="another key"), open_index(cfg):
        pass


def test_reading_makes_nothing(cfg):
    with pytest.raises(StateError, match="run scan"), open_index(cfg):
        pass
    assert not cfg.state_dir.exists()


@pytest.mark.parametrize(
    "state",
    ["tree/session/state", "tree/notes/ops/state", "tree/agents/state", "tree/skills"],
)
def test_state_inside_a_scanned_folder_is_refused(tmp_path, state):
    make_tree(tmp_path)
    with pytest.raises(ConfigError, match="inside a folder"):
        load_config(make_config(tmp_path, state_dir=str(tmp_path / state)))


def test_a_scanned_folder_inside_the_state_folder_is_refused(tmp_path):
    make_tree(tmp_path)
    with pytest.raises(ConfigError, match="inside state_dir"):
        load_config(make_config(tmp_path, state_dir=str(tmp_path / "tree")))


def test_a_link_does_not_hide_the_overlap(tmp_path):
    make_tree(tmp_path)
    (tmp_path / "state-link").symlink_to(tmp_path / "tree/notes")
    with pytest.raises(ConfigError, match="inside a folder"):
        load_config(make_config(tmp_path, state_dir=str(tmp_path / "state-link/x")))
    # and the other way round: a source that is a link to the state folder
    (tmp_path / "state").mkdir(mode=0o700)
    (tmp_path / "tree/linked").symlink_to(tmp_path / "state")
    sources = [{"id": "linked", "kind": "markdown_dir", "path": str(tmp_path / "tree/linked")}]
    with pytest.raises(ConfigError, match="source linked"):
        load_config(make_config(tmp_path, sources=sources))


@pytest.mark.parametrize("name", ["index.sqlite", "site.key"])
def test_a_state_file_linked_into_a_scanned_folder_is_refused(tmp_path, name):
    make_tree(tmp_path)
    (tmp_path / "state").mkdir(mode=0o700)
    (tmp_path / "state" / name).symlink_to(tmp_path / "tree/notes" / name)
    with pytest.raises(ConfigError, match="inside a folder"):
        load_config(tmp_path / "memory-files.yml")
    assert not (tmp_path / "tree/notes" / name).exists()


def test_a_key_file_inside_a_scanned_folder_is_refused(tmp_path):
    make_tree(tmp_path)
    with pytest.raises(ConfigError, match="key_file is inside"):
        load_config(make_config(tmp_path, key_file=str(tmp_path / "tree/session/site.key")))


@pytest.mark.parametrize(
    "change",
    [
        {"sources": []},
        {"sources": [{"id": "A B", "kind": "skills", "path": "x"}]},
        {"sources": [{"id": "a", "kind": "nothing", "path": "x"}]},
        {"sources": [{"id": "a", "kind": "skills"}]},
        {"sources": [{"id": "a", "kind": "files", "path": "x"}]},
        {"sources": [{"id": "a", "kind": "skills", "path": "x", "extra": 1}]},
        {"sources": [{"id": "a", "kind": "markdown_dir", "path": "x", "glob": "../*"}]},
        {"max_file_bytes": 0},
        {"extra": True},
    ],
)
def test_a_misconfiguration_is_refused(tmp_path, change):
    make_tree(tmp_path)
    with pytest.raises(ConfigError):
        load_config(make_config(tmp_path, **change))


def test_links_below_a_scanned_folder_are_not_followed(cfg, tmp_path):
    outside = write(tmp_path, "outside/secret.md", "# Outside\n\nA line that stands outside.\n")
    write(tmp_path, "outside/skill/SKILL.md", "# Outside skill\n")
    (tmp_path / "tree/notes/file-link.md").symlink_to(outside)
    (tmp_path / "tree/notes/dir-link").symlink_to(tmp_path / "outside")
    (tmp_path / "tree/skills/linked").symlink_to(tmp_path / "outside/skill")
    (tmp_path / "tree/deployed/link.md").symlink_to(outside)
    result = scan(cfg, NOW)
    assert result.complete
    assert result.links == 4
    got = report(cfg)
    assert {k: v["files"] for k, v in got["sources"].items()}["notes"] == 2
    assert got["sources"]["skills"]["files"] == 1
    assert got["sources"]["deployed"]["files"] == 1


def test_a_link_the_configuration_names_is_read(tmp_path):
    make_tree(tmp_path)
    (tmp_path / "rules.md").symlink_to(tmp_path / "tree/project/CLAUDE.md")
    sources = [{"id": "rules", "kind": "files", "paths": [str(tmp_path / "rules.md")]}]
    assert scan(load_config(make_config(tmp_path, sources=sources)), NOW).files == 1


def test_huge_binary_and_undecodable_files_are_counted_by_id(tmp_path):
    make_tree(tmp_path)
    write(tmp_path, "tree/notes/huge.md", "x" * 5000)
    (tmp_path / "tree/notes/binary.md").write_bytes(b"# a\x00b")
    (tmp_path / "tree/notes/latin.md").write_bytes(b"# caf\xe9\n")
    config = load_config(make_config(tmp_path, max_file_bytes=1000))
    result = scan(config, NOW)
    assert sorted(r for _, _, r in result.skipped) == ["binary", "not-utf-8", "too-large"]
    assert all(len(fid) == 12 and source == "notes" for fid, source, _ in result.skipped)
    assert result.complete
    got = report(config)["skipped"]
    assert (got["binary"], got["not-utf-8"], got["too-large"]) == (1, 1, 1)


def test_a_file_that_changes_during_the_scan_is_left_out(cfg, tmp_path, monkeypatch):
    scan(cfg, NOW)  # the key is made before the patch
    victim = tmp_path / "tree/project/CLAUDE.md"
    real = os.fdopen

    def fdopen(fd, *args, **kwargs):
        f = real(fd, *args, **kwargs)
        if os.fstat(fd).st_ino == victim.stat().st_ino:
            read = f.read

            def read_then_grow(*a):
                data = read(*a)
                with victim.open("a", encoding="utf-8") as w:
                    w.write("\nAn agent wrote this meanwhile.\n")
                return data

            f.read = read_then_grow
        return f

    monkeypatch.setattr(index_mod.os, "fdopen", fdopen)
    result = scan(cfg, NOW)
    assert [(s, r) for _, s, r in result.skipped] == [("instructions", "changed-during-scan")]
    assert report(cfg)["sources"]["instructions"]["files"] == 0


def test_what_cannot_be_read_makes_the_scan_incomplete(cfg, tmp_path, monkeypatch):
    victim = str(tmp_path / "tree/project/CLAUDE.md")
    real = os.open

    def refuse(path, *args, **kwargs):
        if str(path) == victim:
            raise PermissionError(13, "Permission denied", victim)
        return real(path, *args, **kwargs)

    monkeypatch.setattr(index_mod.os, "open", refuse)
    result = scan(cfg, NOW)
    assert [r for _, _, r in result.skipped] == ["unreadable"]
    assert not result.complete


def test_a_missing_folder_makes_the_scan_incomplete(tmp_path):
    make_tree(tmp_path)
    sources = [{"id": "gone", "kind": "markdown_dir", "path": str(tmp_path / "gone")}]
    config = load_config(make_config(tmp_path, sources=sources))
    result = scan(config, NOW)
    assert result.unreadable_sources == ("gone",)
    assert not result.complete
    assert report(config)["unreadable_sources"] == ["gone"]


def test_two_scans_of_an_unchanged_tree_give_the_same_index(cfg):
    tables = ("files", "blocks", "skipped", "unreadable_sources", "meta")
    scan(cfg, NOW)
    first = [rows(cfg, t) for t in tables]
    scan(cfg, NOW)
    assert [rows(cfg, t) for t in tables] == first
    scan(cfg, NOW + timedelta(hours=1))
    assert [rows(cfg, t) for t in tables[:-1]] == first[:-1]
    assert report(cfg)["scanned_at"] == "2026-01-02T04:04:05+00:00"


def test_a_file_that_is_gone_leaves_the_index(cfg, tmp_path):
    before = scan(cfg, NOW).files
    (tmp_path / "tree/notes/ops/restore.md").unlink()
    assert scan(cfg, NOW).files == before - 1


def test_scanning_changes_nothing_in_the_tree(cfg, tmp_path):
    before = snapshot(tmp_path / "tree")
    scan(cfg, NOW)
    report(cfg)
    with open_index(cfg) as idx:
        block_text(cfg, idx.copies()[0]["blocks"][0]["block"])
    assert snapshot(tmp_path / "tree") == before


def test_the_example_configuration_loads():
    example = Path(__file__).resolve().parents[2] / "modules/memory-files/examples/memory-files.yml"
    config = load_config(example)
    listed = yaml.safe_load(example.read_text(encoding="utf-8"))["sources"]
    assert [s.id for s in config.sources] == [s["id"] for s in listed]
