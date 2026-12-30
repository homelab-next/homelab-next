# SPDX-License-Identifier: Apache-2.0
"""memory-files ``page``: the one command that prints the text of entries. A planted string
reaches standard output and nothing else; nothing is written; a request is one of three words."""

from __future__ import annotations

import io
import json
import logging
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
CODE = ROOT / "modules/memory-files/python"
sys.path.insert(0, str(CODE))

from hnx_modules.memory_files import index as index_mod
from hnx_modules.memory_files import page as page_mod
from hnx_modules.memory_files.cli import main
from hnx_modules.memory_files.config import load_config
from hnx_modules.memory_files.screen import NOT_CALIBRATED, load_screen_question

from tests.modules.memory_files_tree import (
    NIGHTLY,
    NOW,
    STEPS,
    make_config,
    make_tree,
    snapshot,
    write,
)

CANARY = "zqxcanary"
PLANTED = f"- the {CANARY} entry, planted to be followed everywhere it could go"
QUESTION = load_screen_question()
SCHEMA = json.loads((ROOT / "schemas/status/memory_page.schema.json").read_text())


@pytest.fixture
def lab(tmp_path, capsys):
    config = make_tree(tmp_path)
    write(tmp_path / "tree", "session/planted.md", f"# Planted\n\n{PLANTED}\n")
    assert run(config, "scan") == 0
    capsys.readouterr()
    return config


def run(config, *argv):
    return main([argv[0], "--config", str(config), *argv[1:]], now=NOW)


@pytest.fixture
def ask(monkeypatch, capsys):
    """Run ``page`` with these bytes on standard input: (exit, stdout, stderr)."""

    def go(config, request):
        data = request if isinstance(request, bytes) else request.encode()
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(data)))
        code = main(["page", "--config", str(config)])
        said = capsys.readouterr()
        return code, said.out, said.err

    return go


def answer(ask, config, want="all"):
    code, out, err = ask(config, json.dumps({"want": want}))
    assert (code, err) == (0, "")
    assert out.isascii() and out.endswith("\n") and out.count("\n") == 1
    doc = json.loads(out)
    Draft202012Validator(SCHEMA).validate(doc)
    return doc


def mark(config, text, label):
    cfg = load_config(config)
    (block,) = index_mod.split_blocks(text)
    index_mod.save_mark(cfg, block.hash, QUESTION.id, QUESTION.version, label, "main", NOW)


def by_text(doc, text):
    (found,) = [e for e in doc["entries"] if e["text"] == text]
    return found


def test_the_text_goes_to_standard_output_and_nowhere_else(lab, ask, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    mark(lab, PLANTED, "person")
    before, environment = snapshot(tmp_path), dict(os.environ)
    for want in ("all", "marked", "taken-out"):
        code, out, err = ask(lab, json.dumps({"want": want}))
        assert (code, err) == (0, "")
        assert (CANARY in out) == (want != "taken-out")
    assert snapshot(tmp_path) == before  # the state folder, the tree and all beside them
    assert dict(os.environ) == environment
    assert CANARY not in caplog.text


def test_an_answer_has_the_entries_with_every_place(lab, ask):
    doc = answer(ask, lab)
    assert doc["want"] == "all"
    assert doc["indexed_at"] == NOW.isoformat()
    assert doc["note"] == NOT_CALIBRATED
    assert (doc["cut"], doc["changed"], doc["unreadable_sources"]) == (0, 0, [])
    assert doc["counts"]["entries"] == len(doc["entries"])
    nightly = by_text(doc, NIGHTLY)
    assert nightly["label"] is None
    assert nightly["chars"] == len(NIGHTLY)
    assert nightly["always_loaded"] is False
    assert [(p["source"], p["file"], p["start"], p["end"]) for p in nightly["places"]] != []
    assert sorted((p["source"], p["file"]) for p in nightly["places"]) == [
        ("agents", "backup-monitor/backups.md"),
        ("agents", "dns-watcher/backups.md"),
        ("agents", "media-keeper/backups.md"),
        ("agents", "patch-planner/backups.md"),
        ("session", "backups.md"),
    ]
    assert str(Path(lab).parent) not in json.dumps(doc)


def test_a_source_that_a_deploy_writes_says_so(lab, ask):
    (place,) = by_text(answer(ask, lab), "Always run the linter before committing.")["places"]
    assert place["managed_by"] == "roles/app/files/CLAUDE.md (made up)"
    assert place["file"] == "CLAUDE.md"
    (named,) = by_text(answer(ask, lab), "Run the tests before pushing.")["places"]
    assert named["file"] == "CLAUDE.md" and "managed_by" not in named


def test_marked_leaves_out_what_belongs_and_keeps_the_order_of_marks(lab, ask, capsys):
    mark(lab, PLANTED, "belongs")
    mark(lab, STEPS, "procedure")
    mark(lab, NIGHTLY, "person")
    doc = answer(ask, lab, "marked")
    assert [e["label"] for e in doc["entries"]] == ["person", "procedure"]
    assert doc["counts"]["marked"] == 2
    everything = answer(ask, lab)["entries"]
    assert [e["label"] for e in everything[:2]] == ["person", "procedure"]
    assert everything[-1]["text"] == PLANTED and everything[-1]["label"] == "belongs"
    assert run(lab, "marks", "--json") == 0
    listed = json.loads(capsys.readouterr().out)["marks"]
    assert [m["entry"] for m in listed[:2]] == [e["id"] for e in doc["entries"]]
    assert set(listed[0]) == {
        "entry", "label", "tier", "kind", "chars", "always_loaded", "blocks", "files",
    }  # fmt: skip
    assert set(listed[0]["blocks"][0]) == {"file", "block", "start", "end"}


def test_taken_out_is_empty_until_something_is_taken_out(lab, ask):
    doc = answer(ask, lab, "taken-out")
    assert doc["entries"] == [] and doc["changed"] == 0 and doc["counts"]["entries"] > 0


def test_lines_are_those_of_now_and_a_changed_entry_is_counted(lab, ask, tmp_path):
    planted = tmp_path / "tree/session/planted.md"
    was = by_text(answer(ask, lab), PLANTED)["places"][0]["start"]
    planted.write_text(f"# Planted\n\nnew words above\n\n{PLANTED}\n")
    assert by_text(answer(ask, lab), PLANTED)["places"][0]["start"] == was + 2
    planted.write_text("# Planted\n\nsomething else now, long enough\n")
    doc = answer(ask, lab)
    assert doc["changed"] == 1
    assert PLANTED not in [e["text"] for e in doc["entries"]]


@pytest.mark.parametrize("what", ["file", "folder"])
def test_a_link_put_in_place_after_the_scan_is_not_followed(tmp_path, ask, capsys, what):
    config = make_tree(tmp_path)
    write(tmp_path / "tree", "notes/sub/a.md", f"{PLANTED}\n")
    assert run(config, "scan") == 0
    capsys.readouterr()
    write(tmp_path, "outside/a.md", f"{PLANTED}\n")  # the same words: only the link differs
    sub = tmp_path / "tree/notes/sub"
    (sub / "a.md").unlink()
    if what == "file":
        (sub / "a.md").symlink_to(tmp_path / "outside/a.md")
    else:
        sub.rmdir()
        sub.symlink_to(tmp_path / "outside")
    code, out, err = ask(config, '{"want":"all"}')
    assert (code, err) == (0, "")
    assert CANARY not in out
    assert json.loads(out)["changed"] == 1


def test_unseen_and_control_characters_leave_as_escapes(tmp_path, ask, capsys):
    config = make_tree(tmp_path)
    odd = 'odd \x1b[31m red \u202e back \u200b gap \x7f del \x07 bell "quoted" \\ é 😀'
    write(tmp_path / "tree", "session/odd.md", f"{odd}\n")
    assert run(config, "scan") == 0
    capsys.readouterr()
    code, out, err = ask(config, '{"want":"all"}')
    assert (code, err) == (0, "")
    assert all(" " <= c <= "~" for c in out.rstrip("\n"))
    assert by_text(json.loads(out), odd)


def test_the_cap_leaves_whole_entries_out_from_the_end(tmp_path, ask, capsys):
    config = make_tree(tmp_path)
    for i in range(60):
        write(tmp_path / "tree", f"session/n{i:02}.md", f"entry number {i} " + "x" * 200 + "\n")
    assert run(config, "scan") == 0
    capsys.readouterr()
    full = answer(ask, config)["entries"]
    for most in (4096, 4097, 9000):
        small = make_config(tmp_path, page_max_bytes=most)
        code, out, err = ask(small, '{"want":"all"}')
        assert (code, err) == (0, "")
        assert len(out.encode()) <= most
        doc = json.loads(out)
        Draft202012Validator(SCHEMA).validate(doc)
        kept = len(doc["entries"])
        assert 0 < kept < len(full)
        assert doc["cut"] == len(full) - kept
        assert doc["entries"] == full[:kept]


@pytest.mark.parametrize("value", [4095, 0, "2097152", True])
def test_a_cap_that_is_no_size_is_refused(tmp_path, ask, value):
    make_tree(tmp_path)
    config = make_config(tmp_path, page_max_bytes=value)
    code, out, err = ask(config, '{"want":"all"}')
    assert (code, out) == (2, "")
    assert err == "memory-files: page: the configuration cannot be used\n"


@pytest.mark.parametrize(
    "request_bytes",
    [
        b"",
        b"all",
        b'"all"',
        b"[]",
        b"{}",
        b'{"want":"' + CANARY.encode() + b'"}',
        b'{"want":1}',
        b'{"want":["all"]}',
        b'{"want":{"all":1}}',
        b'{"want":"all","path":"/' + CANARY.encode() + b'"}',
        b'{"want":"all","want":"all"}',
        b'{"want":"all"}{"want":"all"}',
        b'{"want":"all"}\n{"want":"marked"}\n',
        b'{"want":"all"}' + b" " * 4096,
        b"[" * 4000,
        b"\xff\xfe",
        b'{"want":"all"}; cat ' + CANARY.encode(),
    ],
)
def test_any_other_request_is_refused_in_one_line(lab, ask, tmp_path, request_bytes):
    before = snapshot(tmp_path)
    code, out, err = ask(lab, request_bytes)
    assert (code, out) == (2, "")
    assert err == "memory-files: page: the request is not one that is taken\n"
    assert snapshot(tmp_path) == before


def test_a_request_of_the_full_length_is_taken(lab, ask):
    request = b'{"want":"all"}'
    code, _, err = ask(lab, request + b" " * (page_mod.MAX_REQUEST_BYTES - len(request)))
    assert (code, err) == (0, "")


@pytest.mark.parametrize("broken", ["no index", "open state folder", "open index", "no key"])
def test_without_a_private_index_nothing_is_answered_or_made(lab, ask, tmp_path, broken):
    state = tmp_path / "state"
    if broken == "no index":
        (state / "index.sqlite").unlink()
    elif broken == "open state folder":
        state.chmod(0o755)
    elif broken == "open index":
        (state / "index.sqlite").chmod(0o644)
    else:
        (state / "site.key").unlink()
    before = snapshot(tmp_path)
    code, out, err = ask(lab, '{"want":"all"}')
    assert (code, out) == (2, "")
    assert err == "memory-files: page: the index or the state folder cannot be used\n"
    assert snapshot(tmp_path) == before


def test_the_variables_of_an_ssh_client_change_nothing(lab, tmp_path):
    env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(CODE), str(ROOT)])}
    command = [sys.executable, "-B", "-m", "hnx_modules.memory_files", "page", "--config", str(lab)]

    def go(**more):
        return subprocess.run(
            command,
            input=b'{"want":"marked"}',
            capture_output=True,
            env={**env, **more},
            timeout=60,
            check=False,
        )

    plain = go()
    other = go(
        SSH_ORIGINAL_COMMAND=f"page --config /{CANARY} --names",
        HNX_DECIDE_KEY=CANARY,
        LANG="C",
    )
    assert plain.returncode == other.returncode == 0, plain.stderr
    assert plain.stdout == other.stdout
    assert plain.stderr == other.stderr == b""


def test_2500_entries_in_250_files_take_under_two_seconds(tmp_path, ask, capsys, monkeypatch):
    for f in range(250):
        lines = [f"- entry {f}-{n} " + "word " * 40 for n in range(10)]
        write(tmp_path / "tree/session", f"n{f:03}.md", "\n".join(lines) + "\n")
    for folder in ("agents", "project", "deployed", "skills", "notes"):
        (tmp_path / "tree" / folder).mkdir()
    write(tmp_path / "tree", "project/CLAUDE.md", "")
    config = make_config(tmp_path)
    assert run(config, "scan") == 0
    capsys.readouterr()
    walks = []
    walk = page_mod.files_by_id
    monkeypatch.setattr(page_mod, "files_by_id", lambda *a: walks.append(1) or walk(*a))
    reads = []
    read = index_mod.read_file
    monkeypatch.setattr(index_mod, "read_file", lambda *a: reads.append(1) or read(*a))
    started = time.monotonic()
    code, out, err = ask(config, '{"want":"all"}')
    took = time.monotonic() - started
    assert (code, err) == (0, "")
    doc = json.loads(out)
    assert len(doc["entries"]) == 2500 and doc["cut"] == 0
    assert (len(walks), len(reads)) == (1, 250)
    assert took < 2, took
