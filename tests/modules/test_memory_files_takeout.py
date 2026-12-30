# SPDX-License-Identifier: Apache-2.0
"""memory-files ``note``, ``take-out``, ``put-back`` and ``taken`` (ADR-0070 decisions 8 to 10) on
made-up files: nothing changes without an approved note, the text goes to the private store and
nowhere else, and putting back gives the old bytes."""

from __future__ import annotations

import io
import json
import logging
import os
import shutil
import sys
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "modules/memory-files/python"))

from hnx_modules.memory_files import takeout as takeout_mod
from hnx_modules.memory_files.cli import main
from hnx_modules.memory_files.config import load_config
from hnx_modules.memory_files.index import open_index

from homelabnext.records.notes import render_note, validate_note
from tests.modules.memory_files_tree import NOW, make_tree, snapshot, write

CANARY = "zqxcanary"
PLANTED = f"- the {CANARY} entry, planted to be followed everywhere it could go"
TWIN = f"The {CANARY} paragraph that stands in two places of this made-up tree."
SCHEMA = json.loads((ROOT / "schemas/status/memory_page.schema.json").read_text())


class Lab:
    def __init__(self, base: Path, capsys) -> None:
        self.base, self.capsys = base, capsys
        self.tree, self.decided = base / "tree", base / "decided"
        self.config = make_tree(base)
        raw = yaml.safe_load(self.config.read_text())
        raw["decided_dir"] = str(self.decided)
        self.config.write_text(yaml.safe_dump(raw, sort_keys=False))
        for name in ("approved", "denied"):
            (self.decided / name).mkdir(parents=True, mode=0o700)
        self.decided.chmod(0o700)
        (self.decided / "holds").write_text("")
        (self.decided / "holds").chmod(0o600)
        self.count = 0
        self.said: list[str] = []

    def run(self, *argv, **kw):
        code = main([argv[0], "--config", str(self.config), *argv[1:]], now=NOW, **kw)
        out, err = self.capsys.readouterr()
        self.said += [out, err]
        return code, out, err

    def file(self, rel: str, content: str | bytes) -> Path:
        path = self.tree / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
        return path

    def scan(self) -> None:
        assert self.run("scan")[0] == 0

    def ids(self, *texts: str) -> list[str]:
        with open_index(load_config(self.config)) as index:
            key = index.key
        from hnx_modules.memory_files.blocks import block_hash
        from hnx_modules.memory_files.index import public_hash

        return [public_hash(key, block_hash(t)) for t in texts]

    def propose(self, *texts: str, more: tuple[str, ...] = ()) -> dict:
        self.scan()
        entries = [w for i in self.ids(*texts) for w in ("--entry", i)]
        code, out, err = self.run("note", *entries, "--reason", "stale", *more)
        assert code == 0, err
        return json.loads(out)

    def approve(self, made: dict, lane: str = "approved") -> str:
        """What the broker files and a person moves to ``lane``."""
        self.count += 1
        name = f"2026-01-02-memory-{made['slug']}-{self.count}.md"
        front = {**made["note"], "requesting_agent": "profile:memory", "status": "proposed"}
        front["created"] = "2026-01-02T03:04:05Z"
        validate_note(front)
        path = self.decided / lane / name
        path.write_text(render_note(front, made["body"]))
        path.chmod(0o640)
        return name

    def take(self, *texts: str, more: tuple[str, ...] = ()) -> str:
        name = self.approve(self.propose(*texts, more=more))
        code, _, err = self.run("take-out", "--note", name)
        assert code == 0, err
        return name

    def back(self, name: str) -> None:
        code, _, err = self.run("put-back", "--note", name)
        assert code == 0, err

    def bytes(self) -> dict[str, bytes]:
        return {
            str(p.relative_to(self.tree)): p.read_bytes()
            for p in sorted(self.tree.rglob("*"))
            if p.is_file()
        }

    def page(self, monkeypatch) -> dict:
        data = io.TextIOWrapper(io.BytesIO(b'{"want": "taken-out"}'))
        monkeypatch.setattr(sys, "stdin", data)
        assert main(["page", "--config", str(self.config)]) == 0
        doc = json.loads(self.capsys.readouterr().out)
        Draft202012Validator(SCHEMA).validate(doc)
        return doc


@pytest.fixture
def lab(tmp_path, capsys):
    return Lab(tmp_path, capsys)


def refused(lab: Lab, command: str, name: str, why: str) -> None:
    before = snapshot(lab.tree)
    code, out, err = lab.run(command, "--note", name)
    assert (code, out) == (2, "") and why in err, err
    assert snapshot(lab.tree) == before


# ---------------------------------------------------------------- byte for byte
SHAPES = {
    "last": f"# T\n\nthe first paragraph of this file\n\n{PLANTED}\n",
    "first": f"{PLANTED}\n\nthe second paragraph of this file\n",
    "front-matter": f"---\nname: {CANARY}\ndescription: made up for this test\n---\n\nbody text\n",
    "mid-list": f"# T\n\n- the item that stands before it\n{PLANTED}\n- the item after it\n",
    "crlf": f"# T\r\n\r\n{PLANTED}\r\n\r\nthe paragraph that follows it\r\n",
    "no-final-newline": f"# T\n\nan earlier paragraph of it\n\n{PLANTED}",
    "unseen": f"# T\n\n{PLANTED} \u200b\u202e\u00a0\t.  \n\n\n\nafter\u2028more\n",
    "bom": f"\ufeff{PLANTED}\n\nthe second paragraph of this file\n",
    "only": f"{PLANTED}\n",
    "code": f"# T\n\n```sh\necho {CANARY} and some more words\n```\n\ntail\n",
}


@pytest.mark.parametrize("shape", SHAPES)
def test_take_out_and_put_back_give_the_old_bytes(lab, shape):
    content = SHAPES[shape]
    path = lab.file("notes/shape.md", content)
    path.chmod(0o640)
    lines = content.lstrip("\ufeff").split("\n")
    if shape == "front-matter":
        text = "\n".join(lines[:4])
    elif shape == "code":
        text = "\n".join(lines[2:5])
    else:
        text = next(line for line in lines if CANARY in line)
    before = lab.bytes()
    name = lab.take(text)
    assert CANARY.encode() not in path.read_bytes()
    assert path.stat().st_mode & 0o7777 == 0o640
    assert not list(lab.tree.rglob("*.tmp"))
    lab.back(name)
    assert lab.bytes() == before and path.stat().st_mode & 0o7777 == 0o640


def test_the_copy_loaded_at_start_stays_and_all_takes_every_copy(lab):
    always = lab.file("session/MEMORY.md", f"# I\n\n{TWIN}\n")
    other = lab.file("notes/other.md", f"{TWIN}\n\nand one more paragraph\n")
    deployed = lab.tree / "deployed/CLAUDE.md"
    deployed.write_text(f"# Fleet rules\n\n{TWIN}\n")
    made = lab.propose(TWIN)
    (entry,) = made["note"]["memory_take_out"]["entries"]
    assert entry["rule"] == "deployed-copy" and entry["copies"] == 3
    assert [p["source"] for p in entry["out"]] == ["session", "notes"]
    assert entry["stays"] == [] and [p["source"] for p in entry["at_source"]] == ["deployed"]
    assert "not taken out here, change it at its source: source deployed" in made["body"]
    deployed.write_text("# Fleet rules\n\nnothing of that stands here now\n")
    made = lab.propose(TWIN)
    (entry,) = made["note"]["memory_take_out"]["entries"]
    assert entry["rule"] == "loaded-at-start"
    assert [p["source"] for p in entry["out"]] == ["notes"]
    assert [p["source"] for p in entry["stays"]] == ["session"]
    kept = always.read_bytes(), deployed.read_bytes()
    assert lab.run("take-out", "--note", lab.approve(made))[0] == 0
    assert (always.read_bytes(), deployed.read_bytes()) == kept
    assert CANARY not in other.read_text()

    other.write_text(f"{TWIN}\n")
    name = lab.take(TWIN, more=("--all",))
    assert CANARY not in always.read_text() + other.read_text()
    assert deployed.read_bytes() == kept[1]
    lab.back(name)
    assert always.read_bytes() == kept[0]


def test_two_copies_in_one_file(lab):
    path = lab.file("notes/two.md", f"{TWIN}\n\nbetween them stands this\n\n{TWIN}\n\nend\n")
    before = path.read_bytes()
    name = lab.take(TWIN)
    assert path.read_text() == f"{TWIN}\n\nbetween them stands this\n\nend\n"
    lab.back(name)
    assert path.read_bytes() == before
    name = lab.take(TWIN, more=("--all",))
    assert path.read_text() == "between them stands this\n\nend\n"
    lab.back(name)
    assert path.read_bytes() == before


def test_neighbouring_entries_in_one_note(lab):
    a, b = f"- first {CANARY} item of a tight list", f"- second {CANARY} item of a tight list"
    path = lab.file("notes/list.md", f"# T\n\n- head item of the list\n{a}\n{b}\n- the tail item\n")
    before = path.read_bytes()
    name = lab.take(a, b)
    assert CANARY not in path.read_text()
    lab.back(name)
    assert path.read_bytes() == before


def test_put_back_into_a_file_that_moved_on(lab):
    a = f"- alpha, the {CANARY} item that is taken out"
    path = lab.file("notes/m.md", f"# One\n\n- before it in the list\n{a}\n- after it\n")
    name = lab.take(a)
    path.write_text("# Zero\n\nnew words on top\n\n" + path.read_text())
    lab.back(name)
    assert f"- before it in the list\n{a}\n- after it\n" in path.read_text()

    name = lab.take(a)  # its neighbours go away: the end of its section
    path.write_text("# One\n\nnothing of the old list stands here\n\n# Two\n\nanother part\n")
    lab.back(name)
    text = path.read_text()
    assert text.index("nothing of") < text.index(a) < text.index("# Two")

    name = lab.take(a)  # the section goes too: the end of the file
    path.write_text("# Else\n\nonly this is left now\n")
    lab.back(name)
    assert path.read_text() == f"# Else\n\nonly this is left now\n\n{a}\n"


def test_an_entry_that_is_already_back_is_not_put_twice(lab):
    path = lab.file("notes/m.md", f"{PLANTED}\n\nanother paragraph here\n")
    name = lab.take(PLANTED)
    path.write_text(f"another paragraph here\n\n{PLANTED}\n")
    was = path.read_bytes()
    lab.back(name)
    assert path.read_bytes() == was


def test_it_grew_back_is_said_and_not_acted_on(lab, monkeypatch):
    path = lab.file("notes/m.md", f"{PLANTED}\n\nanother paragraph here\n")
    name = lab.take(PLANTED)
    _, out, _ = lab.run("taken")
    assert "1 entries are out" in out and "GREW" not in out and name in out
    path.write_text(f"another paragraph here\n\n{PLANTED}\n")
    was = path.read_bytes()
    _, out, _ = lab.run("taken", "--json")
    (item,) = json.loads(out)["taken"]
    assert item["grew_back"] and item["since"] == NOW.isoformat()
    assert "text" not in item and "file" not in item["places"][0]
    assert lab.run("take-out", "--note", name)[0] == 0  # the old approval removes nothing again
    assert path.read_bytes() == was


# ---------------------------------------------------------------- never without an approved note
def test_refused_without_an_approved_note(lab):
    lab.file("notes/m.md", f"{PLANTED}\n")
    made = lab.propose(PLANTED)
    refused(lab, "take-out", "2026-01-02-memory-unknown.md", "is not approved")
    refused(lab, "take-out", "../approved/x.md", "plain file name")
    waiting = lab.approve(made, lane=".")
    refused(lab, "take-out", waiting, "is not approved")
    denied = lab.approve(made, lane="denied")
    refused(lab, "take-out", denied, "was denied")
    name = lab.approve(made)
    shutil.copy(lab.decided / "approved" / name, lab.decided / "denied" / name)
    refused(lab, "take-out", name, "was denied")
    (lab.decided / "denied" / name).unlink()
    (lab.decided / "holds").write_text(f"other.md\n{name.upper()}\n")
    refused(lab, "take-out", name, "a hold names")
    (lab.decided / "holds").unlink()
    refused(lab, "take-out", name, "holds")


@pytest.mark.parametrize(
    "edit",
    [
        lambda t: t.replace("- reason: stale", "- reason: other"),
        lambda t: t.replace("reason: stale", "reason: other", 1),
        lambda t: t.replace("lines 1-1", "lines 2-2"),
        lambda t: t + "Put these new words there instead.\n",
        lambda t: t.replace("deletes_existing: 'yes'", "deletes_existing: 'no'"),
        lambda t: t.replace("risk: low", "risk: low\nreplacement: new words"),
    ],
)
def test_a_note_edited_in_one_place_is_refused(lab, edit):
    lab.file("notes/m.md", f"{PLANTED}\n")
    name = lab.approve(lab.propose(PLANTED))
    path = lab.decided / "approved" / name
    text = path.read_text()
    assert edit(text) != text
    path.write_text(edit(text))
    refused(lab, "take-out", name, "exact form")


def test_a_note_changed_after_it_was_used_is_refused(lab):
    lab.file("notes/m.md", f"{PLANTED}\n")
    name = lab.take(PLANTED)
    path = lab.decided / "approved" / name
    path.write_text(path.read_text().replace("stale", "other"))
    refused(lab, "put-back", name, "not the one that was used before")


@pytest.mark.parametrize("what", ["decided", "approved", "note", "holds"])
def test_the_folder_of_decisions_is_nobody_elses_to_write(lab, what):
    lab.file("notes/m.md", f"{PLANTED}\n")
    name = lab.approve(lab.propose(PLANTED))
    paths = {
        "decided": lab.decided,
        "approved": lab.decided / "approved",
        "note": lab.decided / "approved" / name,
        "holds": lab.decided / "holds",
    }
    paths[what].chmod(0o770 if paths[what].is_dir() else 0o660)
    refused(lab, "take-out", name, "may be written by others")


def test_the_folder_of_decisions_is_outside_every_source(lab):
    raw = yaml.safe_load(lab.config.read_text())
    raw["decided_dir"] = str(lab.tree / "notes/decided")
    lab.config.write_text(yaml.safe_dump(raw))
    code, _, err = lab.run("scan")
    assert code == 2 and "overlap" in err


# ---------------------------------------------------------------- checks before the first change
@pytest.mark.parametrize("what", ["other-words", "keeper-gone", "link", "hard-link", "managed"])
def test_one_bad_place_stops_every_change(lab, what):
    keeper = lab.file("session/MEMORY.md", f"# I\n\n{TWIN}\n")
    one = lab.file("notes/a.md", f"{TWIN}\n")
    two = lab.file("notes/b.md", f"{TWIN}\n")
    name = lab.approve(lab.propose(TWIN))
    if what == "other-words":
        two.write_text("other words stand here now, long enough\n")
    elif what == "keeper-gone":
        keeper.write_text("# I\n")
    elif what == "link":
        two.rename(lab.base / "moved.md")
        two.symlink_to(lab.base / "moved.md")
    elif what == "hard-link":
        os.link(two, lab.base / "second-name.md")
    else:
        raw = yaml.safe_load(lab.config.read_text())
        for source in raw["sources"]:
            if source["id"] == "notes":
                source["managed_by"] = "a deploy"
        lab.config.write_text(yaml.safe_dump(raw))
    was = one.read_bytes()
    code, out, err = lab.run("take-out", "--note", name)
    assert (code, out) == (2, ""), err
    assert one.read_bytes() == was
    assert lab.run("taken")[1].startswith("0 entries")


def test_only_at_a_deploys_place_gives_no_note(lab):
    lab.scan()
    (entry,) = lab.ids("Always run the linter before committing.")
    code, out, err = lab.run("note", "--entry", entry, "--reason", "stale")
    assert (code, out) == (2, "") and "change it at its source" in err


def test_a_file_changed_between_the_look_and_the_write_is_not_written(lab):
    path = lab.file("notes/m.md", f"{PLANTED}\n\nanother paragraph here\n")
    name = lab.approve(lab.propose(PLANTED))

    def step(at):
        if at == "written":
            path.write_text(path.read_text() + "\nan agent wrote this meanwhile\n")

    code, _, err = lab.run("take-out", "--note", name, step=step)
    assert code == 2 and "changed while it was edited" in err
    assert PLANTED in path.read_text() and "meanwhile" in path.read_text()
    assert not list(lab.tree.rglob("*.tmp"))
    assert lab.run("take-out", "--note", name)[0] == 0
    assert PLANTED not in path.read_text() and "meanwhile" in path.read_text()


def test_a_second_run_waits_for_nobody(lab):
    lab.file("notes/m.md", f"{PLANTED}\n")
    name = lab.approve(lab.propose(PLANTED))
    seen = []

    def step(at):
        if at == "stored" and not seen:
            seen.append(lab.run("take-out", "--note", name))

    assert lab.run("take-out", "--note", name, step=step)[0] == 0
    assert seen[0][0] == 2 and "is running" in seen[0][2]


def test_entries_that_would_join_are_not_taken(lab):
    row = f"| the {CANARY} row of a table |"
    lab.file("notes/m.md", f"one paragraph stands here\n{row}\nand a second one here\n")
    refused(lab, "take-out", lab.approve(lab.propose(row)), "would join")


# ---------------------------------------------------------------- stopped half way
class Stop(BaseException):
    pass


def killed_at(lab: Lab, command: str, name: str, point: str, nth: int) -> bool:
    """Run ``command`` in a child that is gone at the ``nth`` time it reaches ``point``: no
    clean-up of any kind runs."""
    pid = os.fork()
    if not pid:
        seen = [0]

        def step(at):
            seen[0] += at == point
            if at == point and seen[0] == nth:
                os._exit(9)

        try:
            os._exit(main([command, "--config", str(lab.config), "--note", name], step=step))
        finally:
            os._exit(1)
    return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 9


POINTS = [
    (p, n)
    for p, times in [("checked", 1), ("stored", 1), ("written", 2), ("replaced", 2)]
    for n in range(1, times + 1)
] + [("recorded", 1), ("recorded", 2)]


@pytest.mark.parametrize(("point", "nth"), POINTS)
def test_stopped_anywhere_the_next_run_finishes_and_no_text_is_lost(lab, point, nth):
    one = lab.file("notes/a.md", f"{TWIN}\n\nfirst file goes on\n")
    two = lab.file("notes/b.md", f"second file begins\n\n{TWIN}\n")
    before = lab.bytes()
    name = lab.approve(lab.propose(TWIN, more=("--all",)))
    assert killed_at(lab, "take-out", name, point, nth)
    for path in (one, two):  # each file is the old one or the finished one
        old = before[str(path.relative_to(lab.tree))]
        assert path.read_bytes() in (old, old.replace(f"{TWIN}\n\n".encode(), b"")) or (
            path == two and path.read_bytes() == b"second file begins\n\n"
        )
        assert CANARY.encode() in path.read_bytes() + stored(lab)
    assert lab.run("take-out", "--note", name)[0] == 0
    assert CANARY not in one.read_text() + two.read_text()
    assert not list(lab.tree.rglob("*.tmp"))

    assert killed_at(lab, "put-back", name, point, nth)
    assert all(CANARY.encode() in p.read_bytes() + stored(lab) for p in (one, two))
    lab.back(name)
    assert lab.bytes() == before


def stored(lab: Lab) -> bytes:
    path = lab.base / "state/taken/store.sqlite"
    return path.read_bytes() if path.exists() else b""


def test_stopped_after_the_change_and_written_to_since(lab):
    path = lab.file("notes/m.md", f"{PLANTED}\n\nanother paragraph here\n")
    name = lab.approve(lab.propose(PLANTED))
    assert killed_at(lab, "take-out", name, "replaced", 1)
    path.write_text(path.read_text() + "\nwritten after the stop\n")
    assert "stopped half way" in lab.run("taken")[1]
    assert lab.run("take-out", "--note", name)[0] == 0
    lab.back(name)
    assert path.read_text() == (f"{PLANTED}\n\nanother paragraph here\n\nwritten after the stop\n")


# ---------------------------------------------------------------- put back needs a note too
def test_a_later_note_puts_back_and_brings_no_words(lab):
    path = lab.file("notes/m.md", f"{PLANTED}\n\nanother paragraph here\n")
    before = path.read_bytes()
    name = lab.take(PLANTED)
    code, out, _ = lab.run("note", "--put-back", name, "--reason", "needed")
    assert code == 0
    made = json.loads(out)
    worded = {**made, "body": made["body"] + "- new wording: something else\n"}
    refused(lab, "put-back", lab.approve(worded), "exact form")
    later = lab.approve(made)
    refused(lab, "take-out", later, "not a note to take out")
    (lab.decided / "holds").write_text(f"{name}\n")
    refused(lab, "put-back", later, "a hold names")
    (lab.decided / "holds").write_text("")
    lab.back(later)
    assert path.read_bytes() == before
    refused(lab, "take-out", name, "needs a new note")


# ---------------------------------------------------------------- where the text goes
def test_the_text_is_in_the_store_and_the_pages_answer_only(lab, monkeypatch, caplog):
    caplog.set_level(logging.DEBUG)
    path = lab.file(f"notes/{CANARY}-name.md", f"# A title\n\n{PLANTED}\n")
    made = lab.propose(PLANTED)
    assert CANARY not in json.dumps(made)
    name = lab.approve(made)
    code, out, _ = lab.run("take-out", "--note", name)
    done = json.loads(out)
    assert code == 0 and done["note"]["type"] == "completion-request"
    front = {**done["note"], "requesting_agent": "profile:memory"}
    validate_note({**front, "created": "2026-01-02T03:04:05Z"})
    store = lab.base / "state/taken/store.sqlite"
    assert store.stat().st_mode & 0o777 == 0o600 and store.parent.stat().st_mode & 0o777 == 0o700
    lab.run("taken")
    lab.run("taken", "--json")
    (entry,) = lab.page(monkeypatch)["entries"]
    assert entry["text"] == PLANTED and entry["places"][0]["source"] == "notes"
    assert entry["taken"] == {
        "since": NOW.isoformat(),
        "note": name,
        "finished": True,
        "grew_back": False,
    }
    for file in lab.base.rglob("*"):
        if file.is_file() and file not in (store, lab.config):
            assert CANARY.encode() not in file.read_bytes(), file
    lab.run("put-back", "--note", name)
    assert PLANTED in path.read_text() and PLANTED.encode() not in store.read_bytes()
    assert lab.page(monkeypatch)["entries"] == []
    assert CANARY not in "".join(lab.said) + caplog.text


def test_an_error_says_no_text(lab, monkeypatch):
    lab.file("notes/m.md", f"{PLANTED}\n")
    name = lab.approve(lab.propose(PLANTED))

    def boom(*_):
        raise RuntimeError(PLANTED)

    monkeypatch.setattr(takeout_mod, "cut", boom)
    refused(lab, "take-out", name, "failed (RuntimeError)")
    assert CANARY not in "".join(lab.said)


def test_the_commands_that_only_read_change_no_file(lab, tmp_path):
    write(lab.tree, "notes/m.md", f"{PLANTED}\n")
    before = snapshot(lab.tree)
    lab.propose(PLANTED)
    lab.run("taken")
    assert snapshot(lab.tree) == before
    assert not (tmp_path / "state/taken").exists()
