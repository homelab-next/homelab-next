# SPDX-License-Identifier: Apache-2.0
"""memory-files ``send`` (ADR-0070 decision 13) on made-up files: an approved note moves a block
into the one file of another source that receives it, the text is never missing from both files,
and ``put-back`` gives the old bytes of both."""

from __future__ import annotations

import json
import logging
import os

import pytest
import yaml

from homelabnext.status.memory_page import _out_row
from tests.modules.test_memory_files_takeout import (
    CANARY,
    PLANTED,
    TWIN,
    Lab,
    killed_at,
    refused,
    snapshot,
    stored,
)

INBOX = "# Inbox\n\nwhat this reader has had all along\n"
FENCE = "`" * 3


def edit_config(lab: Lab, **changes) -> None:
    """``changes``: source id -> keys to set (None removes); other names are top level."""
    raw = yaml.safe_load(lab.config.read_text())
    by_id = {s["id"]: s for s in raw["sources"]}
    for name, value in changes.items():
        if name not in by_id:
            raw[name] = value
            continue
        for key, new in value.items():
            by_id[name].pop(key, None)
            if new is not None:
                by_id[name][key] = new
    lab.config.write_text(yaml.safe_dump(raw, sort_keys=False))


class SendLab(Lab):
    def __init__(self, base, capsys) -> None:
        super().__init__(base, capsys)
        self.target = self.file("notes/inbox.md", INBOX)
        senders = ["session", "agents", "deployed"]
        edit_config(self, notes={"receives": {"file": "inbox.md", "from": senders}})

    def sending(self, *texts: str, more: tuple[str, ...] = ()) -> dict:
        return self.propose(*texts, more=("--send-to", "notes", *more))

    def send(self, *texts: str) -> str:
        name = self.approve(self.sending(*texts))
        code, _, err = self.run("send", "--note", name)
        assert code == 0, err
        return name


@pytest.fixture
def lab(tmp_path, capsys):
    return SendLab(tmp_path, capsys)


def test_the_note_the_send_and_the_way_back(lab):
    old = lab.file("session/m.md", f"# T\n\n{PLANTED}\n\nanother paragraph here\n")
    before = lab.bytes()
    made = lab.sending(PLANTED)
    front, data = made["note"], made["note"]["memory_send"]
    answers = ("deletes_existing", "modifies_access", "affects_other_systems")
    assert [front[k] for k in answers] == ["yes", "yes", "yes"]
    to = data["to"]
    assert (to["source"], to["always"], to["chars"]) == ("notes", False, len(PLANTED))
    assert f"loaded at every start there: no, gains {len(PLANTED)} characters" in made["body"]
    assert "one that stayed would defeat the send" in made["body"]
    assert CANARY not in json.dumps(made) and "inbox" not in json.dumps(made)
    name = lab.approve(made)
    code, out, _ = lab.run("send", "--note", name)
    assert code == 0 and json.loads(out)["note"]["title"].startswith("Sent:")
    assert old.read_text() == "# T\n\nanother paragraph here\n"
    assert lab.target.read_text() == f"{INBOX}\n{PLANTED}\n"
    after = lab.bytes()
    assert lab.run("send", "--note", name)[0] == 0 and lab.bytes() == after
    lab.back(name)
    assert lab.bytes() == before
    assert lab.run("send", "--note", name)[0] == 2 and lab.bytes() == before


def test_two_copies_in_the_old_source_both_go_and_one_arrives(lab):
    lab.file("session/a.md", f"{TWIN}\n\nfirst file goes on\n")
    lab.file("session/MEMORY.md", f"# I\n\n{TWIN}\n")
    before = lab.bytes()
    name = lab.send(TWIN)  # even the copy loaded at every start goes
    assert [p for p, b in lab.bytes().items() if CANARY.encode() in b] == ["notes/inbox.md"]
    assert lab.target.read_text().count(TWIN) == 1
    lab.back(name)
    assert lab.bytes() == before


def test_a_target_of_a_files_source(lab):
    target = lab.tree / "project/CLAUDE.md"
    edit_config(
        lab,
        notes={"receives": None},
        instructions={"receives": {"file": str(target), "from": ["session"]}},
    )
    lab.file("session/m.md", f"{PLANTED}\n")
    made = lab.propose(PLANTED, more=("--send-to", "instructions"))
    assert made["note"]["memory_send"]["to"]["always"] is True
    before = lab.bytes()
    name = lab.approve(made)
    assert lab.run("send", "--note", name)[0] == 0
    assert target.read_text().endswith(f"{PLANTED}\n")
    lab.back(name)
    assert lab.bytes() == before


# ---------------------------------------------------------------- shapes of the two files
SHAPES = {
    "crlf-target": (f"{PLANTED}\nand its second line\n", "# In\r\n\r\nold words\r\n"),
    "crlf-source": (f"{PLANTED}\r\nand its second line\r\n", "# In\n\nold words\n"),
    "no-final-newline": (f"{PLANTED}\nand its second line\n", "# In\n\nold words"),
    "bom": (f"{PLANTED}\nand its second line\n", "\ufeffold words of this file\n"),
    "empty": (f"{PLANTED}\nand its second line\n", ""),
}


@pytest.mark.parametrize("shape", SHAPES)
def test_put_back_gives_both_files_byte_for_byte(lab, shape):
    source, target = SHAPES[shape]
    lab.file("session/m.md", source)
    lab.target.write_bytes(target.encode())
    lab.target.chmod(0o640)
    before = lab.bytes()
    name = lab.send(f"{PLANTED}\nand its second line")
    got = lab.target.read_bytes()
    assert got.startswith(target.encode()) and CANARY.encode() in got
    if shape == "crlf-target":
        assert got.count(b"\n") == got.count(b"\r\n")
    if shape == "crlf-source":
        assert b"\r" not in got
    assert lab.target.stat().st_mode & 0o7777 == 0o640
    lab.back(name)
    assert lab.bytes() == before


# ---------------------------------------------------------------- refusals
@pytest.mark.parametrize(
    "receives",
    [
        {"file": "inbox.md", "from": ["nobody"]},
        {"file": "inbox.md", "from": ["notes"]},
        {"file": "inbox.md", "from": []},
        {"file": "../session/MEMORY.md", "from": ["session"]},
        {"file": "/etc/hostname", "from": ["session"]},
        {"file": "inbox.md"},
    ],
)
def test_a_wrong_receives_is_a_configuration_error(lab, receives):
    edit_config(lab, notes={"receives": receives})
    code, _, err = lab.run("scan")
    assert code == 2 and "source notes: receives" in err


def test_receives_with_managed_by_or_outside_paths_is_a_configuration_error(lab):
    edit_config(lab, notes={"managed_by": "a deploy"})
    assert "cannot receive" in lab.run("scan")[2]
    other = {"file": str(lab.tree / "notes/inbox.md"), "from": ["session"]}
    edit_config(lab, notes={"managed_by": None, "receives": None}, instructions={"receives": other})
    assert "one of paths" in lab.run("scan")[2]


def no_note(lab: Lab, text: str, why: str, to: str = "notes") -> None:
    lab.scan()
    (entry,) = lab.ids(text)
    before = snapshot(lab.tree)
    code, out, err = lab.run("note", "--entry", entry, "--reason", "stale", "--send-to", to)
    assert (code, out) == (2, "") and why in err, err
    assert snapshot(lab.tree) == before


def test_notes_that_are_not_made(lab):
    front = "---\nname: made-up\ndescription: front matter of a made-up file\n---"
    lab.file("session/m.md", f"{front}\n\n{PLANTED}\n")
    no_note(lab, front, "front matter")
    no_note(lab, PLANTED, "no source with receives", to="skills")
    no_note(lab, PLANTED, "no source with receives", to="nowhere")
    no_note(lab, "Always run the linter before committing.", "change it at its source")
    no_note(lab, "what this reader has had all along", "in the target file only")
    lab.file("project/CLAUDE.md", f"{PLANTED}\n")
    no_note(lab, PLANTED, "stands in source instructions")
    lab.file("project/CLAUDE.md", "nothing of it here any more\n")
    lab.file("notes/other.md", f"{PLANTED}\n")  # the target's source, another file
    no_note(lab, PLANTED, "stands in source notes")
    (lab.tree / "notes/other.md").unlink()
    lab.target.unlink()
    no_note(lab, PLANTED, "never created")
    assert not lab.target.exists()


def test_a_target_the_source_does_not_read_gets_no_note(lab):
    lab.file("notes/inbox.txt", "text\n")
    edit_config(lab, notes={"receives": {"file": "inbox.txt", "from": ["session"]}})
    lab.file("session/m.md", f"{PLANTED}\n")
    no_note(lab, PLANTED, "not one the source reads")


def test_only_the_right_command_takes_an_approved_note(lab):
    lab.file("session/m.md", f"{PLANTED}\n")
    sent = lab.approve(lab.sending(PLANTED))
    plain = lab.approve(lab.propose(PLANTED))
    refused(lab, "take-out", sent, "not a note to take out")
    refused(lab, "send", plain, "not a note to send")
    refused(lab, "send", "2026-01-02-memory-unknown.md", "is not approved")
    (lab.decided / "holds").write_text(f"{sent}\n")
    refused(lab, "send", sent, "a hold names")
    (lab.decided / "holds").write_text("")
    path = lab.decided / "approved" / sent
    text = path.read_text()
    path.write_text(text.replace("modifies_access: 'yes'", "modifies_access: 'no'"))
    assert path.read_text() != text
    refused(lab, "send", sent, "exact form")


@pytest.mark.parametrize(
    ("what", "why"),
    [
        ("link", "file"),
        ("hard-link", "special file"),
        ("too-large", "too large"),
        ("fence", "would join"),
        ("gone", "never created"),
        ("loaded", "make a new note"),
        ("from", "no longer receives"),
        ("source", "no longer in its file"),
    ],
)
def test_one_bad_place_stops_a_send_before_the_first_change(lab, what, why):
    old = lab.file("session/m.md", f"{PLANTED}\n\nanother paragraph here\n")
    name = lab.approve(lab.sending(PLANTED))
    if what == "link":
        lab.target.rename(lab.base / "moved.md")
        lab.target.symlink_to(lab.base / "moved.md")
    elif what == "hard-link":
        os.link(lab.target, lab.base / "second-name.md")
    elif what == "too-large":
        lab.target.write_text("x" * 180 + "\n")
        edit_config(lab, max_file_bytes=200)
    elif what == "fence":
        lab.target.write_text(f"{FENCE}\nnever closed\n")
    elif what == "gone":
        lab.target.unlink()
    elif what == "loaded":
        edit_config(lab, notes={"loaded": "always"})
    elif what == "from":
        edit_config(lab, notes={"receives": {"file": "inbox.md", "from": ["agents"]}})
    else:
        old.write_text("other words stand here now, long enough\n")
    refused(lab, "send", name, why)
    assert lab.run("taken")[1].startswith("0 entries")


@pytest.mark.parametrize("when", ["before-the-note", "after-the-note"])
def test_a_target_that_holds_the_entry_gets_nothing_and_keeps_it(lab, when):
    lab.file("session/m.md", f"{PLANTED}\n\nanother paragraph here\n")
    holds = f"{INBOX}\n{PLANTED}\n\nand more\n"
    if when == "before-the-note":
        lab.target.write_text(holds)
    made = lab.sending(PLANTED)
    if when == "before-the-note":
        assert made["note"]["memory_send"]["to"]["chars"] == 0
        assert "already in the target" in made["body"]
    lab.target.write_text(holds)
    before = lab.bytes()
    name = lab.approve(made)
    code, out, err = lab.run("send", "--note", name)
    assert code == 0 and "held it already" in err and "held it already" in out
    assert lab.target.read_text() == holds
    lab.back(name)
    assert lab.bytes() == before


# ---------------------------------------------------------------- the target edited in between
def test_put_back_removes_the_copy_after_the_target_moved_on(lab):
    old = lab.file("session/m.md", f"{PLANTED}\n\nanother paragraph here\n")
    was = old.read_bytes()
    name = lab.send(PLANTED)
    lab.target.write_text("# On top\n\n" + lab.target.read_text() + "\nwritten since\n")
    lab.back(name)
    assert old.read_bytes() == was
    assert lab.target.read_text() == f"# On top\n\n{INBOX}\nwritten since\n"


@pytest.mark.parametrize("what", ["changed", "moved", "neighbour"])
def test_a_copy_changed_or_moved_in_the_target_stays_and_that_is_said(lab, what):
    old = lab.file("session/m.md", f"{PLANTED}\n\nanother paragraph here\n")
    was = old.read_bytes()
    name = lab.send(PLANTED)
    text = lab.target.read_text()
    if what == "changed":
        text = text.replace("planted to be", "planted, and reworded, to be")
    elif what == "moved":
        text = f"{PLANTED}\n\n{INBOX}"
    else:
        text = text.replace("all along", "for a while")
    lab.target.write_text(text)
    code, out, err = lab.run("put-back", "--note", name)
    assert code == 0 and "left as it is" in err and "left as it is" in out, err
    assert old.read_bytes() == was and lab.target.read_text() == text
    assert lab.run("put-back", "--note", name)[2].count("left as it is") == 1
    assert PLANTED.encode() not in stored(lab)


def test_a_later_note_puts_a_send_back_and_says_what_it_removes(lab):
    lab.file("session/m.md", f"{PLANTED}\n")
    before = lab.bytes()
    lab.scan()
    early = lab.run("note", "--put-back", "x.md", "--reason", "needed")[1]
    name = lab.send(PLANTED)
    made = json.loads(lab.run("note", "--put-back", name, "--reason", "needed")[1])
    assert made["note"]["deletes_existing"] == "yes"
    assert made["note"]["memory_put_back"]["sent_to"] == "notes"
    silent = json.loads(early.replace("x.md", name))
    silent["body"] = silent["body"].replace("x.md", name)
    refused(lab, "put-back", lab.approve(silent), "does not say where")
    lab.back(lab.approve(made))
    assert lab.bytes() == before


# ---------------------------------------------------------------- stopped half way
SEND = [("checked", 1), ("stored", 1)] + [
    (p, n) for p in ("written", "replaced", "recorded") for n in (1, 2, 3)
]
BACK = [("checked", 1), ("stored", 1), ("recorded", 1)] + [
    (p, n) for p in ("written", "replaced") for n in (1, 2, 3)
]


def two_files(lab: SendLab):
    lab.file("session/a.md", f"{TWIN}\n\nfirst file goes on\n")
    lab.file("session/b.md", f"second file begins\n\n{TWIN}\n")
    before = lab.bytes()
    return before, lab.approve(lab.sending(TWIN))


def nowhere_lost(lab: SendLab) -> None:
    """Both old files or the target hold the text, whatever the run got to."""
    old = [(lab.tree / f"session/{n}.md").read_text() for n in "ab"]
    assert all(TWIN in text for text in old) or lab.target.read_text().count(TWIN) == 1


@pytest.mark.parametrize(("point", "nth"), SEND)
def test_a_send_stopped_anywhere_is_finished_by_the_next_run(lab, point, nth):
    before, name = two_files(lab)
    assert killed_at(lab, "send", name, point, nth)
    nowhere_lost(lab)
    assert lab.run("send", "--note", name)[0] == 0
    assert [p for p, b in lab.bytes().items() if CANARY.encode() in b] == ["notes/inbox.md"]
    assert lab.target.read_text() == f"{INBOX}\n{TWIN}\n"
    assert not list(lab.tree.rglob("*.tmp"))
    lab.back(name)
    assert lab.bytes() == before


# before "stored" nothing is changed and nothing is recorded, so there is nothing to put back
@pytest.mark.parametrize(("point", "nth"), SEND[1:])
def test_a_send_stopped_anywhere_can_be_put_back(lab, point, nth):
    before, name = two_files(lab)
    assert killed_at(lab, "send", name, point, nth)
    lab.back(name)
    for path in lab.tree.rglob("*.tmp"):  # a killed write's own copy of a file
        path.unlink()
    assert lab.bytes() == before


@pytest.mark.parametrize(("point", "nth"), BACK)
def test_a_put_back_of_a_send_stopped_anywhere_is_finished(lab, point, nth):
    before, name = two_files(lab)
    assert lab.run("send", "--note", name)[0] == 0
    assert killed_at(lab, "put-back", name, point, nth)
    nowhere_lost(lab)
    code, _, err = lab.run("put-back", "--note", name)
    assert code == 0 and "left as it is" not in err, err
    assert lab.bytes() == before


# ---------------------------------------------------------------- what is out, and where
def test_taken_and_the_page_say_sent_to(lab, monkeypatch):
    old = lab.file("session/m.md", f"{PLANTED}\n\nanother paragraph here\n")
    name = lab.send(PLANTED)
    _, out, _ = lab.run("taken")
    assert f"sent to notes, note {name}" in out and "GREW" not in out
    (item,) = json.loads(lab.run("taken", "--json")[1])["taken"]
    assert item["sent_to"] == "notes" and not item["grew_back"]
    (entry,) = lab.page(monkeypatch)["entries"]
    assert entry["taken"]["sent_to"] == "notes" and not entry["taken"]["grew_back"]
    row = _out_row(entry)
    assert f"Sent to notes 2026-01-02 03:04 UTC by note {name}" in row and "Taken out" not in row
    old.write_text(old.read_text() + f"\n{PLANTED}\n")
    assert "IT GREW BACK" in lab.run("taken")[1]


def test_the_text_of_a_send_is_in_the_files_the_store_and_the_pages_answer_only(
    lab, monkeypatch, caplog
):
    caplog.set_level(logging.DEBUG)
    old = lab.file(f"session/{CANARY}-name.md", f"# A title\n\n{PLANTED}\n")
    name = lab.send(PLANTED)
    lab.run("taken", "--json")
    lab.page(monkeypatch)
    store = lab.base / "state/taken/store.sqlite"
    for file in lab.base.rglob("*"):
        if file.is_file() and file not in (store, lab.config, lab.target):
            assert CANARY.encode() not in file.read_bytes(), file
    lab.target.write_text("# Inbox\n\nrewritten\n")
    lab.run("put-back", "--note", name)
    assert PLANTED in old.read_text() and PLANTED.encode() not in store.read_bytes()
    lab.file("session/m.md", f"{PLANTED} once more\n")
    again = lab.approve(lab.sending(f"{PLANTED} once more"))
    lab.target.write_text(f"{FENCE}\n{CANARY}\n")
    refused(lab, "send", again, "would join")
    assert CANARY not in "".join(lab.said) + caplog.text
