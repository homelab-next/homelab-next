# SPDX-License-Identifier: Apache-2.0
"""memory-files ``page``, the ``note`` request and ``targets`` (ADR-0070 decision 14), on made-up
files: the answer is the data of the note ``note`` would print, or one code; no text leaves."""

from __future__ import annotations

import io
import json
import sys

import pytest
from jsonschema import Draft202012Validator

from homelabnext.records.memory_note import send_data, take_out_data
from tests.modules.test_memory_files_send import SendLab, edit_config
from tests.modules.test_memory_files_takeout import CANARY, PLANTED, ROOT, TWIN, snapshot

NOTE = json.loads((ROOT / "schemas/status/memory_note.schema.json").read_text())
PAGE = json.loads((ROOT / "schemas/status/memory_page.schema.json").read_text())


@pytest.fixture
def lab(tmp_path, capsys):
    return SendLab(tmp_path, capsys)


def page(lab, monkeypatch, request: dict | str) -> tuple[int, str, str]:
    raw = request if isinstance(request, str) else json.dumps(request)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw.encode())))
    return lab.run("page")


def pick(action: str, *ids: str, to: str | None = None) -> dict:
    target = {} if to is None else {"to": to}
    return {"want": "note", "action": action, **target, "entries": list(ids)}


def answered(lab, monkeypatch, request: dict) -> dict:
    code, out, err = page(lab, monkeypatch, request)
    assert (code, err) == (0, "")
    assert out.isascii() and out.count("\n") == 1 and CANARY not in out
    doc = json.loads(out)
    Draft202012Validator(NOTE).validate(doc)
    return doc


def ids_of(made: dict) -> list[str]:
    data = made["note"].get("memory_take_out") or made["note"]["memory_send"]
    return [e["entry"] for e in data["entries"]]


def test_the_data_is_that_of_the_printed_note_with_the_reason_picked(lab, monkeypatch):
    lab.file("session/m.md", f"# T\n\n{PLANTED}\n\nanother paragraph here\n")
    taken, sent = lab.propose(PLANTED), lab.sending(PLANTED)
    before = snapshot(lab.tree)
    got = answered(lab, monkeypatch, pick("take-out", *ids_of(taken)))["data"]
    assert got == {**taken["note"]["memory_take_out"], "reason": "picked"}
    assert take_out_data(got) is got
    got = answered(lab, monkeypatch, pick("send", *ids_of(sent), to="notes"))["data"]
    assert got == {**sent["note"]["memory_send"], "reason": "picked"}
    assert send_data(got) is got
    assert snapshot(lab.tree) == before


def refused(lab, monkeypatch, request: dict) -> str:
    return answered(lab, monkeypatch, request)["refused"]


def test_every_refusal_has_its_code(lab, monkeypatch):
    front = "---\nname: made-up\ndescription: for this test only\n---"
    lab.file("session/m.md", f"{front}\n\n{PLANTED}\n\nanother paragraph here\n")
    lab.file("notes/inbox.md", f"# Inbox\n\n{TWIN}\n")
    lab.file("skills/s/SKILL.md", "# S\n\nwords that stand only in a skill file\n")
    words = "words that stand only in a skill file"
    with_id = {e["text"]: e["id"] for e in listing(lab, monkeypatch)["entries"]}
    planted, head, twin, skill = (with_id[t] for t in (PLANTED, front, TWIN, words))
    fixed = with_id["Always run the linter before committing."]
    assert refused(lab, monkeypatch, pick("take-out", "0" * 16)) == "changed"
    assert refused(lab, monkeypatch, pick("take-out", fixed)) == "at_source"
    assert refused(lab, monkeypatch, pick("take-out", planted, fixed)) == "at_source"
    assert refused(lab, monkeypatch, pick("send", skill, to="notes")) == "not_received"
    assert refused(lab, monkeypatch, pick("send", planted, to="session")) == "not_received"
    assert refused(lab, monkeypatch, pick("send", head, to="notes")) == "front_matter"
    assert refused(lab, monkeypatch, pick("send", twin, to="notes")) == "already_there"
    lab.file("session/m.md", "# T\n\nother words stand here now\n")
    assert refused(lab, monkeypatch, pick("take-out", planted)) == "changed"


@pytest.mark.parametrize(
    "request_",
    [
        {"want": "note"},
        {"want": "note", "action": "put-back", "entries": ["0" * 16]},
        {"want": "note", "action": "take-out", "entries": []},
        {"want": "note", "action": "take-out", "entries": ["0" * 16] * 2},
        {"want": "note", "action": "take-out", "entries": [f"{n:016x}" for n in range(51)]},
        {"want": "note", "action": "take-out", "entries": ["0" * 16 + "\n"]},
        {"want": "note", "action": "take-out", "entries": "0" * 16},
        {"want": "note", "action": "take-out", "to": "notes", "entries": ["0" * 16]},
        {"want": "note", "action": "send", "entries": ["0" * 16]},
        {"want": "note", "action": "send", "to": "No/pe", "entries": ["0" * 16]},
        {"want": "all", "entries": ["0" * 16]},
        '{"want": "note", "want": "note", "action": "take-out", "entries": ["0000000000000000"]}',
    ],
)
def test_a_request_that_is_not_one_is_refused(lab, monkeypatch, request_):
    code, out, err = page(lab, monkeypatch, request_)
    assert (code, out) == (2, "")
    assert err == "memory-files: page: the request is not one that is taken\n"


def listing(lab, monkeypatch) -> dict:
    assert lab.run("scan")[0] == 0
    code, out, err = page(lab, monkeypatch, {"want": "all"})
    assert (code, err) == (0, "")
    doc = json.loads(out)
    Draft202012Validator(PAGE).validate(doc)
    return doc


def test_all_says_where_entries_can_be_sent(lab, monkeypatch):
    assert listing(lab, monkeypatch)["targets"] == [
        {"source": "notes", "always_loaded": False, "from": ["session", "agents", "deployed"]}
    ]
    code, out, _ = page(lab, monkeypatch, {"want": "marked"})
    assert code == 0 and "targets" not in json.loads(out)
    lab.target.unlink()  # a send to it would be refused
    assert "targets" not in listing(lab, monkeypatch)
    edit_config(lab, notes={"receives": None})
    assert "targets" not in listing(lab, monkeypatch)
