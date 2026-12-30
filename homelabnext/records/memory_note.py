# SPDX-License-Identifier: Apache-2.0
"""The form of the notes about memory entries (ADR-0070 decisions 8, 9, 13 and 14): the writers of
a take-out, send or put-back note from its data, and the strict readers of that data. The module
``memory-files`` and the hub's memory reader write a note with this code and no other.

A note holds ids, the keyed hash, the kind, the size, the number of copies, the places, the reason
and the three answers every proposal carries: no text of a memory and no file name. What a note
says stands twice: as data in its front matter and as lines in its body."""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from typing import Any

__all__ = [
    "AT_SOURCE",
    "ENTRY",
    "NOTE_NAME",
    "REASON",
    "RULES",
    "SOURCE",
    "put_back_data",
    "put_back_note",
    "send_data",
    "send_note",
    "take_out_data",
    "take_out_note",
]

NOTE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.md")
REASON = re.compile(r"[a-z][a-z0-9-]{0,31}")
ENTRY = re.compile(r"[0-9a-f]{16}")
_FILE = re.compile(r"[0-9a-f]{12}")
SOURCE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_KINDS = ("frontmatter", "item", "row", "code", "paragraph")
#: which copy stays, and why
RULES = {
    "loaded-at-start": "the copy loaded at every start stays",
    "deployed-copy": "a copy that a deploy writes stays anyway, so no other copy is kept",
    "first": "no copy is loaded at every start: the first by the order of the sources stays",
    "all": "every copy that can be taken out goes",
    "send": "every copy goes: one that stayed would defeat the send",
}
AT_SOURCE = "not taken out here, change it at its source"


# ---------------------------------------------------------------- writing
def _place_line(word: str, p: Mapping[str, Any]) -> str:
    lines = f"lines {p['start']}-{p['end']}"
    return f"  - {word}: source {p['source']}, file {p['file']}, block {p['block']}, {lines}"


def take_out_note(data: Mapping[str, Any]) -> dict[str, Any]:
    """``{note, body, slug}`` of ``proposal.file`` for the data of a take-out."""
    n = len(data["entries"])
    front = {
        "type": "proposal",
        "title": f"Take {n} memory {'entry' if n == 1 else 'entries'} out of the files",
        "risk": "low",
        "rollback": "put-back with this note restores each block from the private store.",
        "modifies_access": "no",
        "deletes_existing": "yes",
        "affects_other_systems": "no",
        "memory_take_out": data,
    }
    body = [
        "Approving lets a person run `take-out` with this note: it removes the blocks marked",
        "goes from their files and keeps their text in a private store. The text is not here:",
        "read it on the memory page.",
        "",
        f"- reason: {data['reason']}",
    ]
    for e in data["entries"]:
        body.append(
            f"- entry {e['entry']}: {e['kind']}, {e['chars']} characters, {e['copies']}"
            f" {'copy' if e['copies'] == 1 else 'copies'}; {RULES.get(e['rule'], '')}"
        )
        body += [_place_line("goes", p) for p in e["out"]]
        body += [_place_line("stays", p) for p in e["stays"]]
        body += [_place_line(AT_SOURCE, p) for p in e["at_source"]]
    slug = f"memory-take-out-{data['entries'][0]['entry'][:12]}"
    return {"note": front, "body": "\n".join(body) + "\n", "slug": slug}


def send_note(data: Mapping[str, Any]) -> dict[str, Any]:
    """``{note, body, slug}`` of ``proposal.file`` for the data of a send."""
    n, to = len(data["entries"]), data["to"]
    front = {
        "type": "proposal",
        "title": f"Send {n} memory {'entry' if n == 1 else 'entries'} to source {to['source']}",
        "risk": "medium",  # another agent will read it
        "rollback": "put-back with this note returns each block and removes the copy it added.",
        "modifies_access": "yes",
        "deletes_existing": "yes",
        "affects_other_systems": "yes",
        "memory_send": data,
    }
    body = [
        "Approving lets a person run `send` with this note: it adds each entry to the end of",
        "the target file and then removes the blocks marked goes from their files. Whoever reads",
        "the target gets the text. The text is not here: read it on the memory page.",
        "",
        f"- reason: {data['reason']}",
        f"- to: source {to['source']}, file {to['file']}, loaded at every start there:"
        f" {'yes' if to['always'] else 'no'}, gains {to['chars']} characters",
    ]
    for e in data["entries"]:
        body.append(
            f"- entry {e['entry']}: {e['kind']}, {e['chars']} characters, {e['copies']}"
            f" {'copy' if e['copies'] == 1 else 'copies'}; {RULES['send']}"
        )
        body += [_place_line("goes", p) for p in e["out"]]
        body += [_place_line("already in the target", p) for p in e["stays"]]
        body += [_place_line(AT_SOURCE, p) for p in e["at_source"]]
    slug = f"memory-send-{data['entries'][0]['entry'][:12]}"
    return {"note": front, "body": "\n".join(body) + "\n", "slug": slug}


def put_back_note(data: Mapping[str, Any]) -> dict[str, Any]:
    front = {
        "type": "proposal",
        "title": "Put memory entries that were taken out back into the files",
        "risk": "low",
        "rollback": "A new take-out note removes them again.",
        "modifies_access": "no",
        "deletes_existing": "no",
        "affects_other_systems": "no",
        "related": [f"decided/approved/{data['note']}"],
        "memory_put_back": data,
    }
    sent = data.get("sent_to")
    if sent is not None:  # it also removes a copy that another reader has had
        for answer in ("modifies_access", "deletes_existing", "affects_other_systems"):
            front[answer] = "yes"
    body = (
        "Approving lets a person run `put-back` with this note: it returns the blocks that the\n"
        "note below took out, as they were. New wording is not taken.\n\n"
        f"- taken out by: {data['note']}\n- reason: {data['reason']}\n"
    )
    if sent is not None:
        body += f"- it was sent to source {sent}: the copy that was added there is removed\n"
    slug = f"memory-put-back-{hashlib.sha256(data['note'].encode()).hexdigest()[:12]}"
    return {"note": front, "body": body, "slug": slug}


# ---------------------------------------------------------------- reading the data
def _only(value: Any, keys: tuple[str, ...]) -> Mapping[str, Any]:
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError
    return value


def _is(value: Any, pattern: re.Pattern[str]) -> str:
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise ValueError
    return value


def _number(value: Any) -> int:
    if type(value) is not int or value < 1:
        raise ValueError
    return value


def take_out_data(data: Any, send: bool = False) -> dict[str, Any]:
    """``data`` when it has the exact form of a take-out's, else ``ValueError`` or ``TypeError``.
    ``send``: the entries are those of a send."""
    _only(data, ("reason", "entries"))
    _is(data["reason"], REASON)
    seen_entries: set[str] = set()
    seen: set[str] = set()
    if not isinstance(data["entries"], list) or not data["entries"]:
        raise ValueError
    for e in data["entries"]:
        _only(e, ("entry", "kind", "chars", "copies", "rule", "out", "stays", "at_source"))
        eid = _is(e["entry"], ENTRY)
        kinds = _KINDS[1:] if send else _KINDS  # front matter is never sent
        if eid in seen_entries or e["kind"] not in kinds or e["rule"] not in RULES:
            raise ValueError
        if (e["rule"] == "send") != send:
            raise ValueError
        seen_entries.add(eid)
        _number(e["chars"])
        total = 0
        for name in ("out", "stays", "at_source"):
            if not isinstance(e[name], list):
                raise ValueError
            for p in e[name]:
                _only(p, ("source", "file", "block", "start", "end"))
                _is(p["source"], SOURCE)
                fid = _is(p["file"], _FILE)
                head, _, occ = str(p["block"]).rpartition(":")
                if head != f"{fid}:{eid[:12]}" or not re.fullmatch(r"0|[1-9][0-9]{0,8}", occ):
                    raise ValueError
                if p["block"] in seen:
                    raise ValueError
                seen.add(p["block"])
                _number(p["start"])
                _number(p["end"])
                total += 1
        if not e["out"] or _number(e["copies"]) != total:
            raise ValueError
    return data


def send_data(data: Any) -> dict[str, Any]:
    _only(data, ("reason", "to", "entries"))
    to = _only(data["to"], ("source", "file", "always", "chars"))
    _is(to["source"], SOURCE)
    _is(to["file"], _FILE)
    if type(to["always"]) is not bool or type(to["chars"]) is not int or to["chars"] < 0:
        raise ValueError
    take_out_data({"reason": data["reason"], "entries": data["entries"]}, send=True)
    for e in data["entries"]:
        if any(p["file"] == to["file"] for p in e["out"]):
            raise ValueError
        if any(p["file"] != to["file"] for p in e["stays"]):
            raise ValueError
    return data


def put_back_data(data: Any) -> dict[str, Any]:
    if isinstance(data, dict) and "sent_to" in data:
        _only(data, ("note", "reason", "sent_to"))
        _is(data["sent_to"], SOURCE)
    else:
        _only(data, ("note", "reason"))
    _is(data["note"], NOTE_NAME)
    _is(data["reason"], REASON)
    return data
