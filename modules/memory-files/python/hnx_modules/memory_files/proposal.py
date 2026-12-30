# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: memory-files-proposal
#   kind: tool
#   purpose: Make, and read back, the proposal notes to take memory entries out or put them back.
#   owner: platform
#   trigger: [manual]
#   inputs: entry ids, the index, the files it names, decided notes and holds
#   outputs: a note of ids (never text), or the checked approved note
#   exit:
#     "0": imported
"""The notes of ADR-0070 decisions 8 and 9. A note holds ids, the keyed hash, the kind, the size,
the number of copies, the places, the reason and the three answers every proposal carries: no
text of a memory and no file name.

What a note says stands twice: as data in its front matter and as lines in its body. Both must be
exactly what this code writes from that data. That finds a note changed in one of the two; a note
changed in both alike, before it is first used, cannot be told from the approved one. Who may
write ``decided_dir`` is therefore who can approve."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from homelabnext.records.notes import NoteError, parse_note

from .blocks import Block
from .config import Config
from .index import blocks_now, file_id, files_by_id, open_index, public_hash
from .sources import MemoryFile, Walk

NOTE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.md")
REASON = re.compile(r"[a-z][a-z0-9-]{0,31}")
_ENTRY = re.compile(r"[0-9a-f]{16}")
_FILE = re.compile(r"[0-9a-f]{12}")
_SOURCE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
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
#: the front matter a filing adds (the broker stamps it)
_STAMPED = ("requesting_agent", "created", "status")
_MAX_NOTE_BYTES = 256 * 1024
_MAX_HOLDS_BYTES = 1024 * 1024


class TakeError(Exception):
    """A refusal. Its message holds ids, source ids and note names, never text of a memory."""


# ---------------------------------------------------------------- making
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


def _choose(places: list[dict[str, Any]], every: bool) -> tuple[list, list, list, str]:
    """(out, stays, at source, rule) of the places of one entry, in the order of the sources."""
    at_source = [p for p in places if p["deployed"]]
    free = [p for p in places if not p["deployed"]]
    if every or len(places) == 1:
        return free, [], at_source, "all"
    keep = min(places, key=lambda p: (not p["always"], not p["deployed"], p["order"]))
    other = "loaded-at-start" if keep["always"] else "first"
    rule = "deployed-copy" if keep["deployed"] else other
    stays = [] if keep["deployed"] else [keep]
    return [p for p in free if p is not keep], stays, at_source, rule


def target_of(
    config: Config, key: bytes, files: Mapping[str, MemoryFile], source: str
) -> tuple[str, MemoryFile, tuple[str, ...]]:
    """(file id, file, who may send) of the source that is to receive."""
    src = next((s for s in config.sources if s.id == source), None)
    if src is None or src.receives is None:
        raise TakeError("--send-to names no source with receives in the configuration")
    fid = file_id(key, Path(src.receives))
    mf = files.get(fid)
    if mf is None or mf.source.id != src.id:
        raise TakeError(
            f"source {src.id}: its receiving file is not one the source reads"
            " (it must exist; it is never created)"
        )
    return fid, mf, src.receives_from


def propose(
    config: Config, ids: Iterable[str], reason: str, every: bool, send_to: str | None = None
) -> dict[str, Any]:
    """The take-out note for these entries, or with ``send_to`` the note to send them there,
    from the index and the files as they are now."""
    if not REASON.fullmatch(reason):
        raise TakeError("--reason is one word: lower-case letters, digits and - (at most 32)")
    ids = list(dict.fromkeys(ids))
    if not all(_ENTRY.fullmatch(i) for i in ids):
        raise TakeError("--entry takes the id of an entry: 16 characters 0-9 and a-f")
    with open_index(config) as index:
        entries, _ = index.entries("", 0)  # no question: the marks play no part here
        key = index.key
    known = {e["entry"]: e for e in entries}
    files: dict[str, MemoryFile] = dict(files_by_id(config, key, Walk()))
    order = {fid: n for n, fid in enumerate(files)}
    read: dict[str, dict[tuple[str, int], Block]] = {}
    target, senders, gains = None, (), 0
    if send_to is not None:
        target, target_file, senders = target_of(config, key, files, send_to)
    listed = []
    for eid in ids:
        if eid not in known:
            raise TakeError(f"entry {eid} is not in the index")
        places = []
        for where in known[eid]["blocks"]:
            fid = where["file"]
            if fid not in read:
                read[fid] = blocks_now(config, files[fid]) if fid in files else {}
            block = read[fid].get((known[eid]["hash"], where["occ"]))
            if block is None or public_hash(key, block.hash) != eid:
                raise TakeError(f"entry {eid} changed since the scan: run scan")
            mf = files[fid]
            level = mf.loaded
            if block.kind == "frontmatter" and mf.frontmatter_loaded:
                level = mf.frontmatter_loaded
            if target is not None:
                if block.kind == "frontmatter":
                    raise TakeError(f"entry {eid}: front matter means nothing in another file")
                if fid != target and mf.source.id not in senders:
                    raise TakeError(
                        f"entry {eid}: stands in source {mf.source.id}, which source"
                        f" {send_to} does not receive from"
                    )
            places.append(
                {
                    "source": mf.source.id,
                    "file": fid,
                    "block": where["block"],
                    "start": block.start,
                    "end": block.end,
                    "deployed": mf.deployed,
                    "always": level == "always",
                    "order": (order[fid], block.start),
                }
            )
        places.sort(key=lambda p: p["order"])
        if target is None:
            out, stays, at_source, rule = _choose(places, every)
        else:
            stays = [p for p in places if p["file"] == target]
            at_source = [p for p in places if p["deployed"]]
            out = [p for p in places if not p["deployed"] and p["file"] != target]
            rule = "send"
            if not out and not at_source:
                raise TakeError(f"entry {eid}: stands in the target file only")
            gains += 0 if stays else known[eid]["chars"]
        if not out:
            where_ = ", ".join(sorted({p["source"] for p in at_source}))
            raise TakeError(f"entry {eid}: {AT_SOURCE} (source {where_})")

        def plain(ps: list[dict[str, Any]]) -> list[dict[str, Any]]:
            keys = ("source", "file", "block", "start", "end")
            return [{k: p[k] for k in keys} for p in ps]

        listed.append(
            {
                "entry": eid,
                "kind": known[eid]["kind"],
                "chars": known[eid]["chars"],
                "copies": len(places),
                "rule": rule,
                "out": plain(out),
                "stays": plain(stays),
                "at_source": plain(at_source),
            }
        )
    if not listed:
        raise TakeError("no --entry named")
    if target is None:
        return take_out_note({"reason": reason, "entries": listed})
    always = target_file.loaded == "always"
    to = {"source": send_to, "file": target, "always": always, "chars": gains}
    return send_note({"reason": reason, "to": to, "entries": listed})


# ---------------------------------------------------------------- reading a decided note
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


def _take_out_data(data: Any, send: bool = False) -> dict[str, Any]:
    _only(data, ("reason", "entries"))
    _is(data["reason"], REASON)
    seen_entries: set[str] = set()
    seen: set[str] = set()
    if not isinstance(data["entries"], list) or not data["entries"]:
        raise ValueError
    for e in data["entries"]:
        _only(e, ("entry", "kind", "chars", "copies", "rule", "out", "stays", "at_source"))
        eid = _is(e["entry"], _ENTRY)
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
                _is(p["source"], _SOURCE)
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


def _send_data(data: Any) -> dict[str, Any]:
    _only(data, ("reason", "to", "entries"))
    to = _only(data["to"], ("source", "file", "always", "chars"))
    _is(to["source"], _SOURCE)
    _is(to["file"], _FILE)
    if type(to["always"]) is not bool or type(to["chars"]) is not int or to["chars"] < 0:
        raise ValueError
    _take_out_data({"reason": data["reason"], "entries": data["entries"]}, send=True)
    for e in data["entries"]:
        if any(p["file"] == to["file"] for p in e["out"]):
            raise ValueError
        if any(p["file"] != to["file"] for p in e["stays"]):
            raise ValueError
    return data


def _put_back_data(data: Any) -> dict[str, Any]:
    if isinstance(data, dict) and "sent_to" in data:
        _only(data, ("note", "reason", "sent_to"))
        _is(data["sent_to"], _SOURCE)
    else:
        _only(data, ("note", "reason"))
    _is(data["note"], NOTE_NAME)
    _is(data["reason"], REASON)
    return data


@dataclass(frozen=True)
class Approved:
    name: str
    digest: str
    #: ``take-out``, ``send`` or ``put-back``
    action: str
    data: Mapping[str, Any]


def _private(path: Path, label: str, *, directory: bool = False) -> os.stat_result:
    """Ours, no link, and nobody else may write it."""
    try:
        st = path.lstat()
    except OSError as exc:
        raise TakeError(f"{label}: cannot be read: {exc.strerror}") from None
    if not (stat.S_ISDIR if directory else stat.S_ISREG)(st.st_mode):
        raise TakeError(f"{label}: is not a plain {'folder' if directory else 'file'}")
    if st.st_uid != os.geteuid():
        raise TakeError(f"{label}: belongs to another user")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise TakeError(f"{label}: may be written by others; only its owner may")
    return st


def _read(path: Path, label: str, most: int) -> bytes:
    _private(path, label)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            data = f.read(most + 1)
    except OSError as exc:
        raise TakeError(f"{label}: cannot be read: {exc.strerror}") from None
    if len(data) > most:
        raise TakeError(f"{label}: is too large")
    return data


def approved_note(config: Config, name: str) -> Approved:
    """The approved note ``name``: in ``approved/``, not in ``denied/``, named by no hold, and
    of the exact form. A hold is one line of the file ``holds``: a note's name."""
    if not NOTE_NAME.fullmatch(name):
        raise TakeError("--note is the plain file name of a note, with no folder")
    base = config.decided_dir
    if base is None:
        raise TakeError("the configuration names no decided_dir")
    _private(base, "decided_dir", directory=True)
    approved = base / "approved"
    _private(approved, "decided_dir/approved", directory=True)
    denied = base / "denied"
    if os.path.lexists(denied):
        _private(denied, "decided_dir/denied", directory=True)
    try:
        was_denied = name.lower() in {n.lower() for n in os.listdir(denied)}
    except FileNotFoundError:
        was_denied = False
    except OSError as exc:
        raise TakeError(f"decided_dir/denied: cannot be read: {exc.strerror}") from None
    if was_denied:
        raise TakeError(f"note {name} was denied")
    if not os.path.lexists(approved / name):
        raise TakeError(f"note {name} is not approved")
    held = _read(base / "holds", "decided_dir/holds", _MAX_HOLDS_BYTES)
    names = {line.strip().lower() for line in held.decode("utf-8", "replace").splitlines()}
    if name.lower() in names:
        raise TakeError(f"a hold names note {name}")
    data = _read(approved / name, f"note {name}", _MAX_NOTE_BYTES)
    wrong = TakeError(f"note {name} does not have the exact form of a note of this module")
    try:
        front, body = parse_note(data.decode("utf-8"))
        if "memory_take_out" in front:
            action, told = "take-out", _take_out_data(front["memory_take_out"])
            want = take_out_note(told)
        elif "memory_send" in front:
            action, told = "send", _send_data(front["memory_send"])
            want = send_note(told)
        else:
            action, told = "put-back", _put_back_data(front.get("memory_put_back"))
            want = put_back_note(told)
    except (NoteError, ValueError, TypeError, KeyError, RecursionError):
        raise wrong from None
    said = {k: v for k, v in front.items() if k not in _STAMPED}
    if said != want["note"] or body.strip("\n") != want["body"].strip("\n"):
        raise wrong
    return Approved(name, hashlib.sha256(data).hexdigest(), action, told)


def held(config: Config, name: str) -> bool:
    """A hold names ``name``; for a note that only points at another one."""
    base = config.decided_dir
    assert base is not None
    data = _read(base / "holds", "decided_dir/holds", _MAX_HOLDS_BYTES)
    return name.lower() in {x.strip().lower() for x in data.decode("utf-8", "replace").splitlines()}


def completion(name: str, title: str, lines: list[str], slug: str) -> dict[str, Any]:
    front = {
        "type": "completion-request",
        "title": title,
        "related": [f"decided/approved/{name}"],
        "outcome": "implemented",
    }
    tag = hashlib.sha256(name.encode()).hexdigest()[:12]
    return {"note": front, "body": "\n".join(lines) + "\n", "slug": f"{slug}-{tag}"}
