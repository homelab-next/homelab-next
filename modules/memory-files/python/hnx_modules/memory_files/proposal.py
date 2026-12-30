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
"""The notes of ADR-0070 decisions 8 and 9: which places of an entry a note names, and the check
of a decided note. Their form is :mod:`homelabnext.records.memory_note`.

A decided note's front matter and body must both be exactly what that code writes from its data.
That finds a note changed in one of the two; a note changed in both alike, before it is first
used, cannot be told from the approved one. Who may write ``decided_dir`` is therefore who can
approve."""

from __future__ import annotations

import hashlib
import os
import stat
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from homelabnext.records.memory_note import (
    AT_SOURCE,
    ENTRY,
    NOTE_NAME,
    REASON,
    put_back_data,
    put_back_note,
    send_data,
    send_note,
    take_out_data,
    take_out_note,
)
from homelabnext.records.notes import NoteError, parse_note

from .blocks import Block
from .config import Config
from .index import blocks_now, file_id, files_by_id, open_index, public_hash
from .sources import MemoryFile, Walk

#: the front matter a filing adds (the broker stamps it)
_STAMPED = ("requesting_agent", "created", "status")
_MAX_NOTE_BYTES = 256 * 1024
_MAX_HOLDS_BYTES = 1024 * 1024


class TakeError(Exception):
    """A refusal. Its message holds ids, source ids and note names, never text of a memory.
    ``reason`` is the code a ``note`` request of ``page`` is answered with (``docs/page.md``)."""

    def __init__(self, message: str, reason: str = "other") -> None:
        super().__init__(message)
        self.reason = reason


# ---------------------------------------------------------------- making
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
        raise TakeError(
            "--send-to names no source with receives in the configuration", "not_received"
        )
    fid = file_id(key, Path(src.receives))
    mf = files.get(fid)
    if mf is None or mf.source.id != src.id:
        raise TakeError(
            f"source {src.id}: its receiving file is not one the source reads"
            " (it must exist; it is never created)",
            "not_received",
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
    if not all(ENTRY.fullmatch(i) for i in ids):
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
            raise TakeError(f"entry {eid} is not in the index", "changed")
        places = []
        for where in known[eid]["blocks"]:
            fid = where["file"]
            if fid not in read:
                read[fid] = blocks_now(config, files[fid]) if fid in files else {}
            block = read[fid].get((known[eid]["hash"], where["occ"]))
            if block is None or public_hash(key, block.hash) != eid:
                raise TakeError(f"entry {eid} changed since the scan: run scan", "changed")
            mf = files[fid]
            level = mf.loaded
            if block.kind == "frontmatter" and mf.frontmatter_loaded:
                level = mf.frontmatter_loaded
            if target is not None:
                if block.kind == "frontmatter":
                    why = f"entry {eid}: front matter means nothing in another file"
                    raise TakeError(why, "front_matter")
                if fid != target and mf.source.id not in senders:
                    raise TakeError(
                        f"entry {eid}: stands in source {mf.source.id}, which source"
                        f" {send_to} does not receive from",
                        "not_received",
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
                why = f"entry {eid}: stands in the target file only"
                raise TakeError(why, "already_there")
            gains += 0 if stays else known[eid]["chars"]
        if not out:
            where_ = ", ".join(sorted({p["source"] for p in at_source}))
            raise TakeError(f"entry {eid}: {AT_SOURCE} (source {where_})", "at_source")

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
            action, told = "take-out", take_out_data(front["memory_take_out"])
            want = take_out_note(told)
        elif "memory_send" in front:
            action, told = "send", send_data(front["memory_send"])
            want = send_note(told)
        else:
            action, told = "put-back", put_back_data(front.get("memory_put_back"))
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
