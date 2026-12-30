# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: memory-files-page
#   kind: tool
#   purpose: Answer one request with entries and their text, or with a note's data, writing nothing.
#   owner: platform
#   trigger: [manual]
#   inputs: a JSON request, the index, the files it names
#   outputs: one JSON document; with entries it holds text of memory
#   exit:
#     "0": imported
"""One request in, one JSON document out (``docs/page.md``; the forms are
``schemas/status/memory_page.schema.json`` and ``memory_note.schema.json``). It is made for a
forced command of SSH, so the request is untrusted: one of three words, or ``note`` with an
action, a target's source id and entry ids.

``note`` answers the data of the take-out or send note for those entries, or the code of the
refusal: no text and no file name.

The text of an entry is read from its file now, goes into the returned document and is kept
nowhere else: no file, log or error gets it. Nothing is written: the index is opened read-only,
and no folder, key or index is made. The index is closed before the files are read, so a scan
does not wait for them.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, BinaryIO

from homelabnext.decide.questions import Question
from homelabnext.records.memory_note import ENTRY, SOURCE

from .blocks import Block
from .config import Config
from .index import blocks_now, files_by_id, open_index
from .proposal import TakeError, propose, target_of
from .screen import NOT_CALIBRATED, look_first
from .sources import MemoryFile, Walk
from .state import StateError
from .takeout import taken

SCHEMA = "homelabnext.memory_page/1"
#: ``taken-out`` answers what ``take-out`` removed, from the private store
WANTS = ("marked", "all", "taken-out")
MAX_REQUEST_BYTES = 4096
#: the most entries one ``note`` request names
MAX_PICKED = 50


class BadRequest(ValueError):
    pass


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise BadRequest
    return doc


@dataclass(frozen=True)
class Pick:
    """A ``note`` request: ``to`` is the target's source id for a send, None for a take-out."""

    to: str | None
    entries: tuple[str, ...]


def _matches(value: Any, pattern: Any) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _pick(doc: dict[str, Any]) -> Pick:
    keys = {"want", "action", "entries"}
    if doc.get("action") == "send":
        keys.add("to")
    elif doc.get("action") != "take-out":
        raise BadRequest
    ids = doc.get("entries")
    if set(doc) != keys or not isinstance(ids, list) or not 0 < len(ids) <= MAX_PICKED:
        raise BadRequest
    if not all(_matches(i, ENTRY) for i in ids) or len(set(ids)) != len(ids):
        raise BadRequest
    if "to" in keys and not _matches(doc["to"], SOURCE):
        raise BadRequest
    return Pick(doc.get("to"), tuple(ids))


def read_request(stream: BinaryIO) -> str | Pick:
    """The word of ``{"want": WORD}``, or the :class:`Pick` of a ``note`` request."""
    data = stream.read(MAX_REQUEST_BYTES + 1)
    if len(data) > MAX_REQUEST_BYTES:
        raise BadRequest
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_once)
    except (ValueError, RecursionError):
        raise BadRequest from None
    if not isinstance(doc, dict):
        raise BadRequest
    if doc.get("want") == "note":
        return _pick(doc)
    if set(doc) != {"want"} or doc["want"] not in WANTS:
        raise BadRequest
    return doc["want"]


def _json(value: Any) -> str:
    # ASCII only: control, unseen and direction characters leave as escapes
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def _place(mf: MemoryFile, block: Block) -> dict[str, Any]:
    name = mf.path.relative_to(mf.root).as_posix() if mf.root is not None else mf.path.name
    place: dict[str, Any] = {
        "source": mf.source.id,
        # a name that is not UTF-8 would give JSON that not every reader takes
        "file": name.encode("utf-8", "replace").decode("utf-8"),
        "start": block.start,
        "end": block.end,
    }
    if mf.source.managed_by is not None:
        place["managed_by"] = mf.source.managed_by
    return place


def _entry(
    config: Config,
    entry: dict[str, Any],
    files: dict[str, MemoryFile],
    read: dict[str, dict[tuple[str, int], Block]],
) -> dict[str, Any] | None:
    """The entry as the files hold it now; None when no file holds it as scanned. ``read``
    keeps each file's blocks for this one answer, so a file is read once."""
    places, text = [], None
    for where in entry["blocks"]:
        fid = where["file"]
        if fid not in files:
            continue
        if fid not in read:
            read[fid] = blocks_now(config, files[fid])
        block = read[fid].get((entry["hash"], where["occ"]))
        if block is None:
            continue
        text = block.text if text is None else text
        places.append(_place(files[fid], block))
    if text is None:
        return None
    return {
        "id": entry["entry"],
        "label": entry["label"],
        "kind": entry["kind"],
        "chars": len(text),
        "always_loaded": entry["always_loaded"],
        "places": places,
        "text": text,
    }


def _taken(item: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": item["entry"],
        "label": None,
        "kind": item["kind"],
        "chars": len(item["text"]),
        "always_loaded": item["always_loaded"],
        "places": [{k: p[k] for k in ("source", "file", "start", "end")} for p in item["places"]],
        "text": item["text"],
        "taken": {
            k: item[k] for k in ("since", "note", "finished", "grew_back", "sent_to") if k in item
        },
    }


def note(config: Config, pick: Pick) -> str:
    """The answer to a ``note`` request as one line of JSON: the data of the note's front matter,
    or the code of the refusal."""
    try:
        made = propose(config, pick.entries, "picked", False, pick.to)
    except TakeError as exc:
        return _json({"want": "note", "refused": exc.reason}) + "\n"
    data = made["note"]["memory_take_out" if pick.to is None else "memory_send"]
    return _json({"want": "note", "data": data}) + "\n"


def _targets(config: Config, key: bytes, files: dict[str, MemoryFile]) -> list[dict[str, Any]]:
    """The sources that entries can be sent to now: those with ``receives`` whose file is read."""
    found = []
    for src in config.sources:
        if src.receives is None:
            continue
        try:
            _, mf, senders = target_of(config, key, files, src.id)
        except TakeError:  # a send to it would be refused
            continue
        always = mf.loaded == "always"
        found.append(
            {"source": src.id, "always_loaded": always, "from": list(dict.fromkeys(senders))}
        )
    return found


def page(config: Config, question: Question, want: str) -> str:
    """The answer as one line of JSON, at most ``config.page_max_bytes`` bytes: entries that do
    not fit are left out from the end and counted in ``cut``."""
    with open_index(config) as index:  # refuses a state folder that is not private
        entries, older = index.entries(question.id, question.version)
        skipped, unreadable = index.not_read()
        key, scanned_at = index.key, index.scanned_at
    belongs = question.label_ids[0]
    marked = [e for e in entries if e["label"] not in (None, belongs)]
    wanted = {"marked": marked, "all": entries, "taken-out": []}[want]
    wanted = sorted(wanted, key=look_first(question))

    walk = Walk()
    listing = bool(wanted) or want == "all"  # ``all`` also says where entries can be sent
    files = dict(files_by_id(config, key, walk)) if listing else {}
    read: dict[str, dict[tuple[str, int], Block]] = {}
    found = [e for w in wanted if (e := _entry(config, w, files, read)) is not None]
    changed = len(wanted) - len(found)
    if want == "taken-out":
        found = [_taken(item) for item in taken(config)]
    head = {
        "schema": SCHEMA,
        "want": want,
        "indexed_at": scanned_at,
        "note": NOT_CALIBRATED,
        "counts": {
            "entries": len(entries),
            "marked": len(marked),
            "always_loaded": sum(e["always_loaded"] for e in entries),
            "in_several_places": sum(e["files"] > 1 for e in entries),
            "other_version": older,
            "files_left_out": skipped,
        },
        "unreadable_sources": sorted({*unreadable, *walk.unreadable}),
        "changed": changed,
    }
    if want == "all" and (targets := _targets(config, key, files)):
        head["targets"] = targets

    def document(cut: int, listed: list[str]) -> str:
        return _json({**head, "cut": cut})[:-1] + ',"entries":[' + ",".join(listed) + "]}\n"

    # the room is what the document without entries leaves, with the longest ``cut``
    room = config.page_max_bytes - len(document(len(found), []))
    if room < 0:
        raise StateError("page_max_bytes is too small for this index")
    listed: list[str] = []
    for entry in found:
        line = _json(entry)
        room -= len(line) + bool(listed)
        if room < 0:
            break
        listed.append(line)
    return document(len(found) - len(listed), listed)
