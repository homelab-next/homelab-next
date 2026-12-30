# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: memory-files-page
#   kind: tool
#   purpose: Answer one request with the entries of the index and their text, writing nothing.
#   owner: platform
#   trigger: [manual]
#   inputs: a JSON request, the index, the files it names
#   outputs: one JSON document, which holds text of memory
#   exit:
#     "0": imported
"""One request in, one JSON document out (``docs/page.md``; the form is
``schemas/status/memory_page.schema.json``). It is made for a forced command of SSH, so the
request is untrusted and only its one word is used.

The text of an entry is read from its file now, goes into the returned document and is kept
nowhere else: no file, log or error gets it. Nothing is written: the index is opened read-only,
and no folder, key or index is made. The index is closed before the files are read, so a scan
does not wait for them.
"""

from __future__ import annotations

import json
from typing import Any, BinaryIO

from homelabnext.decide.questions import Question

from .blocks import Block
from .config import Config
from .index import blocks_now, files_by_id, open_index
from .screen import NOT_CALIBRATED, look_first
from .sources import MemoryFile, Walk
from .state import StateError
from .takeout import taken

SCHEMA = "homelabnext.memory_page/1"
#: ``taken-out`` answers what ``take-out`` removed, from the private store
WANTS = ("marked", "all", "taken-out")
MAX_REQUEST_BYTES = 4096


class BadRequest(ValueError):
    pass


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    doc = dict(pairs)
    if len(doc) != len(pairs):
        raise BadRequest
    return doc


def read_request(stream: BinaryIO) -> str:
    """The word of ``{"want": WORD}``, which is all a request may be."""
    data = stream.read(MAX_REQUEST_BYTES + 1)
    if len(data) > MAX_REQUEST_BYTES:
        raise BadRequest
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=_once)
    except (ValueError, RecursionError):
        raise BadRequest from None
    if not isinstance(doc, dict) or set(doc) != {"want"} or doc["want"] not in WANTS:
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
    files = dict(files_by_id(config, key, walk)) if wanted else {}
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
