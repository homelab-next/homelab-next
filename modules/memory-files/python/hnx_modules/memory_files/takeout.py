# SPDX-License-Identifier: Apache-2.0
# Changed copy of src/brain_surgery/memory/quarantine.py from AMNESIA, commit 35622c2; see NOTICE.
# hnx-script:
#   id: memory-files-takeout
#   kind: tool
#   purpose: Take approved memory entries out of their files, put them back, and list them.
#   owner: platform
#   trigger: [manual]
#   inputs: an approved note, the files it names, the store and the time
#   outputs: the changed files, rows in the private store, ids
#   exit:
#     "0": imported
"""``take-out``, ``put-back`` and ``taken`` (``docs/take-out.md``). The only code of the module
that writes into a source, and only for an approved note.

Order: the note, then every check of every place, then the store (text on disk), then the files,
each replaced whole. A run that is stopped anywhere is run again with the same note: it finds each
file either as it was or finished, and the text is in the store either way."""

from __future__ import annotations

import contextlib
import hashlib
import os
import stat
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from homelabnext.state.store import StateLockBusy, directory_lock

from .blocks import Block, split_blocks
from .config import Config
from .index import Skip, files_by_id, public_hash, read_file
from .proposal import TakeError, approved_note, completion, held
from .sources import MemoryFile, Walk
from .splice import cut, insert, restore_exact
from .state import load_key
from .store import Span, make_store, save, spans

_BOM = b"\xef\xbb\xbf"
Step = Callable[[str], None]


def _no_step(_: str) -> None:
    """Tests stop a run here."""


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class _File:
    """A file as it was read, for one change."""

    fid: str
    mf: MemoryFile
    data: bytes
    stat: os.stat_result

    @property
    def bom(self) -> bytes:
        return _BOM if self.data.startswith(_BOM) else b""

    @property
    def text(self) -> str:
        return self.data[len(self.bom) :].decode("utf-8")


def _read(config: Config, fid: str, mf: MemoryFile) -> _File:
    """``mf`` as bytes, refused unless it is a file this run may replace as a whole."""
    try:
        st = mf.path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise TakeError(f"file {fid}: is a link or a special file: nothing was written")
        text, size = read_file(mf, config.max_file_bytes)
    except Skip as skip:
        raise TakeError(f"file {fid}: {skip.reason}: nothing was written") from None
    except OSError:
        raise TakeError(f"file {fid}: cannot be read: nothing was written") from None
    data = text.encode("utf-8")
    data = (_BOM if len(data) != size else b"") + data
    if st.st_uid != os.geteuid() or st.st_gid not in {os.getegid(), *os.getgroups()}:
        raise TakeError(f"file {fid}: its owner could not be kept: nothing was written")
    if not os.access(mf.path.parent, os.W_OK | os.X_OK):
        raise TakeError(f"file {fid}: its folder cannot be written: nothing was written")
    return _File(fid, mf, data, st)


def _replace(file: _File, data: bytes, step: Step) -> None:
    """``data`` in the file's place, with its mode and owner, if it still holds what was read.
    A writer between that last look and the rename, a few microseconds, is not seen."""
    path, folder = file.mf.path, file.mf.path.parent
    # not a name that a source reads as memory; one that a stopped run left is replaced
    tmp = folder / f".memory-files-{file.fid}.tmp"
    changed = TakeError(f"file {file.fid}: changed while it was edited: nothing was written")
    with contextlib.suppress(FileNotFoundError):
        os.unlink(tmp)
    made = False
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        made = True
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fchown(f.fileno(), file.stat.st_uid, file.stat.st_gid)
            os.fchmod(f.fileno(), stat.S_IMODE(file.stat.st_mode))
            os.fsync(f.fileno())
        step("written")
        now = path.lstat()
        same = (now.st_dev, now.st_ino, now.st_mode, now.st_nlink)
        if same != (file.stat.st_dev, file.stat.st_ino, file.stat.st_mode, 1):
            raise changed
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            if f.read(len(file.data) + 1) != file.data:
                raise changed
        os.replace(tmp, path)
        made = False
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise TakeError(f"file {file.fid}: cannot be written: {exc.strerror}") from None
    finally:
        if made:
            with contextlib.suppress(OSError):
                os.unlink(tmp)


@contextlib.contextmanager
def _locked(config: Config) -> Iterator[None]:
    make_store(config)
    try:
        with directory_lock(config.taken_dir, timeout=0):
            yield
    except StateLockBusy:
        raise TakeError("another take-out or put-back is running") from None


def _hashes(key: bytes, blocks: list[Block]) -> Counter[str]:
    return Counter(public_hash(key, b.hash) for b in blocks)


def _everywhere(config: Config, key: bytes) -> dict[str, Counter[str]]:
    """How often each entry stands in each file now; files that cannot be read count nothing."""
    out = {}
    for fid, mf in files_by_id(config, key, Walk()):
        with contextlib.suppress(Skip):
            out[fid] = _hashes(key, split_blocks(read_file(mf, config.max_file_bytes)[0]))
    return out


def _level(mf: MemoryFile, block: Block) -> str:
    if block.kind == "frontmatter" and mf.frontmatter_loaded:
        return mf.frontmatter_loaded
    return mf.loaded


# ---------------------------------------------------------------- take out
@dataclass
class Done:
    note: dict[str, Any]
    entries: int
    files: int


def _finished(config: Config, key: bytes, files: dict[str, MemoryFile], span: Span) -> bool:
    """A row left in ``taking``: was its file already changed?"""
    if span.file_id not in files:
        raise TakeError(f"file {span.file_id}: is gone; the text is in the store")
    file = _read(config, span.file_id, files[span.file_id])
    if _sha(file.data) == span.record["after_sha"]:
        return True
    counts = _hashes(key, split_blocks(file.text))
    return all(counts[e["entry"]] <= e["count_before"] - e["taken"] for e in span.record["entries"])


def take_out(config: Config, name: str, now: datetime, step: Step = _no_step) -> Done:
    """Take out what the approved note ``name`` says."""
    note = approved_note(config, name)
    if note.action != "take-out":
        raise TakeError(f"note {name} is not a note to take out")
    key = load_key(config.key_file)
    with _locked(config):
        mine = [s for s in spans(config) if s.note == name]
        if any(s.digest != note.digest for s in mine):
            raise TakeError(f"note {name} is not the one that was used before")
        if any(s.state in ("returning", "back") for s in mine):
            raise TakeError(f"what note {name} took out was put back: that needs a new note")
        files = dict(files_by_id(config, key, Walk()))
        done, stale = [], []
        for span in mine:
            if span.state == "out":
                done.append(span)
            elif _finished(config, key, files, span):
                span.state = "out"
                done.append(span)
            else:
                stale.append(span)
        gone = {e["block"] for s in done for e in s.record["entries"]}

        # every check of every place, before anything changes
        wanted: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        stays: dict[str, Counter[str]] = {}
        for entry in note.data["entries"]:
            eid = entry["entry"]
            left = [p for p in entry["out"] if p["block"] not in gone]
            if not left:
                continue
            for place in (*left, *entry["stays"], *entry["at_source"]):
                fid = place["file"]
                mf = files.get(fid)
                if mf is None or mf.source.id != place["source"]:
                    raise TakeError(f"file {fid}: is not in source {place['source']} now")
                if place not in left:
                    stays.setdefault(fid, Counter())[eid] += 1
                    continue
                if mf.source.managed_by is not None:
                    raise TakeError(f"file {fid}: a deploy writes it: change it at its source")
                wanted.setdefault(fid, []).append((eid, place))
        read = {fid: _read(config, fid, files[fid]) for fid in wanted}
        for fid, kept in stays.items():
            if fid in read:
                text = read[fid].text
            else:
                try:
                    text = read_file(files[fid], config.max_file_bytes)[0]
                except Skip as skip:
                    raise TakeError(f"file {fid}: {skip.reason}: nothing was written") from None
            counts = _hashes(key, split_blocks(text))
            going = Counter(eid for eid, _ in wanted.get(fid, []))
            for eid, n in kept.items():
                if counts[eid] - going[eid] < n:
                    raise TakeError(f"entry {eid}: a copy that stays is gone from file {fid}")

        counted = _everywhere(config, key) if wanted else {}
        for fid, places in wanted.items():
            for eid, _ in places:
                counted.setdefault(fid, Counter())[eid] -= 1
        rows: list[Span] = []
        changes: list[tuple[_File, bytes, list[Span]]] = []
        for fid, places in wanted.items():
            file = read[fid]
            blocks = split_blocks(file.text)
            by_id = {(public_hash(key, b.hash), b.occ): b for b in blocks}
            here = _hashes(key, blocks)
            chosen: dict[int, tuple[str, dict[str, Any], Block]] = {}
            for eid, place in places:
                block = by_id.get((eid, int(place["block"].rpartition(":")[2])))
                if block is None:
                    raise TakeError(f"block {place['block']}: no longer in its file")
                chosen[block.ord] = (eid, place, block)
            result = cut(file.text, set(chosen))
            if result is None:
                raise TakeError(f"file {fid}: taking out would join the entries around it")
            text, records = result
            data = file.bom + text.encode("utf-8")
            going = Counter(eid for eid, _ in places)
            ords = sorted(chosen)
            mine_here = []
            for record in records:
                members = [chosen[ords.pop(0)] for _ in record["sig"]]
                record["after_sha"] = _sha(data)
                record["file"] = (
                    (
                        file.mf.path.relative_to(file.mf.root).as_posix()
                        if file.mf.root is not None
                        else file.mf.path.name
                    )
                    .encode("utf-8", "replace")
                    .decode("utf-8")
                )
                record["source"] = file.mf.source.id
                record["entries"] = [
                    {
                        "entry": eid,
                        "block": place["block"],
                        "kind": b.kind,
                        "start": b.start,
                        "end": b.end,
                        "text": b.text,
                        "always_loaded": _level(file.mf, b) == "always",
                        "count_before": here[eid],
                        "taken": going[eid],
                        "left": {f: c[eid] for f, c in counted.items() if c[eid] > 0},
                    }
                    for eid, place, b in members
                ]
                mine_here.append(
                    Span(None, name, note.digest, fid, "taking", now.isoformat(), None, record)
                )
            rows += mine_here
            changes.append((file, data, mine_here))

        step("checked")
        save(config, rows + done, drop=stale)
        step("stored")
        for file, data, mine_here in changes:
            _replace(file, data, step)
            step("replaced")
            for span in mine_here:
                span.state = "out"
            save(config, mine_here)
            step("recorded")
    every = done + rows
    return _done(name, "take-out", every)


def _done(name: str, action: str, rows: list[Span]) -> Done:
    ids = sorted({e["entry"] for s in rows for e in s.record["entries"]})
    files = sorted({s.file_id for s in rows})
    word = "Taken out" if action == "take-out" else "Put back"
    lines = [
        f"{word} by `{action}`.",
        "",
        *(f"- entry {i}" for i in ids),
        *(f"- file {f}" for f in files),
    ]
    title = f"{word}: {len(ids)} memory {'entry' if len(ids) == 1 else 'entries'}"
    return Done(completion(name, title, lines, f"memory-{action}-done"), len(ids), len(files))


# ---------------------------------------------------------------- put back
def _returned(text: str, key: bytes, span: Span) -> bool:
    counts = _hashes(key, split_blocks(text))
    return all(counts[e["entry"]] >= e["count_before"] for e in span.record["entries"])


def put_back(config: Config, name: str, step: Step = _no_step) -> Done:
    """Put back what a note took out: ``name`` is that note, or an approved note to put back."""
    note = approved_note(config, name)
    key = load_key(config.key_file)
    with _locked(config):
        stored = spans(config)
        taker = note.data["note"] if note.action == "put-back" else name
        mine = [s for s in stored if s.note == taker]
        if not mine:
            raise TakeError(f"note {taker} took nothing out")
        if note.action == "take-out" and any(s.digest != note.digest for s in mine):
            raise TakeError(f"note {name} is not the one that was used before")
        if taker != name and held(config, taker):
            raise TakeError(f"a hold names note {taker}")
        todo = [s for s in mine if s.state != "back"]
        if not todo:
            # an earlier run finished: say so again, change nothing
            return _done(name, "put-back", mine)
        files = dict(files_by_id(config, key, Walk()))
        changes: list[tuple[_File, bytes | None, list[Span]]] = []
        for fid in dict.fromkeys(s.file_id for s in todo):
            here = sorted((s for s in todo if s.file_id == fid), key=lambda s: s.record["offset"])
            mf = files.get(fid)
            if mf is None:
                raise TakeError(f"file {fid}: is gone; the text is in the store")
            if mf.source.managed_by is not None:
                raise TakeError(f"file {fid}: a deploy writes it: change it at its source")
            file = _read(config, fid, mf)
            sha = _sha(file.data)
            if all(s.record.get("restore_sha") == sha for s in here):
                changes.append((file, None, here))
                continue
            text = file.text
            whole = [s for s in mine if s.file_id == fid and s.note == taker]
            if sha == here[0].record["after_sha"] and len(whole) == len(here):
                text = restore_exact(text, [s.record for s in here])
            else:
                for span in here:
                    if _returned(text, key, span):
                        continue
                    placed = insert(text, span.record)
                    if placed is None:
                        raise TakeError(
                            f"file {fid}: cannot be put back without joining other entries"
                        )
                    text = placed
            data = file.bom + text.encode("utf-8")
            changes.append((file, None if data == file.data else data, here))

        step("checked")
        for _, data, here in changes:
            for span in here:
                span.state = "returning"
                span.back_note = name
                if data is not None:
                    span.record["restore_sha"] = _sha(data)
        save(config, todo)
        step("stored")
        for file, data, here in changes:
            if data is not None:
                _replace(file, data, step)
                step("replaced")
            for span in here:
                span.state = "back"
                span.record["removed"] = ""  # the file holds it again
                for entry in span.record["entries"]:
                    entry["text"] = ""
            save(config, here)
            step("recorded")
    return _done(name, "put-back", mine)


# ---------------------------------------------------------------- what is out
def taken(config: Config) -> list[dict[str, Any]]:
    """Each entry that is out, per note: ids, places, since when, and whether it grew back. It
    holds text (``text``), which only ``page`` may print. Writes nothing."""
    rows = [s for s in spans(config) if s.state != "back"]
    if not rows:
        return []
    now = _everywhere(config, load_key(config.key_file))
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for span in rows:
        for e in span.record["entries"]:
            item = out.setdefault(
                (span.note, e["entry"]),
                {
                    "entry": e["entry"],
                    "note": span.note,
                    "since": span.taken_at,
                    "finished": True,
                    "kind": e["kind"],
                    "always_loaded": False,
                    "places": [],
                    "text": e["text"],
                    "grew_back": any(
                        c[e["entry"]] > e["left"].get(fid, 0) for fid, c in now.items()
                    ),
                },
            )
            item["finished"] = item["finished"] and span.state == "out"
            item["always_loaded"] = item["always_loaded"] or e["always_loaded"]
            item["places"].append(
                {
                    "source": span.record["source"],
                    "file_id": span.file_id,
                    "file": span.record["file"],
                    "start": e["start"],
                    "end": e["end"],
                }
            )
    # a take-out that stopped half way has changed some files and not others
    for item in out.values():
        if not item["finished"]:
            item["grew_back"] = False
    return list(out.values())
