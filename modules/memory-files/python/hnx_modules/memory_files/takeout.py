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
"""``take-out``, ``send``, ``put-back`` and ``taken`` (``docs/take-out.md``). The only code of the module
that writes into a source, and only for an approved note.

Order: the note, then every check of every place, then the store (text on disk), then the files,
each replaced whole; a send writes its target before the files it takes from. A run that is stopped anywhere is run again with the same note: it finds each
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
from .proposal import Approved, TakeError, approved_note, completion, held, target_of
from .sources import MemoryFile, Walk
from .splice import cut, insert, restore_exact, signature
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


def _name(mf: MemoryFile) -> str:
    name = mf.path.relative_to(mf.root).as_posix() if mf.root is not None else mf.path.name
    return name.encode("utf-8", "replace").decode("utf-8")


# ---------------------------------------------------------------- the target of a send
def _is_target(span: Span) -> bool:
    """The one row of a send that says what went into its target file; it takes nothing out."""
    return "sent" in span.record


def _anchor(key: bytes, blocks: list[Block], n: int, ours: set[str]) -> str | None:
    """The entry that stands before block ``n``, those that the send added not counted."""
    for block in reversed(blocks[:n]):
        eid = public_hash(key, block.hash)
        if eid not in ours:
            return eid
    return None


def _arrive(
    config: Config,
    key: bytes,
    files: dict[str, MemoryFile],
    note: Approved,
    rows: list[Span],
    before: Span | None,
    now: datetime,
) -> tuple[Span, _File, bytes | None]:
    """The target's row, the file and its new bytes (None: it holds every entry already).
    ``rows`` hold the texts; ``before`` is the row of a run that was stopped."""
    to = note.data["to"]
    fid, mf, senders = target_of(config, key, files, to["source"])
    if fid != to["file"] or (mf.loaded == "always") != to["always"]:
        raise TakeError(f"source {to['source']}: receives not as the note says: make a new note")
    if any(p["source"] not in senders for e in note.data["entries"] for p in e["out"]):
        raise TakeError(f"source {to['source']}: no longer receives from a source of the note")
    file = _read(config, fid, mf)
    texts = {e["entry"]: e["text"] for s in rows for e in s.record["entries"]}
    held_here = _hashes(key, split_blocks(file.text))
    old = before.record["sent"] if before else {}
    sent: dict[str, dict[str, Any]] = {}
    new: list[str] = []
    text = file.text
    eol = "\r\n" if "\r\n" in text else "\n"
    for entry in note.data["entries"]:
        eid = entry["entry"]
        if held_here[eid]:
            sent[eid] = old.get(eid, {"added": False, "anchor": None})
            continue
        core = eol.join(x.removesuffix("\r") for x in texts[eid].split("\n"))
        sig = signature(split_blocks(core))
        record = {"sig": sig, "removed": core + eol, "attach": "next"}
        placed = insert(text, {**record, "prev": None, "next": None, "section": None})
        if len(sig) != 1 or placed is None or public_hash(key, sig[0][1]) != eid:
            raise TakeError(f"file {fid}: entry {eid} would not read the same there, or would join")
        text = placed
        new.append(eid)
        sent[eid] = {"added": True, "anchor": None}
    data = file.bom + text.encode("utf-8")
    if new and len(data) > config.max_file_bytes:
        raise TakeError(f"file {fid}: would be too large: nothing was written")
    blocks = split_blocks(text)
    ours = {i for i, v in sent.items() if v["added"]}
    for n, block in enumerate(blocks):
        eid = public_hash(key, block.hash)
        if eid in new:
            sent[eid]["anchor"] = _anchor(key, blocks, n, ours)
    record = {"source": mf.source.id, "file": _name(mf), "entries": [], "sent": sent}
    if before is not None and not new:
        record = {**before.record, "sent": sent}
    elif new and not ours - set(new):
        # all that was added is at the end: taking that end off gives the old bytes
        record["added"] = text[len(file.text) :]
        record["before_sha"], record["after_sha"] = _sha(file.data), _sha(data)
    span = Span(None, note.name, note.digest, fid, "taking", now.isoformat(), None, record)
    return span, file, data if new else None


def _depart(
    config: Config, key: bytes, files: dict[str, MemoryFile], span: Span
) -> tuple[_File | None, bytes | None, list[str]]:
    """What a put-back removes from the target: the file and its new bytes, and the entries
    that stay there because they are not as the send put them."""
    record, sent = span.record, span.record["sent"]
    ours = {i for i, v in sent.items() if v["added"]}
    if not ours:
        return None, None, []
    mf = files.get(span.file_id)
    if mf is None or mf.source.id != record["source"] or mf.source.managed_by is not None:
        return None, None, sorted(ours)
    file = _read(config, span.file_id, mf)
    sha = _sha(file.data)
    if sha == record.get("restore_sha"):
        return None, None, record["kept"]
    if sha == record.get("before_sha"):
        return None, None, []  # the send stopped before it wrote here
    if sha == record.get("after_sha"):
        return file, file.bom + file.text.removesuffix(record["added"]).encode("utf-8"), []
    blocks = split_blocks(file.text)
    chosen: dict[str, int] = {}
    for n, block in enumerate(blocks):
        eid = public_hash(key, block.hash)
        if eid in ours and _anchor(key, blocks, n, ours) == sent[eid]["anchor"]:
            chosen.setdefault(eid, n)
    result = cut(file.text, set(chosen.values())) if chosen else None
    if result is None:
        return None, None, sorted(ours)
    return file, file.bom + result[0].encode("utf-8"), sorted(ours - set(chosen))


# ---------------------------------------------------------------- take out and send
@dataclass
class Done:
    note: dict[str, Any]
    entries: int
    files: int
    #: what a person should know beside the counts; ids only
    said: tuple[str, ...] = ()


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
    return _remove(config, note, now, step)


def send(config: Config, name: str, now: datetime, step: Step = _no_step) -> Done:
    """Send what the approved note ``name`` says: into its target first, then out."""
    note = approved_note(config, name)
    if note.action != "send":
        raise TakeError(f"note {name} is not a note to send")
    return _remove(config, note, now, step)


def _remove(config: Config, note: Approved, now: datetime, step: Step) -> Done:
    name, sending = note.name, note.action == "send"
    key = load_key(config.key_file)
    with _locked(config):
        mine = [s for s in spans(config) if s.note == name]
        if any(s.digest != note.digest for s in mine):
            raise TakeError(f"note {name} is not the one that was used before")
        if any(s.state in ("returning", "back") for s in mine):
            raise TakeError(f"what note {name} took out was put back: that needs a new note")
        files = dict(files_by_id(config, key, Walk()))
        done, stale = [], []
        target = next((s for s in mine if _is_target(s)), None)
        for span in mine:
            if _is_target(span):
                continue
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
                record["file"] = _name(file.mf)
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

        arrival = None
        if sending and (wanted or target is None or target.state != "out"):
            span, file, data = _arrive(config, key, files, note, done + rows, target, now)
            span.state = "taking" if data is not None else "out"
            if target is not None:
                stale.append(target)
            arrival, target = (file, data, span), span

        step("checked")
        save(config, rows + done + ([arrival[2]] if arrival else []), drop=stale)
        step("stored")
        if arrival and arrival[1] is not None:  # the target first: the text is never nowhere
            changes.insert(0, (arrival[0], arrival[1], [arrival[2]]))
        for file, data, mine_here in changes:
            _replace(file, data, step)
            step("replaced")
            for span in mine_here:
                span.state = "out"
            save(config, mine_here)
            step("recorded")
    every = done + rows + ([target] if target is not None else [])
    return _done(name, note.action, every)


def _done(name: str, action: str, rows: list[Span]) -> Done:
    ids = sorted({e["entry"] for s in rows for e in s.record["entries"]})
    files = sorted({s.file_id for s in rows})
    word = {"take-out": "Taken out", "send": "Sent", "put-back": "Put back"}[action]
    said = []
    for s in filter(_is_target, rows):
        where = f"file {s.file_id} of source {s.record['source']}"
        if action == "send":
            said += [
                f"entry {i}: {where} held it already: nothing was added"
                for i, v in sorted(s.record["sent"].items())
                if not v["added"]
            ]
        else:
            said += [
                f"entry {i}: {where} does not hold it as it was put there: left as it is"
                for i in s.record.get("kept", [])
            ]
    lines = [
        f"{word} by `{action}`.",
        "",
        *(f"- entry {i}" for i in ids),
        *(f"- file {f}" for f in files),
        *(f"- {line}" for line in said),
    ]
    title = f"{word}: {len(ids)} memory {'entry' if len(ids) == 1 else 'entries'}"
    note = completion(name, title, lines, f"memory-{action}-done")
    return Done(note, len(ids), len(files), tuple(said))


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
        if note.action != "put-back" and any(s.digest != note.digest for s in mine):
            raise TakeError(f"note {name} is not the one that was used before")
        if taker != name and held(config, taker):
            raise TakeError(f"a hold names note {taker}")
        target = next((s for s in mine if _is_target(s)), None)
        sent_to = target.record["source"] if target else None
        if note.action == "put-back" and note.data.get("sent_to") != sent_to:
            raise TakeError(f"note {name} does not say where {taker} sent: make it again")
        todo = [s for s in mine if s.state != "back" and not _is_target(s)]
        if not todo and (target is None or target.state == "back"):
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
            whole = [s for s in mine if s.file_id == fid and not _is_target(s)]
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

        leaving, without = None, None
        if target is not None and target.state != "back":
            leaving, without, kept = _depart(config, key, files, target)
            target.state, target.back_note = "returning", name
            target.record["kept"] = kept
            if without is not None:
                target.record["restore_sha"] = _sha(without)

        step("checked")
        for _, data, here in changes:
            for span in here:
                span.state = "returning"
                span.back_note = name
                if data is not None:
                    span.record["restore_sha"] = _sha(data)
        save(config, todo + ([target] if target is not None else []))
        step("stored")
        for file, data, here in changes:
            if data is not None:
                _replace(file, data, step)
                step("replaced")
            if target is None:
                _emptied(here)
                save(config, here)
                step("recorded")
        if target is not None:
            # only now, with the old files whole again, does the copy in the target go
            if leaving is not None and without is not None:
                _replace(leaving, without, step)
                step("replaced")
            _emptied(todo)
            target.state, target.record["added"] = "back", ""
            save(config, [*todo, target])
            step("recorded")
    return _done(name, "put-back", mine)


def _emptied(rows: list[Span]) -> None:
    for span in rows:
        span.state = "back"
        span.record["removed"] = ""  # the file holds it again
        for entry in span.record["entries"]:
            entry["text"] = ""


# ---------------------------------------------------------------- what is out
def taken(config: Config) -> list[dict[str, Any]]:
    """Each entry that is out, per note: ids, places, since when, and whether it grew back. It
    holds text (``text``), which only ``page`` may print. Writes nothing."""
    rows = [s for s in spans(config) if s.state != "back"]
    if not rows:
        return []
    now = _everywhere(config, load_key(config.key_file))
    targets = [s for s in rows if _is_target(s)]
    sent_to = {(s.note, i): s.record["source"] for s in targets for i in s.record["sent"]}
    # the copy in a target is where it was sent to, not one that grew back
    there = {(i, s.file_id) for s in targets for i in s.record["sent"]}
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
                        c[e["entry"]] > e["left"].get(fid, 0)
                        for fid, c in now.items()
                        if (e["entry"], fid) not in there
                    ),
                },
            )
            if (span.note, e["entry"]) in sent_to:
                item["sent_to"] = sent_to[span.note, e["entry"]]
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
