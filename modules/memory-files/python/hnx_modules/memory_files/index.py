# SPDX-License-Identifier: Apache-2.0
# Changed copy of src/brain_surgery/memory/index.py from AMNESIA, commit 35622c2; see NOTICE.
# hnx-script:
#   id: memory-files-index
#   kind: tool
#   purpose: Build and read the memory index, which holds no text of a memory.
#   owner: platform
#   trigger: [manual]
#   inputs: the sources and the time of the scan
#   outputs: a SQLite index in the state folder
#   exit:
#     "0": imported
"""The index: every block of every memory file, by content hash. A local SQLite file.

It holds **no text, title, preview, heading or path**: ids, hashes, kinds, line ranges and sizes. A
reader gets a block's text from its file at the moment it needs it, and only while the hash still
fits (:func:`block_text`). The plain content hash stays in the index; what leaves it is keyed with
the site's key, the ids included.

A scan rebuilds the index in one transaction. It keeps the marks of a screen (``screen.py``): a
label per plain hash, no text.
"""

from __future__ import annotations

import os
import stat
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from homelabnext._paths import NO_LINKS, escape
from homelabnext._sqlite import DatabaseError, transaction

from .blocks import Block, split_blocks
from .config import Config
from .sources import MemoryFile, Walk, iter_files
from .state import StateError, check_private, keyed, load_key, make_private_dir

#: why a file is left out; each is counted and the file named by id
REASONS = ("too-large", "binary", "not-utf-8", "changed-during-scan", "unreadable")
#: a shorter block stands in many places by chance; headings do too
MIN_COPY_CHARS = 20
#: left out, but maybe readable at the next scan
_NOT_SEEN = ("unreadable", "changed-during-scan")
#: the entries a screen asks about: no heading, nothing too short to be compared
_ENTRIES = "kind != 'heading' AND chars >= ?"

_TABLES = {
    "meta": "name TEXT PRIMARY KEY, value TEXT NOT NULL",
    "files": "id TEXT PRIMARY KEY, source TEXT NOT NULL, source_kind TEXT NOT NULL,"
    " bytes INTEGER NOT NULL",
    "blocks": "id TEXT PRIMARY KEY, file_id TEXT NOT NULL, ord INTEGER NOT NULL,"
    " kind TEXT NOT NULL, start_line INTEGER NOT NULL, end_line INTEGER NOT NULL,"
    " hash TEXT NOT NULL, occ INTEGER NOT NULL, chars INTEGER NOT NULL,"
    " always INTEGER NOT NULL, deployed INTEGER NOT NULL",
    "skipped": "file_id TEXT PRIMARY KEY, source TEXT NOT NULL, reason TEXT NOT NULL",
    "unreadable_sources": "source TEXT PRIMARY KEY",
    # what a screen said, by plain hash: a scan keeps it while the entry is there
    "marks": "hash TEXT PRIMARY KEY, question TEXT NOT NULL, version INTEGER NOT NULL,"
    " label TEXT NOT NULL, tier TEXT NOT NULL, marked_at TEXT NOT NULL",
}


class Skip(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def file_id(key: bytes, path: Path) -> str:
    return keyed(key, "file", os.fsencode(os.path.realpath(path)))[:12]


def public_hash(key: bytes, block_hash: str) -> str:
    return keyed(key, "block", block_hash.encode())[:16]


def read_file(mf: MemoryFile, max_bytes: int) -> tuple[str, int]:
    """The file's text and size, or :class:`Skip`. Opened for reading only."""
    flags = os.O_RDONLY | os.O_NONBLOCK
    if mf.root is not None:
        if escape(mf.root, mf.path.relative_to(mf.root), links=NO_LINKS) is not None:
            raise Skip("changed-during-scan")
        flags |= os.O_NOFOLLOW
    try:
        with os.fdopen(os.open(mf.path, flags), "rb") as f:
            before = os.fstat(f.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise Skip("changed-during-scan")
            if before.st_size > max_bytes:
                raise Skip("too-large")
            data = f.read(max_bytes + 1)
            after = os.fstat(f.fileno())
    except OSError:
        raise Skip("unreadable") from None
    seen = (before.st_size, before.st_mtime_ns, before.st_ctime_ns)
    if seen != (after.st_size, after.st_mtime_ns, after.st_ctime_ns) or len(data) != after.st_size:
        raise Skip("changed-during-scan")
    if b"\0" in data:
        raise Skip("binary")
    try:
        return data.decode("utf-8-sig"), len(data)
    except UnicodeDecodeError:
        raise Skip("not-utf-8") from None


def files_by_id(config: Config, key: bytes, walk: Walk) -> Iterator[tuple[str, MemoryFile]]:
    """Each file of the sources once, under the first source that lists it."""
    seen: set[str] = set()
    for src in config.sources:
        for mf in iter_files(src, walk):
            fid = file_id(key, mf.path)
            if fid not in seen:
                seen.add(fid)
                yield fid, mf


@dataclass(frozen=True)
class ScanResult:
    files: int
    blocks: int
    links: int
    skipped: tuple[tuple[str, str, str], ...]  # file id, source id, reason
    unreadable_sources: tuple[str, ...]

    @property
    def complete(self) -> bool:
        """Every source was read; a file left out for its content does not count."""
        return not self.unreadable_sources and all(r != "unreadable" for _, _, r in self.skipped)


def scan(config: Config, now: datetime) -> ScanResult:
    """Read every source and rebuild the index; ``now`` is the time the index says."""
    make_private_dir(config.state_dir, "state_dir")
    key = load_key(config.key_file, make=True)
    index = config.index_file
    try:
        os.close(os.open(index, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        index.chmod(0o600)
    except FileExistsError:
        pass
    except OSError as exc:
        raise StateError(f"state_dir: cannot make the index: {exc.strerror}") from None
    check_private(index, "the index")

    walk = Walk()
    files, blocks, skipped = [], [], []
    for fid, mf in files_by_id(config, key, walk):
        try:
            text, size = read_file(mf, config.max_file_bytes)
        except Skip as skip:
            skipped.append((fid, mf.source.id, skip.reason))
            continue
        files.append((fid, mf.source.id, mf.source.kind, size))
        for b in split_blocks(text):
            level = mf.loaded
            if b.kind == "frontmatter" and mf.frontmatter_loaded:
                level = mf.frontmatter_loaded
            blocks.append(
                (
                    f"{fid}:{public_hash(key, b.hash)[:12]}:{b.occ}",
                    fid,
                    b.ord,
                    b.kind,
                    b.start,
                    b.end,
                    b.hash,
                    b.occ,
                    b.chars,
                    int(level == "always"),
                    int(mf.deployed),
                )
            )
    skipped.sort()
    meta = {
        "scanned_at": now.isoformat(),
        "key_check": keyed(key, "check", b""),
        "links": str(walk.links),
    }
    unreadable = tuple(sorted(walk.unreadable))
    rows = {
        "meta": list(meta.items()),
        "files": files,
        "blocks": blocks,
        "skipped": skipped,
        "unreadable_sources": [(s,) for s in unreadable],
    }
    try:
        with transaction(index, secure_delete=True, journal_mode="DELETE") as db:
            for table, columns in _TABLES.items():
                db.execute(f"CREATE TABLE IF NOT EXISTS {table} ({columns})")
            for table, values in rows.items():
                db.execute(f"DELETE FROM {table}")
                if values:
                    holes = ",".join("?" * len(values[0]))
                    db.executemany(f"INSERT INTO {table} VALUES ({holes})", values)
            # a file that could not be read may still hold its entries: then no mark goes
            if not unreadable and not any(r in _NOT_SEEN for _, _, r in skipped):
                db.execute("DELETE FROM marks WHERE hash NOT IN (SELECT hash FROM blocks)")
    except DatabaseError as exc:
        raise StateError(f"the index cannot be written ({type(exc).__name__})") from None
    return ScanResult(len(files), len(blocks), walk.links, tuple(skipped), unreadable)


class Index:
    """The last scan, opened for reading; :func:`open_index` makes one."""

    def __init__(self, db: Any, config: Config, key: bytes, meta: dict[str, str]) -> None:
        self._db = db
        self._sources = config.sources
        self.key = key
        self.scanned_at = meta["scanned_at"]
        self.links = int(meta["links"])

    def _all(self, sql: str, args: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        return self._db.execute(sql, args).fetchall()

    def report(self) -> dict[str, Any]:
        """Counts and sizes per source and block kind; no id, no name."""
        sources: dict[str, dict[str, Any]] = {
            src.id: {
                "kind": src.kind,
                "files": 0,
                "bytes": 0,
                "blocks": 0,
                "chars": 0,
                "always_loaded": 0,
                "deployed_copies": 0,
                "by_block_kind": {},
            }
            for src in self._sources  # a source with nothing in it shows as zero
        }
        for sid, files, size in self._all(
            "SELECT source, COUNT(*), SUM(bytes) FROM files GROUP BY source"
        ):
            if sid in sources:
                sources[sid].update(files=files, bytes=size)
        for sid, kind, n, chars, always, deployed in self._all(
            "SELECT f.source, b.kind, COUNT(*), SUM(b.chars), SUM(b.always), SUM(b.deployed)"
            " FROM blocks b JOIN files f ON f.id = b.file_id GROUP BY f.source, b.kind"
            " ORDER BY f.source, b.kind"
        ):
            row = sources.get(sid)
            if row is None:  # gone from the configuration since the scan
                continue
            row["by_block_kind"][kind] = n
            row["blocks"] += n
            row["chars"] += chars
            row["always_loaded"] += always
            row["deployed_copies"] += deployed
        groups = self.copies()
        skipped = Counter(r for (r,) in self._all("SELECT reason FROM skipped"))
        return {
            "scanned_at": self.scanned_at,
            "sources": sources,
            "in_several_places": {
                "entries": len(groups),
                "copies": sum(len(g["blocks"]) for g in groups),
            },
            "skipped": {r: skipped.get(r, 0) for r in REASONS},
            "links_not_followed": self.links,
            "unreadable_sources": [
                s for (s,) in self._all("SELECT source FROM unreadable_sources ORDER BY source")
            ],
        }

    def copies(self) -> list[dict[str, Any]]:
        """The entries that stand in two or more files, most files first: every copy by id."""
        rows = self._all(
            f"SELECT hash, kind, chars, file_id, id, start_line, end_line FROM blocks"
            f" WHERE {_ENTRIES} AND hash IN (SELECT hash FROM blocks WHERE {_ENTRIES}"
            f" GROUP BY hash HAVING COUNT(DISTINCT file_id) >= 2)"
            f" ORDER BY file_id, ord",
            (MIN_COPY_CHARS, MIN_COPY_CHARS),
        )
        groups: dict[str, dict[str, Any]] = {}
        for h, kind, chars, fid, bid, start, end in rows:
            group = groups.setdefault(
                h,
                {"group": public_hash(self.key, h), "kind": kind, "chars": chars, "blocks": []},
            )
            group["blocks"].append({"file": fid, "block": bid, "start": start, "end": end})
        for group in groups.values():
            group["files"] = len({b["file"] for b in group["blocks"]})
        return sorted(groups.values(), key=lambda g: (-g["files"], -g["chars"], g["group"]))

    def _marked(self, question: str) -> dict[str, tuple[int, str, str]]:
        """hash -> (question version, label, tier). An index made before the screen has none."""
        if not self._all("SELECT 1 FROM sqlite_master WHERE name = 'marks'"):
            return {}
        sql = "SELECT hash, version, label, tier FROM marks WHERE question = ?"
        return {h: (v, label, tier) for h, v, label, tier in self._all(sql, (question,))}

    def unmarked(self, question: str, version: int) -> list[tuple[str, list[str]]]:
        """Each distinct entry without a mark of this version, as (plain hash, its block ids):
        always-loaded first, then those in most files. The hashes stay with the caller."""
        rows = self._all(
            f"SELECT hash, id FROM blocks WHERE {_ENTRIES} ORDER BY file_id, ord",
            (MIN_COPY_CHARS,),
        )
        ids: dict[str, list[str]] = {}
        for h, bid in rows:
            ids.setdefault(h, []).append(bid)
        order = self._all(
            f"SELECT hash FROM blocks WHERE {_ENTRIES} GROUP BY hash ORDER BY MAX(always) DESC,"
            f" COUNT(DISTINCT file_id) DESC, MIN(file_id), MIN(ord), hash",
            (MIN_COPY_CHARS,),
        )
        marked = self._marked(question)
        return [(h, ids[h]) for (h,) in order if marked.get(h, (None,))[0] != version]

    def entries(self, question: str, version: int) -> tuple[list[dict[str, Any]], int]:
        """Each distinct entry with its places, marked or not (``label`` is None without a mark
        of this question version), and how many have a mark of another version only. ``hash``,
        and ``occ`` in a place, are the index's own and stay with the caller."""
        marked = self._marked(question)
        found: dict[str, dict[str, Any]] = {}
        rows = self._all(
            f"SELECT hash, kind, chars, always, file_id, id, start_line, end_line, occ FROM blocks"
            f" WHERE {_ENTRIES} ORDER BY file_id, ord",
            (MIN_COPY_CHARS,),
        )
        other = set()
        for h, kind, chars, always, fid, bid, start, end, occ in rows:
            of, label, tier = marked.get(h, (None, None, None))
            if of != version:
                if of is not None:
                    other.add(h)
                label = tier = None
            entry = found.setdefault(
                h,
                {
                    "hash": h,
                    "entry": public_hash(self.key, h),
                    "label": label,
                    "tier": tier,
                    "kind": kind,
                    "chars": chars,
                    "always_loaded": False,
                    "blocks": [],
                },
            )
            entry["always_loaded"] = entry["always_loaded"] or bool(always)
            place = {"file": fid, "block": bid, "start": start, "end": end, "occ": occ}
            entry["blocks"].append(place)
        for entry in found.values():
            entry["files"] = len({b["file"] for b in entry["blocks"]})
        return list(found.values()), len(other)

    def marks(self, question: str, version: int) -> tuple[list[dict[str, Any]], int]:
        """The marked entries of this question version with every place by id, and how many
        entries have a mark of another version only."""
        entries, other = self.entries(question, version)
        marked = [e for e in entries if e["label"] is not None]
        for entry in marked:
            del entry["hash"]
            for place in entry["blocks"]:
                del place["occ"]
        return marked, other

    def not_read(self) -> tuple[int, list[str]]:
        """How many files the scan left out, and the sources it could not read whole."""
        ((skipped,),) = self._all("SELECT COUNT(*) FROM skipped")
        sources = self._all("SELECT source FROM unreadable_sources ORDER BY source")
        return skipped, [s for (s,) in sources]

    def block(self, block_id: str) -> tuple[str, str, int] | None:
        """(file id, plain hash, occurrence) of a block, for :func:`block_text`."""
        found = self._all("SELECT file_id, hash, occ FROM blocks WHERE id = ?", (block_id,))
        return found[0] if found else None


def save_mark(
    config: Config,
    block_hash: str,
    question: str,
    version: int,
    label: str,
    tier: str,
    now: datetime,
) -> None:
    """One mark, committed at once: a screen that stops keeps what it was told."""
    check_private(config.index_file, "the index")
    try:
        with transaction(config.index_file, secure_delete=True, journal_mode="DELETE") as db:
            db.execute(f"CREATE TABLE IF NOT EXISTS marks ({_TABLES['marks']})")
            db.execute(
                "INSERT OR REPLACE INTO marks VALUES (?, ?, ?, ?, ?, ?)",
                (block_hash, question, version, label, tier, now.isoformat()),
            )
    except DatabaseError as exc:
        raise StateError(f"the index cannot be written ({type(exc).__name__})") from None


@contextmanager
def open_index(config: Config) -> Iterator[Index]:
    """Read-only: makes no folder, no key and no index."""
    if not config.index_file.is_file():
        raise StateError("there is no index yet: run scan first")
    check_private(config.state_dir, "state_dir", directory=True)
    check_private(config.index_file, "the index")
    key = load_key(config.key_file)
    try:
        with transaction(config.index_file, read_only=True) as db:
            meta = dict(db.execute("SELECT name, value FROM meta").fetchall())
            if meta.get("key_check") != keyed(key, "check", b""):
                raise StateError("the index was made with another key, or is empty: run scan")
            yield Index(db, config, key, meta)
    except DatabaseError as exc:
        raise StateError(f"the index cannot be read ({type(exc).__name__}): run scan") from None


def block_text(
    config: Config, block_id: str, files: Mapping[str, MemoryFile] | None = None
) -> str | None:
    """The block's text as its file holds it now; None when the block is not in the index or the
    file no longer holds it. For a caller that shows or judges one block; nothing here prints it.

    ``files`` (``dict(files_by_id(...))``) saves a caller with many blocks a walk of the sources
    for each; the file is read and checked here and now all the same."""
    with open_index(config) as index:
        found = index.block(block_id)
        key = index.key
    if found is None:
        return None
    fid, want, occ = found
    if files is None:
        files = dict(files_by_id(config, key, Walk()))
    if fid not in files:
        return None
    block = blocks_now(config, files[fid]).get((want, occ))
    return None if block is None else block.text


def blocks_now(config: Config, mf: MemoryFile) -> dict[tuple[str, int], Block]:
    """The blocks ``mf`` holds now, by (plain hash, occurrence); empty when it cannot be read."""
    try:
        text, _ = read_file(mf, config.max_file_bytes)
    except Skip:
        return {}
    return {(b.hash, b.occ): b for b in split_blocks(text)}
