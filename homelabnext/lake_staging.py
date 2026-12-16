# SPDX-License-Identifier: Apache-2.0
"""The staging side shared by the lake feeders that run a receiver (modules ``audit-trail`` and
``vulnerability-intake``) and by the audit backfill tool: where a staged object lives, what one
staged line is, and the local spool a receiver keeps its rows in until they are staged.

* :func:`staging_key` is the lake writer's ``STAGING_LAYOUT``
  (``<prefix><table>/dt=YYYY-MM-DD/hour=HH/<id>.ndjson.gz``), ``when`` in UTC.  The lake writer's own
  copy lives in its role's script, which is not importable here; a test runs both and compares them.
* :func:`staged_line` is one line of a staged object: the row without its own ``tlp`` plus
  ``labels.hnx_tlp`` (the lake writer takes the row's label from the label alone).
* :class:`StagingSpool` appends rows to ``current.ndjson`` (fsynced), closes the spool into named
  batch files and uploads every batch file, oldest first, as one gzip NDJSON object.  The object's
  name is fixed when the batch file is made, so a retry after a failed upload writes the same content
  under the same key and a key is never given to different content; a batch file is deleted only
  after the store accepted it.  Nothing is dropped: a failed upload keeps the spool for the next
  try, and a spool left by a crash is picked up at start.  The lake writer's content key (``uid``)
  absorbs a resent row.
"""

from __future__ import annotations

import gzip
import json
import logging
import os
import re
import threading
import uuid
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext import tlp as tlp_labels

__all__ = [
    "BATCH_RE",
    "CURRENT",
    "LABELS",
    "LABEL_KEY",
    "StagingSpool",
    "staged_line",
    "staging_key",
]

LOG = logging.getLogger("lake-staging")
LABELS = "labels"
LABEL_KEY = "hnx_tlp"
CURRENT = "current.ndjson"
BATCH_RE = re.compile(r"^batch-(\d{8}T\d{6}Z)-([0-9a-f]{32})\.ndjson$")


def staging_key(prefix: str, table: str, when: datetime, name: str, gz: bool = True) -> str:
    """The key of a staged object in the lake writer's ``STAGING_LAYOUT``."""
    stamp = when.strftime("dt=%Y-%m-%d/hour=%H")
    return f"{prefix}{table}/{stamp}/{name}.ndjson" + (".gz" if gz else "")


def staged_line(row: Mapping[str, Any], tlp: str) -> str:
    """One staged line: the row without ``tlp``, plus ``labels.hnx_tlp``."""
    line = {k: v for k, v in row.items() if k != "tlp"}
    line[LABELS] = {LABEL_KEY: tlp}
    return json.dumps(line, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class StagingSpool:
    """The local spool of one table and its flush to the object store.  One lock orders the appends
    and the rotation; an upload runs outside it, so a slow store never blocks the receiver."""

    def __init__(
        self,
        directory: str | Path,
        store: Any,
        *,
        table: str,
        bucket: str,
        prefix: str,
        tlp: str,
        flush_rows: int,
        clock: Callable[[], datetime] | None = None,
    ):
        self.dir = Path(directory)
        self.store = store
        self.table = table
        self.bucket = bucket
        self.prefix = prefix
        self.tlp = str(tlp_labels.parse_stored(tlp))
        self.flush_rows = flush_rows
        self.clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()
        self._upload = threading.Lock()
        self.dir.mkdir(parents=True, exist_ok=True)
        self.rows = 0
        self.wake = threading.Event()
        with self._lock:
            self._rotate()  # what a crashed run left becomes a batch of its own
            self.rows = 0

    # ----------------------------------------------------------------- append
    def append_rows(self, rows: Iterable[Mapping[str, Any]]) -> None:
        """Put the rows on disk (fsynced) in one write: all of them or, on an error, none."""
        rows = list(rows)
        if not rows:
            return
        data = "".join(staged_line(r, self.tlp) + "\n" for r in rows).encode("utf-8")
        with self._lock:
            path = self.dir / CURRENT
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                size = os.fstat(fd).st_size
                try:
                    written = os.write(fd, data)
                    if written != len(data):
                        raise OSError("short write to the spool")
                    os.fsync(fd)
                except OSError:
                    os.ftruncate(fd, size)  # a half line must not lead the next one
                    raise
            finally:
                os.close(fd)
            self.rows += len(rows)
            if self.rows >= self.flush_rows:
                self.wake.set()

    # ----------------------------------------------------------------- flush
    def _rotate(self) -> Path | None:
        """Close ``current.ndjson`` into a named batch file (the caller holds the lock)."""
        cur = self.dir / CURRENT
        try:
            if cur.stat().st_size == 0:
                cur.unlink()
                return None
        except FileNotFoundError:
            return None
        now = self.clock().astimezone(UTC)
        name = f"batch-{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex}.ndjson"
        target = self.dir / name
        os.rename(cur, target)
        fsync_dir(self.dir)
        return target

    def batches(self) -> list[Path]:
        found = [p for p in self.dir.iterdir() if BATCH_RE.match(p.name)]
        return sorted(found, key=lambda p: p.name)

    def pending(self) -> int:
        return len(self.batches())

    def flush(self) -> tuple[int, int]:
        """Close the spool and upload every batch file; ``(objects uploaded, files still waiting)``.
        A failure stops the run and leaves the file and every later one for the next try."""
        with self._upload:
            with self._lock:
                self._rotate()
                self.rows = 0
                self.wake.clear()
            done = 0
            for path in self.batches():
                try:
                    self._put(path)
                except Exception as exc:  # the store, the network, a full disk: keep it, try again
                    LOG.error("upload of %s failed, kept for the next try: %s", path.name, exc)
                    break
                path.unlink()
                done += 1
            return done, len(self.batches())

    def _put(self, path: Path) -> None:
        match = BATCH_RE.match(path.name)
        assert match is not None
        when = datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        body = gzip.compress(path.read_bytes(), mtime=0)
        key = staging_key(self.prefix, self.table, when, match.group(2))
        self.store.put(self.bucket, key, body)
        LOG.info("staged %s (%d bytes)", key, len(body))
