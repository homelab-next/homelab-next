#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-audit-backfill
#   kind: tool
#   purpose: Turn an archived agentmetry SQLite audit database into staged gzip NDJSON batches for the lake's agent_audit table (plan the archive, stage the batches in a local directory, upload them to the staging bucket), so the old audit events land in the same table the receiver fills.
#   owner: maintainers
#   trigger: [manual]
#   inputs: the archived audit database (opened read-only); a staging directory named on the command line; for upload, a bucket and prefix named on the command line, the object store endpoint and the key pair by environment variable name (HNX_ENDPOINT_OBJECT_STORE, HNX_AA_S3_REGION, HNX_AA_S3_ACCESS_KEY, HNX_AA_S3_SECRET_KEY; the names can be changed with HNX_AA_S3_*_VAR)
#   outputs: for plan, the counts as JSON; for stage, gzip NDJSON objects under <out>/agent_audit/dt=YYYY-MM-DD/hour=HH/, a checkpoint, a rejected-rows file and a JSON summary; for upload, objects in the staging bucket and a JSON summary
#   exit:
#     "0": done (for stage, rejected rows are reported in the summary, not an error)
#     "2": usage error, an unreadable database, a mismatching checkpoint or a failed upload
"""Backfill the lake's ``agent_audit`` table from an archived agentmetry audit database
(docs: ``modules/agent-audit/README.md``, "Backfill").

* ``plan`` -- **read-only** (the database is opened by a ``mode=ro`` URI): row count, the oldest and
  newest event time, rows per source application and rows per UTC day.
* ``stage`` -- reads the database in id order, one row at a time, and writes the batches into a local
  directory in the layout the receiver uploads (``<table>/dt=YYYY-MM-DD/hour=HH/<name>.ndjson.gz``).
  A batch holds at most ``--batch-rows`` consecutive rows of one UTC hour and is named
  ``backfill-<first id>-<last id>``; the gzip has no time stamp, so a rerun makes the same keys with
  the same bytes and the lake writer's idempotency (the row's ``uid`` is the ``event_id``) makes a
  replay add nothing.  Each line is the receiver's row (``row_from_event``) without ``tlp`` plus
  ``labels.hnx_tlp``.  A row whose ``event_json`` is not a JSON object is written to
  ``_rejected.ndjson`` with its id and the reason; the run goes on.  A row with no readable time takes
  the time of the row before it in id order (the receiver would use the receive time, which an archive
  does not have; a carried time keeps the key deterministic).  ``--since``/``--until`` compare the
  ``timestamp_utc`` text (ISO 8601 UTC), so a row with no time is outside a bounded run.  The
  checkpoint (``_checkpoint.json``) holds the last id done and is written after every batch; a rerun
  with the same settings resumes after it, one with other settings is refused.
* ``upload`` -- puts every staged object into the staging bucket through the receiver's object-store
  adapter, skipping a key that is already there (HEAD) and deleting nothing.  Names, never values, of
  the credentials are read from the environment.

Memory is one batch: the database is streamed by a cursor.
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import sqlite3
import sys
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext import tlp as tlp_labels
from homelabnext.agent_audit import row_from_event

TABLE = "agent_audit"
CHECKPOINT = "_checkpoint.json"
REJECTED = "_rejected.ndjson"
LABELS = "labels"
LABEL_KEY = "hnx_tlp"
DEFAULT_BATCH_ROWS = 20000
_SUFFIX = ".ndjson.gz"


class BackfillError(Exception):
    """The run could not be done (exit 2)."""


# ----------------------------------------------------------------------------- shared forms


def staging_key(prefix: str, table: str, when: datetime, name: str, gz: bool = True) -> str:
    """The lake writer's ``STAGING_LAYOUT`` key (the same text as the receiver's copy of
    ``staging_key``; a test compares them), ``when`` in UTC."""
    stamp = when.strftime("dt=%Y-%m-%d/hour=%H")
    return f"{prefix}{table}/{stamp}/{name}.ndjson" + (".gz" if gz else "")


def staged_line(row: Mapping[str, Any], tlp: str) -> str:
    """The line the receiver writes: the row without its own ``tlp`` plus ``labels.hnx_tlp``."""
    line = {k: v for k, v in row.items() if k != "tlp"}
    line[LABELS] = {LABEL_KEY: tlp}
    return json.dumps(line, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _parse_time(text: str) -> datetime | None:
    try:
        when = datetime.fromisoformat(text.strip())
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when.astimezone(UTC)


def _open_ro(db: str | Path) -> sqlite3.Connection:
    path = Path(db)
    if not path.is_file():
        raise BackfillError(f"{path.name}: no such database file")
    try:
        con = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        con.execute("SELECT 1 FROM audit_events LIMIT 1").fetchall()
    except sqlite3.Error as exc:
        raise BackfillError(f"{path.name}: not a readable audit database ({exc})") from None
    return con


# ----------------------------------------------------------------------------- plan


def plan(db: str | Path) -> dict[str, Any]:
    """Counts of the archive; reads, never writes."""
    con = _open_ro(db)
    try:
        total = con.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
        apps = {
            (a or ""): n
            for a, n in con.execute(
                "SELECT source_app, COUNT(*) FROM audit_events GROUP BY source_app"
            )
        }
        days: Counter[str] = Counter()
        oldest = newest = None
        for (text,) in con.execute("SELECT timestamp_utc FROM audit_events"):
            when = _parse_time(text or "")
            if when is None:
                days["unreadable"] += 1
                continue
            days[when.strftime("%Y-%m-%d")] += 1
            oldest = when if oldest is None or when < oldest else oldest
            newest = when if newest is None or when > newest else newest
        ids = con.execute("SELECT MIN(id), MAX(id) FROM audit_events").fetchone()
    finally:
        con.close()
    return {
        "rows": total,
        "first_id": ids[0],
        "last_id": ids[1],
        "oldest": oldest.isoformat() if oldest else None,
        "newest": newest.isoformat() if newest else None,
        "rows_per_source_app": dict(sorted(apps.items())),
        "rows_per_utc_day": dict(sorted(days.items())),
    }


# ----------------------------------------------------------------------------- stage


def _atomic_write(path: Path, data: bytes) -> None:
    tmp = path.with_name(path.name + ".tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def _read_checkpoint(out: Path, settings: dict[str, Any]) -> dict[str, Any]:
    path = out / CHECKPOINT
    if not path.exists():
        return {
            "last_id": 0,
            "carry_time": None,
            "rejected_bytes": 0,
            **_counters(),
            "settings": settings,
        }
    try:
        state = json.loads(path.read_text("utf-8"))
        int(state["last_id"]), int(state["rejected_bytes"])  # the keys must exist
    except (ValueError, KeyError, TypeError):
        raise BackfillError(f"{CHECKPOINT} is not readable; remove it to start over") from None
    if state.get("settings") != settings:
        raise BackfillError(
            f"{CHECKPOINT} was made with other settings ({state.get('settings')}); "
            "use the same ones or a new --out"
        )
    return state


def _counters() -> dict[str, int]:
    return {"rows": 0, "staged_rows": 0, "rejected": 0, "objects": 0}


def _rows(
    con: sqlite3.Connection, after: int, since: str | None, until: str | None
) -> Iterator[tuple[int, str]]:
    sql = "SELECT id, event_json FROM audit_events WHERE id > ?"
    args: list[Any] = [after]
    if since:
        sql += " AND timestamp_utc >= ?"
        args.append(since)
    if until:
        sql += " AND timestamp_utc < ?"
        args.append(until)
    cur = con.execute(sql + " ORDER BY id", args)
    while True:
        chunk = cur.fetchmany(1000)
        if not chunk:
            return
        yield from chunk


def stage(
    db: str | Path,
    out: str | Path,
    *,
    batch_rows: int = DEFAULT_BATCH_ROWS,
    tlp: str = "amber",
    since: str | None = None,
    until: str | None = None,
) -> dict[str, Any]:
    """Write the batches of the archive into ``out``; the summary of this run and the totals."""
    if batch_rows < 1:
        raise BackfillError("--batch-rows must be at least 1")
    try:
        label = str(tlp_labels.parse_stored(tlp))
    except ValueError as exc:
        raise BackfillError(f"--tlp: {exc}") from None
    outdir = Path(out)
    outdir.mkdir(parents=True, exist_ok=True)
    settings = {"batch_rows": batch_rows, "tlp": label, "since": since, "until": until}
    state = _read_checkpoint(outdir, settings)
    resumed_from = state["last_id"]
    rejected_path = outdir / REJECTED
    # a crash between a batch and its checkpoint may have left rejected lines past the mark
    if rejected_path.exists():
        with open(rejected_path, "r+b") as fh:
            fh.truncate(state["rejected_bytes"])
    elif state["rejected_bytes"]:
        raise BackfillError(f"{REJECTED} is missing but the checkpoint counts lines in it")

    run = _counters()
    flushed = _counters()
    con = _open_ro(db)
    carry: datetime | None = _parse_time(state["carry_time"]) if state["carry_time"] else None
    batch: list[str] = []
    ids: list[int] = []
    bucket_of: tuple[str, int] | None = None  # (day, hour) of the open batch
    rejects: list[str] = []
    pending_carry = carry

    def flush(last_seen: int) -> None:
        nonlocal batch, ids, rejects
        if batch:
            when = datetime.strptime(f"{bucket_of[0]} {bucket_of[1]:02d}", "%Y-%m-%d %H").replace(
                tzinfo=UTC
            )  # type: ignore[index]
            key = staging_key("", TABLE, when, f"backfill-{ids[0]}-{ids[-1]}")
            path = outdir / key
            path.parent.mkdir(parents=True, exist_ok=True)
            body = gzip.compress(("\n".join(batch) + "\n").encode("utf-8"), mtime=0)
            _atomic_write(path, body)
            run["objects"] += 1
            run["staged_rows"] += len(batch)
        if rejects:
            with open(rejected_path, "ab") as fh:
                fh.write("".join(rejects).encode("utf-8"))
                fh.flush()
                os.fsync(fh.fileno())
            run["rejected"] += len(rejects)
        state["last_id"] = last_seen
        state["carry_time"] = pending_carry.isoformat() if pending_carry else None
        state["rejected_bytes"] = rejected_path.stat().st_size if rejected_path.exists() else 0
        for name in run:
            state[name] += run[name] - flushed[name]
            flushed[name] = run[name]
        _atomic_write(outdir / CHECKPOINT, json.dumps(state, sort_keys=True).encode("utf-8"))
        batch, ids, rejects = [], [], []

    last_seen = state["last_id"]
    try:
        for rid, text in _rows(con, state["last_id"], since, until):
            run["rows"] += 1
            try:
                event = json.loads(text)
                if not isinstance(event, dict):
                    raise ValueError("event_json is not a JSON object")
                stamp = event.get("timestamp_utc")
                when = _parse_time(stamp) if isinstance(stamp, str) else None
                if when is None:
                    when = pending_carry
                if when is None:
                    raise ValueError(
                        "no readable timestamp_utc and no earlier row to take a time from"
                    )
                row = row_from_event(event, label, now=when)
            except (ValueError, TypeError, RecursionError) as exc:
                rejects.append(
                    json.dumps({"id": rid, "reason": str(exc)[:200]}, sort_keys=True) + "\n"
                )
                last_seen = rid
                continue
            where = (when.strftime("%Y-%m-%d"), when.hour)
            if batch and (where != bucket_of or len(batch) >= batch_rows):
                flush(last_seen)
            pending_carry = when
            bucket_of = where
            batch.append(staged_line(row, label))
            ids.append(rid)
            last_seen = rid
        flush(last_seen)
    finally:
        con.close()
    return {
        "resumed_from_id": resumed_from,
        "last_id": state["last_id"],
        "this_run": run,
        "total": {k: state[k] for k in _counters()},
        "out": str(outdir),
    }


# ----------------------------------------------------------------------------- upload


def staged_files(out: str | Path) -> list[tuple[str, Path]]:
    """``(key relative to the staging prefix, file)`` of every staged object, sorted."""
    base = Path(out) / TABLE
    found = [p for p in base.rglob("*" + _SUFFIX) if p.is_file()] if base.is_dir() else []
    return sorted((p.relative_to(Path(out)).as_posix(), p) for p in found)


def upload(out: str | Path, store: Any, bucket: str, prefix: str = "") -> dict[str, Any]:
    """Put every staged object that the bucket does not hold; nothing is deleted or overwritten."""
    files = staged_files(out)
    if not files:
        raise BackfillError("nothing staged under --out (run stage first)")
    uploaded = skipped = 0
    for rel, path in files:
        key = prefix + rel
        try:
            store.head(bucket, key)
            skipped += 1
            continue
        except Exception as exc:  # only "no such key" means: put it
            if type(exc).__name__ != "NoSuchKey":
                raise BackfillError(f"HEAD {key}: {type(exc).__name__}") from None
        store.put(bucket, key, path.read_bytes())
        uploaded += 1
    return {
        "objects": len(files),
        "uploaded": uploaded,
        "skipped_existing": skipped,
        "bucket": bucket,
        "prefix": prefix,
    }


def open_store(env: Mapping[str, str] | None = None) -> Any:
    """The receiver's adapter and credential variable names (names only, values stay in the environment)."""
    from homelabnext.conform.adapters.s3 import make_object_store

    env = os.environ if env is None else env
    return make_object_store(
        bucket_prefix="",
        access_key_env=env.get("HNX_AA_S3_ACCESS_VAR", "HNX_AA_S3_ACCESS_KEY"),
        secret_key_env=env.get("HNX_AA_S3_SECRET_VAR", "HNX_AA_S3_SECRET_KEY"),
        region_env=env.get("HNX_AA_S3_REGION_VAR", "HNX_AA_S3_REGION"),
        allow_plaintext=env.get("HNX_AA_S3_ALLOW_PLAINTEXT", "") == "true",
    )


# ----------------------------------------------------------------------------- command line


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("plan", help="count the archive (read-only)")
    p.add_argument("--db", required=True)
    s = sub.add_parser("stage", help="write the batches into a local directory")
    s.add_argument("--db", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--batch-rows", type=int, default=DEFAULT_BATCH_ROWS)
    s.add_argument("--tlp", default="amber")
    s.add_argument("--since", help="only rows with timestamp_utc >= this (ISO 8601 UTC text)")
    s.add_argument("--until", help="only rows with timestamp_utc < this (ISO 8601 UTC text)")
    u = sub.add_parser("upload", help="put the staged objects into the staging bucket")
    u.add_argument("--out", required=True)
    u.add_argument("--bucket", required=True)
    u.add_argument("--prefix", default="")
    return ap


def main(argv: Sequence[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    try:
        if a.command == "plan":
            report = plan(a.db)
        elif a.command == "stage":
            report = stage(
                a.db, a.out, batch_rows=a.batch_rows, tlp=a.tlp, since=a.since, until=a.until
            )
        else:
            try:
                store = open_store()
            except Exception as exc:  # an unset variable, an unresolved endpoint, a bad URL
                raise BackfillError(f"object store: {type(exc).__name__}: {exc}") from None
            report = upload(a.out, store, a.bucket, a.prefix)
    except BackfillError as e:
        print(f"agent-audit-backfill: {e}", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
