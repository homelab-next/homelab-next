#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: misp-audit-export
#   kind: tool
#   purpose: Append the threat-intel platform's new audit-log rows to a JSON-lines file a SIEM agent tails (who changed what), reading the database read-only and keeping bulk feed imports to one summary line per run.
#   owner: platform
#   trigger: [timer:misp/hnx-misp-audit-export, role:misp]
#   installs_to: /usr/local/libexec/homelabnext/hnx-misp-audit-export
#   inputs: "--compose-file FILE --state FILE --out FILE [--bulk ACTION:MODEL[:UID,UID]]... [--batch-rows N] [--max-rows N] [--backfill] [--textfile FILE --textfile-owner USER]; runs docker compose exec in the database container, whose own environment holds the account (nothing secret is read or logged here)"
#   outputs: "JSON lines appended to --out (fsynced before the state moves); the state file (atomic rename, 0600); optional textfile metrics; a few lines on stdout; a reason on stderr (never a credential)"
#   exit:
#     "0": 'the run finished (rows may remain: the next run continues) or this was the first run, which only seeds the state'
#     "1": 'the database could not be read or its answer was malformed, or the audit table was found reset (state restarted from the table''s first row; the next run exports)'
#     "2": 'usage error, unsafe path or an unreadable state file'
"""Export the audit-log table of the threat-intel platform to a file a SIEM agent tails.

Design, in the order the pitfalls of an earlier exporter taught it:

* Each row's JSON object is selected as ``HEX(...)``, one row per line. The database client's batch
  mode escapes backslashes a second time (breaking JSON), ``--raw`` then breaks on raw newlines in a
  field, and ``JSON_ARRAYAGG`` is cut at ``group_concat_max_len``; hex has no characters any layer
  rewrites, so one line is one row whatever a title holds.
* The query is a SELECT in a read-only, time-bounded session. ``change`` (which can hold secrets such
  as an API key change) is never selected, only whether it is present.
* The state (the last exported id) moves only after the lines are flushed and fsynced and is replaced
  atomically: a crash can repeat lines, never lose them.
* A table found reset (its highest id below the state, or a different row at the state's id) is said
  loudly; the state restarts at 0 and the run fails once, so nothing is skipped (lines may repeat).
"""

from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import pwd
import re
import subprocess
import sys
import time
from pathlib import Path

SOURCE = "misp-audit"
STATE_VERSION = 1
HEXLINE = re.compile(r"^(?:[0-9A-Fa-f]{2})+\Z")
BULK_ENTRY = re.compile(r"^([A-Za-z_]{1,20}):([A-Za-z0-9_]{1,80})(?::([0-9]+(?:,[0-9]+)*))?\Z")
CREATED = re.compile(r"^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d):(\d\d)(?:\.\d+)?\Z")
# the account is the database container's own (MYSQL_USER, MYSQL_PASSWORD, MYSQL_DATABASE in its
# environment): the shell runs inside the container and the password never leaves it
CLIENT_SH = (
    'MYSQL_PWD="$MYSQL_PASSWORD" exec mariadb --user="$MYSQL_USER" --batch --skip-column-names '
    '--default-character-set=utf8mb4 "$MYSQL_DATABASE"'
)
PREAMBLE = "SET SESSION TRANSACTION READ ONLY; SET SESSION max_statement_time=120;\n"
FIELDS = (
    "misp_id",
    "misp_created",
    "misp_user_id",
    "misp_org_id",
    "misp_authkey_id",
    "misp_ip",
    "misp_request_type",
    "misp_request_id",
    "misp_action",
    "misp_model",
    "misp_model_id",
    "misp_model_title",
    "misp_event_id",
)
OBJECT_SQL = (
    "JSON_OBJECT("
    "'misp_id', id, "
    "'misp_created', DATE_FORMAT(created, '%Y-%m-%d %H:%i:%s'), "
    "'misp_user_id', user_id, 'misp_org_id', org_id, 'misp_authkey_id', authkey_id, "
    "'misp_ip', INET6_NTOA(ip), "
    "'misp_request_type', request_type, 'misp_request_id', request_id, "
    "'misp_action', action, 'misp_model', model, 'misp_model_id', model_id, "
    "'misp_model_title', model_title, 'misp_event_id', event_id, "
    "'misp_change_present', IF(`change` IS NOT NULL AND LENGTH(`change`) > 0, 1, 0))"
)


class Failure(Exception):
    """A run that must exit 1 (the reason is printed, never a credential)."""


class Usage(Exception):
    """A run that must exit 2."""


def parse_bulk(entries: list[str]) -> list[tuple[str, str, frozenset[int] | None]]:
    out = []
    for e in entries:
        m = BULK_ENTRY.match(e)
        if not m:
            raise Usage(f"--bulk {e!r}: expected ACTION:MODEL or ACTION:MODEL:UID,UID")
        users = frozenset(int(u) for u in m.group(3).split(",")) if m.group(3) else None
        out.append((m.group(1), m.group(2), users))
    return out


def is_bulk(row: dict, bulk: list) -> bool:
    return any(
        row["misp_action"] == a
        and row["misp_model"] == m
        and (u is None or row["misp_user_id"] in u)
        for a, m, u in bulk
    )


def rfc3339(raw: str) -> str:
    """The database's datetime (the server runs UTC) as RFC 3339 UTC."""
    m = CREATED.match(raw)
    if not m:
        raise Failure(f"an unreadable created value {raw[:40]!r}")
    return "{}-{}-{}T{}:{}:{}Z".format(*m.groups())


class Db:
    def __init__(self, docker: str, compose: str, timeout: int = 300):
        self.argv = [docker, "compose", "-f", compose, "exec", "-T", "db", "sh", "-c", CLIENT_SH]
        self.timeout = timeout

    def query(self, select: str) -> list[str]:
        """Run one SELECT (the statement on standard input, never an argument)."""
        try:
            p = subprocess.run(
                self.argv,
                input=(PREAMBLE + select + ";\n").encode(),
                capture_output=True,
                timeout=self.timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            raise Failure(f"the database client did not run: {type(e).__name__}") from None
        if p.returncode != 0:
            reason = p.stderr.decode("utf-8", "replace").strip().splitlines()[-1:] or ["no message"]
            raise Failure(f"the database client failed ({p.returncode}): {reason[0][:300]}")
        return [ln for ln in p.stdout.decode("utf-8", "replace").split("\n") if ln.strip()]

    def head(self, last_id: int) -> tuple[int, str | None]:
        """The table's highest id, and the created value of the row at ``last_id`` (None: no such row)."""
        sql = (
            "SELECT COALESCE(MAX(id), 0), (SELECT DATE_FORMAT(created, '%Y-%m-%d %H:%i:%s') "
            f"FROM audit_logs WHERE id = {int(last_id)}) FROM audit_logs"
        )
        lines = self.query(sql)
        if len(lines) != 1:
            raise Failure("the highest-id query returned an unexpected answer")
        a, _, b = lines[0].partition("\t")
        if not a.strip().isdigit():
            raise Failure("the highest id is not a number")
        return int(a), (None if b.strip() in ("", "NULL") else b.strip())

    def batch(self, after: int, limit: int) -> list[dict]:
        sql = f"SELECT HEX(CONVERT({OBJECT_SQL} USING utf8mb4)) FROM audit_logs WHERE id > {int(after)} ORDER BY id LIMIT {int(limit)}"
        rows = []
        for line in self.query(sql):
            line = line.strip()
            if not HEXLINE.match(line):
                raise Failure("a row did not come back as hex (a truncated or rewritten answer)")
            try:
                obj = json.loads(bytes.fromhex(line).decode("utf-8", "replace"), strict=False)
            except ValueError:
                raise Failure("a row's JSON did not parse") from None
            if not isinstance(obj, dict) or not isinstance(obj.get("misp_id"), int):
                raise Failure("a row has no numeric id")
            rows.append(obj)
        ids = [r["misp_id"] for r in rows]
        if ids != sorted(set(ids)) or any(i <= after for i in ids):
            raise Failure("the rows came back out of order")
        return rows


def fsync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_atomic(path: Path, data: bytes, mode: int, owner: str | None = None) -> None:
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    try:
        with os.fdopen(fd, "wb") as f:
            os.fchmod(f.fileno(), mode)
            if owner:
                os.fchown(f.fileno(), pwd.getpwnam(owner).pw_uid, -1)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    fsync_dir(path.parent)


def load_state(path: Path) -> dict | None:
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return None
    try:
        st = json.loads(raw)
        if not isinstance(st, dict) or type(st.get("last_id")) is not int or st["last_id"] < 0:
            raise ValueError
    except ValueError:
        raise Usage(
            f"the state file {path} is unreadable; fix or remove it (a removed state seeds at the current end)"
        ) from None
    return st


def save_state(path: Path, last_id: int, last_created: str | None) -> None:
    body = {"version": STATE_VERSION, "last_id": last_id, "last_created": last_created}
    write_atomic(path, (json.dumps(body, sort_keys=True) + "\n").encode(), 0o600)


def append_lines(out: Path, lines: list[dict]) -> None:
    """Append and make durable: the state may move only after this returns."""
    if not lines:
        return
    # ensure_ascii: a reader that splits on U+2028 or U+0085 can never cut one record in two
    data = "".join(
        json.dumps(x, ensure_ascii=True, separators=(",", ":")) + "\n" for x in lines
    ).encode()
    fd = os.open(out, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o640)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)


def row_line(obj: dict) -> dict:
    """The row as written: a fixed set of names, never ``change``."""
    line = {"hnx_source": SOURCE}
    for k in FIELDS:
        line[k] = obj.get(k)
    line["misp_created"] = rfc3339(str(obj.get("misp_created", "")))
    line["misp_change_present"] = bool(obj.get("misp_change_present"))
    return line


def write_metrics(
    path: Path, owner: str, now: float, last_id: int, remaining: int, rows: int
) -> None:
    text = (
        "# HELP hnx_misp_audit_export_last_success_timestamp_seconds Unix time of the last finished export run.\n"
        "# TYPE hnx_misp_audit_export_last_success_timestamp_seconds gauge\n"
        f"hnx_misp_audit_export_last_success_timestamp_seconds {int(now)}\n"
        "# HELP hnx_misp_audit_export_last_id The highest audit-log id exported.\n"
        "# TYPE hnx_misp_audit_export_last_id gauge\n"
        f"hnx_misp_audit_export_last_id {last_id}\n"
        "# HELP hnx_misp_audit_export_ids_remaining Ids between the export and the table's highest id.\n"
        "# TYPE hnx_misp_audit_export_ids_remaining gauge\n"
        f"hnx_misp_audit_export_ids_remaining {remaining}\n"
        "# HELP hnx_misp_audit_export_rows_last_run Table rows read by the last run.\n"
        "# TYPE hnx_misp_audit_export_rows_last_run gauge\n"
        f"hnx_misp_audit_export_rows_last_run {rows}\n"
    )
    write_atomic(path, text.encode(), 0o644, owner)


def export(args: argparse.Namespace, db: Db) -> int:
    state_path, out = Path(args.state), Path(args.out)
    bulk = parse_bulk(args.bulk)
    state = load_state(state_path)
    last_id = state["last_id"] if state else 0
    max_id, at_last = db.head(last_id)

    if state is None:
        start = 0 if args.backfill else max_id
        save_state(state_path, start, None if args.backfill else db.head(max_id)[1])
        what = (
            "backfilling from the first row"
            if args.backfill
            else f"starting at the current end, id {max_id}"
        )
        print(f"misp-audit-export: first run, {what}")
        if not args.backfill:
            return 0
        last_id, state = 0, {"last_id": 0, "last_created": None}
        max_id, at_last = db.head(0)

    wanted = state.get("last_created")
    if max_id < last_id or (last_id > 0 and at_last is not None and wanted and at_last != wanted):
        save_state(state_path, 0, None)
        print(
            f"misp-audit-export: THE AUDIT TABLE WAS RESET (highest id {max_id}, state {last_id}); "
            "restarting from its first row, so lines may repeat but none are skipped; the next run exports",
            file=sys.stderr,
        )
        return 1

    summaries: dict[tuple, dict] = {}
    done, last_created = 0, wanted
    while done < args.max_rows and last_id < max_id:
        rows = db.batch(last_id, min(args.batch_rows, args.max_rows - done))
        if not rows:
            break
        singles = []
        for obj in rows:
            line = row_line(obj)
            if is_bulk(line, bulk):
                key = (line["misp_action"], line["misp_model"], line["misp_user_id"])
                s = summaries.get(key)
                if s is None:
                    summaries[key] = {"count": 1, "first": line["misp_id"], "last": line["misp_id"],
                                      "first_created": line["misp_created"], "last_created": line["misp_created"]}  # fmt: skip
                else:
                    s.update(
                        count=s["count"] + 1,
                        last=line["misp_id"],
                        last_created=line["misp_created"],
                    )
            else:
                singles.append(line)
        append_lines(out, singles)
        last_id = rows[-1]["misp_id"]
        last_created = str(rows[-1]["misp_created"])
        done += len(rows)

    append_lines(
        out,
        [
            {
                "hnx_source": SOURCE,
                "misp_summary": True,
                "misp_action": a,
                "misp_model": m,
                "misp_user_id": u,
                "misp_count": s["count"],
                "misp_first_id": s["first"],
                "misp_last_id": s["last"],
                "misp_first_created": s["first_created"],
                "misp_created": s["last_created"],
            }
            for (a, m, u), s in sorted(summaries.items(), key=lambda kv: kv[1]["first"])
        ],
    )
    if done:
        save_state(state_path, last_id, last_created)  # only now: the lines above are on disk
    remaining = max(max_id - last_id, 0)
    print(
        f"misp-audit-export: read {done} rows, last id {last_id}, {len(summaries)} bulk summaries"
    )
    if remaining:
        print(
            f"misp-audit-export: more remain (up to {remaining} ids behind); the next run continues"
        )
    if args.textfile:
        write_metrics(
            Path(args.textfile), args.textfile_owner, time.time(), last_id, remaining, done
        )
    return 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--compose-file", required=True)
    p.add_argument("--state", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--bulk", action="append", default=[], metavar="ACTION:MODEL[:UID,UID]")
    p.add_argument("--batch-rows", type=int, default=2000)
    p.add_argument("--max-rows", type=int, default=100000)
    p.add_argument(
        "--backfill", action="store_true", help="on the first run, start at the table's first row"
    )
    p.add_argument("--textfile")
    p.add_argument("--textfile-owner", default="root")
    p.add_argument("--docker", default="docker")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if not (1 <= args.batch_rows <= 20000 and 1 <= args.max_rows <= 10_000_000):
            raise Usage("--batch-rows 1..20000 and --max-rows 1..10000000")
        for name in ("state", "out", "compose_file"):
            if not os.path.isabs(getattr(args, name)):
                raise Usage(f"--{name.replace('_', '-')} must be an absolute path")
        lock = os.open(args.state + ".lock", os.O_WRONLY | os.O_CREAT, 0o600)
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print("misp-audit-export: another run holds the lock; nothing done")
            return 0
        try:
            return export(args, Db(args.docker, args.compose_file))
        finally:
            os.close(lock)
    except Usage as e:
        print(f"misp-audit-export: {e}", file=sys.stderr)
        return 2
    except Failure as e:
        print(f"misp-audit-export: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
