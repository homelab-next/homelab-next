# SPDX-License-Identifier: Apache-2.0
"""Synthetic hunts for the query over ``endpoint_forensics.hunts``, the rows it has to answer with,
and the same query over those rows as one statement with no table, for a real engine.

``python -m tests.modules.endpoint_forensics_hunts_sample DIR`` writes ``query.sql``,
``query-empty.sql`` (a newest hunt with no rows) and ``expected.txt`` there."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from tests.modules.endpoint_forensics_module import MID, MODULE
from tests.modules.endpoint_forensics_script import FILES, load

SENDER = load("hunt_sample_sender", FILES / f"hnx_{MID}_lake.py")
QUERY = (MODULE / "queries" / "new-since-last-hunt.sql").read_text()
SINCE = "2026-01-01 00:00:00.000000 UTC"
#: the query's answer: change, client, the command or key line, the hunt and the one compared with
EXPECTED = [
    ("first-hunt", "C.5", "", "H.3", ""),
    ("gone", "C.1", "old", "H.3", "H.2"),
    ("gone", "C.1", "ssh-ed25519 AAAA moved-file", "H.3", "H.2"),
    ("machine-missing", "C.2", "", "H.2", ""),
    ("machine-missing", "C.3", "", "H.1", ""),
    ("new", "C.1", "added", "H.3", "H.2"),
    ("new", "C.1", "ssh-ed25519 AAAA added", "H.3", "H.2"),
    ("new", "C.1", "ssh-ed25519 AAAA moved-file", "H.3", "H.2"),
    ("new", "C.4", "more", "H.3", "H.1"),  # no rows in the hunt between: the last it was in
]


#: the answer when a newer hunt than all holds no rows
EXPECTED_EMPTY = [
    ("machine-missing", f"C.{n}", "", hunt, "")
    for n, hunt in ((1, "H.3"), (2, "H.2"), (3, "H.1"), (4, "H.3"), (5, "H.3"))
]
#: a key made of nothing: the sample's rows hold no secret
KEY = bytes(32)


def lines(hunt: int, client: str, source: str, *rows: dict) -> list[dict]:
    return [
        {"time": f"2026-03-0{hunt}T01:00:00Z", "hunt_started": f"2026-03-0{hunt}T00:00:00Z",
         "hunt_id": f"H.{hunt}", "artifact": "Linux.Example", "source": source, "category": "x",
         "client_id": client, "hostname": f"host-{client[-1]}", "row": row}
        for row in rows
    ]  # fmt: skip


def cron(hunt: int, client: str, *commands: str, mtime: str = "a") -> list[dict]:
    return lines(hunt, client, "CronTabs", *({"Command": c, "Mtime": mtime} for c in commands))


def keys(hunt: int, path: str, *names: str) -> list[dict]:
    content = "".join(f"ssh-ed25519 AAAA {n}\n" for n in names)
    return lines(hunt, "C.1", "SSHAuthorizedKeys", {"OSPath": path, "Content": content})


def files() -> dict[str, list[dict]]:
    """hunt id -> the lines of its results file."""
    a, b = "/root/.ssh/authorized_keys", "/home/u/.ssh/authorized_keys"
    one = [*cron(1, "C.1", "kept", "from-the-first"), *cron(1, "C.2", "kept"),
           *cron(1, "C.3", "kept"), *cron(1, "C.4", "kept")]  # fmt: skip
    two = [*cron(2, "C.1", "kept", "old"), *cron(2, "C.2", "kept"),
           *keys(2, a, "first", "second", "moved-file")]  # fmt: skip
    # the mtime changed, two key lines changed places, one went to another file
    three = [*cron(3, "C.1", "kept", "added", mtime="b"), *keys(3, a, "second", "first", "added"),
             *keys(3, b, "moved-file"), *cron(3, "C.4", "kept", "more"),
             *cron(3, "C.5", "kept")]  # fmt: skip
    return {"H.1": one, "H.2": two, "H.3": three}


def half_sent() -> list[dict]:
    """The rows of a newer hunt whose sending has not finished: the query must not see them."""
    data = "".join(json.dumps(x) + "\n" for x in cron(4, "C.1", "half")).encode()
    return SENDER.rows_of("H.4", data, lambda: KEY)[0]


def empty_hunt(day: int, hour: int = 0) -> dict:
    """The one row of a hunt that read nothing."""
    at = datetime(2026, 3, day, hour, tzinfo=UTC)
    return SENDER.sent_row(f"H.empty{day}", at, at)


def rows(newest_is_empty: bool = False) -> list[dict]:
    """The table's rows, made by the sender from those files, the half-sent ones, and a hunt with
    no rows: between the second and the third, or newer than all."""
    out = []
    for hunt, found in files().items():
        data = "".join(json.dumps(x) + "\n" for x in found).encode()
        made, bad = SENDER.rows_of(hunt, data, lambda: KEY)
        assert not bad
        at = max(r["time"] for r in made)
        out += [*made, SENDER.sent_row(hunt, at, at)]
    empty = empty_hunt(5) if newest_is_empty else empty_hunt(2, 12)
    return [*out, empty, *half_sent()]


def answer(found: list[dict]) -> list[tuple]:
    """A query's rows in the shape of :data:`EXPECTED`."""
    out = []
    for r in found:
        data = json.loads(r["data"] or "{}")
        what = data.get("Command") or data.get("Line") or ""
        out.append((r["change"], r["client_id"], what, r["hunt_id"], r["compared_with"]))
    return sorted(out)


def _text(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _time(value) -> str:
    return f"TIMESTAMP '{value:%Y-%m-%d %H:%M:%S}.000000 UTC'"


def statement(newest_is_empty: bool = False) -> str:
    """The query with the table's place taken by a ``VALUES`` list of the rows."""
    columns = ("client_id", "time", "hunt_id", "hostname", "artifact", "source", "item", "path",
               "data")  # fmt: skip
    values = ",\n".join(
        "(" + ", ".join(_time(r[c]) if c == "time" else _text(r[c]) for c in columns) + ")"
        for r in rows(newest_is_empty)
    )
    body = "\n".join(x for x in QUERY.splitlines() if not x.startswith("--"))
    assert body.startswith("WITH sent AS (") and body.count(":since") == 2
    table = f"WITH hunts ({', '.join(columns)}) AS (\nVALUES\n{values}\n),\n"
    return table + body.removeprefix("WITH ").replace(":since", f"TIMESTAMP '{SINCE}'") + "\n"


def main(folder: str) -> None:
    out = Path(folder)
    (out / "query.sql").write_text(statement(), encoding="utf-8")
    (out / "query-empty.sql").write_text(statement(True), encoding="utf-8")
    head = ("change", "client_id", "command or key line", "hunt_id", "compared_with")

    def table(expected):
        return "".join("\t".join(r) + "\n" for r in (head, *expected))

    note = (f"# query.sql: {len(EXPECTED)} rows, in any order.  The engine also returns hostname "
            "(host-N for C.N), artifact, source, path, data (JSON holding the command or line) and "
            "last_seen (for machine-missing: C.2 2026-03-02, C.3 2026-03-01).\n")  # fmt: skip
    empty = f"\n# query-empty.sql: {len(EXPECTED_EMPTY)} rows, in any order.\n"
    (out / "expected.txt").write_text(
        note + table(EXPECTED) + empty + table(EXPECTED_EMPTY), encoding="utf-8"
    )
    print(f"{len(rows())} rows, statement of {len(statement())} characters")


if __name__ == "__main__":
    main(sys.argv[1])
