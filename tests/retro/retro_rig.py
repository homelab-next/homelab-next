# SPDX-License-Identifier: Apache-2.0
"""Shared fakes for the retro job's tests: the in-memory lake with the four event tables and the
job's three tables, an engine wrapper that records every statement, a fake platform reader and a
clock.  Invented names only (host-a, example.com, 192.0.2.x, 198.51.100.x).

The in-memory lake knows no catalog or namespace, so the wrapper cuts the ``"readcat"."soc".`` and
``"writecat"."retro".`` prefixes off every statement; DDL is recorded and not run (the tables exist).
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from homelabnext.lake import FakeLake, load_schemas
from homelabnext.lake.errors import LakeError
from homelabnext.lake.tables import schema_from_json
from homelabnext.retro import tables
from homelabnext.retro.intel import Attribute, IntelReader

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "modules/lake-writer/roles/lake_writer/files/schemas"
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
READ, WRITE = "readcat", "writecat"
SHA = "a" * 64


def addr(*parts):
    """An address built at run time, so the file holds no private or public literal."""
    return ".".join(map(str, parts))


class Clock:
    """A clock that can be moved; ``step`` advances it on every read (to run a time budget out)."""

    def __init__(self, now: datetime = NOW, step: float = 0.0):
        self.now, self.step = now, timedelta(seconds=step)

    def __call__(self) -> datetime:
        t = self.now
        self.now += self.step
        return t


class FakeEngine:
    """The in-memory lake as the job's engine: ``query`` records every statement."""

    sql_dialect = "json-text"

    def __init__(self) -> None:
        s = load_schemas()
        self.fake = FakeLake(
            [
                s["dns_activity"],
                s["network_activity"],
                schema_from_json(json.loads((SCHEMAS / "http_activity.v1.json").read_text())),
                schema_from_json(json.loads((SCHEMAS / "file_activity.v1.json").read_text())),
                *(tables.schema(n) for n in tables.TABLES),
            ]
        )
        self.statements: list[tuple[str, dict]] = []
        self.deadlines: list[float] = []
        self.n = 0
        #: a callable ``(sql) -> list | None``; a list answers instead of the lake
        self.override = None
        #: raise a LakeError when this text is in a statement
        self.fail_on: str | None = None

    def query(self, sql, params=None):
        self.statements.append((sql, dict(params or {})))
        if self.fail_on and self.fail_on in sql:
            raise LakeError("the engine cancelled the statement past its deadline")
        if sql.startswith("CREATE"):
            return []
        if self.override is not None:
            got = self.override(sql)
            if got is not None:
                return got
        text = sql.replace(f'"{READ}"."soc".', "").replace(f'"{WRITE}"."retro".', "")
        text = re.sub(
            r'CAST\(ROW\((:p\d+)\) AS ROW\("ip" VARCHAR\)\)', r"json_object('ip', \1)", text
        )
        return self.fake.query(text, params)

    # -- reads of what is stored
    def rows(self, table: str) -> list[dict]:
        return self.fake.query(f'SELECT * FROM "{table}"')

    def selects(self) -> list[str]:
        return [q for q, _ in self.statements if q.lstrip().startswith("SELECT")]

    # -- events
    def _row(self, when, **cols):
        self.n += 1
        return {
            "uid": f"e{self.n}", "tlp": "red", "time": when, "class_uid": 1, "category_uid": 1,
            "activity_id": 1, "severity_id": 1, **cols,
        }  # fmt: skip

    def dns(self, when, name, src=None):
        src = src or addr(192, 0, 2, 10)
        self.fake.write_batch(
            "dns_activity",
            [self._row(when, query_hostname=name, src_endpoint={"ip": src})],
            idempotency_key=f"d{self.n}",
        )

    def net(self, when, src, dst):
        self.fake.write_batch(
            "network_activity",
            [self._row(when, src_endpoint={"ip": src}, dst_endpoint={"ip": dst})],
            idempotency_key=f"n{self.n}",
        )

    def http(self, when, url, host, src=None):
        src = src or addr(192, 0, 2, 10)
        self.fake.write_batch(
            "http_activity",
            [self._row(when, http_method="GET", url=url, host_name=host, src_endpoint={"ip": src})],
            idempotency_key=f"h{self.n}",
        )

    def file(self, when, sha, host="host-a"):
        self.fake.write_batch(
            "file_activity",
            [self._row(when, file_path="/tmp/x", file_hash_sha256=sha, host_name=host)],
            idempotency_key=f"f{self.n}",
        )


class _Reply:
    def __init__(self, doc):
        self.body = json.dumps(doc).encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n=-1):
        return self.body


class FakeIntel(IntelReader):
    """The real reader over a fake platform that answers its request body as the platform's
    attribute search does: ordered by ``order`` alone (ascending id without it; ``sort`` and
    ``direction`` mean nothing).  Holds attributes per type and logs the calls."""

    def __init__(self, page_size: int = 1000):
        super().__init__("https://intel.example.com", "k", "ca", opener=self._platform)
        self.attrs: dict[str, list[Attribute]] = {}
        self.calls: list[tuple] = []
        self.page_size = page_size
        self.ignore_order = False
        #: called with the number of the search before it is answered; may change what is held
        self.before: Callable[[int], None] | None = None
        #: (number of a search, the platform's whole reply) to answer it with instead
        self.broken: tuple[int, object] | None = None
        self.searches = 0

    def add(self, type_: str, id_: int, value: str, warning: str | None = None) -> None:
        self.attrs.setdefault(type_, []).append(Attribute(id_, type_, value, warning))

    def remove(self, type_: str, *ids: int) -> None:
        self.attrs[type_] = [a for a in self.attrs[type_] if a.id not in ids]

    def edit(self, type_: str, id_: int, value: str) -> None:
        self.attrs[type_] = [
            a._replace(value=value) if a.id == id_ else a for a in self.attrs[type_]
        ]

    def _platform(self, req, timeout=None):
        self.searches += 1
        if self.before:
            self.before(self.searches)
        if self.broken and self.broken[0] == self.searches:
            if isinstance(self.broken[1], Exception):
                raise self.broken[1]
            return _Reply(self.broken[1])
        body = json.loads(req.data)
        type_, limit, page = body["type"], body["limit"], body["page"]
        self.calls.append(("highest", type_) if limit == 2 else ("page", type_, page))
        order = "" if self.ignore_order else body.get("order", "")
        rows = sorted(
            self.attrs.get(type_, []), key=lambda a: a.id, reverse=order.endswith(" desc")
        )
        per = min(limit, self.page_size)
        return _Reply(
            {
                "response": {
                    "Attribute": [
                        {"id": str(a.id), "type": a.type, "value": a.value}
                        for a in rows[(page - 1) * per : page * per]
                    ]
                }
            }
        )


def write_settings(tmp_path: Path, *, retro: dict | None = None, **over) -> str:
    doc = {
        "lake": {
            "domain": "lab.test", "warehouse": "w", "catalog": WRITE, "read_catalog": READ,
            "credential_file": "unused",
        },
        "intel": {
            "url": "https://intel.example.com", "key_file": "unused", "ca_file": "unused",
            "types": ["domain", "hostname", "ip-src", "ip-dst", "sha256", "url"],
        },
        "state_dir": str(tmp_path / "state"),
        "retro": {"max_entities": 3, **(retro or {})},
    }  # fmt: skip
    doc.update(over)
    p = tmp_path / "retro.yml"
    p.write_text(yaml.safe_dump(doc))
    return str(p)
