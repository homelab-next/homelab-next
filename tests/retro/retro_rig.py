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
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

from homelabnext.lake import FakeLake, load_schemas
from homelabnext.lake.errors import LakeError
from homelabnext.lake.tables import schema_from_json
from homelabnext.retro import tables
from homelabnext.retro.intel import Attribute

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


class FakeIntel:
    """The platform's reader: attributes per type (any order), a call log, newest first."""

    def __init__(self, page_size: int = 1000):
        self.attrs: dict[str, list[Attribute]] = {}
        self.calls: list[tuple] = []
        self.page_size = page_size

    def add(self, type_: str, id_: int, value: str, warning: str | None = None) -> None:
        self.attrs.setdefault(type_, []).append(Attribute(id_, type_, value, warning))

    def highest_id(self, type_):
        self.calls.append(("highest", type_))
        return max((a.id for a in self.attrs.get(type_, [])), default=0)

    def page(self, type_, page):
        self.calls.append(("page", type_, page))
        rows = sorted(self.attrs.get(type_, []), key=lambda a: -a.id)
        return rows[(page - 1) * self.page_size : page * self.page_size]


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
