# SPDX-License-Identifier: Apache-2.0
"""``hnx honeytokens drill``, the lake's part (ADR-0047 decision 10): the positive control of
:mod:`~homelabnext.honeytokens.lake` against a fake lake.

Throw-away tokens are "planted" in one column of a fake table and copied into others.  Each copy
must be found, the planted row must not, a cut read must not read as clean, and no statement may
carry a value, a digest or the key.
"""

from __future__ import annotations

import datetime
import json
import secrets
from typing import Any

from homelabnext import honeytokens as ht
from homelabnext.events.envelope import validate_event

from . import lake
from .collect import events_of


def drill_lake(store: Any) -> dict[str, bool]:
    """Run the lake's drill with its throw-away values in ``store``: ``{check: passed}``."""
    zone = "canary.example.com"
    records = [ht.new(store, k, "lake-row", "soc.planted:note", zone=zone) for k in ht.KINDS]
    cred, host, decoy = (store.read(r["secret"].removeprefix("secret:")) for r in records)
    field = json.loads(decoy)["asset_tag"]
    key = secrets.token_hex(32)
    digests = ht.digest_set(records, store, key.encode(), "lake")
    detector = _detector(key, zone, digests)
    rows = {
        '"soc"."planted" "note"': [cred, host, field],
        '"soc"."planted" "other"': [f"use {cred} to sign in"],
        '"soc"."seen" "query"': [f"lookup {host}", "nothing here"],
        '"soc"."seen" "owner"': [field],
    }
    sent: list[str] = []

    def read(sql: str, most: int):
        sent.append(sql)
        column = sql.split("CAST(", 1)[1].split(" AS ", 1)[0]
        table = sql.split('FROM "lake".', 1)[1].split(" ", 1)[0]
        values = rows.get(f"{table} {column}", [])
        return [{"v": v} for v in values[:most]], len(values) > most

    until = datetime.datetime(2026, 1, 2, tzinfo=datetime.UTC)
    start = until - datetime.timedelta(days=1)
    since = {"soc.planted": start, "soc.seen": start}
    window = {"catalog": "lake", "since": since, "until": until}
    tables = lake.tables_of(
        [
            {"table": "soc.planted", "columns": ["note", "other"]},
            {"table": "soc.seen", "columns": ["query", "owner"]},
        ]
    )
    own = lake.planted(records)
    found, problems, _ = lake.scan(read, detector, tables, own, **window)
    ids = [r["id"] for r in records]
    checks = {
        "credential-in-another-column": ("soc.planted", ids[0]) in found,
        "hostname-in-another-table": ("soc.seen", ids[1]) in found,
        "record-field": ("soc.seen", ids[2]) in found,
        "planted-row-is-quiet": set(found)
        == {("soc.planted", ids[0]), ("soc.seen", ids[1]), ("soc.seen", ids[2])},
        "clean-read": not problems,
        "cut-is-not-clean": bool(lake.scan(read, detector, tables, own, max_values=1, **window)[1]),
    }
    events = [
        e
        for (table, token), kind in found.items()
        for e in events_of(lake.trip_record(table, token, kind, "2026-01-02T00:00:00Z"))
    ]
    for e in events:
        validate_event(e)
    checks["events"] = len(events) == 3
    text = "".join(sent) + json.dumps(events)
    secret_words = [cred, host, field, key, *(d["digest"] for d in digests["digests"])]
    checks["no-value-sent"] = not any(w in text for w in secret_words)
    return checks


def _detector(key: str, zone: str, digests: dict[str, Any]) -> lake.Decoys:
    store = {"key": key, "set": json.dumps(digests)}
    cfg = {"digest_key": "secret:key", "digests": "secret:set", "canary_zone": zone}
    return lake.detector(cfg, type("S", (), {"read": lambda _, name: store[name]})())
