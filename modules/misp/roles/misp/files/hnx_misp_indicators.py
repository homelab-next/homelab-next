#!/opt/hnx/current/bin/python
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: misp-indicators
#   kind: job
#   purpose: Append the threat-intel platform's indicators changed since the saved mark to threat_intel.indicators, through the threat-intel adapter and the lake library, commit then checkpoint.
#   owner: platform
#   trigger: [timer:misp/hnx-misp-indicators, role:misp]
#   inputs: "run [--from-start]; environment HNX_MI_* and HNX_SECRET_*, the endpoints HNX_ENDPOINT_THREAT_INTEL, HNX_ENDPOINT_LAKE_QUERY and HNX_ENDPOINT_LAKE_CATALOG; runs under the hnx runtime release python"
#   outputs: rows written through LakeClient.write_batch; the mark in the state directory; one JSON line of counts on stdout, never a value, a key or a reply's text
#   installs_to: /usr/local/libexec/homelabnext/hnx-misp-indicators
#   exit:
#     "0": the pages of this run are committed
#     "1": the platform or the lake failed, or the saved mark was refused (run with --from-start)
#     "2": refused before anything was read (a missing or malformed setting)
"""The indicator job: threat-intel platform to ``threat_intel.indicators``.

A row is one state of one indicator, and the table is only appended to.  Each row carries ``seq``,
higher than every earlier row of its ``indicator_id``: **the row with the highest ``seq`` is the
indicator's state.**  Before a page is written the latest row of each of its indicators is read,
and a row is appended only where the state differs from it, so a page read again writes nothing and
a state that comes back (a label loosened and tightened again) is a new row.  ``uid`` is the hash of
the state and of the ``uid`` of the row it replaces.

Two marks are kept.  Each run first takes pages from the *changes* mark, so what is new is stored
first, and spends the pages left (``HNX_MI_MAX_PAGES`` in all) on a *full* walk from the start,
when one is in progress or ``HNX_MI_FULL_WALK_DAYS`` have passed since the last began: what
reaches the platform with an old time, or changes a label without changing the record, is found
then (the adapter's limits).  0 turns it off.  Each page is committed and only then is its mark
saved.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from conformance.protocols.threat_intel import InvalidMark, ThreatIntelError
from homelabnext import tlp
from homelabnext.lake.errors import LakeError
from homelabnext.lake.tables import load_schemas
from homelabnext.state import StateError, StateStore

NAMESPACE = "threat_intel"
TABLE = "indicators"
SOURCE = "threat_intel/indicators"
EXIT_OK, EXIT_FAILED, EXIT_REFUSED = 0, 1, 2


#: what makes one state of an indicator differ from another
STATE = ("type", "value", "changed_at", "deleted", "actionable", "tlp")
#: the most ids one read of the table names
READ_CHUNK = 500


def state_of(indicator) -> dict:
    return {
        "type": indicator.type,
        "value": indicator.value,
        "changed_at": datetime.fromtimestamp(indicator.changed, UTC),
        "deleted": indicator.deleted,
        "actionable": indicator.actionable,
        "tlp": indicator.tlp,
    }


def latest_rows(lake, ids) -> dict:
    """``indicator_id`` -> the stored row with its highest ``seq``."""
    ids, out = sorted(set(ids)), {}
    columns = ", ".join(("indicator_id", "uid", "seq", *STATE))
    for start in range(0, len(ids), READ_CHUNK):
        chunk = ids[start : start + READ_CHUNK]
        names = ", ".join(f":i{n}" for n in range(len(chunk)))
        for row in lake.query(
            f"SELECT {columns} FROM (SELECT {columns}, row_number() OVER "
            f"(PARTITION BY indicator_id ORDER BY seq DESC) AS n FROM {TABLE} "
            f"WHERE indicator_id IN ({names})) AS latest WHERE n = 1",
            {f"i{n}": value for n, value in enumerate(chunk)},
        ):
            out[row["indicator_id"]] = row
    return out


def _siblings(ident: str) -> tuple[str, ...]:
    """The ids of the two parts an attribute can have (``<uuid>:0`` and ``<uuid>:1``)."""
    record, sep, part = ident.rpartition(":")
    return (f"{record}:0", f"{record}:1") if sep and part in ("0", "1") else ()


def _states(indicators, latest) -> list[tuple[str, dict]]:
    """``(indicator_id, state)`` of a page, and the withdrawal of a stored part its attribute no
    longer has (its type or value changed from two parts to one)."""
    out = [(i.id, state_of(i)) for i in indicators]
    present = {i.id for i in indicators}
    for ident, state in list(out):
        for other in _siblings(ident):
            old = latest.get(other)
            if other in present or old is None or old["deleted"]:
                continue
            present.add(other)
            gone = {name: old[name] for name in STATE}
            gone.update(
                changed_at=state["changed_at"],
                deleted=True,
                tlp=str(max(tlp.read(old["tlp"]), tlp.read(state["tlp"]))),
            )
            out.append((other, gone))
    return out


def rows_to_append(lake, indicators, now: float) -> list[dict]:
    """The rows of one page that change what the table says, in the order given."""
    wanted = [i.id for i in indicators]
    latest = latest_rows(lake, [*wanted, *(s for i in wanted for s in _siblings(i))])
    rows = []
    for ident, state in _states(indicators, latest):
        old = latest.get(ident)
        if old is not None and all(old[name] == state[name] for name in STATE):
            continue
        fields = [ident, "" if old is None else old["uid"]]
        fields += [str(state[name]) for name in STATE]
        row = {
            "uid": hashlib.sha256("\x1f".join(fields).encode()).hexdigest(),
            "seq": max(int(now * 1_000_000), 0 if old is None else old["seq"] + 1),
            "time": datetime.fromtimestamp(now, UTC),
            "indicator_id": ident,
            "source": "threat-intel",
            **state,
        }
        latest[ident] = row
        rows.append(row)
    return rows


def _walk(platform, lake, mark, *, now, limit, pages, counts, keep) -> tuple[str | None, bool]:
    """Up to ``pages`` pages from ``mark``; ``keep(mark, more)`` saves after each commit."""
    more = True
    while more and pages > counts["pages"]:
        page = platform.changed_since(mark, limit=limit)
        rows = rows_to_append(lake, page.indicators, now)
        if rows:
            batch = hashlib.sha256("".join(sorted(r["uid"] for r in rows)).encode()).hexdigest()
            result = lake.write_batch(
                TABLE, rows, idempotency_key=batch, source=SOURCE, high_water=page.mark
            )
            counts["written"] += result.rows_written
        mark, more = page.mark, page.more
        keep(mark, more)
        counts["pages"] += 1
        counts["rows"] += len(page.indicators)
        counts["skipped"] += page.skipped
    return mark, more


def ingest(
    platform,
    lake,
    state: StateStore,
    *,
    clock=time.time,
    from_start: bool = False,
    full_walk_days: int = 7,
    limit: int = 1000,
    max_pages: int = 200,
) -> dict:
    """One run; returns its counts.  ``lake`` is a ``LakeClient`` of the threat_intel namespace."""
    now = clock()
    saved = {} if from_start else state.get("walk") or {}
    walk = {
        "mark": saved.get("mark"),
        "full": saved.get("full"),  # {"mark": ...} while a walk from the start is under way
        "full_began": saved.get("full_began"),
    }
    if walk["mark"] is None:  # the first run: the changes walk is itself from the start
        walk.update(full=None, full_began=now)
    counts = {"pages": 0, "rows": 0, "written": 0, "skipped": 0, "more": False, "full_more": False}

    def keep_changes(mark, _more):
        walk["mark"] = mark
        state.put("walk", walk)

    def keep_full(mark, more):
        walk["full"] = {"mark": mark} if more else None
        state.put("walk", walk)

    options = {"now": now, "limit": limit, "pages": max_pages, "counts": counts}
    _, counts["more"] = _walk(platform, lake, walk["mark"], keep=keep_changes, **options)
    due = bool(full_walk_days) and now - (walk["full_began"] or 0) >= full_walk_days * 86400
    if walk["full"] is None and due:
        walk.update(full={"mark": None}, full_began=now)
    if walk["full"] is not None and counts["pages"] < max_pages:
        _walk(platform, lake, walk["full"]["mark"], keep=keep_full, **options)
    counts["full_more"] = walk["full"] is not None
    return counts


def _setting(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, "") or default
    if value is None:
        raise ValueError(f"{name} is not set")
    return value


def _open(schema_dir: str):
    from homelabnext.conform.adapters.lake import make_lake
    from homelabnext.conform.adapters.threat_intel import make

    honour = _setting("HNX_MI_HONOUR_ITEM_LABELS", "false")
    if honour not in ("true", "false"):
        raise ValueError("HNX_MI_HONOUR_ITEM_LABELS is true or false")
    platform = make(
        credential=_setting("HNX_MI_CREDENTIAL"),
        ca_file=os.environ.get("HNX_MI_CA_FILE") or None,
        declared_tlp=_setting("HNX_MI_DECLARED_TLP", "red"),
        honour_item_labels=honour == "true",
        max_second=int(_setting("HNX_MI_MAX_SECOND", "10000")),
    )
    lake = make_lake(
        namespace=NAMESPACE,
        schemas=list(load_schemas(schema_dir).values()),
        ensure=True,
        domain=_setting("HNX_MI_DOMAIN", "unused"),
        warehouse=_setting("HNX_MI_LAKE_WAREHOUSE"),
        user=_setting("HNX_MI_LAKE_USER"),
        credential=_setting("HNX_MI_LAKE_CREDENTIAL"),
        catalog_credential=os.environ.get("HNX_MI_CATALOG_CREDENTIAL") or None,
        ca_file=os.environ.get("HNX_MI_LAKE_CA_FILE") or None,
    )
    return platform, lake


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="threat-intel indicators into the lake")
    parser.add_argument("command", choices=["run"])
    parser.add_argument("--from-start", action="store_true", help="forget the saved mark")
    args = parser.parse_args(argv)
    try:
        state = StateStore(Path(_setting("HNX_MI_STATE_DIR")) / "indicators.json", quarantine=False)
        options = {
            "full_walk_days": int(_setting("HNX_MI_FULL_WALK_DAYS", "7")),
            "max_pages": int(_setting("HNX_MI_MAX_PAGES", "200")),
        }
        platform, lake = _open(_setting("HNX_MI_SCHEMA_DIR"))
    except LakeError as exc:
        print(f"misp-indicators: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_FAILED
    except (LookupError, ValueError) as exc:  # names a setting, never its value
        print(f"misp-indicators: refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    try:
        counts = ingest(platform, lake, state, from_start=args.from_start, **options)
    except InvalidMark:
        print("misp-indicators: the saved mark was refused; run with --from-start", file=sys.stderr)
        return EXIT_FAILED
    except (ThreatIntelError, LakeError, StateError) as exc:
        print(f"misp-indicators: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_FAILED
    print(json.dumps(counts, sort_keys=True))
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
