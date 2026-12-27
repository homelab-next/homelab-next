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

One run takes pages from the saved mark until the walk ends or ``HNX_MI_MAX_PAGES`` are read.  Each
page is committed and only then is its mark saved, so a run that stops reads the page again, and a
row already stored (same content, hence same ``uid``) is not written twice.  A row is one version of
one indicator: a changed value, label or deletion is a new row.

Once a walk has ended and ``HNX_MI_FULL_WALK_DAYS`` have passed since the last one from the start,
the next run starts from the start again: what reaches the platform with an old time, or changes a
label without changing the record, is found then (the adapter's limits).  0 turns that off.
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
from homelabnext.lake.errors import LakeError
from homelabnext.lake.tables import load_schemas
from homelabnext.state import StateError, StateStore

NAMESPACE = "threat_intel"
TABLE = "indicators"
SOURCE = "threat_intel/indicators"
EXIT_OK, EXIT_FAILED, EXIT_REFUSED = 0, 1, 2


def row_of(indicator, now: float) -> dict:
    fields = (
        indicator.id,
        indicator.type,
        indicator.value,
        str(indicator.changed),
        str(indicator.deleted),
        str(indicator.actionable),
        indicator.tlp,
    )
    return {
        "uid": hashlib.sha256("\x1f".join(fields).encode()).hexdigest(),
        "time": datetime.fromtimestamp(now, UTC),
        "indicator_id": indicator.id,
        "type": indicator.type,
        "value": indicator.value,
        "changed_at": datetime.fromtimestamp(indicator.changed, UTC),
        "deleted": indicator.deleted,
        "actionable": indicator.actionable,
        "tlp": indicator.tlp,
        "source": "threat-intel",
    }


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
    saved = state.get("walk") or {}
    mark, began = saved.get("mark"), saved.get("began") or 0
    due = bool(full_walk_days) and not saved.get("more") and now - began >= full_walk_days * 86400
    if from_start or mark is None or due:
        mark, began = None, now
    counts = {"pages": 0, "rows": 0, "written": 0, "skipped": 0, "more": False}
    while counts["pages"] < max_pages:
        page = platform.changed_since(mark, limit=limit)
        rows = [row_of(i, now) for i in page.indicators]
        if rows:
            batch = hashlib.sha256("".join(sorted(r["uid"] for r in rows)).encode()).hexdigest()
            result = lake.write_batch(
                TABLE, rows, idempotency_key=batch, source=SOURCE, high_water=page.mark
            )
            counts["written"] += result.rows_written
        mark = page.mark
        state.put("walk", {"mark": mark, "began": began, "more": page.more})
        counts["pages"] += 1
        counts["rows"] += len(rows)
        counts["skipped"] += page.skipped
        counts["more"] = page.more
        if not page.more:
            break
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
