# SPDX-License-Identifier: Apache-2.0
"""``hnx retro``: re-check the lake's old events for indicators that arrived later.

``sweep --config FILE --indicators-file F [--ignore-file F] [--days N] [--span-days N] [--now T] [--json]``
    read the lake (read-only, as its own login) for the values in F and print what it holds.
    Stores nothing, notifies no one.  One value a line (a domain, an address, a SHA-256 or an
    http(s) URL); ``#`` starts a comment.  Values that are not searched are listed with the reason.

Settings (YAML or JSON): ``lake`` as the risk scorer's (domain, warehouse, catalog, credential_file,
optional read_catalog, user, ca_file, namespace) and an optional ``retro`` section: ``lookback_days``
(default 30, at most 365), ``span_days``, ``max_rows``, ``batch_size``, ``ignore_domains``,
``ignore_networks``.  A hit is a thing to look at, never a finding.

Exit: 0 the sweep ran (hits or not), 2 usage, settings or a refusal (including a statement over
``max_rows``), 100 the lake could not be read.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

from homelabnext._cliargs import iso_when, load_doc
from homelabnext.lake.errors import LakeError

from .indicators import load_ignore, load_indicators
from .model import DEFAULT_LOOKBACK_DAYS, MAX_LOOKBACK_DAYS, RetroError
from .sweep import DEFAULT_BATCH_SIZE, DEFAULT_MAX_ROWS, DEFAULT_SPAN_DAYS, check_days, sweep

__all__ = ["main"]

CREDENTIAL_REF = "secret:retro-hunt/reader-password"
DEFAULT_USER = "retro-hunt"
_LAKE_KEYS = {
    "domain",
    "warehouse",
    "catalog",
    "read_catalog",
    "namespace",
    "user",
    "credential_file",
    "ca_file",
}
_LAKE_REQUIRED = ("domain", "warehouse", "catalog", "credential_file")
_RETRO_KEYS = {
    "lookback_days", "span_days", "max_rows", "batch_size", "ignore_domains", "ignore_networks",
}  # fmt: skip


def _now() -> datetime:
    return datetime.now(UTC)


def _open_lake(live: Mapping[str, Any]) -> Any:
    from homelabnext.lake.cli import open_engine

    return open_engine(live, credential_ref=CREDENTIAL_REF, default_user=DEFAULT_USER)


def _settings(path: str) -> tuple[dict[str, Any], dict[str, Any]]:
    doc = load_doc(path, RetroError)
    if not isinstance(doc, dict):
        raise RetroError("settings: a mapping")
    extra = sorted(map(str, set(doc) - {"lake", "retro"}))
    if extra:
        raise RetroError(f"settings: unknown key(s): {', '.join(extra)}")
    lake, retro = doc.get("lake") or {}, doc.get("retro") or {}
    if not isinstance(lake, dict) or not isinstance(retro, dict):
        raise RetroError("settings: lake and retro are mappings")
    for name, section, allowed in (("lake", lake, _LAKE_KEYS), ("retro", retro, _RETRO_KEYS)):
        bad = sorted(map(str, set(section) - allowed))
        if bad:
            raise RetroError(f"settings: unknown key(s) in {name}: {', '.join(bad)}")
    missing = [k for k in _LAKE_REQUIRED if not lake.get(k)]
    if missing:
        raise RetroError(f"settings: lake.{missing[0]} is required")
    return lake, retro


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx retro", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("sweep", help="search the lake's old events for a list of indicators")
    p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
    p.add_argument("--indicators-file", required=True, help="one value per line")
    p.add_argument("--ignore-file", help="names and networks never searched, one per line")
    p.add_argument(
        "--days", type=int, help=f"look-back in days (default 30, at most {MAX_LOOKBACK_DAYS})"
    )
    p.add_argument("--span-days", type=int, help="days read by one statement")
    p.add_argument("--now", type=iso_when, help="the clock (ISO 8601 with offset)")
    p.add_argument("--json", action="store_true", help="print JSON")
    return ap


def _int(retro: Mapping[str, Any], key: str, default: int) -> int:
    v = retro.get(key, default)
    if type(v) is not int:
        raise RetroError(f"settings: retro.{key} is a whole number")
    return v


def _text(r, window: tuple[datetime, datetime]) -> str:
    lines = [
        f"retro sweep: {r['indicators']} indicator(s), {r['statements']} statement(s), "
        f"{window[0]:%Y-%m-%d} to {window[1]:%Y-%m-%d} (UTC days), read-only, nothing stored",
        f"sightings: {len(r['sightings'])} (found later, not caught at the time; a thing to look at, not a finding)",
    ]
    for s in r["sightings"]:
        lines.append(
            f"  {s['kind']:6s} {s['value']}  {s['table']}.{s['column']}  {s['entity_kind']}={s['entity']}"
            f"  {s['events']} event(s)  {s['first_event']} .. {s['last_event']}"
        )
    for name, w in sorted(r["tables"].items()):
        lines.append(f"table {name}: {w['n']} row(s) in the window, oldest {w['oldest'] or '-'}")
    if r["tables_short"]:
        lines.append(
            "short: "
            + ", ".join(r["tables_short"])
            + " hold less than the window; a zero there is not clean days"
        )
    for s in r["skipped"]:
        lines.append(f"skipped: {s['value']}  ({s['reason']})")
    return "\n".join(lines) + "\n"


def _sweep(ns: argparse.Namespace, open_lake: Callable[[Mapping[str, Any]], Any], clock) -> int:
    live, retro = _settings(ns.config)
    days = check_days(
        ns.days if ns.days is not None else _int(retro, "lookback_days", DEFAULT_LOOKBACK_DAYS)
    )
    ignore = load_ignore(
        ns.ignore_file, retro.get("ignore_domains") or (), retro.get("ignore_networks") or ()
    )
    indicators, skipped = load_indicators(ns.indicators_file, ignore)
    now = (ns.now or clock()).astimezone(UTC)
    lake = open_lake(live)
    result = sweep(
        lake.query, lake, indicators, now=now, catalog=live.get("read_catalog") or live["catalog"],
        days=days, span_days=ns.span_days or _int(retro, "span_days", DEFAULT_SPAN_DAYS),
        max_rows=_int(retro, "max_rows", DEFAULT_MAX_ROWS),
        batch_size=_int(retro, "batch_size", DEFAULT_BATCH_SIZE),
    )  # fmt: skip
    window = (result.spans[0][0], result.spans[-1][1])
    doc = {
        "indicators": len(indicators),
        "statements": result.statements,
        "window": {"from": window[0].isoformat(), "to": window[1].isoformat(), "days": days},
        "sightings": [s.as_dict() for s in result.sightings],
        "tables": {
            n: {"n": w["n"], "oldest": w["oldest"].isoformat() if w["oldest"] else None,
                "newest": w["newest"].isoformat() if w["newest"] else None}
            for n, w in result.tables.items()
        },
        "tables_short": result.short(window[0]),
        "skipped": [{"value": s.value, "reason": s.reason} for s in skipped],
    }  # fmt: skip
    sys.stdout.write(json.dumps(doc, indent=2) + "\n" if ns.json else _text(doc, window))
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    open_lake: Callable[[Mapping[str, Any]], Any] = _open_lake,
    clock: Callable[[], datetime] = _now,
) -> int:
    ns = _parser().parse_args(argv)
    try:
        return _sweep(ns, open_lake, clock)
    except RetroError as exc:
        print(f"hnx retro: {exc}", file=sys.stderr)
        return 2
    except LakeError as exc:
        print(f"hnx retro: could not read the lake: {exc}", file=sys.stderr)
        return 100


if __name__ == "__main__":
    sys.exit(main())
