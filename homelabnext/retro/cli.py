# SPDX-License-Identifier: Apache-2.0
"""``hnx retro``: re-check the lake's old events for indicators that arrived later.

``sweep --config FILE --indicators-file F [--ignore-file F] [--days N] [--span-days N] [--now T] [--json]``
    read the lake (read-only, as its own login) for the values in F and print what it holds.
    Stores nothing, notifies no one.  One value a line (a domain, an address, a SHA-256 or an
    http(s) URL); ``#`` starts a comment.  Values that are not searched are listed with the reason.

``run --config FILE [--indicators-file F] [--days N] [--now T] [--json]``
    queue the values in F (if given), then sweep the queue within the caps (per run: statements and
    seconds; per day: indicators) and store sightings in the lake's ``retro`` schema.  What does not
    fit stays queued and is counted ``waiting``.  One run at a time (a file lock; a second start
    exits 0).  It pages no one and opens no case.
``list [--open] [--json]``, ``show SIGHTING [--json]``, ``status [--json]``
    read what the store holds: sightings (``--open``: no ruling yet), one sighting with its
    indicator and rulings, the last run, the queue and what was skipped.
``rule SIGHTING benign|confirmed|needs_case|wrong_indicator --by NAME [--note TEXT]``
    append a ruling; the newest stands, nothing is edited or deleted.
``ignore VALUE --reason TEXT``
    add a domain or network to the site's ignore file (``retro.ignore_file``) for later runs.

Settings (YAML or JSON): ``lake`` as the risk scorer's (domain, warehouse, catalog, credential_file,
optional read_catalog, user, ca_file, namespace) and an optional ``retro`` section: ``lookback_days``
(default 30, at most 365), ``span_days``, ``max_rows``, ``batch_size``, ``ignore_domains``,
``ignore_networks``, ``deadline_s`` (seconds one statement may run, default 300), ``max_statements``
(per run, 60), ``max_seconds`` (per run, 1200), ``max_indicators_per_day`` (20000), ``noisy_entities``
(25), ``group_size``, ``ignore_file``, ``lock_file``.  ``lake.namespace`` is the schema the store
lives in (default ``retro``).  A hit is a thing to look at, never a finding.

Exit: 0 the sweep ran (hits or not), 2 usage, settings or a refusal (including a statement over
``max_rows``), 100 the lake could not be read.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext._cliargs import iso_when, load_doc
from homelabnext.lake.errors import LakeError

from .budget import Budget
from .indicators import Ignore, _domain, _is_network, load_ignore, load_indicators, read_lines
from .model import DEFAULT_LOOKBACK_DAYS, MAX_LOOKBACK_DAYS, RetroError
from .run import enqueue, run_once
from .store import RULINGS, RetroStore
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
    "deadline_s", "max_statements", "max_seconds", "max_indicators_per_day", "noisy_entities",
    "group_size", "ignore_file", "lock_file",
}  # fmt: skip
DEFAULT_DEADLINE_S = 300.0
DEFAULT_LOCK = "/var/lib/hnx-retro/retro.lock"


def _now() -> datetime:
    return datetime.now(UTC)


def _open_lake(live: Mapping[str, Any]) -> Any:
    from homelabnext.lake.cli import open_engine

    return open_engine(
        live, credential_ref=CREDENTIAL_REF, default_user=DEFAULT_USER,
        deadline=live.get("deadline_s"),
    )  # fmt: skip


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
    p = sub.add_parser("run", help="queue a list and sweep the queue within the caps, storing hits")
    p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
    p.add_argument("--indicators-file", help="values to queue first, one per line")
    p.add_argument("--days", type=int, help=f"look-back in days (at most {MAX_LOOKBACK_DAYS})")
    p.add_argument("--now", type=iso_when, help="the clock (ISO 8601 with offset)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p = sub.add_parser("list", help="the stored sightings, newest first")
    _common(p)
    p.add_argument("--open", action="store_true", help="only sightings with no ruling yet")
    p = sub.add_parser("show", help="one sighting with its indicator and rulings")
    _common(p)
    p.add_argument("sighting")
    p = sub.add_parser("status", help="the last run, the queue and what was skipped")
    _common(p)
    p = sub.add_parser("rule", help="append a ruling on a sighting")
    _common(p)
    p.add_argument("sighting")
    p.add_argument("ruling", choices=RULINGS)
    p.add_argument("--by", required=True, help="who rules")
    p.add_argument("--note", default="", help="why")
    p.add_argument("--now", type=iso_when, help="the clock (ISO 8601 with offset)")
    p = sub.add_parser("ignore", help="never search this domain or network again")
    p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
    p.add_argument("value")
    p.add_argument("--reason", required=True, help="why it is ignored")
    return ap


def _common(p: argparse.ArgumentParser) -> None:
    p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
    p.add_argument("--json", action="store_true", help="print JSON")


def _int(retro: Mapping[str, Any], key: str, default: int) -> int:
    v = retro.get(key, default)
    if type(v) is not int:
        raise RetroError(f"settings: retro.{key} is a whole number")
    return v


def _deadline(retro: Mapping[str, Any]) -> float:
    v = retro.get("deadline_s", DEFAULT_DEADLINE_S)
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not v > 0:
        raise RetroError("settings: retro.deadline_s is a positive number of seconds")
    return float(v)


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
    lake = open_lake({**live, "deadline_s": _deadline(retro)})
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


def _store(live: Mapping[str, Any], retro: Mapping[str, Any], open_lake) -> tuple[Any, RetroStore]:
    lake = open_lake({**live, "deadline_s": _deadline(retro)})
    store = RetroStore(
        lake.query,  # the read path as a value, as the sweep takes it
        write=live["catalog"],
        read=live.get("read_catalog") or live["catalog"],
        namespace=live.get("namespace") or "retro",
    )
    store.ensure()  # the tables, if not there yet, in the schema this login owns
    return lake, store


def _budget(retro: Mapping[str, Any]) -> Budget:
    d = Budget()
    return Budget(
        max_statements=_int(retro, "max_statements", d.max_statements),
        max_seconds=retro.get("max_seconds", d.max_seconds),
        max_indicators_per_day=_int(retro, "max_indicators_per_day", d.max_indicators_per_day),
        noisy_entities=_int(retro, "noisy_entities", d.noisy_entities),
        group_size=_int(retro, "group_size", d.group_size),
    )


def _lock(path: str):
    """An exclusive, non-waiting lock on ``path``; ``None`` when another run holds it."""
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as exc:
        raise RetroError(f"cannot open the lock file {path}: {exc}") from exc
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def _plain(value: Any) -> Any:
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


def _out(ns: argparse.Namespace, doc: Any, text: str) -> None:
    sys.stdout.write(json.dumps(_plain(doc), indent=2) + "\n" if ns.json else text)


def _run(ns: argparse.Namespace, open_lake, clock) -> int:
    live, retro = _settings(ns.config)
    days = check_days(
        ns.days if ns.days is not None else _int(retro, "lookback_days", DEFAULT_LOOKBACK_DAYS)
    )
    budget = _budget(retro)
    ignore_file = retro.get("ignore_file")
    ignore = load_ignore(  # the file is made by ``hnx retro ignore``; none yet is an empty list
        ignore_file if ignore_file and Path(ignore_file).exists() else None,
        retro.get("ignore_domains") or (),
        retro.get("ignore_networks") or (),
    )
    found, skipped = load_indicators(ns.indicators_file, ignore) if ns.indicators_file else ([], [])
    now = (ns.now or clock()).astimezone(UTC)
    fd = _lock(retro.get("lock_file") or DEFAULT_LOCK)
    if fd is None:
        print("hnx retro: another run holds the lock; nothing done", file=sys.stderr)
        return 0
    try:
        lake, store = _store(live, retro, open_lake)
        new = enqueue(store, found, skipped, now=now)
        doc = run_once(
            store, lake, lake.query, now=now, catalog=live.get("read_catalog") or live["catalog"],
            budget=budget, days=days, span_days=_int(retro, "span_days", DEFAULT_SPAN_DAYS),
            max_rows=_int(retro, "max_rows", DEFAULT_MAX_ROWS),
            batch_size=_int(retro, "batch_size", DEFAULT_BATCH_SIZE), new=new,
        )  # fmt: skip
    finally:
        os.close(fd)
    _out(
        ns,
        doc,
        f"retro run {doc['run_id']}: {doc['status']}; {doc['indicators_new']} new, "
        f"{doc['indicators_swept']} swept, {doc['waiting']} waiting, {doc['skipped']} skipped, "
        f"{doc['sightings_new']} new sighting(s), {doc['statements']} statement(s) in "
        f"{doc['seconds']} s\n" + "".join(f"note: {n}\n" for n in doc["notes"]),
    )
    return 0


def _list(ns: argparse.Namespace, open_lake) -> int:
    live, retro = _settings(ns.config)
    _, store = _store(live, retro, open_lake)
    rows = [s for s in store.sightings() if not ns.open or s["ruling"] is None]
    lines = [f"found later: {len(rows)} sighting(s)" + (" with no ruling" if ns.open else "")]
    for s in rows:
        lines.append(
            f"  {s['sighting_id']}  {s['kind']:6s} {s['value']}  {s['entity_kind']}={s['entity']}  "
            f"{s['events']} event(s)  {'noisy  ' if s['noisy'] else ''}ruling: {s['ruling'] or '-'}"
        )
    _out(ns, {"sightings": rows}, "\n".join(lines) + "\n")
    return 0


def _show(ns: argparse.Namespace, open_lake) -> int:
    live, retro = _settings(ns.config)
    _, store = _store(live, retro, open_lake)
    s = store.sighting(ns.sighting)
    if s is None:
        raise RetroError(f"no sighting {ns.sighting!r}")
    state = store.indicator_history(s["indicator_id"])
    ind = state[-1] if state else {}
    rulings = store.rulings(ns.sighting)
    short = ind.get("tables_short") or []
    lines = [
        f"sighting {s['sighting_id']}: {s['kind']} {s['value']}",
        f"  found later (found_how {s['found_how']}), not caught at the time; a thing to look at, not a finding",
        f"  {s['table']}.{s['column']}  {s['entity_kind']}={s['entity']}  {s['events']} event(s)"
        f"  {s['first_event'].isoformat()} .. {s['last_event'].isoformat()}",
        f"  intel arrived {s['learned_at'].isoformat()}, found {s['found_at'].isoformat()}, "
        f"{s['lag_s']} s after the first event"
        + ("  [noisy: one summary row]" if s["noisy"] else ""),
    ]
    if short:
        lines.append(
            "  short: "
            + ", ".join(short)
            + " held less than the window; a zero there is not clean days"
        )
    for r in rulings:
        lines.append(
            f"  ruling {r['at'].isoformat()}  {r['ruling']} by {r['by']}  {r['note']}".rstrip()
        )
    if not rulings:
        lines.append("  no ruling yet")
    _out(ns, {"sighting": s, "indicator": ind, "rulings": rulings}, "\n".join(lines) + "\n")
    return 0


def _status(ns: argparse.Namespace, open_lake) -> int:
    live, retro = _settings(ns.config)
    _, store = _store(live, retro, open_lake)
    last = store.last_run()
    doc = {
        "last_run": last,
        "waiting": store.count_state("queued"),
        "skipped_by_reason": store.skip_reasons(),
        "sightings": store.count_sightings(),
    }
    lines = []
    if last:
        lines.append(
            f"last run {last['run_id']} {last['started_at'].isoformat()}: {last['status']}; "
            f"{last['indicators_swept']} swept, {last['statements']} statement(s), "
            f"{last['seconds']} s, {last['sightings_new']} new sighting(s)"
        )
        lines += [f"  note: {n}" for n in last["notes"]]
    else:
        lines.append("no run recorded yet")
    lines.append(f"waiting (queued): {doc['waiting']}")
    for reason, n in sorted(doc["skipped_by_reason"].items()):
        lines.append(f"skipped: {n}  ({reason})")
    lines.append(f"found later: {doc['sightings']} sighting(s)")
    _out(ns, doc, "\n".join(lines) + "\n")
    return 0


def _rule(ns: argparse.Namespace, open_lake, clock) -> int:
    live, retro = _settings(ns.config)
    _, store = _store(live, retro, open_lake)
    row = store.rule(
        ns.sighting, ns.ruling, by=ns.by, note=ns.note, now=(ns.now or clock()).astimezone(UTC)
    )
    _out(ns, row, f"ruled {row['sighting_id']}: {row['ruling']} by {row['by']}\n")
    return 0


def _ignore(ns: argparse.Namespace) -> int:
    _, retro = _settings(ns.config)
    path = retro.get("ignore_file")
    if not path:
        raise RetroError("settings: retro.ignore_file is needed to add to the ignore list")
    value = ns.value.strip()
    if "\n" in ns.reason or "\n" in value or not ns.reason.strip():
        raise RetroError("a value and its reason are one line each")
    if not _is_network(value) and _domain(value) is None:
        raise RetroError(f"not a domain or a network: {value[:80]!r}")
    Ignore([] if _is_network(value) else [value], [value] if _is_network(value) else [])
    if Path(path).exists():
        have = {v.lower().rstrip(".") for v in read_lines(path)}
        if value.lower().rstrip(".") in have:
            print(f"already ignored: {value}")
            return 0
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(f"{value}  # {ns.reason.strip()}\n")
    print(f"ignored from the next run: {value}")
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    open_lake: Callable[[Mapping[str, Any]], Any] = _open_lake,
    clock: Callable[[], datetime] = _now,
) -> int:
    ns = _parser().parse_args(argv)
    try:
        match ns.cmd:
            case "sweep":
                return _sweep(ns, open_lake, clock)
            case "run":
                return _run(ns, open_lake, clock)
            case "list":
                return _list(ns, open_lake)
            case "show":
                return _show(ns, open_lake)
            case "status":
                return _status(ns, open_lake)
            case "rule":
                return _rule(ns, open_lake, clock)
            case _:
                return _ignore(ns)
    except RetroError as exc:
        print(f"hnx retro: {exc}", file=sys.stderr)
        return 2
    except LakeError as exc:
        print(f"hnx retro: could not read the lake: {exc}", file=sys.stderr)
        return 100


if __name__ == "__main__":
    sys.exit(main())
