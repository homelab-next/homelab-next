# SPDX-License-Identifier: Apache-2.0
"""``hnx retro``: re-check the lake's old events for indicators that arrived later.

``sweep --config FILE --indicators-file F [--ignore-file F] [--days N] [--span-days N] [--now T] [--json]``
    read the lake (read-only, as its own login) for the values in F and print what it holds.
    Stores nothing, notifies no one.  One value a line (a domain, an address, a SHA-256 or an
    http(s) URL); ``#`` starts a comment.  Values that are not searched are listed with the reason.

``run --config FILE [--now T] [--json]``
    the job: first the self-test (a planted indicator must be found, else exit 3 before the platform
    is read), then what changed on the platform since each type's mark (a time) is stored in ``retro.indicator`` and
    swept as batches against the lake's history inside fixed bounds; hits go to ``retro.sighting``.
    It writes only its own namespace, sends nothing and opens no case.  There is no way to skip
    the self-test.
``self-test --config FILE [--json]``
    the self-test alone.
``baseline run --config FILE [--day D] [--now T] [--json]``
    the derived feeds (inbound pairs, rare domains) for the last ``catch_up_days`` ended days, or
    for one day; writes only the job's namespace and alerts nobody.
``baseline sql --config FILE [--days N] [--now T]``
    print the two statements that count per day what the feeds would have listed; reads no lake.
``check --config FILE``
    load and check the settings; reads no lake and no platform.
``status --config FILE [--json]``
    print the last run's summary and the waiting queue from the state directory; reads no lake.

Settings (YAML or JSON): ``lake`` as the risk scorer's (domain, warehouse, catalog, credential_file,
optional read_catalog, user, ca_file, namespace), an optional ``retro`` section (``lookback_days``,
default 30, at most 365, ``span_days``, ``max_rows``, ``chunk_size``, ``ignore_domains``,
``ignore_networks`` for ``sweep``; the job's bounds are in ``docs/retro.md``), and for the job
``intel`` and ``state_dir``.  A hit is a thing to look at, never a finding.

Exit: 0 the command ran (hits or not, work waiting or not), 2 usage, settings or a refusal
(including a statement over ``max_rows``), 3 the self-test did not find its plant, 100 the lake or
the platform could not be read.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, date, datetime, timedelta
from typing import Any

from homelabnext._cliargs import iso_when
from homelabnext._secretfile import SecretFileError, read_secret_file
from homelabnext.lake.errors import LakeError

from .indicators import load_ignore, load_indicators
from .model import DEFAULT_LOOKBACK_DAYS, MAX_LOOKBACK_DAYS, RetroError
from .settings import (
    CREDENTIAL_REF,
    DEFAULT_USER,
    DEFAULTS,
    JOB_RETRO_KEYS,
    load_settings,
    read_sections,
)
from .sweep import DEFAULT_BATCH_SIZE, DEFAULT_MAX_ROWS, DEFAULT_SPAN_DAYS, check_days, sweep

__all__ = ["main"]


def _now() -> datetime:
    return datetime.now(UTC)


def _open_lake(live: Mapping[str, Any]) -> Any:
    from homelabnext.lake.cli import open_engine

    return open_engine(live, credential_ref=CREDENTIAL_REF, default_user=DEFAULT_USER)


def _settings(path: str) -> tuple[dict[str, Any], dict[str, Any]]:
    lake, retro, _doc = read_sections(path)
    bad = sorted(map(str, set(retro) - JOB_RETRO_KEYS))
    if bad:
        raise RetroError(f"settings: unknown key(s) in retro: {', '.join(bad)}")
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
    p = sub.add_parser("run", help="the job: self-test, intake, sweep, write its own namespace")
    p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
    p.add_argument("--now", type=iso_when, help="the clock (ISO 8601 with offset)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p = sub.add_parser("self-test", help="plant an indicator in a test table and find it")
    p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p = sub.add_parser("baseline", help="the derived feeds: inbound pairs and rare domains")
    p.add_argument("action", choices=("run", "sql"))
    p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
    p.add_argument("--day", type=date.fromisoformat, help="one ended UTC day (run)")
    p.add_argument("--days", type=int, default=14, help="days counted (sql, 1 to 60)")
    p.add_argument("--now", type=iso_when, help="the clock (ISO 8601 with offset)")
    p.add_argument("--json", action="store_true", help="print JSON")
    p = sub.add_parser("check", help="load and check the settings; reads no lake, no platform")
    p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
    p = sub.add_parser("status", help="the last run and the waiting queue; reads no lake")
    p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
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
        batch_size=_int(retro, "chunk_size", DEFAULT_BATCH_SIZE),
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


def _open_engine(live: Mapping[str, Any], deadline_s: float) -> Any:
    from .engine import open_engine

    return open_engine(live, deadline_s=deadline_s)


def _open_intel(settings: Any) -> Any:
    from .intel import IntelReader

    try:
        key = read_secret_file(settings.intel.key_file, "intel.key_file", one_token=True)
    except SecretFileError as exc:
        raise RetroError(str(exc)) from None
    return IntelReader(
        settings.intel.url, key, settings.intel.ca_file, timeout_s=settings.search_timeout_s
    )


def _print(doc: Mapping[str, Any], as_json: bool, text: str) -> None:
    sys.stdout.write(json.dumps(doc, indent=2, sort_keys=True) + "\n" if as_json else text)


def _run_text(d: Mapping[str, Any]) -> str:
    st, i, sw, w = d["self_test"], d["intake"], d["sweep"], d["waiting"]
    lines = [
        f"retro run {d['run_id']}: {d['status']}",
        f"self-test: {'passed' if st.get('ok') else 'FAILED'}"
        + (f" ({st['detail']})" if st.get("detail") else ""),
        f"intake: read {i['read']}, known already {i['known']}, to search {i['search']}, "
        f"never searched {i['never_searched']}",
        f"sweep: {sw['batches_done']} batch(es), {sw['indicators_swept']} indicator(s), "
        f"{sw['statements']} statement(s), {sw['sightings']} sighting(s) ({sw['noisy']} noisy)",
        f"waiting: {w['batches']} batch(es), {w['indicators']} indicator(s)"
        + (f", why: {', '.join(w['why'])}" if w["why"] else ""),
    ]
    for t, at in sorted(i["left"].items()):
        lines.append(f"left: {t} is read to {at['read_to']}, {at['hours']} h are left")
    if d["tables_short"]:
        lines.append("short: " + ", ".join(d["tables_short"]) + " hold less than the window")
    lines.append(f"warning lists: {d['warning_lists']}")
    return "\n".join(lines) + "\n"


def _baseline(
    ns: argparse.Namespace,
    open_engine: Callable[[Mapping[str, Any], float], Any],
    clock: Callable[[], datetime],
) -> int:
    from .baseline import baseline_settings, measure_sql, run_day
    from .tables import Store

    lake, retro, doc = read_sections(ns.config)
    s = baseline_settings(doc.get("baseline"), retro.get("ignore_domains") or ())
    now = (ns.now or clock()).astimezone(UTC)
    read = lake.get("read_catalog") or lake["catalog"]
    if ns.action == "sql":
        if not 1 <= ns.days <= 60:
            raise RetroError("--days is 1 to 60")
        stmts = measure_sql(s, lake=_PrintedDialect, catalog=read, until=now.date(), days=ns.days)
        sys.stdout.write("".join(f"-- {k}\n{v}\n\n" for k, v in stmts.items()))
        return 0
    deadline = _int(retro, "statement_deadline_s", DEFAULTS["statement_deadline_s"])
    engine = open_engine(lake, float(deadline))
    store = Store(engine.query, write=lake["catalog"], read=read)
    store.ensure()
    days = (
        [ns.day]
        if ns.day
        else [now.date() - timedelta(days=n) for n in range(s.catch_up_days, 0, -1)]
    )
    out = [run_day(engine, store, s, day=d, now=now) for d in days]
    text = "".join(
        f"retro baseline {r['day']}: inbound {r['ingress']['status']}, "
        f"{r['ingress']['pairs']} pair(s), {r['ingress']['new']} new; rare domains "
        f"{r['rare_domain']['status']}, {r['rare_domain']['found']} found, "
        f"{r['rare_domain']['kept']} kept\n"
        for r in out
    )
    _print({"days": out}, ns.json, text)
    return 0


class _PrintedDialect:
    """The dialect ``baseline sql`` prints for: no connection."""

    sql_dialect = "struct"


def _job(
    ns: argparse.Namespace,
    open_engine: Callable[[Mapping[str, Any], float], Any],
    open_intel: Callable[[Any], Any],
    clock: Callable[[], datetime],
) -> int:
    from .run import State, run_once, status_doc

    settings = load_settings(ns.config)
    if ns.cmd == "check":
        _lake, retro, doc = read_sections(ns.config)
        if "baseline" in doc:
            from .baseline import baseline_settings

            baseline_settings(doc["baseline"], retro.get("ignore_domains") or ())
        sys.stdout.write("retro check: the settings are accepted\n")
        return 0
    if ns.cmd == "status":
        doc = status_doc(settings.state_dir)
        _print(doc, ns.json, json.dumps(doc, indent=2, sort_keys=True) + "\n")
        return 0
    engine = open_engine(settings.lake, float(settings.statement_deadline_s))
    now = (getattr(ns, "now", None) or clock()).astimezone(UTC)
    if ns.cmd == "self-test":
        from .selftest import self_test
        from .tables import Store

        store = Store(engine.query, write=settings.catalog, read=settings.read_catalog)
        store.ensure()
        res = self_test(
            store, engine.query, engine, now=now, run_id=now.strftime("%Y%m%dT%H%M%SZ"),
            ignore=settings.ignore,
        )  # fmt: skip
        doc = res.as_dict()
        _print(doc, ns.json, f"self-test: {'passed' if res.ok else 'FAILED'} {res.detail}\n")
        return 0 if res.ok else 3
    intel = open_intel(settings)
    fixed = now if getattr(ns, "now", None) else None
    summary = run_once(
        settings, engine=engine, intel=intel, clock=(lambda: fixed) if fixed else clock,
        state=State(settings.state_dir),
    )  # fmt: skip
    doc = summary.as_dict()
    _print(
        doc,
        ns.json,
        _run_text(doc)
        if summary.status != "already running"
        else "retro run: already running; nothing done\n",
    )
    return summary.exit_code


def main(
    argv: Sequence[str] | None = None,
    *,
    open_lake: Callable[[Mapping[str, Any]], Any] = _open_lake,
    clock: Callable[[], datetime] = _now,
    open_engine: Callable[[Mapping[str, Any], float], Any] = _open_engine,
    open_intel: Callable[[Any], Any] = _open_intel,
) -> int:
    ns = _parser().parse_args(argv)
    try:
        if ns.cmd == "sweep":
            return _sweep(ns, open_lake, clock)
        if ns.cmd == "baseline":
            return _baseline(ns, open_engine, clock)
        return _job(ns, open_engine, open_intel, clock)
    except RetroError as exc:
        print(f"hnx retro: {exc}", file=sys.stderr)
        return 2
    except LakeError as exc:
        print(f"hnx retro: could not read the lake or the platform: {exc}", file=sys.stderr)
        return 100


if __name__ == "__main__":
    sys.exit(main())
