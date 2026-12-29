# SPDX-License-Identifier: Apache-2.0
"""``hnx recovery drills check``: are the restore drills recent, verified and covering what they must.

The records file is the drill command's (``drills.json``): ``guests`` maps a guest id to its
last verified drill (``last_verified``, ``snapshot``) and its last failure (``last_failure``,
``failure``); ``services`` maps an application to its last verified export restore.  A row is

* **fail** when its last failure is newer than its last verified drill, or it was never verified,
  or its last verified drill is older than ``--max-age``;
* **warn** when it is older than ``--interval`` but within ``--max-age`` (overdue, not yet stale),
  or a later service drill proved nothing (``last_not_proven``) or did not finish (``current_pin``
  is ``pending``);
* **ok** otherwise.

A service drill (kind ``service``, :mod:`homelabnext.recovery.service_drill`) is kept at
``services.<row>.service`` and judged as ``service:<row>``; it counts as no export restore.

``--require`` lists guest ids that must have a record (a guest never drilled is a fail, not an
absence), and ``--require-export N`` asks for at least N applications whose export restore
verified within ``--max-age`` (X-07: an export hook was exercised, not only an image).  Records
with no guest at all fail: nothing was drilled.

``--exports REGISTRY`` (X-07) asks for a verified export restore, within ``--max-age``, of every
``recovery`` entry of the registry.  ``--rto REGISTRY`` (F-14) compares each entry's ``rto`` with a
measured time.  Where the row has a service drill, it is that drill's: from an empty instance to a
service that answers its suite.  Elsewhere it is the drill that restored the entry's application: the
restore of the guest image and the checks of its exports, which starts no service, so it can show a
missed ``rto`` but is a floor, not the whole time to be back.  A service drill that proved nothing
(``not-proven``) gives no time.  An entry the records say nothing about fails.  Exit 0
when no row fails, 1 when one does, 2 on a usage error or an unreadable file; warnings alone
exit 0 (``--strict`` makes them fail).  Nothing here reads dumped content: a record carries none.
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

_FMT = "%Y-%m-%dT%H:%M:%SZ"
#: how far a record's clock may run ahead of the reader's
_SKEW = datetime.timedelta(hours=1)
#: a service drill's record whose ``current_pin`` is ``pending``
UNFINISHED = "the last drill did not finish: no result of the restore with the current pin"
_DURATION = re.compile(r"^(\d+)([dh])\Z")


def parse_duration(text: str) -> datetime.timedelta:
    m = _DURATION.match(text)
    if not m:
        raise ValueError(f"{text!r}: a duration is <n>d or <n>h")
    n = int(m.group(1))
    return datetime.timedelta(days=n) if m.group(2) == "d" else datetime.timedelta(hours=n)


def _ts(value: Any) -> datetime.datetime | None:
    """A UTC time, ``...Z`` or ``...+00:00``; None for anything else."""
    if not isinstance(value, str):
        return None
    if value.endswith("+00:00"):
        value = value[:-6] + "Z"
    try:
        return datetime.datetime.strptime(value, _FMT).replace(tzinfo=datetime.timezone.utc)  # noqa: UP017
    except ValueError:
        return None


def _time_problem(row: Any, now: datetime.datetime) -> str | None:
    """Why the record's times cannot be believed: not UTC, or after now."""
    for key in ("last_verified", "last_failure", "last_not_proven"):
        value = row.get(key) if isinstance(row, dict) else None
        if value is None:
            continue
        at = _ts(value)
        if at is None:
            return f"the record's {key} is not a UTC time: {str(value)[:40]!r}"
        if at - now > _SKEW:
            return f"the record's {key} is in the future: {value}"
    return None


def judge(
    row: Any, now: datetime.datetime, interval: datetime.timedelta, max_age: datetime.timedelta
) -> tuple[str, str]:
    """``(state, why)`` of one record."""
    if not isinstance(row, dict):
        return "fail", "the record is not a mapping"
    unbelievable = _time_problem(row, now)
    if unbelievable:
        return "fail", unbelievable
    ok, bad = _ts(row.get("last_verified")), _ts(row.get("last_failure"))
    unproven = _ts(row.get("last_not_proven"))
    why_not = f"not proven: {str(row.get('not_proven', ''))[:120]}"
    unfinished = row.get("current_pin") == "pending"
    if ok is None:
        why = "never verified" + (f"; last failure {row['last_failure']}" if bad else "")
        why += f"; {UNFINISHED}" if unfinished else ""
        return "fail", why + (f"; {why_not}" if unproven else "")
    if bad is not None and bad >= ok:
        return "fail", f"the last drill failed ({str(row.get('failure', ''))[:120]})"
    age = now - ok
    days = age.total_seconds() / 86400
    if age > max_age:
        return "fail", f"last verified {days:.0f} d ago (limit {max_age.days} d)"
    if unfinished:
        return "warn", f"last verified {days:.0f} d ago; {UNFINISHED}"
    if unproven is not None and unproven >= ok:
        return "warn", f"last verified {days:.0f} d ago; the last drill was {why_not}"
    if age > interval:
        return "warn", f"last verified {days:.0f} d ago (due every {interval.days} d)"
    return "ok", f"verified {days:.0f} d ago"


def _export_record(doc: dict, app: str) -> tuple[dict | None, dict]:
    """``(the app's export record, the guest's row)``, the record with the guest's later failure on
    it: a failed drill leaves the application's record as it was.  The guest's row is empty unless
    the record is of that guest's last verified drill (same snapshot)."""
    services = doc.get("services")
    rec = services.get(app) if isinstance(services, dict) else None
    if not isinstance(rec, dict) or "export" not in (rec.get("source"), rec.get("kind")):
        return None, {}
    gid = rec.get("guest")
    guest = doc["guests"].get(gid) if isinstance(gid, str) else None
    guest = guest if isinstance(guest, dict) else {}
    snapshot = rec.get("snapshot")
    if not (isinstance(snapshot, str) and snapshot and guest.get("snapshot") == snapshot):
        guest = {k: v for k, v in guest.items() if k in ("last_failure", "failure")}
    later = {k: guest[k] for k in ("last_failure", "failure") if k in guest}
    return {**rec, **later}, guest


def _within_rto(took: Any, rto: str, what: str, state: str, why: str) -> tuple[str, str]:
    """``(state, why)`` of a drill that passed, with the seconds it ``took`` held against ``rto``."""
    if isinstance(took, bool) or not isinstance(took, int | float) or not 0 <= took < float("inf"):
        return "fail", "not judged: the drill record holds no time for this restore"
    if took > parse_duration(rto).total_seconds():
        return "fail", f"the drill took {took:.0f} s (rto {rto})"
    return state, f"{what} took {took:.0f} s (rto {rto}); {why}"


def _service_record(doc: dict, row: str) -> dict | None:
    """The row's service drill, unless there is none or the last one proved nothing."""
    services = doc.get("services")
    entry = services.get(row) if isinstance(services, dict) else None
    rec = entry.get("service") if isinstance(entry, dict) else None
    return rec if isinstance(rec, dict) and rec.get("outcome") != "not-proven" else None


def against_registry(
    doc: dict,
    registry: Any,
    kind: str,
    now: datetime.datetime,
    interval: datetime.timedelta,
    max_age: datetime.timedelta,
) -> list[tuple[str, str, str]]:
    """``[(item, state, why)]``, one per ``recovery`` entry; ``kind`` is ``export`` or ``rto``."""
    from .dumps import claims, entries

    # the records are keyed by application: one name on two hosts, or one job named twice, is shared
    claimed = claims(registry)
    hosts: dict[str, set[str]] = {}
    for (app, _), where in claimed.items():
        hosts.setdefault(app, set()).update(where)
    out: list[tuple[str, str, str]] = []
    for row, name, entry in entries(registry):
        item = f"{kind}:{row.name}/{name}"
        service = _service_record(doc, row.name) if kind == "rto" else None
        if service is not None:
            state, why = judge(service, now, interval, max_age)
            if state != "fail":
                what = "the service drill's restore"
                state, why = _within_rto(service.get("duration"), entry["rto"], what, state, why)
            out.append((item, state, why))
            continue
        dump = entry.get("dump")
        if not dump:
            out.append((item, "fail", "not judged: the entry names no export job (dump)"))
            continue
        if len(hosts[dump["app"]]) > 1 or len(claimed[dump["app"], dump["job"]]) > 1:
            why = f"not judged: several entries name {dump['app']}, cannot tell them apart"
            out.append((item, "fail", why))
            continue
        rec, guest = _export_record(doc, dump["app"])
        if rec is None:
            out.append((item, "fail", f"no drill restored an export of {dump['app']}"))
            continue
        state, why = judge(rec, now, interval, max_age)
        if state != "fail" and "snapshot" not in guest:
            state, why = "fail", "not judged: the export is not of a guest's last verified drill"
        if kind == "rto" and state != "fail":
            took, what = guest.get("duration_s"), "restore and checks"
            state, why = _within_rto(took, entry["rto"], what, state, why)
        out.append((item, state, why))
    if not out:
        out.append((kind, "fail", "not judged: the registry has no recovery entry"))
    return out


def never_drilled(doc: dict, registry: Any) -> list[str]:
    """The rows with a ``recovery`` block that hold no service drill record."""
    from .dumps import entries

    services = doc.get("services") if isinstance(doc.get("services"), dict) else {}
    return [
        name
        for name in sorted({row.name for row, _, _ in entries(registry)})
        if not (isinstance(services.get(name), dict) and "service" in services[name])
    ]


def check(
    doc: Any,
    now: datetime.datetime,
    interval: datetime.timedelta,
    max_age: datetime.timedelta,
    require: list[str] | None = None,
    require_export: int = 0,
) -> list[tuple[str, str, str]]:
    """``[(item, state, why)]`` for every guest, every required guest and the export requirement."""
    if not isinstance(doc, dict) or not isinstance(doc.get("guests"), dict):
        raise ValueError("the records hold no 'guests' mapping")
    out: list[tuple[str, str, str]] = []
    guests = doc["guests"]
    if not guests and not require:
        out.append(("guests", "fail", "not judged: no guest was ever drilled"))
    for gid in sorted(set(guests) | set(require or [])):
        if gid not in guests:
            out.append((gid, "fail", "required and never drilled"))
            continue
        state, why = judge(guests[gid], now, interval, max_age)
        out.append((gid, state, why))
    services = doc.get("services") if isinstance(doc.get("services"), dict) else {}
    fresh = 0
    for app in sorted(services):
        rec = services[app]
        if isinstance(rec, dict) and "service" in rec:
            state, why = judge(rec["service"], now, interval, max_age)
            out.append((f"service:{app}", state, why + " (service drill)"))
            if set(rec) == {"service"}:
                continue  # no export of this name was ever drilled
        state, why = judge(services[app], now, interval, max_age)
        fresh += state in ("ok", "warn")
        # a stale export is a warning here; a record whose times cannot be believed is not
        if state == "fail" and not _time_problem(services[app], now):
            state = "warn"
        out.append((f"export:{app}", state, why + " (export restore)"))
    if require_export and fresh < require_export:
        out.append(
            (
                "export-restores",
                "fail",
                f"{fresh} application export restore(s) verified, {require_export} required",
            )
        )
    return out


def _utcnow() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)  # noqa: UP017


def main(
    argv: list[str] | None = None,
    clock: Callable[[], datetime.datetime] = _utcnow,
) -> int:
    ap = argparse.ArgumentParser(prog="hnx recovery drills", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check", help="judge the drill records")
    c.add_argument("--records", required=True, type=Path)
    c.add_argument("--max-age", default="90d")
    c.add_argument("--interval", default="30d")
    c.add_argument(
        "--require", default="", help="comma-separated guest ids that must have a record"
    )
    c.add_argument(
        "--require-export", type=int, default=0, help="at least this many export restores verified"
    )
    c.add_argument("--rto", type=Path, help="registry whose rto each drill must have met")
    c.add_argument(
        "--exports", type=Path, help="registry whose every recovery entry needs an export restore"
    )
    c.add_argument("--strict", action="store_true", help="an overdue row fails too")
    c.add_argument("--now", help="the evaluation time (YYYY-MM-DDTHH:MM:SSZ), for a replay")
    # here: drill_target reads the registry model, which itself imports this module
    from . import drill_target

    drill_target.add_arguments(
        sub.add_parser("target", help="render a service drill's conformance target, or refuse")
    )
    args = ap.parse_args(argv)
    if args.cmd == "target":
        return drill_target.command(args)
    from ..registry import model

    try:
        interval, max_age = parse_duration(args.interval), parse_duration(args.max_age)
        now = _ts(args.now) if args.now else clock()
        if now is None:
            raise ValueError("--now is YYYY-MM-DDTHH:MM:SSZ")
        doc = json.loads(args.records.read_text(encoding="utf-8"))
        rows = check(
            doc,
            now,
            interval,
            max_age,
            [g for g in args.require.split(",") if g],
            args.require_export,
        )
        undrilled: list[str] = []
        for kind, path in (("rto", args.rto), ("export", args.exports)):
            if path:
                registry = model.load(path)
                rows += against_registry(doc, registry, kind, now, interval, max_age)
                if kind == "rto":
                    undrilled = never_drilled(doc, registry)
    except (OSError, ValueError, model.RegistryError) as exc:
        print(f"hnx recovery drills: {exc}", file=sys.stderr)
        return 2
    for item, state, why in rows:
        print(f"{state.upper():4}  {item}: {why}")
    # no last drill, so no rto it missed: shown, and in neither the count nor the exit code
    for name in undrilled:
        print(f"WARN  service:{name}: never drilled as a service (not judged)")
    failed = [r for r in rows if r[1] == "fail" or (args.strict and r[1] == "warn")]
    print(
        f"recovery drills: {'FAIL' if failed else 'ok'} ({len(rows)} rows, {len(failed)} failing)"
    )
    return 1 if failed else 0
