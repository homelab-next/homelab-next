# SPDX-License-Identifier: Apache-2.0
"""``hnx agent-watch``: the broker's refused requests as findings, once a day.

``run --config FILE [--day D] [--dry-run]``  judge every ended day that was not judged yet
``check --config FILE [--read]``  load the settings; with --read also open the grants and the records
``show --config FILE [--day D]``  one day's document as text (default: the newest)

``run --day D`` judges one day, today included: what it tells is not told again when the day has
ended.  ``--dry-run`` prints the day's document as JSON and writes nothing.

Exit: 0 written, or nothing to do; 1 written, but a record was damaged (the document names it) or
days were lost beyond the look-back; 2 the settings or the files this job writes cannot be used;
100 could not measure (the records or the grants cannot be read), or an unexpected error.  A run that
wrote nothing for a day says so in the findings file whenever that file can still be written.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import sys
import traceback
from collections.abc import Callable, Sequence
from datetime import UTC, date, datetime, timedelta
from typing import Any

from . import store
from .audit import AuditError, Trail
from .judge import Grants, GrantsError, judge
from .settings import SettingsError, WatchSettings, load_settings

__all__ = ["main", "run"]


def _now() -> datetime:
    return datetime.now(UTC)


def _judged(settings: WatchSettings, day: str) -> bool:
    folder = settings.days_dir
    return day in store.days(folder) and store.read(folder, day)["complete"]


def due(settings: WatchSettings, today: date) -> list[str]:
    """The ended days inside the look-back that have no complete document, oldest first."""
    back = (today - timedelta(days=n) for n in range(settings.lookback_days, 0, -1))
    return [d for d in (day.isoformat() for day in back) if not _judged(settings, d)]


def lost(settings: WatchSettings, today: date) -> tuple[str, str] | None:
    """The first and the last day that no run judged and that are now beyond the look-back."""
    known = store.days(settings.days_dir)
    last = today - timedelta(days=settings.lookback_days + 1)
    if not known or known[0] >= last.isoformat():
        return None
    return (date.fromisoformat(known[0]) + timedelta(days=1)).isoformat(), last.isoformat()


def _judge_day(
    day: str, last: bool, trail: Trail, grants: Grants, settings: WatchSettings, now: datetime
) -> dict[str, Any]:
    records, damaged = trail.day(day)
    ended = day < now.date().isoformat()
    unread = any(d.unread for d in damaged)
    if last:  # what belongs to no day that can be judged is named once a run, with its newest day
        damaged = [*damaged, *trail.undated, *trail.after(now.date().isoformat())]
    return judge(
        day,
        records,
        damaged,
        grants,
        settings,
        since=store.since(settings.days_dir),
        complete=ended and not unread,
        generated_at=now,
    )


def run(settings: WatchSettings, now: datetime, day: date | None = None, dry: bool = False) -> int:
    now = now.astimezone(UTC)
    if day is not None and day > now.date():
        raise SettingsError(f"{day.isoformat()} has not begun")
    if day is None:
        wanted = due(settings, now.date())
    else:
        wanted = [d for d in [day.isoformat()] if dry or not _judged(settings, d)]
    if not wanted:
        print("hnx agent-watch: nothing to do, every day is judged")
        return 0
    try:
        grants, trail = Grants.load(settings.grants), Trail(settings.audit)
    except (AuditError, GrantsError) as exc:
        print(f"hnx agent-watch: could not measure: {exc}", file=sys.stderr)
        if not dry:
            store.append(settings.findings_file, [store.unmeasured_line(wanted[-1], str(exc))])
        return 100
    worst = 0
    gap = None if dry or day else lost(settings, now.date())
    if gap:
        why = f"the job did not run, and they are more than {settings.lookback_days} days ago"
        line = store.unmeasured_line(gap[1], why, first=gap[0])
        store.append(settings.findings_file, [line])
        print(f"hnx agent-watch: never judged: {gap[0]} to {gap[1]}: {why}", file=sys.stderr)
        worst = 1
    for name in wanted:
        doc = _judge_day(name, name == wanted[-1], trail, grants, settings, now)
        worst = max(worst, int(doc["status"] == "damaged"))
        if dry:
            print(json.dumps(doc, indent=1, sort_keys=True))
            continue
        told: set[str] = set()
        if name in store.days(settings.days_dir):
            told = {f["id"] for f in store.read(settings.days_dir, name)["findings"]}
        lines = [store.finding_line(name, f) for f in doc["findings"] if f["id"] not in told]
        if name < now.date().isoformat():
            lines.append(store.summary_line(doc))
        store.append(settings.findings_file, lines)
        store.write(settings.days_dir, doc)
        print(
            f"hnx agent-watch: {name}: {doc['status']}, {doc['refused']} refused of "
            f"{doc['records']} records, {len(doc['findings'])} findings"
        )
        for bad in doc["damaged"]["records"]:
            print(f"hnx agent-watch: damaged: {bad['record']}: {bad['why']}", file=sys.stderr)
    return worst


def _run_or_say(settings: WatchSettings, now: datetime, day: date | None) -> int:
    """:func:`run`; when it fails in a way it does not expect, the findings file says so."""
    try:
        with store.locked(settings.days_dir):
            return run(settings, now, day)
    except SettingsError:
        raise
    except Exception as exc:
        which = (day or now.astimezone(UTC).date() - timedelta(days=1)).isoformat()
        line = store.unmeasured_line(which, f"the run failed ({type(exc).__name__})")
        with contextlib.suppress(OSError):  # the exit code and the journal still say it
            store.append(settings.findings_file, [line])
        raise


def _check(settings: WatchSettings, read: bool) -> int:
    if read:
        try:
            grants, trail = Grants.load(settings.grants), Trail(settings.audit)
        except (AuditError, GrantsError) as exc:
            print(f"hnx agent-watch: could not measure: {exc}", file=sys.stderr)
            return 100
        callers = len(grants.manifest.get("callers", ()))
        print(f"hnx agent-watch: {callers} callers in the grants, {trail.count} days of records")
    print("hnx agent-watch: settings ok")
    return 0


def _show(doc: dict[str, Any]) -> str:
    out = [json.loads(store.summary_line(doc))[store.PREFIX + "text"]]
    if not doc["complete"]:
        out.append("(the day had not ended)")
    out += [f"- {f['severity']}: {f['text']} First refused: {f['since']}." for f in doc["findings"]]
    out += [f"- on purpose: {name}: {n}" for name, n in doc["expected"].items()]
    out += [f"- refused for another reason: {why}: {n}" for why, n in doc["other_refusals"].items()]
    out += [f"- damaged: {r['record']}: {r['why']}" for r in doc["damaged"]["records"]]
    return "\n".join(out)


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx agent-watch", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, text in (("run", "judge the days that were not judged yet"),
                       ("check", "load the settings"),
                       ("show", "one day's document as text")):  # fmt: skip
        p = sub.add_parser(name, help=text)
        p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")
        if name != "check":
            p.add_argument("--day", type=date.fromisoformat, help="one UTC date (YYYY-MM-DD)")
        else:
            p.add_argument("--read", action="store_true", help="also open the grants and records")
        if name == "run":
            p.add_argument("--dry-run", action="store_true", help="print the document only")
    return ap


def main(argv: Sequence[str] | None = None, *, clock: Callable[[], datetime] = _now) -> int:
    ns = _parser().parse_args(argv)
    try:
        settings = load_settings(ns.config)
        if ns.cmd == "check":
            return _check(settings, ns.read)
        if ns.cmd == "show":
            found = [ns.day.isoformat()] if ns.day else store.days(settings.days_dir)
            if not found:
                print("hnx agent-watch: no day has been judged yet", file=sys.stderr)
                return 1
            print(_show(store.read(settings.days_dir, found[0])))
            return 0
        if ns.dry_run:
            return run(settings, clock(), ns.day, dry=True)
        return _run_or_say(settings, clock(), ns.day)
    except (SettingsError, store.StoreError) as exc:
        print(f"hnx agent-watch: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"hnx agent-watch: {exc.strerror}: {exc.filename or ''}", file=sys.stderr)
        return 2
    except Exception:
        traceback.print_exc()
        return 100
