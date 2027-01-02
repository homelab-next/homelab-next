# SPDX-License-Identifier: Apache-2.0
"""``hnx status close-check --record FILE --audit DIR [--ledger FILE]``: the daily check of the
closing account (ADR-0072 decision 13).  Every change the case store's history shows under that
account must be explained by an ``alert.close`` in the broker's audit; one that no run explains
means that somebody else holds the key.

``--record`` is the record of ``hnx cases alerts-record --account LOGIN``; ``--audit`` the broker's
audit directory, which only the broker's user may read.  A run counts when the broker's audit
ends it "ok"; one refused by the broker or failed explains nothing.  It is matched by the time of
its ``started`` record, written before the handler runs, and explains one change of its alert
(the handler makes one write).  When runs count and not one of them has a change, that is red too:
the record watches another account, or nothing was closed.  A run without a change beside others
that have theirs is named and not red: the handler itself refused it (the alert had changed), and
the audit does not keep what a handler answered.

Exit 0: the changes of the last ``--days`` are explained.  1: they are not.  2: usage.  100: it
could not be measured (no or an old record, no account in it, an audit directory that cannot be
read).  It prints ids and times only."""

from __future__ import annotations

import argparse
import json
import stat
import sys
import time
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path
from typing import Any

from homelabnext.case_alerts import SCHEMA
from homelabnext.state import StateError, StateStore

from .model import iso, parse_iso

__all__ = ["main", "match"]

ACTION = "alert.close"
#: a change is the run's from this long before its ``started`` record (the two clocks) until this
#: long after it (the handler's 30 s and the clocks)
BEFORE_S, AFTER_S = 60, 120
_OUTCOMES = frozenset({"closed", "unsure", "asking"})


class CannotMeasure(RuntimeError):
    pass


def _audit(audit: Path) -> tuple[list[tuple[float, int]], bool]:
    names = sorted(p for p in audit.iterdir() if p.suffix == ".json")
    if not names:
        raise CannotMeasure("the audit directory holds no record")
    started: dict[str, tuple[float, int]] = {}
    ok: set[str] = set()
    for path in names:
        record = json.loads(path.read_text(encoding="utf-8"))
        if record.get("action") != ACTION:
            continue
        if record.get("outcome") == "started":
            run = parse_iso(str(record["at"])), int(record["args"]["alert_id"])
            started[str(record["request_id"])] = run
        elif record.get("outcome") == "ok":
            ok.add(str(record["request_id"]))
    return sorted(started[request] for request in ok & started.keys()), bool(started or ok)


def runs(audit: Path) -> list[tuple[float, int]]:
    """``(time started, alert id)`` of every ``alert.close`` that ended "ok"."""
    return _audit(audit)[0]


def _backed(ledger: Path, ran: list[tuple[float, int]], had_runs: bool) -> list[tuple[float, int]]:
    """Keep only ``ran`` entries backed by a ``closed``, ``unsure`` or ``asking`` ledger row."""
    try:
        found = ledger.stat()
    except FileNotFoundError:
        # no close was ever tried when the audit holds no alert.close run yet
        if ledger.is_symlink() or had_runs:
            raise CannotMeasure("the closer's ledger is missing") from None
        return []
    if not stat.S_ISREG(found.st_mode):
        raise CannotMeasure("the closer's ledger is not a file")
    with ledger.open("rb"):
        pass
    rows = StateStore(ledger, read_only=True).items()
    if not isinstance(rows, Mapping):
        raise CannotMeasure("the closer's ledger cannot be read")
    eligible: list[tuple[float, int]] = []
    for row in rows.values():
        if not isinstance(row, Mapping) or not isinstance(row.get("outcome"), str):
            raise CannotMeasure("the closer's ledger cannot be read")
        at, alert = float(row["at"]), int(row["alert_id"])
        if row["outcome"] in _OUTCOMES:
            eligible.append((at, alert))
    eligible.sort()
    backed: list[tuple[float, int]] = []
    for run_at, alert in ran:
        for one in eligible:
            if one[1] == alert and one[0] - BEFORE_S <= run_at <= one[0] + AFTER_S:
                eligible.remove(one)
                backed.append((run_at, alert))
                break
    return backed


def match(
    changes: Iterable[Mapping[str, Any]], ran: list[tuple[float, int]]
) -> tuple[list[Mapping[str, Any]], list[tuple[float, int]]]:
    """The changes no run of its own explains and the runs no change answers, the oldest first."""
    free = list(ran)
    left = []
    for change in sorted(changes, key=lambda c: c["at"]):
        at, alert = float(change["at"]), int(change["alert"])
        for run in free:
            if run[1] == alert and run[0] - BEFORE_S <= at <= run[0] + AFTER_S:
                free.remove(run)
                break
        else:
            left.append(change)
    return left, free


def check(
    record: Path, audit: Path, days: int, now: float, ledger: Path | None = None
) -> tuple[int, list[str]]:
    try:
        doc = json.loads(record.read_text(encoding="utf-8"))
        if doc.get("schema") != SCHEMA:
            raise CannotMeasure("the record is not one of the case store's alerts")
        made = parse_iso(str(doc["generated_at"]))
        if now >= parse_iso(str(doc["valid_until"])):
            raise CannotMeasure(f"the record is old: made {doc['generated_at']}")
        if not doc["account"]:
            raise CannotMeasure("the record names no closing account")
        # count back from when the record was made so changes after the previous record stay in view
        since = made - days * 86400
        if parse_iso(str(doc["changes_since"])) > since:
            raise CannotMeasure("the record does not reach back far enough")
        ran, had_runs = _audit(audit)
        if ledger is not None:
            ran = _backed(ledger, ran, had_runs)
        # all the record holds: a change just before ``since`` still answers its run
        left, free = match(doc["changes"], ran)
        left = [c for c in left if float(c["at"]) >= since]
        # a run after the record was made may have a change the record cannot show yet
        seen = made - AFTER_S
        free = [run for run in free if since + BEFORE_S <= run[0] <= seen]
        count = sum(1 for c in doc["changes"] if float(c["at"]) >= since)
    except CannotMeasure as exc:
        return 100, [str(exc)]
    except (StateError, OSError, ValueError, KeyError, TypeError) as exc:
        return 100, [f"a file cannot be read ({type(exc).__name__})"]
    lines, answered = [], count - len(left)
    if left:
        lines = [f"{len(left)} change(s) of the closing account have no {ACTION} in the audit:"]
        lines += [f"  alert {int(c['alert'])} at {iso(float(c['at']))}" for c in left[:20]]
    if free:
        lines.append(
            f"{len(free)} {ACTION} run(s) have no change of the watched account "
            "(wrong account, not closed, or refused by the handler):"
        )
        lines += [f"  alert {alert} at {iso(at)}" for at, alert in free[:20]]
    if left or (free and not answered):
        return 1, lines
    if not count:
        return 0, [f"nothing was closed in {days} days"]
    return 0, [f"{count} change(s) of the closing account, every one has its run", *lines]


def main(argv: list[str], clock: Callable[[], float] = time.time) -> int:
    ap = argparse.ArgumentParser(prog="hnx status close-check", description=__doc__)
    ap.add_argument("--record", required=True, type=Path, help="the record of the open alerts")
    ap.add_argument("--audit", required=True, type=Path, help="the broker's audit directory")
    ap.add_argument("--ledger", type=Path, help="the closer's ledger, read only")
    ap.add_argument("--days", type=int, default=7, help="how far back (default 7, at most 29)")
    try:
        args = ap.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    if not 1 <= args.days <= 29:
        print("hnx status close-check: --days is 1 to 29", file=sys.stderr)
        return 2
    code, lines = check(args.record, args.audit, args.days, clock(), args.ledger)
    print("\n".join(lines))
    return code
