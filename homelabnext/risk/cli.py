# SPDX-License-Identifier: Apache-2.0
"""``hnx risk``: the risk scorer's commands.

``run --config FILE [--now T]``  one scheduled run (intake, coverage, score, remember; JSON summary)
``backfill --config FILE --hours N [--now T]``  read history, store a snapshot for every past hour
                                                 that has a full window behind it
``top --config FILE [--window 24|168] [--json]``  blind hosts first, then hosts by score
``explain ENTITY --config FILE [--window 24|168] [--at T]``  the tree behind one score
``coverage --config FILE [--json]``  which expected hosts can be seen; exit 1 when any is blind
``check --config FILE``  load the settings and the expected list (the module's health hook)
``export --config FILE --out FILE``  a consistent copy of the ledger; ``restore --from FILE`` puts one
                                      into an empty ledger (the module's export and restore hooks)

Only ``run`` and ``backfill`` read the lake (and the expected list and the credential); ``top``,
``explain`` and ``coverage`` read the ledger alone.  Nothing here notifies anyone.

Exit: ``run``/``backfill`` 0 ok (or already running), 1 not ok (intake failed or behind, coverage
unreadable: nothing was stored as a score), 2 usage or settings, 100 an unexpected error.
``coverage`` 1 when any host is blind.  ``top`` and ``explain`` 0 when they show a score, 1 when
there is nothing to show.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import traceback
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext._cliargs import iso_when
from homelabnext.lake.errors import LakeError

from .coverage import CoverageError, load_expected
from .ledger import Ledger, LedgerError
from .pairs import pairs_view, render_pairs
from .report import (
    NotScored,
    coverage_view,
    explain,
    render_coverage,
    render_explain,
    render_top,
    top,
)
from .run import MAX_BACKFILL_HOURS, RunResult, backfill, run_once
from .settings import WINDOWS, RiskSettings, SettingsError, load_settings

__all__ = ["main"]

CREDENTIAL_REF = "secret:risk-score/reader-password"
DEFAULT_USER = "risk-score"


def _now() -> datetime:
    return datetime.now(UTC)


def _open_lake(settings: RiskSettings) -> Any:
    from homelabnext.lake.cli import open_engine

    return open_engine(settings.lake, credential_ref=CREDENTIAL_REF, default_user=DEFAULT_USER)


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx risk", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--config", required=True, help="the settings file (YAML or JSON)")

    def window(p: argparse.ArgumentParser) -> None:
        p.add_argument("--window", type=int, choices=WINDOWS, default=WINDOWS[0], help="hours")

    def clock(p: argparse.ArgumentParser) -> None:
        p.add_argument("--now", type=iso_when, help="the clock (ISO 8601 with offset)")

    p = sub.add_parser("run", help="one run: read the lake, prove coverage, score, remember")
    common(p)
    clock(p)
    p = sub.add_parser(
        "backfill", help="read history; a snapshot for every hour with a full window"
    )
    common(p)
    clock(p)
    p.add_argument(
        "--hours", type=int, required=True, help=f"how far back, 1 to {MAX_BACKFILL_HOURS}"
    )
    p = sub.add_parser("top", help="blind hosts first, then hosts by score")
    common(p)
    window(p)
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("explain", help="the tree behind one score, recomputed from the ledger")
    common(p)
    window(p)
    p.add_argument("entity")
    p.add_argument("--at", type=iso_when, help="the moment (default: the newest snapshot)")
    p = sub.add_parser("pairs", help="new parent/child program pairs per host, from the ledger")
    common(p)
    p.add_argument("--days", type=int, default=1, help="new in the last N days read")
    p.add_argument("--host")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("check", help="load the settings and the expected list; no lake, no ledger")
    common(p)
    p = sub.add_parser("export", help="write a consistent copy of the ledger (0600)")
    common(p)
    p.add_argument("--out", required=True, help="the file to write")
    p = sub.add_parser("restore", help="restore a copy into an empty ledger")
    common(p)
    p.add_argument("--from", dest="source", required=True, help="a file written by export")
    p = sub.add_parser(
        "coverage", help="which expected hosts can be seen; exit 1 when any is blind"
    )
    common(p)
    p.add_argument("--json", action="store_true")
    return ap


def _ledger(settings: RiskSettings, *, create: bool) -> Ledger | None:
    if not create and not settings.ledger_path.exists():
        print(
            f"hnx risk: no ledger at {settings.ledger_path}: nothing has run yet", file=sys.stderr
        )
        return None
    return Ledger(settings.ledger_path)


def _print_run(result: RunResult) -> int:
    print(json.dumps(result.summary, indent=2, sort_keys=True, default=str))
    if not result.ran:
        print("hnx risk: another run holds the ledger: nothing was done", file=sys.stderr)
    elif not result.summary["ok"]:
        print(
            "hnx risk: the run is NOT ok: no score was stored; "
            + "; ".join(result.summary["problems"]),
            file=sys.stderr,
        )
    pairs = result.summary.get("process_pairs")
    if pairs is not None and not pairs["ok"]:
        print(f"hnx risk: process pairs were not read: {pairs['error']}", file=sys.stderr)
    return result.exit_code


def _run(
    ns: argparse.Namespace, settings: RiskSettings, open_lake: Callable, clock: Callable
) -> int:
    expected = load_expected(settings.expected)
    ledger = _ledger(settings, create=True)
    assert ledger is not None
    lake = open_lake(settings)
    now = ns.now or clock()
    if ns.cmd == "backfill":
        if not 1 <= ns.hours <= MAX_BACKFILL_HOURS:
            print(f"hnx risk: --hours is 1 to {MAX_BACKFILL_HOURS}", file=sys.stderr)
            return 2
        return _print_run(
            backfill(settings, ledger, lake, expected, hours=ns.hours, now=now, clock=clock)
        )
    return _print_run(run_once(settings, ledger, lake, expected, now=now, clock=clock))


def _state(ns: argparse.Namespace, settings: RiskSettings) -> int:
    if ns.cmd == "check":
        expected = load_expected(settings.expected)
        blind_by_design = sum(1 for e in expected if not e.sensor)
        print(
            f"ok: {len(expected)} expected hosts ({blind_by_design} declared without a sensor), "
            f"ledger {settings.ledger_path}"
        )
        return 0
    if ns.cmd == "export":
        if not settings.ledger_path.exists():
            print("hnx risk: no ledger yet: nothing to export", file=sys.stderr)
            return 0
        ledger = Ledger(settings.ledger_path)
        runs = ledger.backup_to(ns.out)
        digest = hashlib.sha256(Path(ns.out).read_bytes()).hexdigest()
        print(json.dumps({"file": ns.out, "runs": runs, "sha256": digest}, sort_keys=True))
        return 0
    runs = Ledger(settings.ledger_path).restore_from(ns.source)
    print(json.dumps({"restored_runs": runs}))
    return 0


def _read(ns: argparse.Namespace, settings: RiskSettings) -> int:
    if ns.cmd == "pairs" and (settings.process_pairs is None or ns.days < 1):
        why = "--days is 1 or more" if ns.days < 1 else "switched off (no process_pairs section)"
        print(f"hnx risk: process pairs: {why}", file=sys.stderr)
        return 2
    ledger = _ledger(settings, create=False)
    if ledger is None:
        return 1
    if ns.cmd == "coverage":
        view = coverage_view(ledger)
        if ns.json:
            print(
                json.dumps(
                    {k: v for k, v in view.items() if k != "_rows"}, indent=2, sort_keys=True
                )
            )
        else:
            sys.stdout.write(render_coverage(view))
        return 1 if (view["blind"] or view["run_finished"] is None) else 0
    if ns.cmd == "pairs":
        assert settings.process_pairs is not None  # checked above
        view = pairs_view(
            ledger,
            settings.process_pairs,
            [e.name for e in load_expected(settings.expected)],
            days=ns.days,
            host=ns.host,
        )
        if ns.json:
            print(json.dumps(view, indent=2, sort_keys=True))
        else:
            sys.stdout.write(render_pairs(view))
        return 0 if view["last_day"] is not None else 1
    if ns.cmd == "top":
        view = top(ledger, settings.score, window_hours=ns.window)
        if ns.json:
            print(json.dumps(view, indent=2, sort_keys=True))
        else:
            sys.stdout.write(render_top(view))
        return 0 if view["run_finished"] is not None else 1
    try:
        x = explain(ledger, settings.score, ns.entity, window_hours=ns.window, at=ns.at)
    except NotScored as exc:
        print(f"hnx risk: {exc}", file=sys.stderr)
        return 1
    sys.stdout.write(render_explain(x))
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    open_lake: Callable[[RiskSettings], Any] = _open_lake,
    clock: Callable[[], datetime] = _now,
) -> int:
    ns = _parser().parse_args(argv)
    try:
        settings = load_settings(ns.config)
        if ns.cmd in ("run", "backfill"):
            return _run(ns, settings, open_lake, clock)
        if ns.cmd in ("check", "export", "restore"):
            return _state(ns, settings)
        return _read(ns, settings)
    except (SettingsError, CoverageError, LedgerError, LakeError) as exc:
        print(f"hnx risk: {exc}", file=sys.stderr)
        return 2
    except Exception:  # never exit 1 by accident: 1 means "ran, and the run is not ok"
        traceback.print_exc()
        return 100


if __name__ == "__main__":
    sys.exit(main())
