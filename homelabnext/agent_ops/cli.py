# SPDX-License-Identifier: Apache-2.0
"""``hnx agent-ops``: agent-run spans in the lake, and the two criteria over them.

``collect --config FILE``  one pass of the collector, then the runs file where ``runs_file`` is set
``check --config FILE [--criterion NAME]``  judge; with ``--control FILE``, judge a recorded input
``validate --config FILE``  load the settings
``ensure-tables --config FILE``  create the namespace and the table (never alters one)

Exit: ``check`` 0 pass, 1 red, 100 could not measure; ``collect`` 0, or 1 when a record was
refused or a run record is to be read again, 100 when a source cannot be read; 2 usage or
settings.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from typing import Any

from homelabnext._cliargs import load_doc
from homelabnext.conform.adapters.gateway_usage import UsageError

from .judge import CRITERIA, FAIL, PASS, Snapshot, judge
from .settings import Settings, SettingsError, limits_from, load_env, load_settings
from .spans import when

__all__ = ["main"]

_CODE = {PASS: 0, FAIL: 1}
_CONTROL = ("measure_from", "run_binding_required_from", "window_s", "settle_s")


def _now() -> datetime:
    return datetime.now(UTC)


def control(path: str, names: Sequence[str]) -> int:
    """Judge a recorded snapshot: its own clock and settings, no live system."""
    doc = load_doc(path, SettingsError)
    limits = limits_from({k: v for k, v in doc["settings"].items() if k in _CONTROL})
    snap = Snapshot(
        now=when(doc["now"]),
        runs=doc.get("runs", []),
        spans=doc.get("spans", []),
        usage=doc.get("usage", []),
        audit=doc.get("audit", []),
        dropped=doc.get("dropped", 0),
        dropped_at=when(doc.get("dropped_at")),
        written_through=when(doc.get("written_through")),
        skipped=doc.get("skipped", 0),
        profiles=doc.get("profiles", {}),
    )
    return _report({name: judge(name, snap, limits) for name in names}, "control input: ")


def _said(exc: Exception) -> str:
    """An error by its type, with its message only where the message is made to be shown."""
    from .sources import NotMeasured

    name = type(exc).__name__
    ours = isinstance(exc, NotMeasured | SettingsError | UsageError)
    return f"{name}: {str(exc)[:200]}" if ours else name


def _report(verdicts: dict[str, Any], prefix: str = "") -> int:
    for name, verdict in verdicts.items():
        print(f"{prefix}{name}: {verdict.status}: {verdict.evidence}")
    codes = [_CODE.get(v.status, 100) for v in verdicts.values()]
    return 1 if 1 in codes else max(codes)


def _check(cfg: Settings, names: Sequence[str], now: datetime) -> int:
    from .sources import Sources, open_lake

    try:
        snap = Sources(cfg).snapshot(open_lake(cfg), now)
    except Exception as exc:  # any source that cannot be read: never a pass, never red
        print(f"could not measure: {_said(exc)}")
        return 100
    return _report({name: judge(name, snap, cfg.limits) for name in names})


def _collect(cfg: Settings, now: datetime) -> int:
    from homelabnext.conform.adapters import nats_jetstream

    from .collect import collect
    from .sources import Sources, open_lake

    live = cfg.events
    try:
        sources, lake = Sources(cfg), open_lake(cfg)
        bus = nats_jetstream.make(
            scratch=False,
            provision=False,
            client_name="hnx-agent-ops",
            ack_wait=30.0,
            **dict(live),
        )
        try:
            notes: list[str] = []
            counts, unread = collect(bus, sources, lake, cfg.tlp, cfg.lookback_s, now, notes)
        finally:
            bus.close()
    except Exception as exc:
        print(f"hnx agent-ops collect: {_said(exc)}", file=sys.stderr)
        return 100
    if cfg.runs_file:
        from . import runs_file

        try:  # after the writes: a failure here takes nothing back and keeps the old file
            runs_file.refresh(sources, lake, **cfg.runs_file, now=now, notes=notes)
        except Exception as exc:
            unread["the runs file"] = exc
    keys = ("runs", "calls", "tools", "held", "refused", "quarantined", "retried", "untraced")
    print("agent-ops collect: " + ", ".join(f"{counts[k]} {k}" for k in keys))
    for note in notes:
        print(f"agent-ops collect: {note}")
    for source, exc in unread.items():
        print(f"hnx agent-ops collect: {source} failed: {_said(exc)}", file=sys.stderr)
    if unread:
        return 100
    return 1 if counts["refused"] or counts["quarantined"] or counts["retried"] else 0


def main(argv: Sequence[str] | None = None, *, clock: Callable[[], datetime] = _now) -> int:
    parser = argparse.ArgumentParser(prog="hnx agent-ops")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("collect", "check", "validate", "ensure-tables"):
        p = sub.add_parser(name)
        p.add_argument("--config")
        if name == "check":
            p.add_argument("--criterion", choices=sorted(CRITERIA))
            p.add_argument("--control", help="a recorded input instead of the live system")
    ns = parser.parse_args(argv)
    names = [ns.criterion] if getattr(ns, "criterion", None) else sorted(CRITERIA)
    try:
        if getattr(ns, "control", None):
            return control(ns.control, names)
        if not ns.config:
            raise SettingsError("--config is required")
        cfg = load_settings(ns.config)
        if ns.cmd == "validate":
            return 0
        if cfg.env_file:
            load_env(cfg.env_file)
        if ns.cmd == "check":
            return _check(cfg, names, clock())
        if ns.cmd == "ensure-tables":
            from .sources import open_lake

            open_lake(cfg, ensure=True)
            return 0
        return _collect(cfg, clock())
    except (SettingsError, KeyError, TypeError) as exc:
        print(f"usage: hnx agent-ops: {exc}", file=sys.stderr)
        return 2
