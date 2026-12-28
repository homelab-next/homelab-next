#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: zeek-criteria
#   kind: check
#   purpose: Fail when a capture of the network monitor stopped or drops too much.
#   owner: platform
#   trigger: [manual]
#   invariant: [zeek/capture-running, zeek/capture-drops]
#   inputs: criteria.json (written by role zeek) and each capture's stats.log
#   outputs: one line per capture
#   fixture_arg: --fixture
#   input_args: [--config, --now]
#   exit:
#     "0": the criterion holds
#     "1": it does not
#     "100": could not measure (a file is missing or cannot be read, or too little has been written yet)
"""The zeek module's criteria, judged from each capture's ``stats.log``.

The monitor writes a heartbeat every interval, with the packets processed and dropped since the last
one, whether or not a packet arrived: a quiet network still counts a few packets and a stopped
capture counts none.  ``--fixture DIR`` reads ``criteria.json`` from a directory; its ``log_root``
is relative to it and it gives ``now``.
"""

from __future__ import annotations

import datetime as dt
import json
import sys
from pathlib import Path

try:
    from homelabnext.invariants.capture_check import (
        AHEAD,
        COULD_NOT_MEASURE,
        Unmeasured,
        arguments,
        not_ahead,
        settings,
    )
except ImportError as exc:  # an older hnx on the host: exit 1 would read as a red sensor
    print(f"zeek-criteria: could not measure: {exc}", file=sys.stderr)
    sys.exit(100)

CONFIG = "/etc/hnx-modules/zeek/criteria.json"
#: the capture units' own state directories: root writes them, no container mounts them
STATE_ROOT = "/var/lib/hnx-zeek"


def heartbeats(directory: Path, now: float) -> list[tuple[float, int, int]]:
    """``(time, processed, dropped)`` in the order written, from the rotated log and the live one."""
    out = []
    for path in (directory / "stats.log.1", directory / "stats.log"):
        if not path.exists():
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    row = json.loads(line)
                    ts = row["ts"]
                    if isinstance(ts, str):
                        ts = dt.datetime.fromisoformat(ts).timestamp()
                    out.append((float(ts), int(row["pkts_proc"]), int(row.get("pkts_dropped", 0))))
                except (ValueError, KeyError, TypeError):
                    continue  # a line still being written, or the hole a truncation left
    if out:
        not_ahead(out[-1][0], now, "the last heartbeat")
    return [row for row in out if row[0] <= now + AHEAD]


def restarting_since(path: Path, now: float, window: float) -> float | None:
    """The first of the unbroken run of starts that reaches to now, from the capture's ``starts`` file in the units' state directory:
    starts less than half the window apart.  A monitor that keeps restarting empties its log each time."""
    if not path.exists():
        return None
    first, last = None, now
    for line in reversed(path.read_text(encoding="utf-8").split()):
        at = float(line)
        if at > now + AHEAD:
            continue
        if last - at >= window / 2:
            break
        first = last = at
    return first


def capture(cfg: dict, directory: Path, state: Path, now: float) -> tuple[int, str]:
    minutes = cfg["stopped_minutes"]
    window = minutes * 60
    rows = heartbeats(directory, now)
    packets = sum(p + d for at, p, d in rows if at >= now - window)
    if not packets:
        first = restarting_since(state, now, window)
        if first is not None and now - first >= window:
            return 1, f"restarting for {(now - first) / 60:.0f} minutes and not one packet counted"
    if not rows:
        live = directory / "stats.log"
        if live.exists() and now - live.stat().st_mtime > window:
            return 1, f"nothing was written for over {minutes} minutes"
        raise Unmeasured("no heartbeat yet")
    age = now - rows[-1][0]
    if age > window:
        return 1, f"the last heartbeat is {age / 60:.0f} minutes old: the monitor stopped writing"
    if packets:
        return 0, f"{packets} packet(s) counted in the last {minutes} minutes"
    if rows[0][0] >= now - window and rows[-1][0] - rows[0][0] < window * 0.9:
        raise Unmeasured(f"no packet yet, and less than {minutes} minutes of heartbeats to judge")
    return 1, f"no packet was counted in the last {minutes} minutes: the capture stopped"


def drops(cfg: dict, directory: Path, state: Path, now: float) -> tuple[int, str]:
    minutes = cfg["drop_minutes"]
    window = minutes * 60
    rows = heartbeats(directory, now)
    if not rows or now - rows[-1][0] > cfg["stopped_minutes"] * 60:
        raise Unmeasured("no recent heartbeat (see zeek/capture-running)")
    if rows[0][0] >= now - window and rows[-1][0] - rows[0][0] < window / 2:
        raise Unmeasured(f"less than half of the {minutes} minute window is written")
    inside = [(p, d) for at, p, d in rows if at >= now - window]
    dropped = sum(d for _, d in inside)
    packets = sum(p for p, _ in inside) + dropped
    said = f"{dropped} of {packets} packet(s) dropped in the last {minutes} minutes"
    if packets < cfg["min_packets"]:
        return 0, f"{said}; too few packets to judge a share"
    share = dropped / packets
    said += f" ({share:.1%}, bound {cfg['max_drop_ratio']:.1%})"
    return (1 if share > cfg["max_drop_ratio"] else 0), said


CRITERIA = {"capture": capture, "drops": drops}


def main(argv: list[str] | None = None) -> int:
    a = arguments("zeek-criteria", __doc__.split("\n")[0], CONFIG, CRITERIA, argv)
    try:
        cfg, now = settings(a)
        root = Path(cfg["log_root"])
        starts = Path(cfg.get("state_root", STATE_ROOT))
        if a.fixture:
            root, starts = a.fixture / root, a.fixture / starts
        if not cfg["captures"]:
            raise Unmeasured("the settings name no capture")
    except Exception as exc:  # a crash would exit 1 and read as the check's verdict
        print(f"zeek-criteria: could not measure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return COULD_NOT_MEASURE
    codes = []
    for slug in cfg["captures"]:  # one blind capture is red, whatever another one could not say
        try:
            code, said = CRITERIA[a.criterion](cfg, root / slug, starts / f"{slug}.starts", now)
        except Exception as exc:
            code, said = COULD_NOT_MEASURE, f"could not measure: {exc}"
        codes.append(code)
        print(f"{slug}: {said}")
    if 1 in codes:
        return 1
    return COULD_NOT_MEASURE if COULD_NOT_MEASURE in codes else 0


if __name__ == "__main__":
    sys.exit(main())
