#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: suricata-criteria
#   kind: check
#   purpose: Fail when the sensor's capture stopped, drops too much, runs old rules or could not load some of them.
#   owner: platform
#   trigger: [manual]
#   invariant: [suricata/capture-running, suricata/capture-drops, suricata/rules-current, suricata/rules-loaded]
#   inputs: criteria.json (written by role suricata), the eve log's stats records and the rules file's age
#   outputs: one line saying what was counted
#   fixture_arg: --fixture
#   input_args: [--config, --now]
#   exit:
#     "0": the criterion holds
#     "1": it does not
#     "100": could not measure (a file is missing or cannot be read, or too little has been written yet)
"""The suricata module's criteria, judged from what the engine wrote.  It asks the engine nothing:
its command socket is root's, and a criterion never runs as root.

The engine writes a stats record every interval whether or not a packet arrives, so a quiet network
still counts a few packets and a stopped capture counts none.  ``--fixture DIR`` reads
``criteria.json`` from a directory; its file names are relative to it and it gives ``now`` and
``rules_mtime``.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
from pathlib import Path

from homelabnext.invariants.capture_check import (
    COULD_NOT_MEASURE,
    Unmeasured,
    arguments,
    settings,
)

CONFIG = "/etc/hnx-modules/suricata/criteria.json"
#: how far back into a log one run reads before it gives up
READ_CAP = 512 * 1024 * 1024
BLOCK = 1024 * 1024


def lines_from_the_end(path: Path):
    with open(path, "rb") as fh:
        at = fh.seek(0, os.SEEK_END)
        rest = b""
        while at:
            size = min(BLOCK, at)
            at -= size
            fh.seek(at)
            parts = (fh.read(size) + rest).split(b"\n")
            rest = parts[0]
            yield from reversed(parts[1:])
        yield rest


def stats_since(eve: Path, since: float) -> list[tuple[float, dict]]:
    """``(time, stats)`` oldest first: every record from ``since`` on and the last one before it
    (the rotated log is read when the live one does not reach back that far)."""
    out: list[tuple[float, dict]] = []
    budget = READ_CAP
    for path in (eve, eve.with_name(eve.name + ".1")):
        if path != eve and not path.exists():
            break
        for line in lines_from_the_end(path):
            budget -= len(line) + 1
            if budget < 0:
                return out[::-1]
            if b'"stats"' not in line:
                continue
            try:
                record = json.loads(line)
                if record.get("event_type") != "stats":
                    continue
                at = dt.datetime.fromisoformat(record["timestamp"]).timestamp()
                out.append((at, record["stats"]))
            except (ValueError, KeyError, TypeError):
                continue  # a line still being written
            if at < since:
                return out[::-1]
    return out[::-1]


def recent(cfg: dict, now: float, window: float) -> list[tuple[float, dict]]:
    return stats_since(Path(cfg["eve"]), now - window)


def fresh(cfg: dict, now: float, records: list) -> None:
    if not records or now - records[-1][0] > cfg["stopped_minutes"] * 60:
        raise Unmeasured("no recent stats record (see suricata/capture-running)")


def counted(records: list, key: str, since: float, now: float) -> int:
    """How much the engine's cumulative counter ``capture.<key>`` grew from ``since`` on."""
    total, before = 0, None
    for at, stats in records:
        capture = stats.get("capture") or {}
        if key not in capture:
            raise Unmeasured(f"the stats record holds no capture.{key} (not an af-packet capture?)")
        value, uptime = int(capture[key]), int(stats.get("uptime", 0))
        if before is None:
            # an engine that started inside the window: all it has counted is the window's
            if at >= since and uptime <= now - since:
                total += value
        elif value >= before[0] and uptime >= before[1]:
            total += value - before[0]
        else:  # it restarted, and counts from nothing again
            total += value
        before = (value, uptime)
    return total


def covered(records: list, since: float) -> float:
    """The seconds of the window the records reach over."""
    if records[0][0] < since:
        return float("inf")
    return records[-1][0] - records[0][0]


def capture(cfg: dict, now: float) -> tuple[int, str]:
    minutes = cfg["stopped_minutes"]
    window = minutes * 60
    records = recent(cfg, now, window)
    if not records:
        if now - Path(cfg["eve"]).stat().st_mtime > window:
            return 1, f"nothing was written to {cfg['eve']} for over {minutes} minutes"
        raise Unmeasured(f"{cfg['eve']} holds no stats record yet")
    age = now - records[-1][0]
    if age > window:
        return 1, f"the last stats record is {age / 60:.0f} minutes old: the sensor stopped writing"
    packets = counted(records, "kernel_packets", now - window, now)
    if packets:
        return 0, f"{packets} packet(s) counted in the last {minutes} minutes"
    if covered(records, now - window) < window * 0.9:
        raise Unmeasured(f"no packet yet, and less than {minutes} minutes of stats to judge")
    return 1, f"no packet was counted in the last {minutes} minutes: the capture stopped"


def drops(cfg: dict, now: float) -> tuple[int, str]:
    window = cfg["drop_minutes"] * 60
    records = recent(cfg, now, window)
    fresh(cfg, now, records)
    if covered(records, now - window) < window / 2:
        raise Unmeasured(f"less than half of the {cfg['drop_minutes']} minute window is written")
    packets = counted(records, "kernel_packets", now - window, now)
    dropped = counted(records, "kernel_drops", now - window, now)
    said = f"{dropped} of {packets} packet(s) dropped in the last {cfg['drop_minutes']} minutes"
    if packets < cfg["min_packets"]:
        return 0, f"{said}; too few packets to judge a share"
    share = dropped / packets
    said += f" ({share:.1%}, bound {cfg['max_drop_ratio']:.1%})"
    return (1 if share > cfg["max_drop_ratio"] else 0), said


def rules_age(cfg: dict, now: float) -> tuple[int, str]:
    bound = cfg["max_rules_age_hours"]
    if not bound:
        return 0, "the scheduled rule fetch is off by the site's choice: the age is not judged"
    rules = Path(cfg["rules"])
    mtime = cfg.get("rules_mtime")
    if mtime is None:
        if not rules.parent.is_dir():
            raise Unmeasured(f"{rules.parent} is not there")
        if not rules.exists():
            return 1, f"there is no ruleset at {rules}"
        mtime = rules.stat().st_mtime
    hours = (now - mtime) / 3600
    said = f"the rules were fetched {hours:.0f} hours ago (bound {bound})"
    return (1 if hours > bound else 0), said


def rules_load(cfg: dict, now: float) -> tuple[int, str]:
    records = recent(cfg, now, cfg["stopped_minutes"] * 60)
    fresh(cfg, now, records)
    engines = (records[-1][1].get("detect") or {}).get("engines")
    if not engines:
        raise Unmeasured("the stats record names no detection engine")
    loaded = sum(int(e["rules_loaded"]) for e in engines)
    failed = sum(int(e["rules_failed"]) for e in engines)
    said = f"{loaded} rule(s) loaded, {failed} failed (bound {cfg['max_rules_failed']})"
    return (1 if failed > cfg["max_rules_failed"] or not loaded else 0), said


CRITERIA = {"capture": capture, "drops": drops, "rules-age": rules_age, "rules-load": rules_load}


def main(argv: list[str] | None = None) -> int:
    a = arguments("suricata-criteria", __doc__.split("\n")[0], CONFIG, CRITERIA, argv)
    try:
        cfg, now = settings(a)
        if a.fixture:
            cfg["eve"], cfg["rules"] = str(a.fixture / cfg["eve"]), str(a.fixture / cfg["rules"])
        code, said = CRITERIA[a.criterion](cfg, now)
    except Unmeasured as exc:
        print(f"suricata-criteria: could not measure: {exc}", file=sys.stderr)
        return COULD_NOT_MEASURE
    except Exception as exc:  # a crash would exit 1 and read as the check's verdict
        print(f"suricata-criteria: could not measure: {type(exc).__name__}: {exc}", file=sys.stderr)
        return COULD_NOT_MEASURE
    print(said)
    return code


if __name__ == "__main__":
    sys.exit(main())
