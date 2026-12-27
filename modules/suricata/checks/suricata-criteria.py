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
    print(f"suricata-criteria: could not measure: {exc}", file=sys.stderr)
    sys.exit(100)

CONFIG = "/etc/hnx-modules/suricata/criteria.json"
#: how far back into the logs one run reads before it says it could not measure.  A busy sensor wrote 270 MB of
#: eve log an hour: this is some fifteen such hours, so an hour's window fits with room for peaks
READ_CAP = 4 * 1024 * 1024 * 1024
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


def stats_since(eve: Path, since: float) -> tuple[list[tuple[float, dict]], bool]:
    """``(records, capped)``: ``(time, stats)`` oldest first, every record from ``since`` on and the last
    one before it (the rotated log is read when the live one does not reach back that far).  ``capped``:
    ``READ_CAP`` was used up before ``since`` was reached."""
    out: list[tuple[float, dict]] = []
    budget = READ_CAP
    for path in (eve, eve.with_name(eve.name + ".1")):
        if path != eve and not path.exists():
            break
        for line in lines_from_the_end(path):
            budget -= len(line) + 1
            if budget < 0:
                return out[::-1], True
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
                return out[::-1], False
    return out[::-1], False


def recent(cfg: dict, now: float, window: float) -> tuple[list[tuple[float, dict]], bool]:
    records, capped = stats_since(Path(cfg["eve"]), now - window)
    if records:
        not_ahead(records[-1][0], now, "the last stats record")
    return [r for r in records if r[0] <= now + AHEAD], capped


def over_cap(minutes: int) -> Unmeasured:
    return Unmeasured(
        f"read {READ_CAP / 2**30:.1f} GB of the eve log and it does not reach back {minutes} minutes"
    )


def fresh(cfg: dict, now: float, records: list) -> None:
    if not records or now - records[-1][0] > cfg["stopped_minutes"] * 60:
        raise Unmeasured("no recent stats record (see suricata/capture-running)")


def still_writes_the_rotated_file(eve: Path) -> bool:
    """A rotation the engine did not follow: the live file is still empty and the rotated one was
    written well after it was made."""
    rotated = eve.with_name(eve.name + ".1")
    if not eve.exists() or not rotated.exists() or eve.stat().st_size:
        return False
    return rotated.stat().st_mtime - eve.stat().st_mtime > AHEAD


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
    eve = Path(cfg["eve"])
    if still_writes_the_rotated_file(eve):
        return (
            1,
            f"the engine still writes the rotated file: {eve} stays empty, and nothing reads it",
        )
    records, capped = recent(cfg, now, window)
    if not records:
        if capped:
            raise over_cap(minutes)
        if now - eve.stat().st_mtime > window:
            return 1, f"nothing was written to {eve} for over {minutes} minutes"
        raise Unmeasured(f"{eve} holds no stats record yet")
    age = now - records[-1][0]
    if age > window:
        return 1, f"the last stats record is {age / 60:.0f} minutes old: the sensor stopped writing"
    packets = counted(records, "kernel_packets", now - window, now)
    if packets:  # proved by what was read, whether or not it is the whole window
        return 0, f"{packets} packet(s) counted in the last {minutes} minutes"
    if capped:
        raise over_cap(minutes)
    if covered(records, now - window) < window * 0.9:
        raise Unmeasured(f"no packet yet, and less than {minutes} minutes of stats to judge")
    return 1, f"no packet was counted in the last {minutes} minutes: the capture stopped"


def drops(cfg: dict, now: float) -> tuple[int, str]:
    minutes = cfg["drop_minutes"]
    window = minutes * 60
    records, capped = recent(cfg, now, window)
    if capped and not records:
        raise over_cap(minutes)
    fresh(cfg, now, records)
    if not capped and covered(records, now - window) < window / 2:
        raise Unmeasured(f"less than half of the {minutes} minute window is written")
    packets = counted(records, "kernel_packets", now - window, now)
    dropped = counted(records, "kernel_drops", now - window, now)
    span = (
        f"the part of the last {minutes} minutes read" if capped else f"the last {minutes} minutes"
    )
    said = f"{dropped} of {packets} packet(s) dropped in {span}"
    judged = packets >= cfg["min_packets"]
    share = dropped / packets if judged and packets else 0.0
    if judged:
        said += f" ({share:.1%}, bound {cfg['max_drop_ratio']:.1%})"
    if share > cfg["max_drop_ratio"]:  # a red that was read stays red
        return 1, said
    if capped:
        raise over_cap(minutes)
    return 0, said if judged else f"{said}; too few packets to judge a share"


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
    not_ahead(mtime, now, "the ruleset")
    hours = (now - mtime) / 3600
    said = f"the rules were fetched {hours:.0f} hours ago (bound {bound})"
    return (1 if hours > bound else 0), said


def rules_load(cfg: dict, now: float) -> tuple[int, str]:
    records, capped = recent(cfg, now, 0)  # the last record is all this needs
    if capped and not records:
        raise over_cap(cfg["stopped_minutes"])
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
