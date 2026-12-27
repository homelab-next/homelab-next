# SPDX-License-Identifier: Apache-2.0
"""What the capture modules' criteria scripts share (modules/suricata and modules/zeek, ADR-0049 step 10):
their options and where their settings and the time come from."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

#: the exit code that is neither a pass nor a fail (the invariants runner reads 100 or more as that)
COULD_NOT_MEASURE = 100
#: a record or a file stamped further ahead of the clock than this many seconds is not judged
AHEAD = 300


class Unmeasured(Exception):
    """Why a criterion could not be judged."""


def stamp(at: float) -> str:
    return dt.datetime.fromtimestamp(at, dt.UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def not_ahead(at: float, now: float, what: str) -> None:
    """A clock that was set back leaves what it wrote before in the future, where a dead sensor's last
    record looks new for as long as the step was."""
    if at > now + AHEAD:
        raise Unmeasured(f"{what} is stamped {stamp(at)}, ahead of the clock ({stamp(now)})")


def arguments(
    prog: str, description: str, config: str, criteria: Iterable[str], argv: list[str] | None
) -> argparse.Namespace:
    ap = argparse.ArgumentParser(prog=prog, description=description)
    ap.add_argument("--criterion", choices=sorted(criteria), required=True)
    ap.add_argument("--config", default=config, type=Path)
    ap.add_argument("--now", type=float, help="seconds since the epoch (default: the clock)")
    ap.add_argument("--fixture", type=Path, help="a directory to judge instead of the sensor")
    return ap.parse_args(argv)


def settings(
    a: argparse.Namespace, clock: Callable[[], float] = time.time
) -> tuple[dict[str, Any], float]:
    """The settings (the fixture's own, when one is given) and the time to judge at."""
    path = a.fixture / "criteria.json" if a.fixture else a.config
    cfg = json.loads(path.read_text(encoding="utf-8"))
    return cfg, a.now if a.now is not None else cfg.get("now", clock())
