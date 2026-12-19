# SPDX-License-Identifier: Apache-2.0
"""The bus's three health measurements (ADR-0009 decision 5), written as textfile metrics.

* ``events_dead_letter_depth{consumer}``: dead letters a durable consumer holds.
* ``events_consumer_lag{consumer}``: messages the consumer has not settled yet (waiting or
  in flight), read from the consumer's ``pending()``.
* ``events_forwarder_up``: 1 when the forwarder's ``/healthz`` answered and its bus is not down.
* ``events_health_check_timestamp_seconds``: when the check ran, so a stopped writer shows as a
  stale file and never as a frozen pass.

A measurement that cannot be taken is **left out**, never written as zero: the criteria read an
absent series as a fail.  The module only measures; thresholds live in the lab criteria.
"""

from __future__ import annotations

import json
import os
import time
import urllib.request
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

__all__ = ["measure", "probe_forwarder", "render", "write_textfile"]

HEALTHZ_TIMEOUT_S = 5.0


def probe_forwarder(url: str, *, timeout: float = HEALTHZ_TIMEOUT_S) -> bool:
    """True when the forwarder's health URL answers 200 and reports its bus as not down."""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            if resp.status != 200:
                return False
            body = json.loads(resp.read(4096))
    except (OSError, ValueError):
        return False
    return isinstance(body, dict) and body.get("status") == "ok" and body.get("bus") != "down"


def measure(
    bus: Any,
    consumers: Mapping[str, str],
    *,
    forwarder_up: Callable[[], bool] | None = None,
    now: Callable[[], float] = time.time,
) -> dict[str, Any]:
    """The measurements: ``dead`` and ``lag`` (consumer name to count; a consumer that could not
    be read is absent), ``forwarder`` (0/1, or absent without a probe) and ``at`` (seconds)."""
    out: dict[str, Any] = {"dead": {}, "lag": {}, "at": now()}
    for name, subject in consumers.items():
        try:
            c = bus.consumer(name, subject)
            out["dead"][name] = len(c.dead_letters())
            pending = getattr(c, "pending", None)
            if pending is not None:
                out["lag"][name] = int(pending())
        except Exception:  # a bus fault is an unmeasured series, not a crash and not a zero
            out["dead"].pop(name, None)
    if forwarder_up is not None:
        out["forwarder"] = 1 if forwarder_up() else 0
    return out


def render(m: Mapping[str, Any]) -> str:
    """The metrics textfile form of :func:`measure`'s result."""
    lines = [
        "# TYPE events_dead_letter_depth gauge",
        *(f'events_dead_letter_depth{{consumer="{k}"}} {v}' for k, v in sorted(m["dead"].items())),
        "# TYPE events_consumer_lag gauge",
        *(f'events_consumer_lag{{consumer="{k}"}} {v}' for k, v in sorted(m["lag"].items())),
    ]
    if "forwarder" in m:
        lines += ["# TYPE events_forwarder_up gauge", f"events_forwarder_up {m['forwarder']}"]
    lines += [
        "# TYPE events_health_check_timestamp_seconds gauge",
        f"events_health_check_timestamp_seconds {int(m['at'])}",
    ]
    return "\n".join(lines) + "\n"


def write_textfile(path: str | Path, text: str) -> None:
    """Write ``text`` by rename, so a reader never sees half a file."""
    out = Path(path)
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, out)


def parse_consumers(items: Sequence[str]) -> dict[str, str]:
    """``NAME=SUBJECT`` pairs to a mapping (``ValueError`` for anything else)."""
    out: dict[str, str] = {}
    for item in items:
        name, sep, subject = item.partition("=")
        if not sep or not name or not subject:
            raise ValueError(f"consumer {item!r}: expected NAME=SUBJECT")
        out[name] = subject
    return out
