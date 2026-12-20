# SPDX-License-Identifier: Apache-2.0
"""The negative control: a sweep that finds nothing must mean "nothing there", not "the search is
broken".  Before every real run the job plants a known value and must find it with the same
statement builders, the same sign-in and the same engine.

The plant is one event row in ``retro.self_test`` (in upper case with a trailing dot, so folding is
exercised) and two indicator rows (the plant and a control that is not in the table).  The real
summary and detail statements run on it; the check passes only when the plant is found exactly once
and the control not at all.  The plant never reaches ``retro.sighting``, and the self-test hunt is
not in :data:`~.sweep.HUNTS`.

It proves the statement builder, the join, the folding, the time bound, the namespace, the engine
sign-in and the read and write grants on ``retro``.  It does not prove that the real event tables
hold the columns :data:`~.sweep.HUNTS` names, or that events are arriving.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from .batch import summary_sql
from .indicators import Ignore, normalise
from .model import Indicator, IndicatorRow, RetroError, digest
from .sweep import Hunt, _params, plan_spans, sweep_sql
from .tables import Store

__all__ = ["HUNT", "SelfTestResult", "plant_values", "self_test"]

#: the self-test's own hunt: the dns shape, on the table the job owns
HUNT = Hunt("domain", "self_test", ("query_hostname",), ("src_endpoint", "ip"), "src_ip", True)
_SUFFIX = ".retro-self-test.invalid"
_KEEP_DAYS = 30
_LEFTOVER_AFTER_DAYS = 2


@dataclass(frozen=True)
class SelfTestResult:
    ok: bool
    planted: str
    found: int
    control_found: int
    detail: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "planted": self.planted,
            "found": self.found,
            "control_found": self.control_found,
            "detail": self.detail,
        }


def plant_values(run_id: str) -> tuple[str, str]:
    """The plant and the control, made from the run id."""
    return (
        f"plant-{digest(run_id, 'plant')}{_SUFFIX}",
        f"absent-{digest(run_id, 'absent')}{_SUFFIX}",
    )


def _doc_address() -> str:
    return ".".join(("192", "0", "2", "77"))  # a documentation address, built at run time


def self_test(
    store: Store,
    run: Callable[[str, Mapping[str, Any]], list[dict[str, Any]]],
    lake: Any,
    *,
    now: datetime,
    run_id: str,
    ignore: Ignore | None = None,
    batch_size: int = 2,
) -> SelfTestResult:
    """Plant, sweep, check, clean up.  ``store`` writes the plant; ``run`` reads (the same engine
    the real sweep uses).  An ignore list that swallows the plant is a :class:`RetroError`."""
    plant, control = plant_values(run_id)
    for v in (plant, control):
        if not isinstance(normalise(v, ignore), Indicator):
            raise RetroError(
                "the ignore list swallows the self-test's own values; fix the list (this is not a pass)"
            )
    now = now.astimezone(UTC)
    day_lo = datetime.combine(now.date(), datetime.min.time(), UTC)
    day = (day_lo, day_lo + timedelta(days=1))
    batch = digest("self-test", run_id)
    wide = (day_lo - timedelta(days=_KEEP_DAYS), day[1])
    planted_ok = False
    detail = ""
    found = control_found = 0
    try:
        store.delete_self_test_old(lo=wide[0], hi=day_lo - timedelta(days=_LEFTOVER_AFTER_DAYS - 1))
        store.write_self_test(
            {
                "uid": digest(run_id, "event"),
                "time": now - timedelta(hours=1),
                "query_hostname": plant.upper() + ".",
                "src_endpoint": {"ip": _doc_address()},
                "run_id": run_id,
                "tlp": "red",
            }
        )
        store.write_indicators(
            [
                IndicatorRow(
                    digest("domain", v), "domain", v, "self-test", 0, batch, "search", now, run_id
                )
                for v in (plant, control)
            ],
            day=day,
        )
        since, until = plan_spans(now, 2, 2)[0]  # yesterday and today: the plant is an hour old
        sql = summary_sql(
            HUNT,
            lake=lake,
            event_catalog=store.write,
            indicator_catalog=store.write,
            batch_size=batch_size,
            namespace="retro",
        )
        summary = run(
            sql,
            {
                "since": since, "until": until, "batch": batch, "kind": "domain",
                "seen_lo": day[0], "seen_hi": day[1],
            },
        )  # fmt: skip
        detail_sql = sweep_sql(
            HUNT, 2, lake=lake, catalog=store.write, max_rows=batch_size, namespace="retro"
        )
        rows = run(
            detail_sql,
            _params(HUNT, [Indicator("domain", plant), Indicator("domain", control)], since, until),
        )
        found = sum(1 for r in summary if r.get("value") == plant)
        control_found = sum(1 for r in (*summary, *rows) if control in str(r.get("value")))
        entity = _doc_address()
        planted_ok = (
            len(summary) == 1
            and found == 1
            and int(summary[0].get("events") or 0) == 1
            and int(summary[0].get("entities") or 0) == 1
            and len(rows) == 1
            and str(rows[0].get("value")).rstrip(".") == plant
            and str(rows[0].get("entity")) == entity
            and control_found == 0
        )
        if not planted_ok:
            detail = (
                f"the summary returned {len(summary)} row(s) and the detail {len(rows)}; "
                f"the planted value was found {found} time(s) and the control {control_found}"
            )
    finally:
        problems = []
        for what, fn in (
            ("event", lambda: store.delete_self_test_run(run_id, lo=wide[0], hi=wide[1])),
            ("indicators", lambda: store.delete_indicator_batch(batch, lo=day[0], hi=day[1])),
        ):
            try:
                fn()
            except Exception as exc:  # a clean-up failure never turns a pass into a fail
                problems.append(f"clean-up of the {what} failed: {type(exc).__name__}")
        if problems:
            detail = (detail + "; " if detail else "") + "; ".join(problems)
    return SelfTestResult(planted_ok, plant, found, control_found, detail)
