# SPDX-License-Identifier: Apache-2.0
"""``hnx hunt propose [--leads-file F] [--report-file F ...] --attack-snapshot F [--config F] [--days N]
--json``
``hnx hunt run --hypothesis FILE --config FILE --print [--now T]``

``propose`` prints the hypothesis cards of the leads in F (a JSON list, or a mapping with
``leads``) and how many leads made none, and why.  A report file is one research record
(``hnx-cti-research/1``); its cards are in the same list and the reports without one are counted by
reason under ``reports_without_a_card``.  It reads no lake and stores nothing.

``run`` hunts one card, read-only, and prints the result with its one verdict.  It files nothing
and asks nobody: whoever runs it has decided to.  The config is one YAML or JSON file::

    lake: {domain, warehouse, catalog, read_catalog, user, credential_file, ca_file}
    hunt: {namespace, deadline_s, max_statements, max_rows, ignore_domains, ignore_networks,
           own_lookups: {sources, within_minutes}}
    tlp_readers: [{reader: analyzer:hunt, ceiling: red, why}]    the site's declaration

Exit 0: printed; 2: bad input or settings; 100: the lake could not be opened.  A hunt whose
statements fail prints ``inconclusive`` and exits 0: that is its answer."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from homelabnext._cliargs import iso_when, load_doc
from homelabnext.detections.attack import SnapshotError, load_snapshot
from homelabnext.lake.blue_planner import PlannerError
from homelabnext.lake.ceiling import CeilingError
from homelabnext.lake.errors import LakeError
from homelabnext.retro.model import RetroError

from . import build, model, report
from .run import (
    DEFAULT_MAX_ROWS,
    DEFAULT_MAX_STATEMENTS,
    READER,
    own_lookups_setting,
    red_grant,
    run_card,
)

__all__ = ["main"]

MAX_ROWS = 100_000
MAX_DEADLINE_S = 3600
_NAME = re.compile(r"[a-z][a-z0-9_]*\Z")

_HUNT_KEYS = frozenset(
    {
        "namespace", "deadline_s", "max_statements", "max_rows", "ignore_domains",
        "ignore_networks", "own_lookups",
    }
)  # fmt: skip


class _Usage(Exception):
    pass


def _open_lake(live: Mapping[str, Any], deadline_s: float) -> Any:
    from homelabnext.retro.engine import open_engine

    return open_engine(live, deadline_s=deadline_s)


def _config(path: str, *, lake: bool) -> tuple[dict[str, Any], dict[str, Any]]:
    doc = load_doc(path, _Usage)
    if not isinstance(doc, dict):
        raise _Usage("the config is a mapping")
    live, hunt = doc.get("lake") or {}, doc.get("hunt") or {}
    if not isinstance(live, dict) or not isinstance(hunt, dict):
        raise _Usage("lake and hunt are mappings")
    for key in ("ignore_domains", "ignore_networks"):
        value = hunt.get(key) or []
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise _Usage(f"hunt.{key} is a list of texts")
    if set(hunt) - _HUNT_KEYS:
        raise _Usage(f"hunt: unknown key(s) {', '.join(sorted(map(str, set(hunt) - _HUNT_KEYS)))}")
    if not all(isinstance(v, str) for v in live.values()):
        raise _Usage("every lake setting is a text")
    for key, value in (
        ("lake.catalog", live.get("catalog")),
        ("lake.read_catalog", live.get("read_catalog")),
        ("hunt.namespace", hunt.get("namespace")),
    ):
        if value is not None and not (isinstance(value, str) and _NAME.match(value)):
            raise _Usage(f"{key} is one plain name")
    for need in ("domain", "warehouse", "catalog", "user", "credential_file") if lake else ():
        if not live.get(need):
            raise _Usage(f"settings: lake.{need} is required")
    return live, hunt


def _positive(hunt: Mapping[str, Any], key: str, default: int) -> int:
    value = hunt.get(key, default)
    if type(value) is not int or value < 1:
        raise _Usage(f"hunt.{key} is a positive whole number")
    return value


def _json(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise _Usage(f"{path}: {type(exc).__name__}") from None


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="hnx hunt", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("propose", help="print the hypothesis cards of some leads; stores nothing")
    p.add_argument("--leads-file")
    p.add_argument(
        "--report-file", action="append", default=[], help="one research record (repeatable)"
    )
    p.add_argument("--config", help="for hunt.ignore_domains and hunt.ignore_networks")
    p.add_argument(
        "--attack-snapshot", required=True, help="the known technique ids (detections.attack)"
    )
    p.add_argument("--days", type=int, default=model.DEFAULT_DAYS, help="the look-back")
    p.add_argument("--json", action="store_true", required=True, help="print JSON")
    p = sub.add_parser("run", help="hunt one card, read-only; print the result")
    p.add_argument("--hypothesis", required=True, help="one card (JSON)")
    p.add_argument("--config", required=True)
    p.add_argument("--print", action="store_true", required=True, help="print, store nothing")
    p.add_argument("--now", type=iso_when, help="the clock (ISO 8601 with offset)")
    return ap


def _propose(ns: argparse.Namespace) -> dict[str, Any]:
    hunt = _config(ns.config, lake=False)[1] if ns.config else {}
    if not ns.leads_file and not ns.report_file:
        raise _Usage("give --leads-file, --report-file or both")
    doc = _json(ns.leads_file) if ns.leads_file else []
    leads = doc.get("leads") if isinstance(doc, dict) else doc
    if not isinstance(leads, list):
        raise _Usage("the leads file is a list, or a mapping with a leads list")
    if not 1 <= ns.days <= model.MAX_DAYS:
        raise _Usage(f"--days is 1 to {model.MAX_DAYS}")
    known = load_snapshot(ns.attack_snapshot)
    cards, without = build.build_cards(
        leads,
        known,
        ignore_domains=hunt.get("ignore_domains") or (),
        ignore_networks=hunt.get("ignore_networks") or (),
        days=ns.days,
    )
    if not ns.report_file:
        return {"cards": cards, "without_a_card": without}
    more, reports = report.build_report_cards(
        [_json(f) for f in ns.report_file], known, days=ns.days
    )
    return {"cards": cards + more, "without_a_card": without, "reports_without_a_card": reports}


def _run(
    ns: argparse.Namespace,
    open_lake: Callable[[Mapping[str, Any], float], Any],
    clock: Callable[[], datetime],
) -> dict:
    live, hunt = _config(ns.config, lake=True)
    card = model.check_card(_json(ns.hypothesis))  # before any sign-in
    max_rows = _positive(hunt, "max_rows", DEFAULT_MAX_ROWS)
    if max_rows > MAX_ROWS:  # past this the engine's own cap would cut an answer without a word
        raise _Usage(f"hunt.max_rows is at most {MAX_ROWS}")
    deadline = _positive(hunt, "deadline_s", 120)
    if deadline > MAX_DEADLINE_S:
        raise _Usage(f"hunt.deadline_s is at most {MAX_DEADLINE_S}")
    if ns.now and not 1970 <= ns.now.year <= 9000:
        raise _Usage("--now is out of range")
    try:
        own_lookups_setting(hunt.get("own_lookups"))  # before any sign-in
    except ValueError as exc:
        raise _Usage(f"hunt.{exc}") from None
    readers = load_doc(ns.config, _Usage).get("tlp_readers")
    if not isinstance(readers, list):
        raise _Usage(f"tlp_readers is a list with the entry of {READER}")
    red_grant(readers)  # before any sign-in
    if live["user"] != READER:  # the engine filters rows by account: it must be the declared one
        raise _Usage(f"lake.user is {READER}, the account the declaration is about")
    lake = open_lake(live, float(deadline))
    return run_card(
        card,
        lake,
        readers=readers,
        now=ns.now or clock(),
        catalog=str(live.get("read_catalog") or live["catalog"]),
        namespace=str(hunt.get("namespace") or "soc"),
        max_statements=_positive(hunt, "max_statements", DEFAULT_MAX_STATEMENTS),
        max_rows=max_rows,
        own_lookups=hunt.get("own_lookups"),
    )


def main(
    argv: list[str] | None = None,
    *,
    open_lake: Callable[[Mapping[str, Any], float], Any] = _open_lake,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> int:
    ns = _parser().parse_args(argv)
    try:
        out = _propose(ns) if ns.cmd == "propose" else _run(ns, open_lake, clock)
    except CeilingError as exc:  # the declaration, not the lake
        print(f"hnx hunt: {exc}", file=sys.stderr)
        return 2
    except LakeError as exc:
        print(f"hnx hunt: could not measure: {exc}", file=sys.stderr)
        return 100
    except RecursionError:
        print("hnx hunt: an input file is nested too deeply", file=sys.stderr)
        return 2
    except OverflowError:
        print("hnx hunt: a number or a date is out of range", file=sys.stderr)
        return 2
    except (
        _Usage,
        model.CardError,
        SnapshotError,
        PlannerError,
        RetroError,
        OSError,
        ValueError,
        yaml.YAMLError,
    ) as exc:
        print(f"hnx hunt: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0
