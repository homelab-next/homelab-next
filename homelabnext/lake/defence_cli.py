# SPDX-License-Identifier: Apache-2.0
"""``hnx lake defence-graph``: the process edge of :mod:`homelabnext.lake.defence_graph`.

The settings are one YAML or JSON file::

    lake:     {domain, warehouse, catalog, read_catalog, namespace, user, credential_file, ca_file}
    inputs:   the site inputs file (homelabnext.blue.defence_graph_inputs/v1, JSON)
    sources:  {namespace, census_table, findings_table, tables: [{table, max_lag_hours}]}
    census:   homelabnext.lake.census settings (window_days, multiple, floor_hours, max_groups, ...)
    leads:    {namespace, table, days}
    probes:   {timeout_s, ca_file}
    deadline_s:    seconds one statement may run (default 900)
    max_age_hours: the freshness bound (default 26)

``lake.catalog`` is the engine catalog the ``blue`` namespace is written through and
``lake.read_catalog`` the one the event tables, the findings and the leads are read through
(default: the same).  The credential is read from an owner-only file, never from the command line.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext._cliargs import load_doc

from .census import CensusError, config_from
from .defence_graph import (
    DefenceGraphError,
    Store,
    TableMark,
    build_graph,
    check_inputs,
    freshness,
    inputs_digest,
)
from .defence_probes import check_inventory, check_probes, run_inventory, run_probes
from .errors import LakeError

__all__ = ["CREDENTIAL_REF", "run"]

CREDENTIAL_REF = "secret:blue/lake-password"
SOURCE_COLUMNS = ("agent_name", "location", "decoder_name")


class _Engine:
    """The builder's sign-in to the lake-query endpoint (the shared client factory)."""

    def __init__(self, live: Mapping[str, Any], password: str, deadline: float, usage: type):
        from homelabnext.conform.adapters._env import AdapterConfigError
        from homelabnext.conform.adapters.lake import make_clients
        from homelabnext.registry.model import secret_env_name

        os.environ[secret_env_name(CREDENTIAL_REF)] = password
        try:
            engine, _catalog = make_clients(
                domain=live["domain"],
                warehouse=live["warehouse"],
                user=live.get("user", "analyzer:blue"),
                credential=CREDENTIAL_REF,
                ca_file=live.get("ca_file"),
            )
        except (AdapterConfigError, LakeError, LookupError, ValueError) as exc:
            raise usage(f"lake endpoints: {exc}") from None
        self._engine, self._deadline = engine, deadline

    def __call__(self, sql: str) -> list[dict[str, Any]]:
        return self._engine.execute(sql, deadline=self._deadline).rows


def _settings(path: str, usage: type) -> dict[str, Any]:
    cfg = load_doc(path, usage)
    if not isinstance(cfg, dict):
        raise usage("the settings are a mapping")
    live = cfg.get("lake") or {}
    for need in ("domain", "warehouse", "catalog", "credential_file"):
        if not live.get(need):
            raise usage(f"settings: lake.{need} is required")
    return cfg


def _census_cfg(cfg: Mapping[str, Any], table: str):
    doc = dict(cfg.get("census") or {})
    doc.setdefault("max_groups", 400_000)
    doc["table"] = table
    doc["source_columns"] = list(SOURCE_COLUMNS)
    return config_from(doc)


def _dump(out: str, graph: Any) -> None:
    base = Path(out)
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    for name in graph.counts():
        path = base / f"{name}.json"
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(getattr(graph, name), fh, indent=1, sort_keys=True, default=str)
            fh.write("\n")


def run(
    ns: argparse.Namespace,
    *,
    usage: type,
    secret_from_file: Callable[[str, str], str],
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    engine_for: Callable[..., Callable[[str], list[dict[str, Any]]]] | None = None,
    probe: Callable[..., Any] = run_probes,
    inventory: Callable[..., Any] = run_inventory,
) -> int:
    cfg = _settings(ns.config, usage)
    live = cfg["lake"]
    now = ns.now or clock()
    deadline = float(cfg.get("deadline_s", 900))
    make = engine_for or (
        lambda: _Engine(
            live, secret_from_file(live["credential_file"], "lake.credential_file"), deadline, usage
        )
    )
    store = Store(
        make(),
        write=live["catalog"],
        read=live.get("read_catalog") or live["catalog"],
        namespace=live.get("namespace", "blue"),
    )
    try:
        if ns.action == "fresh":
            ok, line = freshness(
                store.last_build(),
                now=now,
                max_age_s=int(float(cfg.get("max_age_hours", 26)) * 3600),
            )
            print(f"{'pass' if ok else 'FAIL':5s} defence-graph/fresh  {line}")
            return 0 if ok else 1
        return _build(ns, cfg, store, now, usage, probe, inventory)
    except (CensusError, DefenceGraphError) as exc:
        if isinstance(exc, DefenceGraphError) and str(exc).startswith("inputs:"):
            print(f"hnx lake defence-graph: {exc}", file=sys.stderr)
            return 2
        print(f"hnx lake defence-graph: could not build: {exc}", file=sys.stderr)
        return 100
    except LakeError as exc:
        print(
            f"hnx lake defence-graph: the lake could not be read or written: {exc}", file=sys.stderr
        )
        return 100


def _build(
    ns,
    cfg: Mapping[str, Any],
    store: Store,
    now: datetime,
    usage: type,
    probe: Callable[..., Any],
    inventory: Callable[..., Any],
) -> int:
    if not cfg.get("inputs"):
        raise usage("settings: inputs is required")
    doc = load_doc(str(cfg["inputs"]), usage)
    problems = check_inputs(doc) + check_probes(
        doc.get("version_probes") if isinstance(doc, dict) else None
    )
    if not problems:
        problems = check_inventory(doc.get("software_inventory"), doc.get("exposure"))
    if problems:
        raise usage("inputs: " + "; ".join(problems[:8]))
    src = cfg.get("sources") or {}
    ns_soc = src.get("namespace", "soc")
    census_table = src.get("census_table", "raw_archive")
    census_cfg = _census_cfg(cfg, census_table)
    leads_cfg = cfg.get("leads") or {}
    probes_cfg = cfg.get("probes") or {}

    probed, probe_failures = probe(
        doc.get("version_probes") or [],
        now=now,
        timeout=float(probes_cfg.get("timeout_s", 5)),
        ca_file=probes_cfg.get("ca_file"),
    )
    installed, inventory_failures = inventory(
        doc.get("software_inventory") or [],
        now=now,
        timeout=float(probes_cfg.get("timeout_s", 5)),
        ca_file=probes_cfg.get("ca_file"),
    )
    marks = []
    tables = list(src.get("tables") or [{"table": census_table}])
    if census_table not in {t["table"] for t in tables}:
        tables.insert(0, {"table": census_table})
    for t in tables:
        hw = store.high_water(
            ns_soc, t["table"], t.get("time_column", "time"), now=now, days=census_cfg.window_days
        )
        marks.append(TableMark(t["table"], hw, int(float(t.get("max_lag_hours", 6)) * 3600)))
    census_rows = store.census_rows(census_cfg, ns_soc, now=now)
    findings = src.get("findings_table", "detection_finding")
    fires = store.fires(ns_soc, findings, now=now) if findings else None
    leads = store.leads(
        leads_cfg.get("namespace", "cti"),
        leads_cfg.get("table", "threat_lead"),
        now=now,
        days=int(leads_cfg.get("days", 30)),
    )
    graph = build_graph(
        doc,
        census_rows=census_rows,
        census_cfg=census_cfg,
        marks=marks,
        fires=fires,
        leads=leads,
        probed=probed,
        installed=installed,
        now=now,
    )
    graph.notes.extend(f"version probe failed: {line}" for line in probe_failures)
    graph.notes.extend(f"software inventory not read: {line}" for line in inventory_failures)
    build_id = now.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    summary: dict[str, Any] = {"build_id": build_id, "dry_run": bool(ns.dry_run), **graph.counts()}
    if ns.out:
        _dump(ns.out, graph)
    if not ns.dry_run:
        store.ensure()
        store.write_build(graph, build_id=build_id, now=now, digest=inputs_digest(doc))
    print(json.dumps(summary, sort_keys=True))
    for line in graph.drift:
        print(f"version drift: {line}")
    for line in graph.notes:
        print(f"note: {line}")
    return 0
