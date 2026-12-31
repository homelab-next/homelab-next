# SPDX-License-Identifier: Apache-2.0
"""The defence graph (ADR-0056 decision 3): what is exposed, what is logged, which rule watches it.

Seven tables in the ``blue`` namespace, rebuilt by a deterministic job (no model) from one site
inputs file plus four reads of the lake:

``exposure``          one row per service on an asset (reach, version and where the version came
                      from, auth, whether an agent reads what it serves).
``telemetry_source``  one row per log source per asset, judged by its own cadence
                      (:mod:`homelabnext.lake.census`), plus one row per event table.
``rule_coverage``     one row per shipped detection: its ATT&CK techniques, the telemetry it needs,
                      whether that telemetry is live, how often it fired in 30 days (findings that
                      carry one of its numbers, or its id as their name).
``coverage_gap``      asset x technique: ``covered``, ``rule_no_source``, ``source_no_rule`` or
                      ``blind``.
``lead_gap``          threat lead (``matches_our_stack``) x affected asset x technique: the same
                      state, the rules, and the telemetry that is missing or stale.
``exercise``          one row per technique, check and test guest: what the site's last detection check
                      answered (``hnx exercise check``), with its date.
``build``             one row per completed build (the freshness check reads it); kept as history.

Every row carries ``build_id``, ``snapshot_date``, ``built_at``, ``source`` and ``tlp``.  A table
holds the rows of the LATEST build only: a build inserts its rows, records itself in ``build`` and
then deletes the older builds' rows, so a plain ``SELECT`` is the current graph and a reader that
must never see two builds at once filters on the newest ``build.build_id``.

Honesty rules.  A row nobody can source is written with ``source: unknown``, never omitted.  A
source's status is judged against the event table's own high-water mark, and the table's lag
behind the clock is its own row (kind ``lake_table``) and a column on every source row: a lake
writer that is behind is one finding, not every source reading stale.  A rule whose telemetry need
could not be resolved says so (``needs_resolved`` false) and is counted as needing any SIEM agent
source.  A network sensor observes every asset (``scope: network``); which networks it really
mirrors is not modelled.

The builders are pure functions of their arguments (rows in, rows out).  :class:`Store` renders
the DDL and the statements for the engine; nothing here reads the clock or the network.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import Any

from .census import CensusConfig, Report, classify
from .dialect import STRUCT, hour_expr
from .errors import LakeError

__all__ = [
    "INPUTS_SCHEMA",
    "LIVE",
    "REACH",
    "STATES",
    "TABLES",
    "DefenceGraphError",
    "Graph",
    "Store",
    "build_graph",
    "check_inputs",
    "coverage_rows",
    "exposure_rows",
    "freshness",
    "lead_rows",
    "rule_rows",
    "telemetry_rows",
]

INPUTS_SCHEMA = "homelabnext.blue.defence_graph_inputs/v1"
#: most reachable first; ``unknown`` is a finding, never a default that hides one
REACH = ("internet", "wan_forwarded", "cross_vlan", "vlan_local", "host_local", "unknown")
AUTH = ("idp", "own", "none", "unknown")
STATES = ("covered", "rule_no_source", "source_no_rule", "blind")
SOURCE_KINDS = ("siem_agent", "network_sensor", "endpoint", "app_log", "lake_table")
#: census statuses (lower case) that count as "this telemetry is arriving"
LIVE = ("ok", "learning", "acknowledged")
_TECHNIQUE = re.compile(r"T\d{4}(?:\.\d{3})?\Z")
#: what a recorded detection check can have answered (the verdicts that measured something)
VERDICTS = ("caught", "missed", "seen_other")
_IDENT = re.compile(r"[a-z][a-z0-9_]*\Z")
DEFAULT_TLP = "amber"


class DefenceGraphError(LakeError):
    """The inputs, the settings or a table do not allow a build."""


# ----------------------------------------------------------------------------- inputs
def _text(v: Any) -> str:
    return "" if v is None else str(v)


def same_version(declared: str, live: str) -> bool:
    """Two spellings of one version: a leading ``v``, ``+`` against ``-`` before a build id, and
    trailing ``.0`` parts in the numeric release (``12.1`` is ``12.1.0``).  Any other difference is drift."""

    def norm(v: str) -> tuple[list[str], str]:
        v = v.strip().lower().removeprefix("v").replace("+", "-")
        release, _, rest = v.partition("-")
        parts = release.split(".")
        while len(parts) > 1 and parts[-1] == "0":
            parts.pop()
        return parts, rest

    return norm(declared) == norm(live)


def check_inputs(doc: Any) -> list[str]:
    """Every problem of a site inputs document (empty: it can be built)."""
    if not isinstance(doc, Mapping):
        return ["the inputs are a mapping"]
    bad: list[str] = []
    if doc.get("schema") != INPUTS_SCHEMA:
        bad.append(f"schema is {INPUTS_SCHEMA!r}")
    seen: set[tuple[str, str]] = set()
    for i, e in enumerate(doc.get("exposure") or []):
        who = f"exposure[{i}]"
        if not isinstance(e, Mapping) or not e.get("asset_id") or not e.get("service"):
            bad.append(f"{who}: asset_id and service are required")
            continue
        key = (str(e["asset_id"]), str(e["service"]))
        if key in seen:
            bad.append(f"{who}: {key[1]}@{key[0]} is listed twice")
        seen.add(key)
        if e.get("reach", "unknown") not in REACH:
            bad.append(f"{who}: reach is one of {', '.join(REACH)}")
        if e.get("auth", "unknown") not in AUTH:
            bad.append(f"{who}: auth is one of {', '.join(AUTH)}")
        if not isinstance(e.get("agent_input", False), bool):
            bad.append(f"{who}: agent_input is true or false")
    if not seen:
        bad.append("exposure: at least one row (an empty graph is refused, never written)")
    ids: set[str] = set()
    for i, r in enumerate(doc.get("rules") or []):
        who = f"rules[{i}]"
        if not isinstance(r, Mapping) or not r.get("rule_id") or not r.get("engine"):
            bad.append(f"{who}: rule_id and engine are required")
            continue
        if str(r["rule_id"]) in ids:
            bad.append(f"{who}: {r['rule_id']} is listed twice")
        ids.add(str(r["rule_id"]))
        for t in r.get("techniques") or []:
            if not _TECHNIQUE.match(str(t)):
                bad.append(f"{who}: {t!r} is not an ATT&CK technique id (T1234 or T1234.001)")
        kind = r.get("needs_source_kind") or ""
        if kind and kind not in SOURCE_KINDS:
            bad.append(f"{who}: needs_source_kind is one of {', '.join(SOURCE_KINDS)}")
    for i, a in enumerate(doc.get("assets") or []):
        if not isinstance(a, Mapping) or not a.get("asset_id"):
            bad.append(f"assets[{i}]: asset_id is required")
    for i, k in enumerate(doc.get("source_rules") or []):
        who = f"source_rules[{i}]"
        if not isinstance(k, Mapping) or not isinstance(k.get("match"), Mapping) or not k["match"]:
            bad.append(f"{who}: a match on agent_name, location or decoder_name is required")
            continue
        if set(k["match"]) - {"agent_name", "location", "decoder_name"}:
            bad.append(f"{who}: a match names agent_name, location or decoder_name")
        if k.get("kind", "siem_agent") not in SOURCE_KINDS:
            bad.append(f"{who}: kind is one of {', '.join(SOURCE_KINDS)}")
        if not (k.get("kind") or k.get("asset_id")):
            bad.append(f"{who}: a rule sets a kind, an asset_id or both")
    for i, e in enumerate(doc.get("exercises") or []):
        who = f"exercises[{i}]"
        if not isinstance(e, Mapping) or not e.get("asset_id") or not e.get("check"):
            bad.append(f"{who}: asset_id and check are required")
            continue
        if not _TECHNIQUE.match(str(e.get("technique"))):
            bad.append(f"{who}: technique is an ATT&CK technique id (T1234 or T1234.001)")
        if e.get("verdict") not in VERDICTS:
            bad.append(f"{who}: verdict is one of {', '.join(VERDICTS)}")
        try:
            aware = datetime.fromisoformat(e["checked_at"]).tzinfo is not None
        except (KeyError, TypeError, ValueError):
            aware = False
        if not aware:
            bad.append(f"{who}: checked_at is a time with a zone")
        if not isinstance(e.get("rules") or [], list):
            bad.append(f"{who}: rules is a list of rule ids")
    return bad + _check_what_can_exist(doc)


def _check_what_can_exist(doc: Mapping[str, Any]) -> list[str]:
    """The problems of the three optional lists: ``need_only_on``, ``class_members`` and
    ``techniques_outside``."""
    bad: list[str] = []
    known: set[str] = set()
    classes: set[str] = set()
    for name in ("assets", "exposure"):
        for row in doc.get(name) or []:
            if isinstance(row, Mapping) and row.get("asset_id"):
                known.add(str(row["asset_id"]))
                if row.get("asset_kind") == "class" or str(row["asset_id"]).startswith("class:"):
                    classes.add(str(row["asset_id"]))

    def rows(name: str) -> list[Any]:
        value = doc.get(name) or []
        if isinstance(value, list):
            return value
        bad.append(f"{name} is a list")
        return []

    for name, key, ids in (
        ("need_only_on", "decoder", "assets"),
        ("class_members", "asset_id", "members"),
    ):
        listed: set[str] = set()
        for i, row in enumerate(rows(name)):
            who = f"{name}[{i}]"
            if not (isinstance(row, Mapping) and row.get(key) and isinstance(row.get(ids), list)):
                article = "an" if key == "asset_id" else "a"
                bad.append(f"{who}: {article} {key} and a list of {ids} are required")
                continue
            head = str(row[key])
            if head in listed:
                bad.append(f"{who}: {head} is listed twice")
            listed.add(head)
            if name == "class_members":
                if head not in known:
                    bad.append(f"{who}: {head!r} is not a known asset")
                elif head not in classes:
                    bad.append(f"{who}: {head!r} is not a class")
            for asset in (str(a) for a in row[ids]):
                if asset not in known:
                    bad.append(f"{who}: {asset!r} is not a known asset")
                elif name == "class_members" and asset in classes:
                    bad.append(f"{who}: {asset!r} is a class, not a member")
    for i, t in enumerate(rows("techniques_outside")):
        if not _TECHNIQUE.match(str(t)):
            bad.append(
                f"techniques_outside[{i}]: {t!r} is not an ATT&CK technique id (T1234 or T1234.001)"
            )
    return bad


def _only_on(site: Mapping[str, Any]) -> dict[str, frozenset[str]]:
    """Decoder -> the only assets a source of it can exist on (empty: the site has none)."""
    return {
        str(r["decoder"]): frozenset(str(a) for a in r["assets"])
        for r in site.get("need_only_on") or []
    }


def inputs_digest(doc: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(doc, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()


# ----------------------------------------------------------------------------- exposure
def _inventory_rows(
    rows: Sequence[Mapping[str, Any]], installed: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """``installed`` (``{asset_id, item, name, product, version, checked_at}``) as exposure rows:
    each takes reach, login and the rest from the most reachable declared row of its item on its
    asset (and reads agent input if any of them does).  A declared row of that item goes when it had
    no version of its own; one with a version stays beside the inventory."""
    base: dict[tuple[str, str], Mapping[str, Any]] = {}
    for r in sorted(rows, key=lambda r: REACH.index(r["reach"])):
        key = (r["asset_id"], r["item"])
        if key not in base:
            base[key] = r
        elif r["agent_input"]:
            base[key] = {**base[key], "agent_input": True}
    grouped: dict[tuple[str, str], set[str]] = {}
    for x in installed:
        if (x["asset_id"], x["item"]) in base:
            key = (x["asset_id"], f"{x['item']}/{x['name']}")
            grouped.setdefault(key, set()).add(x["version"])
    out: list[dict[str, Any]] = []
    covered: set[tuple[str, str]] = set()
    seen: set[tuple[str, str]] = set()
    for x in installed:
        here = (x["asset_id"], x["item"])
        if here not in base:
            continue
        service = f"{x['item']}/{x['name']}"
        # two versions of one thing (two profiles, an old copy) are two rows
        if len(grouped[(x["asset_id"], service)]) > 1:
            service = f"{service}@{x['version'] or 'unknown'}"
        if (x["asset_id"], service) in seen:
            continue
        seen.add((x["asset_id"], service))
        covered.add(here)
        out.append(
            {
                **base[here],
                "service": service,
                "product": x["product"],
                "version": x["version"],
                "version_source": "live:inventory" if x["version"] else "unknown",
                "version_declared": "",
                "version_checked_at": x.get("checked_at"),
                "cpe": "",
                "port": None,
                "package_ecosystems": [],
                "source": "software-inventory",
            }
        )
    kept = [
        dict(r) for r in rows if not ((r["asset_id"], r["item"]) in covered and not r["version"])
    ]
    return kept + out


def exposure_rows(
    doc: Mapping[str, Any],
    probed: Mapping[tuple[str, str], Mapping[str, Any]] | None = None,
    installed: Sequence[Mapping[str, Any]] = (),
) -> tuple[list[dict[str, Any]], list[str]]:
    """The exposure rows and the version drift lines.  ``probed`` maps ``(asset_id, service)`` to
    a probe outcome ``{version, checked_at}`` (version empty: the probe did not answer).  A probed
    version wins and is ``live:<how>``; else the declared one is ``declared``; else ``unknown``."""
    probed = probed or {}
    rows: list[dict[str, Any]] = []
    drift: list[str] = []
    for e in doc.get("exposure") or []:
        asset, service = str(e["asset_id"]), str(e["service"])
        declared = _text(e.get("version"))
        got = probed.get((asset, service)) or {}
        live = _text(got.get("version"))
        if live:
            version, vsrc = live, "live:" + _text(got.get("how") or "probe")
            if declared and not same_version(declared, live):
                drift.append(f"{service}@{asset}: declared {declared}, running {live}")
        elif declared:
            version, vsrc = declared, "declared"
        else:
            version, vsrc = "", "unknown"
        rows.append(
            {
                "asset_id": asset,
                "asset_kind": _text(e.get("asset_kind") or "host"),
                "service": service,
                "product": _text(e.get("product")),
                "item": _text(e.get("item") or e.get("product")),
                "kind": _text(e.get("kind") or "service"),
                "version": version,
                "version_source": vsrc,
                "version_declared": declared,
                "version_checked_at": got.get("checked_at"),
                "cpe": _text(e.get("cpe")),
                "port": e.get("port") if isinstance(e.get("port"), int) else None,
                "reach": _text(e.get("reach") or "unknown"),
                "auth": _text(e.get("auth") or "unknown"),
                "agent_input": bool(e.get("agent_input", False)),
                "package_ecosystems": sorted(str(x) for x in e.get("package_ecosystems") or []),
                "placement": _text(e.get("where")),
                "scope": _text(e.get("scope") or "product"),
                "source": _text(e.get("source")) or "unknown",
            }
        )
    rows = _inventory_rows(rows, installed)
    rows.sort(key=lambda r: (r["asset_id"], r["service"]))
    return rows, sorted(drift)


# ----------------------------------------------------------------------------- telemetry
def _holds(cond: Any, value: str) -> bool:
    if isinstance(cond, str):
        return value == cond
    ops = {
        "equals": lambda v, x: v == x,
        "prefix": lambda v, x: v.startswith(x),
        "suffix": lambda v, x: v.endswith(x),
        "contains": lambda v, x: x in v,
    }
    return all(ops[k](value, str(x)) for k, x in cond.items()) if cond else False


def _site_rule(
    key: Mapping[str, str], rules: Sequence[Mapping[str, Any]]
) -> tuple[str, str, str | None]:
    """``(kind, scope, asset)`` from the first site rule that matches: a SIEM agent source of its
    own asset when none does.  ``asset`` is the rule's ``asset_id`` (a relayed source names the
    relay as its agent; the rule names whose telemetry it really is)."""
    for r in rules:
        if all(_holds(cond, key.get(col, "")) for col, cond in r["match"].items()):
            kind = str(r.get("kind") or "siem_agent")
            scope = str(r.get("scope") or ("network" if kind == "network_sensor" else "asset"))
            return kind, scope, (str(r["asset_id"]) if r.get("asset_id") else None)
    return "siem_agent", "asset", None


def _aliases(doc: Mapping[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for a in doc.get("assets") or []:
        out[str(a["asset_id"]).lower()] = str(a["asset_id"])
        for name in a.get("aliases") or []:
            out[str(name).lower()] = str(a["asset_id"])
    return out


def _asset_of(key: Mapping[str, str], aliases: Mapping[str, str]) -> tuple[str, str]:
    """A source's asset and how it was found: a ``syslog:<address>`` location names the sender,
    else the agent's name is the asset; anything else is ``unknown`` (a finding)."""
    loc, agent = key.get("location", ""), key.get("agent_name", "")
    for prefix in ("syslog:", "udp:", "tcp:"):
        if loc.startswith(prefix):
            sender = loc[len(prefix) :].strip().lower()
            return (aliases[sender], "inputs") if sender in aliases else ("unknown", "unknown")
    if agent:
        hit = aliases.get(agent.lower())
        return (hit, "inputs") if hit else (agent, "siem")
    return "unknown", "unknown"


def source_id(asset: str, location: str, decoder: str) -> str:
    return "src:" + hashlib.sha256(f"{asset}\n{location}\n{decoder}".encode()).hexdigest()[:16]


@dataclass(frozen=True)
class TableMark:
    """One event table's newest row, as the build read it."""

    table: str
    high_water: datetime | None
    max_lag_s: int = 6 * 3600


def telemetry_rows(
    census_rows: Sequence[Mapping[str, Any]],
    cfg: CensusConfig,
    doc: Mapping[str, Any],
    *,
    now: datetime,
    marks: Sequence[TableMark] = (),
) -> list[dict[str, Any]]:
    """The telemetry rows from the census's own grouped read (``cfg.source_columns`` are
    ``agent_name``, ``location``, ``decoder_name``).  A source is judged at the census table's
    high-water mark, not at ``now``; the mark's lag is on every row and is its own row."""
    cols = cfg.source_columns
    if tuple(cols) != ("agent_name", "location", "decoder_name"):
        raise DefenceGraphError(
            "the telemetry census groups by agent_name, location and decoder_name"
        )
    mark = next((m for m in marks if m.table == cfg.table), None)
    judged_at = now
    lag = None
    if mark is not None and mark.high_water is not None:
        judged_at = min(now, mark.high_water + timedelta(hours=1))
        lag = max(0, int((now - mark.high_water).total_seconds()))
    aliases = _aliases(doc)
    site_rules = list(doc.get("source_rules") or [])
    rows: list[dict[str, Any]] = []
    by_key: dict[tuple[str, ...], list[Mapping[str, Any]]] = {}
    for r in census_rows:
        by_key.setdefault(tuple(_text(r.get(c)) for c in cols), []).append(r)
    for key_t, group in sorted(by_key.items()):
        key = dict(zip(cols, key_t, strict=True))
        report: Report = classify(group, _plain(cfg), now=judged_at)
        res = report.results[0]
        asset, how = _asset_of(key, aliases)
        kind, scope, named = _site_rule(key, site_rules)
        if named:
            asset, how = named, "inputs"
        rows.append(
            {
                "source_id": source_id(asset, key["location"], key["decoder_name"]),
                "asset_id": asset,
                "kind": kind,
                "scope": scope,
                "decoder": key["decoder_name"],
                "location": key["location"],
                "source_table": cfg.table,
                "first_seen": res.first_seen,
                "last_seen": res.last_seen,
                "arrivals": res.arrivals,
                "normal_cadence_s": None
                if res.cadence_hours is None
                else int(res.cadence_hours * 3600),
                "silence_s": None if res.silence_hours is None else int(res.silence_hours * 3600),
                "status": res.status.lower(),
                "lake_high_water": None if mark is None else mark.high_water,
                "lake_lag_s": lag,
                "detail": res.detail,
                "source": "census" if how != "unknown" else "unknown",
            }
        )
    for m in marks:
        m_lag = None if m.high_water is None else max(0, int((now - m.high_water).total_seconds()))
        status = "missing" if m.high_water is None else ("stale" if m_lag > m.max_lag_s else "ok")
        rows.append(
            {
                "source_id": source_id("lake", m.table, "lake_table"),
                "asset_id": "lake",
                "kind": "lake_table",
                "scope": "lake",
                "decoder": "",
                "location": m.table,
                "source_table": m.table,
                "first_seen": None,
                "last_seen": m.high_water,
                "arrivals": None,
                "normal_cadence_s": None,
                "silence_s": m_lag,
                "status": status,
                "lake_high_water": m.high_water,
                "lake_lag_s": m_lag,
                "detail": "no row in the table"
                if m.high_water is None
                else f"newest row is {m_lag} s behind the build clock (bound {m.max_lag_s} s)",
                "source": "lake",
            }
        )
    return rows


def _plain(cfg: CensusConfig) -> CensusConfig:
    """The same judgement without declared or acknowledged sources: one group is classified at a
    time, and a declared source that is not this group would read as missing."""
    return CensusConfig(
        table=cfg.table,
        source_columns=cfg.source_columns,
        time_column=cfg.time_column,
        window_days=cfg.window_days,
        multiple=cfg.multiple,
        min_silence_hours=cfg.min_silence_hours,
        floor_hours=cfg.floor_hours,
        learning_min_arrivals=cfg.learning_min_arrivals,
        max_groups=cfg.max_groups,
        event_driven=cfg.event_driven,
    )


# ----------------------------------------------------------------------------- rules and gaps
def _need(rule: Mapping[str, Any]) -> tuple[str, str, bool]:
    """``(kind, decoder, resolved)``: an unresolved need counts as any SIEM agent source."""
    kind, dec = _text(rule.get("needs_source_kind")), _text(rule.get("needs_decoder"))
    if kind or dec:
        return kind, dec, True
    return "siem_agent", "", False


def _meets(src: Mapping[str, Any], kind: str, decoder: str) -> bool:
    if src["kind"] == "lake_table":
        return False
    if decoder:
        return src["decoder"] == decoder
    return src["kind"] == kind


class _Index:
    """Which sources a rule's need can be met by, per asset (network sensors see every asset)."""

    def __init__(
        self,
        telemetry: Sequence[Mapping[str, Any]],
        only_on: Mapping[str, frozenset[str]] | None = None,
    ):
        self.only_on = only_on or {}
        self.by_asset: dict[str, list[Mapping[str, Any]]] = {}
        self.network: list[Mapping[str, Any]] = []
        for s in telemetry:
            if s["kind"] == "lake_table":
                continue
            if s["scope"] == "network":
                self.network.append(s)
            else:
                self.by_asset.setdefault(s["asset_id"], []).append(s)

    def sources(self, asset: str | None) -> list[Mapping[str, Any]]:
        """``asset`` None: every source in the lab (a rule's own row)."""
        if asset is None:
            return [s for group in self.by_asset.values() for s in group] + self.network
        return self.by_asset.get(asset, []) + self.network

    def applies(self, asset: str, rules: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
        """The rules that can be rules for ``asset``: not one whose decoder cannot exist there.
        A network source of that decoder sees every asset, so it keeps the rule."""
        out = []
        for r in rules:
            decoder = r["needs_decoder"]
            if (
                decoder in self.only_on
                and asset not in self.only_on[decoder]
                and not any(s["decoder"] == decoder for s in self.network)
            ):
                continue
            out.append(r)
        return out

    def live_count(self, asset: str) -> int:
        return sum(1 for s in self.by_asset.get(asset, []) if s["status"] in LIVE)

    def match(self, asset: str | None, kind: str, decoder: str):
        hits = [s for s in self.sources(asset) if _meets(s, kind, decoder)]
        live = [s for s in hits if s["status"] in LIVE]
        return live, [s for s in hits if s["status"] not in LIVE]


def _need_label(kind: str, decoder: str) -> str:
    return f"decoder:{decoder}" if decoder else f"kind:{kind}"


def _fire_counter(
    groups: Sequence[Mapping[str, Any]],
) -> Callable[[str, Sequence[str]], tuple[int | None, Any]]:
    """``(rule id, numbers) -> (count, newest time)``.  The groups share no finding, and a group that
    matches a rule both by name and by number is taken once."""
    by_name: dict[str, list[int]] = {}
    by_number: dict[str, list[int]] = {}
    for i, g in enumerate(groups):
        for key, index in (("detection_id", by_name), ("finding_uid", by_number)):
            if g.get(key) is not None:
                index.setdefault(str(g[key]), []).append(i)

    def count(rule_id: str, numbers: Sequence[str]) -> tuple[int | None, Any]:
        hits = set(by_name.get(rule_id, ()))
        hits.update(i for number in numbers for i in by_number.get(number, ()))
        if not hits and not numbers:
            return None, None
        times = [groups[i]["last_fired"] for i in hits if groups[i].get("last_fired") is not None]
        return sum(int(groups[i].get("n") or 0) for i in hits), max(times, default=None)

    return count


def rule_rows(
    doc: Mapping[str, Any],
    telemetry: Sequence[Mapping[str, Any]],
    fires: Sequence[Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """One row per detection of the inputs.  ``fires`` is the findings of 30 days counted by
    ``detection_id`` and ``finding_uid`` (``{detection_id, finding_uid, n, last_fired}``; see
    :meth:`Store.fires`).  ``fires_30d`` is 0 when a rule's numbers were looked for and not seen,
    and null when that cannot be said: no findings were read, or the rule has no number and no
    finding carries its id."""
    count = _fire_counter(fires or ())
    idx = _Index(telemetry)
    rows = []
    for r in doc.get("rules") or []:
        kind, dec, resolved = _need(r)
        live, stale = idx.match(None, kind, dec)
        native = sorted(str(x) for x in r.get("native_ids") or [])
        n, last = count(str(r["rule_id"]), native) if fires is not None else (None, None)
        fixtures = r.get("fixtures_pass")
        rows.append(
            {
                "rule_id": str(r["rule_id"]),
                "engine": str(r["engine"]),
                "native_ids": native,
                "title": _text(r.get("title"))[:300],
                "level": r.get("level") if isinstance(r.get("level"), int) else None,
                "techniques": sorted({str(t) for t in r.get("techniques") or []}),
                "needs_source_kind": kind,
                "needs_decoder": dec,
                "needs_resolved": resolved,
                "shipped": bool(r.get("shipped", True)),
                "fixtures_pass": fixtures if isinstance(fixtures, bool) else None,
                "fires_30d": n,
                "last_fired": last,
                "live_sources": len(live),
                "stale_sources": len(stale),
                "source": _text(r.get("source")) or "unknown",
            }
        )
    rows.sort(key=lambda x: x["rule_id"])
    return rows


def _parent(technique: str) -> str:
    return technique.split(".", 1)[0]


def _rules_by_technique(rules: Sequence[Mapping[str, Any]]) -> dict[str, list[Mapping[str, Any]]]:
    out: dict[str, list[Mapping[str, Any]]] = {}
    for r in rules:
        if not r["shipped"]:
            continue
        for t in r["techniques"]:
            out.setdefault(t, []).append(r)
    return out


def _judge(
    asset: str, rules: Sequence[Mapping[str, Any]], idx: _Index
) -> tuple[str, list[str], list[str], list[str], list[str]]:
    """``(state, rules, observing rules, missing needs, stale source ids)`` for one asset."""
    rules = idx.applies(asset, rules)
    observing: list[str] = []
    missing: set[str] = set()
    stale: set[str] = set()
    for r in rules:
        live, old = idx.match(asset, r["needs_source_kind"], r["needs_decoder"])
        if live:
            observing.append(r["rule_id"])
        else:
            if old:
                stale.update(s["source_id"] for s in old)
            else:
                missing.add(_need_label(r["needs_source_kind"], r["needs_decoder"]))
    ids = sorted(r["rule_id"] for r in rules)
    if observing:
        state = "covered"
    elif rules:
        state = "rule_no_source"
    elif idx.live_count(asset) or any(s["status"] in LIVE for s in idx.network):
        state = "source_no_rule"
    else:
        state = "blind"
    return state, ids, sorted(observing), sorted(missing), sorted(stale)


#: the states of a member that is not covered, the worst first
_WORST = ("blind", "rule_no_source", "source_no_rule")


def _judge_class(
    judged: Sequence[tuple[str, list[str], list[str], list[str], list[str]]],
) -> tuple[str, list[str], list[str], list[str], list[str]]:
    """A class's answer from its members' :func:`_judge` answers: covered only when every member
    is, else the worst state.  What observes is taken from the covered members when there are any
    beside uncovered ones too; what is missing or stale from the uncovered ones."""
    covered = [j for j in judged if j[0] == "covered"]
    open_ = [j for j in judged if j[0] != "covered"]
    state = min((j[0] for j in open_), key=_WORST.index, default="covered")

    def union(rows: Sequence[tuple], column: int) -> list[str]:
        return sorted({x for row in rows for x in row[column]})

    return state, union(judged, 1), union(covered, 2), union(open_, 3), union(open_, 4)


def _asset_reach(exposure: Sequence[Mapping[str, Any]]) -> dict[str, str]:
    """An asset's most reachable service's reach."""
    best: dict[str, str] = {}
    for e in exposure:
        cur = best.get(e["asset_id"])
        if cur is None or REACH.index(e["reach"]) < REACH.index(cur):
            best[e["asset_id"]] = e["reach"]
    return best


def coverage_rows(
    exposure: Sequence[Mapping[str, Any]],
    telemetry: Sequence[Mapping[str, Any]],
    rules: Sequence[Mapping[str, Any]],
    extra_techniques: Iterable[str] = (),
    site: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """asset x technique for every host asset and every technique a shipped rule or a lead names.
    ``site`` is the inputs document (its ``need_only_on``)."""
    idx = _Index(telemetry, _only_on(site or {}))
    by_t = _rules_by_technique(rules)
    techniques = sorted(set(by_t) | {t for t in extra_techniques if _TECHNIQUE.match(t)})
    reach = _asset_reach(exposure)
    hosts = sorted({e["asset_id"] for e in exposure if e["asset_kind"] == "host"})
    rows = []
    for asset in hosts:
        live = idx.live_count(asset)
        for t in techniques:
            state, ids, observing, missing, stale = _judge(asset, by_t.get(t, []), idx)
            rows.append(
                {
                    "asset_id": asset,
                    "asset_reach": reach[asset],
                    "asset_live_sources": live,
                    "technique": t,
                    "state": state,
                    "rules": ids,
                    "observing_rules": observing,
                    "missing": missing,
                    "stale_sources": stale,
                    "source": "build",
                }
            )
    return rows


def lead_rows(
    leads: Sequence[Mapping[str, Any]],
    exposure: Sequence[Mapping[str, Any]],
    telemetry: Sequence[Mapping[str, Any]],
    rules: Sequence[Mapping[str, Any]],
    site: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """lead x affected asset x technique.  ``leads`` are ``{lead_id, topic, category, cves,
    techniques, items, generated_at}`` (the items are the lead's stack matches: exposure ``item``
    names).  A lead technique with no rule of its own is judged by the rules of the same parent
    technique (``match_kind: related``); a lead with no technique is one row per asset with
    ``technique`` empty and ``match_kind: none``; an item no exposure row names is written with
    ``asset_id: unknown``.  From ``site``, the inputs document: a technique in
    ``techniques_outside`` gets no row, and a class in ``class_members`` is judged by its
    members."""
    site = site or {}
    idx = _Index(telemetry, _only_on(site))
    members = {
        str(r["asset_id"]): [str(m) for m in r["members"]] for r in site.get("class_members") or []
    }
    outside = {str(t) for t in site.get("techniques_outside") or []}
    by_t = _rules_by_technique(rules)
    by_parent: dict[str, list[Mapping[str, Any]]] = {}
    for t, rs in by_t.items():
        by_parent.setdefault(_parent(t), []).extend(rs)
    reach = _asset_reach(exposure)
    by_item: dict[str, set[str]] = {}
    for e in exposure:
        by_item.setdefault(e["item"].lower(), set()).add(e["asset_id"])

    def pool_of(asset: str, t: str) -> tuple[str, list[Mapping[str, Any]]]:
        exact = idx.applies(asset, by_t.get(t, []))
        if exact:
            return "exact", exact
        related = idx.applies(asset, _unique(by_parent.get(_parent(t), []))) if t else []
        return ("related", related) if related else ("none", [])

    rows = []
    for lead in leads:
        techniques = sorted({str(t) for t in lead.get("techniques") or [] if t} - outside)
        targets: list[tuple[str, str]] = []
        for item in sorted({str(i) for i in lead.get("items") or [] if i}):
            assets = sorted(by_item.get(item.lower(), ())) or ["unknown"]
            targets += [(item, a) for a in assets]
        for item, asset in targets:
            for t in techniques or [""]:
                kinds: set[str] = set()
                judged = []
                for member in members.get(asset) or [asset]:
                    kind, pool = pool_of(member, t)
                    kinds.add(kind)
                    judged.append(_judge(member, pool, idx))
                kind = next(k for k in ("exact", "related", "none") if k in kinds)
                state, ids, observing, missing, stale = (
                    _judge_class(judged) if members.get(asset) else judged[0]
                )
                rows.append(
                    {
                        "lead_id": str(lead["lead_id"]),
                        "topic": _text(lead.get("topic"))[:300],
                        "category": _text(lead.get("category")),
                        "lead_generated_at": lead.get("generated_at"),
                        "cves": sorted(str(c) for c in lead.get("cves") or []),
                        "item": item,
                        "asset_id": asset,
                        "asset_reach": reach.get(asset, "unknown"),
                        "technique": t,
                        "match_kind": kind,
                        "state": state,
                        "rules": ids,
                        "observing_rules": observing,
                        "missing": missing,
                        "stale_sources": stale,
                        "source": "build" if asset != "unknown" else "unknown",
                    }
                )
    return rows


def _unique(rules: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    seen: dict[str, Mapping[str, Any]] = {}
    for r in rules:
        seen.setdefault(r["rule_id"], r)
    return list(seen.values())


def exercise_rows(doc: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The inputs' ``exercises`` (the answers of ``hnx exercise check``) as rows."""
    return [
        {
            "asset_id": str(e["asset_id"]),
            "technique": str(e["technique"]),
            "check_name": str(e["check"]),
            "verdict": str(e["verdict"]),
            "checked_at": datetime.fromisoformat(e["checked_at"]),
            "run_id": str(e.get("run_id") or ""),
            "rules": sorted(str(x) for x in e.get("rules") or []),
            "source": "exercise",
        }
        for e in doc.get("exercises") or []
    ]


# ----------------------------------------------------------------------------- the build
@dataclass(frozen=True)
class Graph:
    """One build's rows, per table, each without the stamp columns."""

    exposure: list[dict[str, Any]]
    telemetry_source: list[dict[str, Any]]
    rule_coverage: list[dict[str, Any]]
    coverage_gap: list[dict[str, Any]]
    lead_gap: list[dict[str, Any]]
    drift: list[str]
    notes: list[str]
    exercise: list[dict[str, Any]] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return {t: len(getattr(self, t)) for t in TABLES if t != "build"}


def build_graph(
    doc: Mapping[str, Any],
    *,
    census_rows: Sequence[Mapping[str, Any]],
    census_cfg: CensusConfig,
    marks: Sequence[TableMark],
    fires: Sequence[Mapping[str, Any]] | None,
    leads: Sequence[Mapping[str, Any]],
    probed: Mapping[tuple[str, str], Mapping[str, Any]] | None,
    now: datetime,
    installed: Sequence[Mapping[str, Any]] = (),
) -> Graph:
    problems = check_inputs(doc)
    if problems:
        raise DefenceGraphError("inputs: " + "; ".join(problems[:8]))
    exposure, drift = exposure_rows(doc, probed, installed)
    telemetry = telemetry_rows(census_rows, census_cfg, doc, now=now, marks=marks)
    rules = rule_rows(doc, telemetry, fires)
    lead_t = [str(t) for lead in leads for t in lead.get("techniques") or [] if t]
    gaps = coverage_rows(exposure, telemetry, rules, lead_t, site=doc)
    lead_gap = lead_rows(leads, exposure, telemetry, rules, site=doc)
    notes = []
    unknown_assets = sorted({s["location"] for s in telemetry if s["asset_id"] == "unknown"})
    if unknown_assets:
        notes.append(f"{len(unknown_assets)} source(s) with no known asset")
    hosts = {e["asset_id"] for e in exposure if e["asset_kind"] == "host"}
    silent = sorted(a for a in hosts if not any(s["asset_id"] == a for s in telemetry))
    if silent:
        notes.append(f"{len(silent)} asset(s) with no telemetry source at all")
    unresolved = sum(1 for r in rules if not r["needs_resolved"])
    if unresolved:
        notes.append(f"{unresolved} rule(s) whose telemetry need is unresolved")
    for m in marks:
        row = next(s for s in telemetry if s["kind"] == "lake_table" and s["location"] == m.table)
        if row["status"] != "ok":
            notes.append(f"event table {m.table}: {row['detail']}")
    return Graph(exposure, telemetry, rules, gaps, lead_gap, drift, notes, exercise_rows(doc))


# ----------------------------------------------------------------------------- the store
#: column -> engine type, in table order; the stamp columns are added to every table
STAMP = (
    ("build_id", "varchar"),
    ("snapshot_date", "date"),
    ("built_at", "timestamp(6) with time zone"),
)
_TS, _STR, _INT, _BOOL, _LIST = "timestamp(6) with time zone", "varchar", "bigint", "boolean", "array(varchar)"  # fmt: skip
TABLES: dict[str, tuple[tuple[str, str], ...]] = {
    "exposure": (
        ("asset_id", _STR), ("asset_kind", _STR), ("service", _STR), ("product", _STR),
        ("item", _STR), ("kind", _STR), ("version", _STR), ("version_source", _STR),
        ("version_declared", _STR), ("version_checked_at", _TS), ("cpe", _STR), ("port", _INT),
        ("reach", _STR), ("auth", _STR), ("agent_input", _BOOL), ("package_ecosystems", _LIST),
        ("placement", _STR), ("scope", _STR), ("source", _STR), ("tlp", _STR),
    ),
    "telemetry_source": (
        ("source_id", _STR), ("asset_id", _STR), ("kind", _STR), ("scope", _STR),
        ("decoder", _STR), ("location", _STR), ("source_table", _STR), ("first_seen", _TS),
        ("last_seen", _TS), ("arrivals", _INT), ("normal_cadence_s", _INT), ("silence_s", _INT),
        ("status", _STR), ("lake_high_water", _TS), ("lake_lag_s", _INT), ("detail", _STR),
        ("source", _STR), ("tlp", _STR),
    ),
    "rule_coverage": (
        ("rule_id", _STR), ("engine", _STR), ("native_ids", _LIST), ("title", _STR),
        ("level", _INT), ("techniques", _LIST), ("needs_source_kind", _STR),
        ("needs_decoder", _STR), ("needs_resolved", _BOOL), ("shipped", _BOOL),
        ("fixtures_pass", _BOOL), ("fires_30d", _INT), ("last_fired", _TS),
        ("live_sources", _INT), ("stale_sources", _INT), ("source", _STR), ("tlp", _STR),
    ),
    "coverage_gap": (
        ("asset_id", _STR), ("asset_reach", _STR), ("asset_live_sources", _INT),
        ("technique", _STR), ("state", _STR), ("rules", _LIST), ("observing_rules", _LIST),
        ("missing", _LIST), ("stale_sources", _LIST), ("source", _STR), ("tlp", _STR),
    ),
    "lead_gap": (
        ("lead_id", _STR), ("topic", _STR), ("category", _STR), ("lead_generated_at", _TS),
        ("cves", _LIST), ("item", _STR), ("asset_id", _STR), ("asset_reach", _STR),
        ("technique", _STR), ("match_kind", _STR), ("state", _STR), ("rules", _LIST),
        ("observing_rules", _LIST), ("missing", _LIST), ("stale_sources", _LIST),
        ("source", _STR), ("tlp", _STR),
    ),
    "exercise": (
        ("asset_id", _STR), ("technique", _STR), ("check_name", _STR), ("verdict", _STR),
        ("checked_at", _TS), ("run_id", _STR), ("rules", _LIST), ("source", _STR), ("tlp", _STR),
    ),
    "build": (
        ("status", _STR), ("rows_exposure", _INT), ("rows_telemetry_source", _INT),
        ("rows_rule_coverage", _INT), ("rows_coverage_gap", _INT), ("rows_lead_gap", _INT),
        ("inputs_sha256", _STR), ("version_drift", _LIST), ("notes", _LIST), ("source", _STR),
        ("tlp", _STR),
    ),
}  # fmt: skip


def literal(v: Any) -> str:
    """One value as a self-contained SQL literal (text, a whole number, a truth value, an aware
    time or a date: the only kinds a build writes or filters by)."""
    if isinstance(v, bool):
        return "TRUE" if v else "FALSE"
    if isinstance(v, int):
        return f"BIGINT '{v}'"
    if isinstance(v, str):
        return "'" + v.replace("'", "''") + "'"
    if isinstance(v, datetime):
        if v.tzinfo is None:
            raise DefenceGraphError("a time is timezone-aware")
        u = v.astimezone(UTC)
        return f"TIMESTAMP '{u:%Y-%m-%d %H:%M:%S}.{u.microsecond:06d} UTC'"
    if isinstance(v, date):
        return f"DATE '{v.isoformat()}'"
    raise DefenceGraphError(f"no SQL literal for a value of type {type(v).__name__}")


def _q(name: str) -> str:
    if not _IDENT.match(name):
        raise DefenceGraphError(f"not a plain lower-case name: {name!r}")
    return '"' + name + '"'


def _cell(value: Any, ctype: str) -> str:
    if ctype == _LIST:
        items = ", ".join(literal(str(x)) for x in (value or []))
        return f"CAST(ARRAY[{items}] AS array(varchar))"
    if value is None:
        return f"CAST(NULL AS {ctype})"
    if ctype == _TS:
        if not isinstance(value, datetime) or value.tzinfo is None:
            raise DefenceGraphError("a timestamp cell is a timezone-aware datetime")
        return literal(value)
    if ctype == "date":
        if not isinstance(value, date):
            raise DefenceGraphError("a date cell is a date")
        return literal(value)
    if ctype == _BOOL:
        return literal(bool(value))
    if ctype == _INT:
        return literal(int(value))
    return literal(str(value))


class Store:
    """The ``blue`` tables on the engine: DDL, a build's statements, the freshness read.

    ``run(sql)`` executes one statement and returns its rows (the caller's engine client, signed
    in as the builder).  ``write`` is the engine catalog the namespace is written through and
    ``read`` the one the event tables are read through (a site may hold the second read-only)."""

    def __init__(
        self,
        run: Callable[[str], list[dict[str, Any]]],
        *,
        write: str,
        read: str | None = None,
        namespace: str = "blue",
        max_chars: int = 400_000,
    ):
        self._run = run
        self.write, self.read, self.namespace = _q(write), _q(read or write), _q(namespace)
        self.max_chars = max_chars

    def table(self, name: str) -> str:
        if name not in TABLES:
            raise DefenceGraphError(f"not a defence-graph table: {name!r}")
        return f"{self.write}.{self.namespace}.{_q(name)}"

    # -- DDL
    def ddl(self) -> list[str]:
        out = [f"CREATE SCHEMA IF NOT EXISTS {self.write}.{self.namespace}"]
        for name, cols in TABLES.items():
            body = ", ".join(f"{_q(c)} {t}" for c, t in (*STAMP, *cols))
            part = "snapshot_date" if name == "build" else "build_id"
            out.append(
                f"CREATE TABLE IF NOT EXISTS {self.table(name)} ({body}) "
                f"WITH (format = 'PARQUET', partitioning = ARRAY['{part}'])"
            )
        return out

    def ensure(self) -> None:
        for sql in self.ddl():
            self._run(sql)

    # -- writes
    def inserts(
        self, name: str, rows: Sequence[Mapping[str, Any]], stamp: Mapping[str, Any]
    ) -> list[str]:
        """``rows`` as INSERT statements, each under ``max_chars`` characters."""
        cols = (*STAMP, *TABLES[name])
        head = f"INSERT INTO {self.table(name)} ({', '.join(_q(c) for c, _ in cols)}) VALUES "
        out: list[str] = []
        batch: list[str] = []
        size = len(head)
        for r in rows:
            full = {**r, **stamp}
            full.setdefault("tlp", DEFAULT_TLP)
            unknown = sorted(set(full) - {c for c, _ in cols})
            if unknown:
                raise DefenceGraphError(f"{name}: not a column: {', '.join(unknown)}")
            tup = "(" + ", ".join(_cell(full.get(c), t) for c, t in cols) + ")"
            if batch and size + len(tup) + 2 > self.max_chars:
                out.append(head + ", ".join(batch))
                batch, size = [], len(head)
            batch.append(tup)
            size += len(tup) + 2
        if batch:
            out.append(head + ", ".join(batch))
        return out

    def write_build(self, graph: Graph, *, build_id: str, now: datetime, digest: str) -> dict:
        """Insert the build's rows, record the build, then drop every older build's rows."""
        if not re.fullmatch(r"[A-Za-z0-9T:._-]{8,64}", build_id):
            raise DefenceGraphError("a build id is 8 to 64 letters, digits and T : . _ -")
        stamp = {"build_id": build_id, "snapshot_date": now.date(), "built_at": now}
        counts = graph.counts()
        for name in counts:
            # a retried build of the same id starts clean
            self._run(f"DELETE FROM {self.table(name)} WHERE build_id = {literal(build_id)}")
            for sql in self.inserts(name, getattr(graph, name), stamp):
                self._run(sql)
        record = {
            "status": "ok",
            # `exercise` has no count column: `build` is an existing table and nothing alters it
            **{f"rows_{k}": v for k, v in counts.items() if k != "exercise"},
            "inputs_sha256": digest,
            "version_drift": graph.drift,
            "notes": graph.notes,
            "source": "build",
        }
        self._run(f"DELETE FROM {self.table('build')} WHERE build_id = {literal(build_id)}")
        for sql in self.inserts("build", [record], stamp):
            self._run(sql)
        for name in counts:
            self._run(f"DELETE FROM {self.table(name)} WHERE build_id <> {literal(build_id)}")
        return {"build_id": build_id, **counts}

    # -- reads
    def _read(self, namespace: str, table: str) -> str:
        return f"{self.read}.{_q(namespace)}.{_q(table)}"

    def census_rows(self, cfg: CensusConfig, namespace: str, *, now: datetime) -> list[dict]:
        """The census's grouped read (source columns x UTC hour over the window), bounded."""
        since = (now - timedelta(days=cfg.window_days)).replace(minute=0, second=0, microsecond=0)
        t = _q(cfg.time_column)
        hr = hour_expr(STRUCT, t)
        cols = ", ".join(_q(c) for c in cfg.source_columns)
        rows = self._run(
            f"SELECT {cols}, {hr} AS h, count(*) AS n FROM {self._read(namespace, cfg.table)} "
            f"WHERE {t} >= {literal(since)} AND {t} < {literal(now)} "
            f"GROUP BY {cols}, {hr} LIMIT {cfg.max_groups + 1}"
        )
        if len(rows) > cfg.max_groups:
            raise DefenceGraphError(
                f"more than {cfg.max_groups} (source, hour) groups in {cfg.table}: refused"
            )
        return rows

    def high_water(self, namespace: str, table: str, column: str, *, now: datetime, days: int):
        since = literal(now - timedelta(days=days))
        rows = self._run(
            f"SELECT max({_q(column)}) AS hw FROM {self._read(namespace, table)} "
            f"WHERE {_q(column)} >= {since}"
        )
        return rows[0]["hw"] if rows else None

    def fires(self, namespace: str, table: str, *, now: datetime, days: int = 30) -> list[dict]:
        """The window's findings counted by name and rule number together, so no finding is in two groups."""
        since = literal(now - timedelta(days=days))
        rows = self._run(
            f"SELECT detection_id, finding_uid, count(*) AS n, max(time) AS last_fired "
            f"FROM {self._read(namespace, table)} WHERE time >= {since} "
            "GROUP BY detection_id, finding_uid"
        )
        return [dict(r) for r in rows]

    def leads(self, namespace: str, table: str, *, now: datetime, days: int = 30) -> list[dict]:
        since = literal(now - timedelta(days=days))
        rows = self._run(
            "SELECT lead_id, topic, category, cves, "
            "transform(attack_techniques, t -> t.technique_id) AS techniques, "
            "transform(stack_matches, s -> s.item) AS items, generated_at "
            f"FROM {self._read(namespace, table)} WHERE matches_our_stack = TRUE "
            f"AND status = 'ok' AND generated_at >= {since}"
        )
        latest: dict[str, dict[str, Any]] = {}
        for r in rows:
            cur = latest.get(str(r["lead_id"]))
            if cur is None or (r["generated_at"] and r["generated_at"] > cur["generated_at"]):
                latest[str(r["lead_id"])] = dict(r)
        return [latest[k] for k in sorted(latest)]

    def last_build(self) -> dict[str, Any] | None:
        rows = self._run(
            f"SELECT build_id, built_at, status FROM {self.table('build')} "
            "WHERE status = 'ok' ORDER BY built_at DESC LIMIT 1"
        )
        return rows[0] if rows else None


def freshness(last: Mapping[str, Any] | None, *, now: datetime, max_age_s: int) -> tuple[bool, str]:
    """Whether the newest completed build is young enough, and one line of evidence."""
    if last is None:
        return False, "no completed build is recorded"
    built = last["built_at"]
    if not isinstance(built, datetime):
        return False, f"the newest build's time is not a timestamp: {built!r}"
    if built.tzinfo is None:
        built = built.replace(tzinfo=UTC)
    age = int((now - built).total_seconds())
    line = f"build {last['build_id']} is {age} s old (bound {max_age_s} s)"
    return age <= max_age_s, line
