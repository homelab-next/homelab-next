# SPDX-License-Identifier: Apache-2.0
"""The defence graph (ADR-0056 decision 3): the pure builders, the store's statements, the CLI."""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from homelabnext.lake import cli as lcli
from homelabnext.lake import defence_graph as dg
from homelabnext.lake.census import CensusConfig
from homelabnext.lake.defence_cli import run as run_cli
from homelabnext.lake.defence_probes import (
    check_inventory,
    check_probes,
    extract,
    run_inventory,
    run_probes,
)
from homelabnext.lake.errors import LakeError

ROOT = Path(__file__).resolve().parents[2]
INPUTS = ROOT / "examples" / "blue" / "defence-graph-inputs.json"
NOW = datetime(2026, 7, 31, 22, 30, tzinfo=UTC)
#: the event table is 30 hours behind the clock: a writer lag, not thirty stale sources
HIGH_WATER = NOW - timedelta(hours=30)
CFG = CensusConfig(
    table="raw_archive", source_columns=("agent_name", "location", "decoder_name"), window_days=8
)


ROUTER = "syslog:gw-01.example.internal"
STRANGER = "syslog:stranger.example.internal"


def doc() -> dict:
    return json.loads(INPUTS.read_text(encoding="utf-8"))


def hours(agent, location, decoder, back, *, upto=0):
    """One census row per hour, ``back`` .. ``upto`` hours before the high-water mark."""
    return [
        {
            "agent_name": agent,
            "location": location,
            "decoder_name": decoder,
            "h": (HIGH_WATER - timedelta(hours=h)).strftime("%Y-%m-%d %H"),
            "n": 3,
        }
        for h in range(upto, back)
    ]


def census_rows():
    return [
        *hours("edge-01", "/var/log/proxy/access.log", "web-accesslog", 24 * 9),
        *hours("apps-01", "/var/log/audit/audit.log", "auditd", 24 * 9),
        *hours("sensor-01", "/var/log/sensor/http.log", "sensor-http", 24 * 9),
        # the router's syslog stopped two days before the table's newest row
        *hours("siem-01", ROUTER, "router", 24 * 9, upto=48),
        *hours("siem-01", STRANGER, "unknown-sender", 24 * 9),
    ]


def marks():
    return [dg.TableMark("raw_archive", HIGH_WATER, 6 * 3600)]


LEADS = [
    {
        "lead_id": "lead-1",
        "topic": "a browser flaw under mass exploitation",
        "category": "mass-exploitation",
        "cves": ["CVE-2026-0001"],
        "techniques": ["T1059", None, "T1008"],
        "items": ["browsers"],
        "generated_at": NOW - timedelta(hours=3),
    },
    {
        "lead_id": "lead-2",
        "topic": "a proxy flaw",
        "category": "mass-exploitation",
        "cves": [],
        "techniques": ["T1505.003"],
        "items": ["example-proxy", "not-in-the-inventory"],
        "generated_at": NOW - timedelta(hours=2),
    },
    {
        "lead_id": "lead-3",
        "topic": "no technique named",
        "category": "supply-chain",
        "cves": [],
        "techniques": [],
        "items": ["example-chat"],
        "generated_at": NOW - timedelta(hours=1),
    },
]


def found(name, number, n, *, days):
    return {
        "detection_id": name,
        "finding_uid": number,
        "n": n,
        "last_fired": NOW - timedelta(days=days),
    }


def graph(**kw):
    args = {
        "census_rows": census_rows(),
        "census_cfg": CFG,
        "marks": marks(),
        "fires": [found("det:web-shell-write", "100", 4, days=2)],
        "leads": LEADS,
        "probed": {("apps-01", "chat"): {"version": "0.8.2", "how": "http", "checked_at": NOW}},
        "now": NOW,
    }
    args.update(kw)
    return dg.build_graph(doc(), **args)


# ----------------------------------------------------------------------------- inputs
def test_the_example_inputs_are_valid():
    assert dg.check_inputs(doc()) == []
    assert check_probes(doc()["version_probes"]) == []


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        (lambda d: d.update(schema="other/v1"), "schema is"),
        (lambda d: d["exposure"].append(dict(d["exposure"][0])), "listed twice"),
        (lambda d: d["exposure"][0].update(reach="everywhere"), "reach is one of"),
        (lambda d: d["exposure"][0].update(agent_input="yes"), "agent_input is true or false"),
        (lambda d: d.update(exposure=[]), "an empty graph is refused"),
        (lambda d: d["rules"][0].update(techniques=["T12"]), "not an ATT&CK technique id"),
        (lambda d: d["rules"].append(dict(d["rules"][0])), "listed twice"),
        (lambda d: d["rules"][0].update(needs_source_kind="tap"), "needs_source_kind"),
        (lambda d: d["source_rules"].append({"kind": "tap", "match": {}}), "source_rules[3]"),
        (lambda d: d["source_rules"].append({"match": {"location": "x"}}), "a kind, an asset_id"),
        (
            lambda d: d["source_rules"].append({"match": {"host": "x"}, "kind": "app_log"}),
            "names agent_name",
        ),
        (
            lambda d: d["source_rules"].append({"match": {"location": "x"}, "kind": "tap"}),
            "kind is one of",
        ),
    ],
)
def test_bad_inputs_are_named(change, needle):
    d = doc()
    change(d)
    assert any(needle in p for p in dg.check_inputs(d)), dg.check_inputs(d)


def test_bad_inputs_refuse_the_build():
    d = doc()
    d["exposure"] = []
    with pytest.raises(dg.DefenceGraphError, match="inputs:"):
        dg.build_graph(
            d, census_rows=[], census_cfg=CFG, marks=[], fires=None, leads=[], probed={}, now=NOW
        )


# ----------------------------------------------------------------------------- exposure
def test_exposure_one_row_per_service_with_version_provenance():
    g = graph()
    assert len(g.exposure) == len(doc()["exposure"])
    by = {(r["asset_id"], r["service"]): r for r in g.exposure}
    chat = by["apps-01", "chat"]
    # the probe wins over the declared version, and the difference is reported
    assert (chat["version"], chat["version_source"], chat["version_declared"]) == (
        "0.8.2",
        "live:http",
        "0.9.0",
    )
    assert chat["version_checked_at"] == NOW
    assert chat["agent_input"] is True
    assert g.drift == ["chat@apps-01: declared 0.9.0, running 0.8.2"]
    assert by["edge-01", "edge"]["version_source"] == "declared"
    # nobody can source it: written as unknown, never omitted
    assert by["apps-01", "queue"]["version_source"] == "unknown"
    assert by["class:package-registry", "package-registry"]["source"] == "unknown"
    assert by["class:package-registry", "package-registry"]["package_ecosystems"] == ["pypi"]


def test_a_probe_that_did_not_answer_falls_back_to_the_declared_version():
    g = graph(probed={("apps-01", "chat"): {"version": "", "how": "http", "checked_at": NOW}})
    chat = next(r for r in g.exposure if r["service"] == "chat")
    assert (chat["version"], chat["version_source"]) == ("0.9.0", "declared")
    assert g.drift == []


# ----------------------------------------------------------------------------- telemetry
def test_sources_are_judged_at_the_tables_high_water_mark_not_the_clock():
    rows = {(r["asset_id"], r["decoder"]): r for r in graph().telemetry_source}
    # thirty hours of writer lag do not make a flowing source stale
    for key in (("edge-01", "web-accesslog"), ("apps-01", "auditd"), ("sensor-01", "sensor-http")):
        assert rows[key]["status"] == "ok", rows[key]
        assert rows[key]["lake_lag_s"] == 30 * 3600
        assert rows[key]["normal_cadence_s"] == 3600
    # the router's syslog really stopped: stale against the mark, and mapped to its asset
    assert rows["gw-01", "router"]["status"] == "stale"
    # the lag is one row of its own
    lake = rows["lake", ""]
    assert (lake["kind"], lake["status"], lake["location"]) == (
        "lake_table",
        "stale",
        "raw_archive",
    )
    assert "30" not in lake["source_id"]


def test_source_kinds_scope_and_an_unknown_sender():
    rows = {r["decoder"]: r for r in graph().telemetry_source}
    assert (rows["sensor-http"]["kind"], rows["sensor-http"]["scope"]) == (
        "network_sensor",
        "network",
    )
    assert (rows["web-accesslog"]["kind"], rows["web-accesslog"]["scope"]) == ("app_log", "asset")
    assert (rows["auditd"]["kind"], rows["auditd"]["scope"]) == ("siem_agent", "asset")
    unknown = rows["unknown-sender"]
    assert (unknown["asset_id"], unknown["source"]) == ("unknown", "unknown")
    assert "1 source(s) with no known asset" in graph().notes


def test_a_site_rule_names_the_asset_of_a_relayed_source_and_a_null_decoder_is_kept():
    extra = [
        # the router's events relayed through a collector: the agent is the relay, not the router
        *hours("relay-1", "collector", "relayed-router", 24 * 9),
        # a source with no decoder at all
        *hours("apps-01", "journal", None, 24 * 9),
    ]
    rows = {r["location"]: r for r in graph(census_rows=census_rows() + extra).telemetry_source}
    assert (rows["collector"]["asset_id"], rows["collector"]["kind"]) == ("gw-01", "siem_agent")
    assert (rows["journal"]["asset_id"], rows["journal"]["decoder"]) == ("apps-01", "")


def test_a_table_within_its_bound_is_ok_and_an_empty_one_is_missing():
    fresh = [dg.TableMark("raw_archive", NOW - timedelta(minutes=20)), dg.TableMark("empty", None)]
    rows = dg.telemetry_rows([], CFG, doc(), now=NOW, marks=fresh)
    assert [(r["location"], r["status"]) for r in rows] == [
        ("raw_archive", "ok"),
        ("empty", "missing"),
    ]


def test_the_census_columns_are_fixed():
    other = CensusConfig(table="raw_archive", source_columns=("location", "decoder_name"))
    with pytest.raises(dg.DefenceGraphError, match="agent_name"):
        dg.telemetry_rows([], other, doc(), now=NOW)


# ----------------------------------------------------------------------------- rules
def test_rule_rows_carry_need_liveness_and_fires():
    rules = {r["rule_id"]: r for r in graph().rule_coverage}
    web = rules["det:web-shell-write"]
    assert (web["needs_decoder"], web["needs_resolved"], web["live_sources"]) == ("auditd", True, 1)
    assert (web["fires_30d"], web["last_fired"]) == (4, NOW - timedelta(days=2))
    # its number was looked for and not seen
    assert rules["det:beacon-to-known-host"]["fires_30d"] == 0
    # no source of that decoder anywhere
    assert rules["det:encoded-shell"]["live_sources"] == 0
    # an unresolved need counts as any SIEM agent source, and says so
    stock = rules["5710"]
    assert (stock["needs_source_kind"], stock["needs_resolved"]) == ("siem_agent", False)
    assert (stock["live_sources"], stock["stale_sources"]) == (2, 1)
    assert rules["det:parked-rule"]["shipped"] is False
    assert "1 rule(s) whose telemetry need is unresolved" in graph().notes


# ----------------------------------------------------------------------------- gaps
def state(g, asset, technique):
    return next(r for r in g.coverage_gap if (r["asset_id"], r["technique"]) == (asset, technique))


def test_coverage_gap_has_one_row_per_host_and_technique():
    g = graph()
    hosts = {e["asset_id"] for e in g.exposure if e["asset_kind"] == "host"}
    techniques = {r["technique"] for r in g.coverage_gap}
    assert len(g.coverage_gap) == len(hosts) * len(techniques)
    assert "class:package-registry" not in {r["asset_id"] for r in g.coverage_gap}
    # a shipped rule's techniques and the leads' techniques; an unshipped rule adds none
    assert techniques == {"T1505.003", "T1071.001", "T1059.001", "T1110.001", "T1059", "T1008"}
    assert {r["state"] for r in g.coverage_gap} == set(dg.STATES) - {"blind"}


def test_the_four_states():
    g = graph()
    covered = state(g, "apps-01", "T1505.003")
    assert (covered["state"], covered["observing_rules"]) == ("covered", ["det:web-shell-write"])
    # the sensor sees every asset
    assert state(g, "desk-01", "T1071.001")["state"] == "covered"
    # a rule exists but this asset has no source of the decoder it needs
    no_source = state(g, "edge-01", "T1505.003")
    assert (no_source["state"], no_source["missing"]) == ("rule_no_source", ["decoder:auditd"])
    # telemetry, but no rule names the technique
    assert state(g, "apps-01", "T1008")["state"] == "source_no_rule"
    # the only rule needs a SIEM agent source and this asset's one source is stale
    stale = state(g, "gw-01", "T1110.001")
    assert stale["state"] == "rule_no_source"
    assert len(stale["stale_sources"]) == 1 and stale["missing"] == []


def test_blind_needs_no_rule_and_no_live_source_at_all():
    quiet = [r for r in census_rows() if r["agent_name"] not in ("sensor-01",)]
    g = graph(census_rows=quiet)
    blind = state(g, "desk-01", "T1008")
    assert (blind["state"], blind["asset_live_sources"]) == ("blind", 0)


def test_internet_reachable_assets_with_no_telemetry_is_one_filter():
    g = graph()
    got = sorted(
        {
            r["asset_id"]
            for r in g.coverage_gap
            if r["asset_reach"] == "internet" and r["asset_live_sources"] == 0
        }
    )
    assert got == ["gw-01"]


def test_lead_gap_rows():
    rows = graph().lead_gap
    by = {(r["lead_id"], r["asset_id"], r["technique"]): r for r in rows}
    # no rule names T1059 itself: judged by the rules of its sub-techniques, and says so
    related = by["lead-1", "desk-01", "T1059"]
    assert (related["match_kind"], related["state"]) == ("related", "rule_no_source")
    assert related["rules"] == ["det:encoded-shell"]
    assert related["missing"] == ["decoder:endpoint-events"]
    assert related["cves"] == ["CVE-2026-0001"]
    none = by["lead-1", "desk-01", "T1008"]
    assert (none["match_kind"], none["state"], none["rules"]) == ("none", "source_no_rule", [])
    exact = by["lead-2", "edge-01", "T1505.003"]
    assert (exact["match_kind"], exact["state"], exact["asset_reach"]) == (
        "exact",
        "rule_no_source",
        "internet",
    )
    # an item no exposure row names is a finding, not a dropped row
    lost = by["lead-2", "unknown", "T1505.003"]
    assert (lost["item"], lost["source"], lost["asset_reach"]) == (
        "not-in-the-inventory",
        "unknown",
        "unknown",
    )
    # a lead with no technique still gets its asset row
    bare = by["lead-3", "apps-01", ""]
    assert (bare["match_kind"], bare["state"]) == ("none", "source_no_rule")
    assert len(rows) == 2 + 2 + 1


def fired(rules, fires):
    d = doc()
    d["rules"] = rules
    rows = dg.rule_rows(d, [], fires)
    return {r["rule_id"]: (r["fires_30d"], r["last_fired"]) for r in rows}


def test_a_rule_is_counted_by_name_and_by_number_each_finding_once():
    rules = [
        {"rule_id": rule_id, "engine": "siem", "native_ids": numbers}
        for rule_id, numbers in (
            ("det:both", ["100", "101"]),
            ("det:shares-a-number", ["101"]),
            ("det:quiet", ["999"]),
            ("det:named-only", []),
            ("det:nothing-to-look-for", []),
        )
    ]
    ago = {days: NOW - timedelta(days=days) for days in (1, 2, 3)}
    fires = [
        found("det:both", "100", 4, days=3),  # by name and by number: once
        found("det:siem-unmapped", "101", 2, days=1),  # by number
        found("det:both", "555", 1, days=2),  # by name
        found("det:named-only", None, 7, days=2),
        found("det:siem-unmapped", "777", 50, days=1),
    ]
    assert fired(rules, fires) == {
        "det:both": (7, ago[1]),
        "det:shares-a-number": (2, ago[1]),
        "det:quiet": (0, None),
        "det:named-only": (7, ago[2]),
        "det:nothing-to-look-for": (None, None),
    }
    # no finding in the window: a number was looked for and not seen
    empty = fired(rules, [])
    assert empty["det:quiet"] == (0, None) and empty["det:named-only"] == (None, None)
    # no findings table: nothing was looked at
    assert set(fired(rules, None).values()) == {(None, None)}


def test_fires_are_read_by_name_and_number_together():
    rows = [found("det:a", "1", 2, days=1)]
    eng = Engine({"finding_uid": rows})
    assert dg.Store(eng, write="lake").fires("soc", "detection_finding", now=NOW) == rows
    assert eng.sql[0].endswith("GROUP BY detection_id, finding_uid")


# ----------------------------------------------------------------------------- the store
class Engine:
    def __init__(self, answers=None):
        self.sql: list[str] = []
        self.answers = answers or {}

    def __call__(self, sql: str):
        self.sql.append(sql)
        for needle, rows in self.answers.items():
            if needle in sql:
                if isinstance(rows, Exception):
                    raise rows
                return rows
        return []


def test_ddl_creates_the_namespace_and_seven_tables():
    ddl = dg.Store(Engine(), write="lake", namespace="blue").ddl()
    assert ddl[0] == 'CREATE SCHEMA IF NOT EXISTS "lake"."blue"'
    assert len(ddl) == 1 + len(dg.TABLES) == 8
    exposure = ddl[1]
    assert exposure.startswith(
        'CREATE TABLE IF NOT EXISTS "lake"."blue"."exposure" ("build_id" varchar'
    )
    assert '"agent_input" boolean' in exposure and '"package_ecosystems" array(varchar)' in exposure
    assert "partitioning = ARRAY['build_id']" in exposure
    for name, cols in dg.TABLES.items():
        assert [c for c, _ in cols][-2:] == ["source", "tlp"], name


def test_names_are_plain_identifiers():
    with pytest.raises(dg.DefenceGraphError):
        dg.Store(Engine(), write="lake", namespace='blue"; DROP')
    with pytest.raises(dg.DefenceGraphError):
        dg.Store(Engine(), write="lake").table("events")


def test_inserts_cast_lists_and_nulls_and_split_under_the_bound():
    g = graph()
    stamp = {"build_id": "20260731T223000Z", "snapshot_date": NOW.date(), "built_at": NOW}
    store = dg.Store(Engine(), write="lake", max_chars=4000)
    stmts = store.inserts("coverage_gap", g.coverage_gap, stamp)
    assert len(stmts) > 1 and all(len(s) <= 4000 for s in stmts)
    assert sum(s.count("('20260731T223000Z'") for s in stmts) == len(g.coverage_gap)
    one = store.inserts("exposure", g.exposure[1:2], stamp)[0]
    assert "CAST(ARRAY[] AS array(varchar))" in one
    assert "CAST(NULL AS timestamp(6) with time zone)" in one
    assert "DATE '2026-07-31'" in one and "'amber'" in one
    with pytest.raises(dg.DefenceGraphError, match="not a column"):
        store.inserts("exposure", [{"asset_id": "a", "surprise": 1}], stamp)


def test_a_quote_in_a_value_cannot_end_the_literal():
    stamp = {"build_id": "20260731T223000Z", "snapshot_date": NOW.date(), "built_at": NOW}
    row = dict(graph().exposure[0], placement="it's here'); DROP TABLE x; --")
    sql = dg.Store(Engine(), write="lake").inserts("exposure", [row], stamp)[0]
    assert "'it''s here''); DROP TABLE x; --'" in sql


def test_write_build_records_the_build_before_dropping_the_older_rows():
    eng = Engine()
    g = graph()
    out = dg.Store(eng, write="lake").write_build(
        g, build_id="20260731T223000Z", now=NOW, digest="d" * 64
    )
    assert out == {"build_id": "20260731T223000Z", **g.counts()}
    kinds = [
        ("insert-build" if '"blue"."build"' in s else "insert")
        if s.startswith("INSERT")
        else ("drop-older" if "<>" in s else "clean-retry")
        for s in eng.sql
    ]
    assert kinds.index("insert-build") > max(i for i, k in enumerate(kinds) if k == "insert")
    assert kinds.index("drop-older") > kinds.index("insert-build")
    assert kinds.count("drop-older") == 6
    # the build log is history: its older rows are never dropped
    assert not any("<>" in s and '"build"' in s for s in eng.sql)
    build = next(s for s in eng.sql if s.startswith("INSERT") and '"blue"."build"' in s)
    assert "'ok'" in build and "d" * 64 in build


def test_a_build_id_is_a_plain_token():
    with pytest.raises(dg.DefenceGraphError, match="build id"):
        dg.Store(Engine(), write="lake").write_build(
            graph(), build_id="x' OR 1=1", now=NOW, digest=""
        )


def test_reads_go_through_the_read_catalog_and_are_bounded_in_time():
    eng = Engine({"AS h, count(*) AS n": [{"h": "x"}] * 3})
    store = dg.Store(eng, write="lake", read="lake_ro")
    small = CensusConfig(
        table="raw_archive", source_columns=CFG.source_columns, window_days=8, max_groups=2
    )
    with pytest.raises(dg.DefenceGraphError, match="more than 2"):
        store.census_rows(small, "soc", now=NOW)
    assert 'FROM "lake_ro"."soc"."raw_archive"' in eng.sql[0]
    assert "TIMESTAMP '2026-07-23 22:00:00.000000 UTC'" in eng.sql[0]
    store.high_water("soc", "raw_archive", "time", now=NOW, days=8)
    store.fires("soc", "detection_finding", now=NOW)
    store.leads("cti", "threat_lead", now=NOW)
    assert all('"lake_ro"' in s and '"lake".' not in s for s in eng.sql)
    assert "matches_our_stack = TRUE" in eng.sql[-1] and "status = 'ok'" in eng.sql[-1]


def test_leads_keep_the_newest_row_of_a_lead():
    old = {"lead_id": "a", "generated_at": NOW - timedelta(days=1), "topic": "old"}
    new = {"lead_id": "a", "generated_at": NOW, "topic": "new"}
    store = dg.Store(Engine({"threat_lead": [old, new]}), write="lake")
    assert [r["topic"] for r in store.leads("cti", "threat_lead", now=NOW)] == ["new"]


def test_freshness():
    assert dg.freshness(None, now=NOW, max_age_s=10) == (False, "no completed build is recorded")
    young = {"build_id": "b", "built_at": NOW - timedelta(hours=25)}
    assert dg.freshness(young, now=NOW, max_age_s=26 * 3600)[0] is True
    assert dg.freshness(young, now=NOW, max_age_s=24 * 3600)[0] is False


# ----------------------------------------------------------------------------- probes
def test_extract_a_version_from_json_a_pattern_or_a_header():
    assert extract({"json": "build.version"}, '{"build": {"version": "v1.2.3"}}', {}) == "1.2.3"
    assert extract({"json": "0.version"}, '[{"version": "484"}]', {}) == "484"
    assert extract({"regex": r"Server ([0-9.]+)"}, "Example Server 9.4.1 ready", {}) == "9.4.1"
    assert extract({"header": "X-Version"}, "", {"x-version": "2.0"}) == "2.0"
    # not a version: never stored as one
    assert extract({"json": "version"}, '{"version": "<script>"}', {}) == ""
    assert extract({"json": "version"}, "not json", {}) == ""
    assert extract({"json": "a.b"}, '{"a": 1}', {}) == ""


def test_probe_problems_are_named():
    bad = check_probes(
        [
            {"asset_id": "a", "service": "s", "url": "ftp://x", "json": "v"},
            {
                "asset_id": "a",
                "service": "s",
                "url": "http://x.example.internal",
                "json": "v",
                "regex": "(x)",
            },
            {"asset_id": "a", "service": "s", "url": "http://x.example.internal", "regex": "x"},
            {"service": "s"},
        ]
    )
    assert len(bad) == 4


def test_a_failed_probe_yields_no_version_and_one_line():
    def fetch(url, timeout, ca_file):
        if "down" in url:
            raise OSError("refused")
        return '{"version": "3.1"}', {}

    probes = [
        {
            "asset_id": "a",
            "service": "up",
            "url": "http://up.example.internal/v",
            "json": "version",
        },
        {
            "asset_id": "a",
            "service": "down",
            "url": "http://down.example.internal/v",
            "json": "version",
        },
        {"asset_id": "a", "service": "odd", "url": "http://up.example.internal/v", "json": "nope"},
    ]
    got, failed = run_probes(probes, now=NOW, fetch=fetch)
    assert got["a", "up"] == {"version": "3.1", "how": "http", "checked_at": NOW}
    assert got["a", "down"]["version"] == "" and got["a", "odd"]["version"] == ""
    assert failed == ["down@a: OSError", "odd@a: the reply carries no version"]


# ----------------------------------------------------------------------------- the CLI
class Usage(Exception):
    pass


def settings(tmp_path: Path, **extra) -> str:
    cfg = {
        "lake": {
            "domain": "example.internal",
            "warehouse": "lake",
            "catalog": "lake",
            "read_catalog": "lake_ro",
            "credential_file": str(tmp_path / "password"),
        },
        "inputs": str(INPUTS),
        "sources": {"tables": [{"table": "raw_archive", "max_lag_hours": 6}]},
        **extra,
    }
    path = tmp_path / "defence-graph.json"
    path.write_text(json.dumps(cfg))
    return str(path)


def cli(tmp_path, action="build", engine=None, **flags):
    ns = argparse.Namespace(
        action=action, config=settings(tmp_path), dry_run=False, out=None, now=NOW, **{}
    )
    for k, v in flags.items():
        setattr(ns, k, v)
    eng = engine or Engine(
        {
            "AS hw": [{"hw": HIGH_WATER}],
            "AS h, count(*) AS n": census_rows(),
            "detection_id": [],
            "threat_lead": [dict(lead) for lead in LEADS],
        }
    )
    code = run_cli(
        ns,
        usage=Usage,
        secret_from_file=lambda path, what: "unused",
        engine_for=lambda: eng,
        probe=lambda probes, **kw: ({}, ["chat@apps-01: OSError"]),
    )
    return code, eng


def test_cli_dry_run_reads_and_writes_nothing(tmp_path, capsys):
    out_dir = tmp_path / "rows"
    code, eng = cli(tmp_path, dry_run=True, out=str(out_dir))
    assert code == 0
    assert not any(s.startswith(("INSERT", "DELETE", "CREATE")) for s in eng.sql)
    printed = capsys.readouterr().out.splitlines()
    summary = json.loads(printed[0])
    assert summary["dry_run"] is True and summary["exposure"] == 6
    assert summary["build_id"] == "20260731T223000Z"
    assert "note: version probe failed: chat@apps-01: OSError" in printed
    assert any(line.startswith("note: event table raw_archive:") for line in printed)
    rows = json.loads((out_dir / "lead_gap.json").read_text())
    assert len(rows) == 5
    assert ((out_dir / "lead_gap.json").stat().st_mode & 0o077) == 0


def test_cli_build_creates_writes_and_records(tmp_path, capsys):
    code, eng = cli(tmp_path)
    assert code == 0
    assert eng.sql.count('CREATE SCHEMA IF NOT EXISTS "lake"."blue"') == 1
    assert any(s.startswith('INSERT INTO "lake"."blue"."build"') for s in eng.sql)
    assert json.loads(capsys.readouterr().out.splitlines()[0])["dry_run"] is False


def test_cli_fresh(tmp_path, capsys):
    young = Engine({"ORDER BY built_at DESC": [{"build_id": "b", "built_at": NOW, "status": "ok"}]})
    assert cli(tmp_path, action="fresh", engine=young)[0] == 0
    assert cli(tmp_path, action="fresh", engine=Engine())[0] == 1
    assert "no completed build" in capsys.readouterr().out
    broken = Engine({"ORDER BY built_at DESC": LakeError("engine down")})
    assert cli(tmp_path, action="fresh", engine=broken)[0] == 100


def test_cli_a_lake_error_is_could_not_build_never_a_pass(tmp_path, capsys):
    code, _ = cli(tmp_path, engine=Engine({"AS hw": LakeError("engine down")}))
    assert code == 100
    assert "could not be read or written" in capsys.readouterr().err


def test_cli_bad_inputs_are_usage(tmp_path):
    bad = tmp_path / "inputs.json"
    bad.write_text(json.dumps({"schema": "nope"}))
    cfg = json.loads(Path(settings(tmp_path)).read_text())
    cfg["inputs"] = str(bad)
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(cfg))
    ns = argparse.Namespace(action="build", config=str(path), dry_run=True, out=None, now=NOW)
    with pytest.raises(Usage, match="inputs:"):
        run_cli(ns, usage=Usage, secret_from_file=lambda p, w: "x", engine_for=Engine)


def test_the_subcommand_is_wired_and_settings_errors_exit_2(tmp_path, capsys):
    missing = tmp_path / "none.json"
    missing.write_text(json.dumps({"lake": {}}))
    assert lcli.main(["defence-graph", "fresh", "--config", str(missing)]) == 2
    assert "lake.domain is required" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("declared", "live", "same"),
    [
        ("12.1", "12.1.0", True),
        ("2026.11.9-57ff753ad", "2026.11.9+57ff753ad", True),
        ("v1.4.2", "1.4.2", True),
        ("0.15.1", "0.15.3", False),
        ("12.1", "12.10", False),
        ("2026.11.9-57ff753ad", "2026.11.9-0aa11bb22", False),
        ("1.0", "1", True),
        ("10", "1", False),
    ],
)
def test_same_version_ignores_spelling_but_not_a_different_release(declared, live, same):
    """Drift lines were raised for 12.1 against 12.1.0 and for '-' against '+' before a build id
    (2026-12-19); a real difference (0.15.1 against 0.15.3) still is drift."""
    assert dg.same_version(declared, live) is same


# ----------------------------------------------------------------------------- software inventory
def _spec_row(**over):
    return {
        "asset_id": "apps-01",
        "item": "chat",
        "url": "http://metrics.example.internal/api/v1/query?query=x",
        "product": "name",
        "version": "version",
        "key": ["browser", "extension_id"],
        **over,
    }


def _reply(*labels):
    result = [{"metric": m, "value": [0, "1"]} for m in labels]
    return json.dumps({"status": "success", "data": {"resultType": "vector", "result": result}})


def _ext(ext_id, version, name="Example Ext"):
    return {"browser": "chrome", "extension_id": ext_id, "name": name, "version": version}


def test_inventory_rows_stand_where_the_versionless_row_stood() -> None:
    base = {"asset_id": "desk-01", "item": "browsers", "service": "browsers", "reach": "host_local"}
    inputs = {"exposure": [{**base, "product": "browsers", "agent_input": True}]}
    spec = _spec_row(asset_id="desk-01", item="browsers")
    assert check_inventory([spec], inputs["exposure"]) == []
    body = _reply(_ext("aaaa", "1.2"), _ext("aaaa", "1.3 (7)"), _ext("bbbb", "not-one"))
    installed, failed = run_inventory([spec], now=NOW, fetch=lambda *a: (body, {}))
    assert failed == []
    rows, drift = dg.exposure_rows(inputs, {}, installed)
    assert drift == []
    assert [(r["service"], r["version"], r["version_source"]) for r in rows] == [
        ("browsers/chrome/aaaa@1.2", "1.2", "live:inventory"),
        ("browsers/chrome/aaaa@1.3", "1.3", "live:inventory"),
        ("browsers/chrome/bbbb", "", "unknown"),
    ]
    assert all(
        r["item"] == "browsers" and r["agent_input"] and r["reach"] == "host_local" for r in rows
    )


def test_an_inventory_that_does_not_answer_leaves_the_item_unknown() -> None:
    inputs = {"exposure": [{"asset_id": "desk-01", "item": "browsers", "service": "browsers"}]}
    spec = _spec_row(asset_id="desk-01", item="browsers")
    for body in (_reply(), "<html>", '{"status": "error"}', "[]", "null"):
        installed, failed = run_inventory([spec], now=NOW, fetch=lambda *a, b=body: (b, {}))
        assert installed == [] and len(failed) == 1
        rows, _ = dg.exposure_rows(inputs, {}, installed)
        assert [(r["service"], r["version_source"]) for r in rows] == [("browsers", "unknown")]


def test_an_inventory_entry_needs_a_declared_row_and_an_http_url() -> None:
    exposure = [{"asset_id": "desk-01", "item": "browsers", "service": "browsers"}]
    bad = check_inventory([_spec_row(url="file:///x"), {"asset_id": "desk-01"}], exposure)
    assert len(bad) == 3
    spec = _spec_row(asset_id="desk-01", item="browsers")
    assert len(check_inventory([{**spec, "url": "http://x.test/?q=a b"}], exposure)) == 1
    assert check_inventory([{**spec, "item": "other"}], exposure)
    assert check_inventory({"a": 1}, exposure) == ["software_inventory is a list"]


def test_inventory_rows_take_the_most_reachable_declared_row_and_keep_versioned_ones() -> None:
    def row(service, reach, version="", agent_input=False):
        return {"asset_id": "desk-01", "item": "browsers", "service": service, "reach": reach,
                "version": version, "agent_input": agent_input}  # fmt: skip

    inputs = {"exposure": [row("admin", "host_local", "1.0", True), row("browsers", "internet")]}
    thing = {
        "asset_id": "desk-01",
        "item": "browsers",
        "name": "Ex",
        "product": "Ex",
        "version": "2",
    }
    rows, _ = dg.exposure_rows(inputs, {}, [thing])
    assert [(r["service"], r["reach"], r["agent_input"]) for r in rows] == [
        ("admin", "host_local", True),
        ("browsers/Ex", "internet", True),
    ]


CHECKED = {
    "asset_id": "apps-01",
    "technique": "T1053.003",
    "check": "cron-file",
    "verdict": "caught",
    "checked_at": "2026-07-30T10:00:00+00:00",
    "run_id": "20260730t100000-abc123",
    "rules": ["100001"],
}


def test_the_detection_checks_answers_become_rows_and_their_count_is_not_recorded():
    rows = dg.exercise_rows({"exercises": [CHECKED]})
    assert rows[0]["check_name"] == "cron-file" and rows[0]["verdict"] == "caught"
    assert rows[0]["checked_at"] == datetime(2026, 7, 30, 10, tzinfo=UTC)
    assert set(rows[0]) == {c for c, _ in dg.TABLES["exercise"]} - {"tlp"}
    assert dg.exercise_rows({}) == []
    assert "rows_exercise" not in {c for c, _ in dg.TABLES["build"]}


@pytest.mark.parametrize(
    "change,needle",
    [
        ({"verdict": "blind"}, "verdict"),
        ({"technique": "cron"}, "technique"),
        ({"checked_at": "2026-07-30T10:00:00"}, "zone"),
        ({"check": ""}, "check are required"),
        ({"rules": "101086"}, "rules is a list"),
    ],
)
def test_a_bad_recorded_answer_is_named(change, needle):
    bad = dg.check_inputs({**doc(), "exercises": [{**CHECKED, **change}]})
    assert any(needle in p for p in bad), bad


# ----------------------------------------------------------------------------- what can exist
TASK = {
    "rule_id": "det:scheduled-task",
    "engine": "sigma",
    "techniques": ["T1053.005"],
    "needs_decoder": "os-events",
}


def site(*, rules=(TASK,), **lists) -> dict:
    d = doc()
    for name in ("need_only_on", "class_members", "techniques_outside"):
        d.pop(name, None)
    d["rules"] += list(rules)
    d.update(lists)
    return d


def built(d, **kw):
    args = {
        "census_rows": census_rows(),
        "census_cfg": CFG,
        "marks": marks(),
        "fires": None,
        "leads": LEADS,
        "probed": {},
        "now": NOW,
    }
    args.update(kw)
    return dg.build_graph(d, **args)


def only(decoder, *assets):
    return [{"decoder": decoder, "assets": list(assets)}]


def test_a_rule_is_no_rule_where_its_source_cannot_exist():
    g = built(site(need_only_on=only("os-events", "desk-01")))
    linux = state(g, "apps-01", "T1053.005")
    assert linux["state"] == "source_no_rule"
    assert (linux["rules"], linux["observing_rules"], linux["missing"]) == ([], [], [])
    # where the source can exist, the answer is the one without the list
    assert state(g, "desk-01", "T1053.005") == state(built(site()), "desk-01", "T1053.005")
    assert state(g, "desk-01", "T1053.005")["state"] == "rule_no_source"


def test_a_product_the_site_does_not_have_is_an_empty_list():
    g = built(site(need_only_on=only("os-events")))
    rows = [r for r in g.coverage_gap if r["technique"] == "T1053.005"]
    assert rows and all(r["rules"] == [] and r["state"] == "source_no_rule" for r in rows)


def test_a_network_source_sees_every_asset_whatever_the_list_says():
    g = built(site(need_only_on=only("sensor-http", "sensor-01")))
    assert state(g, "desk-01", "T1071.001")["state"] == "covered"


def test_a_lead_row_leaves_out_a_rule_that_cannot_exist_there():
    lead = {**LEADS[2], "techniques": ["T1053.005"]}
    (row,) = built(site(need_only_on=only("os-events", "desk-01")), leads=[lead]).lead_gap
    assert (row["state"], row["match_kind"], row["rules"]) == ("source_no_rule", "none", [])
    # a related rule that can exist there still judges it
    other = {**TASK, "rule_id": "det:cron", "techniques": ["T1053.003"], "needs_decoder": "auditd"}
    d = site(rules=(TASK, other), need_only_on=only("os-events", "desk-01"))
    (row,) = built(d, leads=[lead]).lead_gap
    assert (row["state"], row["match_kind"], row["rules"]) == ("covered", "related", ["det:cron"])


CLASS = "class:package-registry"
CLASS_LEAD = {**LEADS[1], "items": ["package-registry"]}
OLD_AUDIT = hours("edge-01", "/var/log/audit/audit.log", "auditd", 24 * 9, upto=48)


def members(*ids):
    return [{"asset_id": CLASS, "members": list(ids)}]


def class_row(d, **kw):
    kw.setdefault("census_rows", census_rows() + OLD_AUDIT)
    (row,) = built(d, leads=[kw.pop("lead", CLASS_LEAD)], **kw).lead_gap
    assert row["asset_id"] == CLASS
    return row


def test_a_class_is_judged_by_its_members():
    row = class_row(site(class_members=members("apps-01", "edge-01")))
    assert (row["state"], row["match_kind"]) == ("rule_no_source", "exact")
    assert row["rules"] == row["observing_rules"] == ["det:web-shell-write"]
    assert row["missing"] == [] and len(row["stale_sources"]) == 1
    every = class_row(site(class_members=members("apps-01")))
    assert (every["state"], every["observing_rules"]) == ("covered", ["det:web-shell-write"])
    assert every["missing"] == every["stale_sources"] == []


def test_the_worst_member_that_is_not_covered_names_the_class():
    lead = {**CLASS_LEAD, "techniques": ["T1053.005"]}
    d = site(need_only_on=only("os-events", "desk-01"))
    d["class_members"] = members("apps-01", "desk-01")
    row = class_row(d, lead=lead)
    assert (row["state"], row["missing"]) == ("rule_no_source", ["decoder:os-events"])
    d["assets"].append({"asset_id": "quiet-01"})
    d["class_members"] = members("desk-01", "quiet-01")
    quiet = [r for r in census_rows() if r["agent_name"] != "sensor-01"]
    assert class_row(d, lead=lead, census_rows=quiet)["state"] == "blind"


def test_a_class_without_members_is_judged_as_before():
    row = class_row(site())
    assert (row["state"], row["missing"]) == ("rule_no_source", ["decoder:auditd"])
    assert class_row(site(class_members=members())) == row


def test_a_technique_outside_the_site_gets_no_row():
    g = built(site(techniques_outside=["T1008"]), leads=LEADS[:1])
    assert [r["technique"] for r in g.lead_gap] == ["T1059"]
    (row,) = built(site(techniques_outside=["T1008", "T1059"]), leads=LEADS[:1]).lead_gap
    assert (row["technique"], row["match_kind"], row["state"]) == ("", "none", "source_no_rule")


def test_a_document_without_the_lists_builds_the_same_rows_as_empty_lists():
    empty = site(need_only_on=[], class_members=[], techniques_outside=[])
    assert repr(built(site())) == repr(built(empty))


@pytest.mark.parametrize(
    ("name", "value", "needle"),
    [
        ("need_only_on", "os-events", "need_only_on is a list"),
        ("need_only_on", [{"assets": []}], "decoder and a list of assets"),
        ("need_only_on", [{"decoder": "x", "assets": "desk-01"}], "decoder and a list of assets"),
        ("need_only_on", only("x", "nobody-01"), "'nobody-01' is not a known asset"),
        ("need_only_on", only("x") + only("x", "desk-01"), "x is listed twice"),
        ("class_members", {"asset_id": CLASS}, "class_members is a list"),
        ("class_members", [{"asset_id": CLASS}], "asset_id and a list of members"),
        ("class_members", [{"asset_id": "class:x", "members": []}], "'class:x' is not a known"),
        ("class_members", [{"asset_id": "desk-01", "members": []}], "'desk-01' is not a class"),
        ("class_members", members("nobody-01"), "'nobody-01' is not a known asset"),
        ("class_members", members(CLASS), "is a class, not a member"),
        ("class_members", members() + members("desk-01"), f"{CLASS} is listed twice"),
        ("techniques_outside", "T1008", "techniques_outside is a list"),
        ("techniques_outside", ["cron"], "not an ATT&CK technique id"),
    ],
)
def test_bad_lists_are_named(name, value, needle):
    bad = dg.check_inputs({**doc(), name: value})
    assert any(needle in p for p in bad), bad


def test_the_example_holds_a_row_of_each_list():
    assert all(doc().get(n) for n in ("need_only_on", "class_members", "techniques_outside"))
