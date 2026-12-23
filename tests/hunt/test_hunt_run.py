# SPDX-License-Identifier: Apache-2.0
"""``hnx hunt run`` against the in-memory lake: the five-verdict rules, and that it can only read."""

from __future__ import annotations

import ast
import json
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from homelabnext.hunt import cli, model, plan, run
from homelabnext.lake import FakeLake, load_schemas
from homelabnext.lake.errors import LakeError
from homelabnext.lake.tables import schema_from_json

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "homelabnext" / "hunt"
WRITER = ROOT / "modules/lake-writer/roles/lake_writer/files/schemas"
NOW = datetime(2026, 7, 31, 12, 0, tzinfo=UTC)
HOST = "updates.bad-seed.example"


class Engine:
    """The in-memory lake as the runner's lake; it knows no catalog or namespace."""

    sql_dialect = "json-text"

    def __init__(self):
        s = load_schemas()
        extra = [
            schema_from_json(json.loads((WRITER / f"{n}.v1.json").read_text()))
            for n in ("http_activity", "file_activity", "process_activity")
        ]
        self.fake = FakeLake(
            [s["detection_finding"], s["dns_activity"], s["network_activity"], *extra]
        )
        self.statements: list[tuple[str, dict]] = []
        self.fail_on = None
        self.n = 0

    def query(self, sql, params=None):
        self.statements.append((sql, dict(params or {})))
        if self.fail_on and self.fail_on in sql:
            raise LakeError("cancelled past its deadline")
        return self.fake.query(sql.replace('"lake_ro"."soc".', ""), params)

    def put(self, table, age=timedelta(hours=1), **values):
        self.n += 1
        row = {c.name: None for c in self.fake._schema(table).columns}
        row.update(uid=f"u{self.n}", time=NOW - age, **{"tlp": "amber", **values})
        for c in self.fake._schema(table).columns:
            if row[c.name] is None and c.required:
                row[c.name] = 1 if c.type in ("int", "long") else "x"
        self.fake.write_batch(table, [row], idempotency_key=f"k{self.n}")


def card(**coverage):
    plan_obs = [{"kind": "domain", "value": HOST}, {"kind": "cmdline", "value": "--seed_stage-two"}]
    techniques = ["T1059.001", "T1078.004"]
    return {
        "schema": model.SCHEMA,
        "hypothesis_id": model.hypothesis_id("cti.threat_lead", "c0ffee00"),
        "techniques": techniques,
        "what_to_look_for": [],
        "source": {"kind": "cti.threat_lead", "lead_id": "c0ffee00", "urls": []},
        "confidence": {"level": "low", "reasons": []},
        "coverage": {t: coverage.get("state", "covered") for t in techniques},
        "already_checked": None,
        "plan": model.build_plan(techniques, plan_obs, 30),
        "tlp": "amber",
        "dropped": [],
        "not_hunted": [],
    }


#: an ordinary value in the columns the card reads, so a table is not empty where it is searched
FILLED = {
    "detection_finding": {"attack_techniques": ["T1486"]},
    "dns_activity": {"query_hostname": "ok.example"},
    "http_activity": {"host_name": "ok.example"},
    "process_activity": {"process_cmd_line": "ok.exe"},
}


def full_lake():
    """Every table the card reads holds its whole window and something recent, none of it a hit."""
    lake = Engine()
    for table in ("detection_finding", "dns_activity", "http_activity", "process_activity"):
        for age in (timedelta(days=28, hours=20), timedelta(hours=1)):
            lake.put(table, age=age, **FILLED.get(table, {}))
    return lake


def hunt(lake, c=None, **kw):
    return run.run_card(c or card(), lake, now=NOW, catalog="lake_ro", **kw)


def test_no_hit_with_full_tables_and_covered_techniques_is_a_good_negative():
    got = hunt(full_lake())
    assert (got["verdict"], got["reasons"]) == ("negative-good-visibility", [])
    assert got["technique_findings"] == [] and got["observable_hits"] == [] and got["tlp"] == "red"


@pytest.mark.parametrize("tag", ["T1059.001", "T1059", "T1078"])
def test_a_finding_of_the_technique_or_its_parent_is_positive_and_grouped_per_host(tag):
    lake = full_lake()
    for _ in range(2):
        lake.put(
            "detection_finding", host_name="host-a", detection_id="r1", attack_techniques=[tag]
        )
    lake.put(
        "detection_finding", host_name="host-b", detection_id="r1", attack_techniques=["T1486"]
    )
    got = hunt(lake)
    assert got["verdict"] == "positive-finding"
    [f] = got["technique_findings"]
    assert (f["host"], f["rule"], f["count"]) == ("host-a", "r1", 2)


def test_the_same_planted_row_outside_the_look_back_is_not_found():
    lake = full_lake()
    lake.put("detection_finding", age=timedelta(days=31), attack_techniques=["T1078.004"])
    lake.put("dns_activity", age=timedelta(days=31), query_hostname=HOST)
    assert hunt(lake)["verdict"] == "negative-good-visibility"


@pytest.mark.parametrize(
    ("table", "values"),
    [
        ("dns_activity", {"query_hostname": HOST}),
        ("dns_activity", {"query_hostname": "cdn." + HOST.upper()}),
        ("http_activity", {"host_name": HOST}),
        ("process_activity", {"process_cmd_line": "a.exe --SEED_stage-two http://x.example"}),
    ],
)
def test_a_planted_observable_is_found(table, values):
    lake = full_lake()
    lake.put(table, **values)
    got = hunt(lake)
    assert got["verdict"] == "positive-finding" and [
        h["table"] for h in got["observable_hits"]
    ] == [table]


def test_a_like_wildcard_in_a_value_matches_only_itself():
    lake = full_lake()
    lake.put("process_activity", process_cmd_line="--seedXstage-two")
    assert hunt(lake)["verdict"] == "negative-good-visibility"


@pytest.mark.parametrize(
    ("ages", "why"),
    [
        ((), "no row in the window"),
        ((timedelta(days=3), timedelta(hours=1)), "holds less than the window"),
        ((timedelta(days=28, hours=20), timedelta(days=2)), "nothing new since"),
    ],
)
def test_a_short_table_makes_a_weak_negative_and_is_named(ages, why):
    lake = Engine()
    for table in ("detection_finding", "http_activity", "process_activity"):
        for age in (timedelta(days=28, hours=20), timedelta(hours=1)):
            lake.put(table, age=age, **FILLED[table])
    for age in ages:
        lake.put("dns_activity", age=age, **FILLED["dns_activity"])
    got = hunt(lake)
    assert got["verdict"] == "negative-weak-visibility"
    assert (
        len(got["reasons"]) == 1
        and got["reasons"][0].startswith("dns_activity: ")
        and why in got["reasons"][0]
    )


@pytest.mark.parametrize("state", [s for s in model.COVERAGE if s != "covered"])
def test_a_technique_that_is_not_covered_makes_a_weak_negative(state):
    got = hunt(full_lake(), card(state=state))
    assert got["verdict"] == "negative-weak-visibility"
    assert f"T1078.004: coverage {state}" in got["reasons"]


@pytest.mark.parametrize("fails", ["GROUP BY", "AS hits", "AS oldest"])
def test_a_failing_statement_is_inconclusive_and_never_a_zero(fails):
    lake = full_lake()
    lake.fail_on = fails
    got = hunt(lake)
    assert got["verdict"] == "inconclusive" and any("cancelled" in r for r in got["reasons"])


def test_a_hit_stands_even_when_another_statement_failed():
    lake = full_lake()
    lake.put("detection_finding", attack_techniques=["T1078.004"])
    lake.fail_on = "dns_activity"
    got = hunt(lake)
    assert got["verdict"] == "positive-finding" and any("cancelled" in r for r in got["reasons"])


def test_a_plan_past_the_statement_budget_is_inconclusive():
    lake = full_lake()
    got = hunt(lake, max_statements=3)
    assert got["verdict"] == "inconclusive" and got["statements"] == 3 == len(lake.statements)
    assert any("budget of 3" in r for r in got["reasons"])


def test_a_grouped_answer_past_the_row_limit_is_not_read_as_a_short_one():
    lake = full_lake()
    for i in range(3):
        lake.put("detection_finding", host_name=f"host-{i}", attack_techniques=["T1078.004"])
    got = hunt(lake, max_rows=2)
    assert got["verdict"] == "positive-finding" and any(
        "more than 2 rows" in r for r in got["reasons"]
    )
    assert len(got["technique_findings"]) == 2


def test_every_statement_is_one_select_with_bound_values_and_whole_days():
    lake = full_lake()
    hunt(lake)
    c = card()
    for sql, params in lake.statements:
        assert sql.startswith("SELECT ") and ";" not in sql
        for value in [HOST, "--seed_stage-two", "T1078.004"]:
            assert value not in sql and re.escape(value) not in sql
        assert params["since"] == datetime(2026, 7, 2, tzinfo=UTC)
        assert params["until"] == datetime(2026, 8, 1, tzinfo=UTC)
        assert '"time" >= :since AND "time" < :until' in sql
    assert len(lake.statements) == len(
        {r["table"] for r in c["plan"]["observable_reads"]} | {"detection_finding"}
    ) + 1 + len(c["plan"]["observable_reads"])


def test_every_statement_passes_the_lake_readers_own_gate(monkeypatch):
    seen = []
    monkeypatch.setattr(plan, "select_only", lambda sql: seen.append(sql) or sql)
    lake = full_lake()
    hunt(lake)
    assert len(seen) == len(lake.statements)


def test_the_package_imports_no_sender_and_holds_no_writer():
    for f in PACKAGE.glob("*.py"):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            names = (
                [a.name for a in node.names]
                if isinstance(node, ast.Import | ast.ImportFrom)
                else []
            )
            module = getattr(node, "module", "") or ""
            text = " ".join([module, *names])
            assert not re.search(r"notify|webhook|events|broker|requests|urllib|http", text), (
                f.name,
                text,
            )
            if isinstance(node, ast.Attribute):
                assert node.attr not in (
                    "write_batch",
                    "create_table",
                    "write_text",
                    "write_bytes",
                ), (f.name, node.attr)


def test_loading_the_package_loads_no_sender():
    code = "import sys, homelabnext.hunt.cli; print([m for m in sys.modules if m.startswith(('homelabnext.notify', 'homelabnext.events', 'homelabnext.broker'))])"
    out = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=True, cwd=ROOT
    )
    assert out.stdout.strip() == "[]"


def _files(tmp_path, c=None, config=None):
    card_file, config_file = tmp_path / "card.json", tmp_path / "config.yml"
    card_file.write_text(json.dumps(c or card()))
    config_file.write_text(config or (ROOT / "examples/hunt/config.yml").read_text())
    return [
        "run",
        "--hypothesis",
        str(card_file),
        "--config",
        str(config_file),
        "--print",
        "--now",
        NOW.isoformat(),
    ]


def test_run_prints_the_result_with_the_read_catalog(tmp_path, capsys):
    lake, asked = full_lake(), {}
    assert (
        cli.main(
            _files(tmp_path), open_lake=lambda live, deadline: asked.update(d=deadline) or lake
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["verdict"] == "negative-good-visibility"
    assert asked == {"d": 120.0} and all('"lake_ro"."soc".' in s for s, _ in lake.statements)


def test_a_bad_card_is_refused_before_any_sign_in(tmp_path, capsys):
    c = card()
    c["plan"]["look_back_days"] = 1000
    assert cli.main(_files(tmp_path, c), open_lake=lambda *a: pytest.fail("signed in")) == 2


@pytest.mark.parametrize(
    "config",
    [
        "lake: {}\n",
        "- a list\n",
        "lake: {domain: d, warehouse: w, catalog: c, user: u, credential_file: f}\nhunt: {tables: {}}\n",
        "lake: {domain: d, warehouse: w, catalog: c, user: u, credential_file: f}\nhunt: {max_rows: 0}\n",
        "lake: {domain: d, warehouse: w, catalog: c, user: u, credential_file: f}\nhunt: {max_rows: 100001}\n",
        "lake: x\n",
        "hunt: 5\n",
        "hunt: {ignore_domains: bad.invalid}\n",
        "lake: [\n",
    ],
)
def test_bad_settings_exit_2(tmp_path, capsys, config):
    assert cli.main(_files(tmp_path, config=config), open_lake=lambda *a: full_lake()) == 2


def test_a_lake_that_cannot_be_opened_exits_100(tmp_path, capsys):
    def closed(*_):
        raise LakeError("no route")

    assert cli.main(_files(tmp_path), open_lake=closed) == 100


def test_something_the_lead_named_and_no_read_covers_makes_a_weak_negative():
    c = card()
    c["not_hunted"] = ["0123: no table holds a md5"]
    got = hunt(full_lake(), c)
    assert got["verdict"] == "negative-weak-visibility"
    assert got["reasons"] == ["not hunted: 0123: no table holds a md5"]


def test_a_column_with_no_value_in_any_row_makes_a_weak_negative():
    lake = Engine()
    for table in FILLED:
        for age in (timedelta(days=28, hours=20), timedelta(hours=1)):
            lake.put(table, age=age, **({} if table == "process_activity" else FILLED[table]))
    got = hunt(lake)
    assert got["verdict"] == "negative-weak-visibility"
    assert got["reasons"] == ["process_activity: no row has a value in process_cmd_line"]


@pytest.mark.parametrize("fails", ["AS hits", "AS oldest"])
def test_a_statement_with_no_answer_row_is_inconclusive(fails):
    lake = full_lake()
    real = lake.query
    lake.query = lambda sql, params=None: [] if fails in sql else real(sql, params)
    got = hunt(lake)
    assert got["verdict"] == "inconclusive" and any("no answer" in r for r in got["reasons"])


def test_the_largest_plan_fits_the_default_budget():
    c = card()
    obs = [{"kind": "ip", "value": f"192.0.2.{i}"} for i in range(model.MAX_OBSERVABLES)]
    c["plan"] = model.build_plan(c["techniques"], obs, 30)
    assert not any("budget" in r for r in hunt(full_lake(), c)["reasons"])
