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
from homelabnext.lake.ceiling import CeilingError
from homelabnext.lake.errors import LakeError
from homelabnext.lake.tables import schema_from_json

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "homelabnext" / "hunt"
WRITER = ROOT / "modules/lake-writer/roles/lake_writer/files/schemas"
NOW = datetime(2026, 7, 31, 12, 0, tzinfo=UTC)
HOST = "updates.bad-seed.example"


#: ``cti.enrichment`` as far as a hunt reads it, with the keys the lake's writer needs
ENRICHMENT = {
    "$id": "https://schemas.example.invalid/enrichment/1.0",
    "x-lake": {
        "table": "enrichment",
        "ocsf_class_uid": 0,
        "ocsf_version": "none",
        "key": ["ioc_key"],
        "time_column": "enriched_at",
        "partition": "day(enriched_at)",
    },
    "type": "object",
    "additionalProperties": False,
    "required": ["ioc_key", "enriched_at"],
    "properties": {
        "ioc_key": {"type": "string"},
        "enriched_at": {"type": "string", "format": "date-time"},
    },
}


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
            [
                s["detection_finding"],
                s["dns_activity"],
                s["network_activity"],
                s["vulnerability_finding"],
                *extra,
                schema_from_json(ENRICHMENT),
            ]
        )
        self.statements: list[tuple[str, dict]] = []
        self.fail_on = None
        self.n = 0

    def query(self, sql, params=None):
        self.statements.append((sql, dict(params or {})))
        if self.fail_on and self.fail_on in sql:
            raise LakeError("cancelled past its deadline")
        sql = sql.replace('"lake_ro"."soc".', "").replace('"lake_ro"."cti".', "")
        return self.fake.query(sql, params)

    def put(self, table, age=timedelta(hours=1), **values):
        self.n += 1
        row = {c.name: None for c in self.fake._schema(table).columns}
        row.update(uid=f"u{self.n}", time=NOW - age, **{"tlp": "amber", **values})
        for c in self.fake._schema(table).columns:
            if row[c.name] is None and c.required:
                row[c.name] = 1 if c.type in ("int", "long") else "x"
        self.fake.write_batch(table, [row], idempotency_key=f"k{self.n}")


OBSERVABLES = [
    {"kind": "domain", "value": HOST},
    {"kind": "cmdline", "value": "--seed_stage-two"},
]


def card(observables=OBSERVABLES, days=30, techniques=("T1059.001", "T1078.004"), **coverage):
    techniques = list(techniques)
    return {
        "schema": model.SCHEMA,
        "hypothesis_id": model.hypothesis_id("cti.threat_lead", "c0ffee00"),
        "techniques": techniques,
        "what_to_look_for": [],
        "source": {"kind": "cti.threat_lead", "lead_id": "c0ffee00", "urls": []},
        "confidence": {"level": "low", "reasons": []},
        "coverage": {t: coverage.get("state", "covered") for t in techniques},
        "already_checked": None,
        "plan": model.build_plan(techniques, observables, days),
        "tlp": "amber",
        "dropped": [],
        "not_hunted": [],
    }


IP = ".".join(["192", "0", "2", "9"])  # documentation range, built here for the endpoint gate
#: an ordinary value in every column a card can read, so a table is not empty where it is searched
FILLED = {
    "detection_finding": {"attack_techniques": ["T1486"]},
    "dns_activity": {"query_hostname": "ok.example", "answers": [IP]},
    "network_activity": {"dst_endpoint": {"ip": IP}, "src_endpoint": {"ip": IP}},
    "http_activity": {
        "host_name": "ok.example",
        "dst_endpoint": {"ip": IP, "hostname": "ok.example"},
        "src_endpoint": {"ip": IP},
    },
    "file_activity": {"file_name": "ok.txt", "file_path": "/ok.txt", "file_hash_sha256": "0" * 64},
    "process_activity": {"process_cmd_line": "ok.exe"},
    "vulnerability_finding": {"cve_uid": "CVE-2000-0001"},
}
#: one row early on every day of the window, and one a minute ago
AGES = [NOW - (NOW.replace(hour=0, minute=10) - timedelta(days=d)) for d in range(30)]
AGES.append(timedelta(minutes=1))


def fill(lake, table, ages=AGES, **over):
    for age in ages:
        lake.put(table, age=age, **{**FILLED[table], **over})


def full_lake(skip=()):
    lake = Engine()
    for table in FILLED:
        if table not in skip:
            fill(lake, table)
    return lake


#: the site's declaration of the hunt's ceiling
READERS = [
    {"reader": run.READER, "ceiling": "red", "why": "a hunt reads every row or says nothing"}
]


def hunt(lake, c=None, readers=READERS, **kw):
    return run.run_card(c or card(), lake, readers=readers, now=NOW, catalog="lake_ro", **kw)


def test_no_hit_with_full_tables_and_covered_techniques_is_a_good_negative():
    got = hunt(full_lake())
    assert (got["verdict"], got["reasons"]) == ("negative-good-visibility", [])
    assert got["technique_findings"] == [] and got["observable_hits"] == [] and got["tlp"] == "red"


@pytest.mark.parametrize("tag", ["T1059.001", "T1059", "T1078"])
def test_a_finding_of_the_technique_or_its_parent_is_seen_and_grouped_per_host(tag):
    lake = full_lake()
    for _ in range(2):
        lake.put(
            "detection_finding", host_name="host-a", detection_id="r1", attack_techniques=[tag]
        )
    lake.put(
        "detection_finding", host_name="host-b", detection_id="r1", attack_techniques=["T1486"]
    )
    got = hunt(lake)
    assert got["verdict"] == "inconclusive"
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
        ([], "no row in the window"),
        ([a for a in AGES if a < timedelta(days=3)], "holds less than the window"),
        ([a for a in AGES if a > timedelta(hours=2)], "nothing new since"),
        ([a for a in AGES if not timedelta(days=5) < a < timedelta(days=9)], "nothing on 4 of"),
    ],
)
def test_a_short_table_makes_a_weak_negative_and_is_named(ages, why):
    lake = full_lake(skip=["dns_activity"])
    fill(lake, "dns_activity", ages)
    got = hunt(lake)
    assert got["verdict"] == "negative-weak-visibility"
    [reason] = got["reasons"]
    assert reason.startswith("dns_activity: ") and why in reason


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
    lake.put("process_activity", process_cmd_line="x --seed_stage-two")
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
    assert got["verdict"] == "inconclusive" and any("more than 2 rows" in r for r in got["reasons"])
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
    if config and config.startswith("lake: {domain") and "tlp_readers" not in config:
        config += f"tlp_readers: {json.dumps(READERS)}\n"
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


@pytest.mark.parametrize(
    ("lake", "hunt_", "extra"),
    [
        ("catalog: a.b.c", "", []),
        ('catalog: lake, read_catalog: "x y"', "", []),
        ("catalog: lake", 'namespace: "soc; DROP"', []),
        ("catalog: lake", "deadline_s: " + "9" * 400, []),
        ("catalog: lake", "deadline_s: 3601", []),
        ("catalog: lake, ca_file: 5", "", []),
        ("catalog: lake", "", ["--now", "9999-12-31T00:00:00Z"]),
        ("catalog: lake", "", ["--now", "0001-01-01T00:00:00Z"]),
    ],
)
def test_settings_and_clocks_out_of_range_exit_2(tmp_path, capsys, lake, hunt_, extra):
    config = f"lake: {{domain: d, warehouse: w, user: analyzer:hunt, credential_file: f, {lake}}}\nhunt: {{{hunt_}}}\n"
    args = _files(tmp_path, config=config) + extra
    assert cli.main(args, open_lake=lambda *a: full_lake()) == 2
    assert capsys.readouterr().err.startswith("hnx hunt: ")


@pytest.mark.parametrize("value", ["5", "[1]"])
def test_a_credential_file_that_is_not_a_text_exits_2(tmp_path, capsys, value):
    config = f"lake: {{domain: d, warehouse: w, catalog: c, user: analyzer:hunt, credential_file: {value}}}\n"
    assert cli.main(_files(tmp_path, config=config)) == 2


@pytest.mark.parametrize("mode", [None, 0o644])
def test_a_credential_file_that_cannot_be_used_exits_2(tmp_path, capsys, mode):
    secret = tmp_path / "secret"
    if mode:
        secret.write_text("x")
        secret.chmod(mode)
    config = f"lake: {{domain: d, warehouse: w, catalog: c, user: analyzer:hunt, credential_file: {secret}}}\n"
    assert cli.main(_files(tmp_path, config=config)) == 2
    assert "credential_file" in capsys.readouterr().err


def test_a_deeply_nested_card_exits_2(tmp_path, capsys):
    args = _files(tmp_path)
    (tmp_path / "card.json").write_text("[" * 200000)
    assert cli.main(args) == 2
    assert cli.main(["propose", "--leads-file", args[2], "--attack-snapshot", "x", "--json"]) == 2


def test_the_deadline_is_the_configs(tmp_path, capsys):
    asked = []
    config = (
        (ROOT / "examples/hunt/config.yml").read_text().replace("deadline_s: 120", "deadline_s: 7")
    )
    lake = full_lake()
    cli.main(_files(tmp_path, config=config), open_lake=lambda live, d: asked.append(d) or lake)
    assert asked == [7.0]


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
        "lake: {domain: d, warehouse: w, catalog: c, user: analyzer:hunt, credential_file: f}\nhunt: {tables: {}}\n",
        "lake: {domain: d, warehouse: w, catalog: c, user: analyzer:hunt, credential_file: f}\nhunt: {max_rows: 0}\n",
        "lake: {domain: d, warehouse: w, catalog: c, user: analyzer:hunt, credential_file: f}\nhunt: {max_rows: 100001}\n",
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


IP_CARD = [{"kind": "ip", "value": ".".join(["203", "0", "113", "5"])}]


@pytest.mark.parametrize(
    ("table", "over", "column", "observables"),
    [
        (
            "network_activity",
            {"dst_endpoint": {"port": 1}},
            "network_activity.dst_endpoint.ip",
            IP_CARD,
        ),
        (
            "http_activity",
            {"dst_endpoint": {"ip": IP}},
            "http_activity.dst_endpoint.hostname",
            OBSERVABLES,
        ),
        (
            "http_activity",
            {"dst_endpoint": {"ip": IP, "hostname": ""}},
            "http_activity.dst_endpoint.hostname",
            OBSERVABLES,
        ),
        ("dns_activity", {"answers": []}, "dns_activity.answers", IP_CARD),
        ("dns_activity", {"answers": [""]}, "dns_activity.answers", IP_CARD),
        (
            "process_activity",
            {"process_cmd_line": " "},
            "process_activity.process_cmd_line",
            OBSERVABLES,
        ),
        (
            "detection_finding",
            {"attack_techniques": []},
            "detection_finding.attack_techniques",
            OBSERVABLES,
        ),
    ],
)
def test_any_searched_column_without_a_value_makes_a_weak_negative(
    table, over, column, observables
):
    lake = full_lake(skip=[table])
    fill(lake, table, **over)
    got = hunt(lake, card(observables))
    assert got["verdict"] == "negative-weak-visibility"
    assert got["reasons"] == [f"{column} (values): no row in the window"]


def test_a_column_that_stopped_being_filled_is_weak():
    lake = full_lake(skip=["dns_activity"])
    fill(lake, "dns_activity", [a for a in AGES if a > timedelta(days=2)])
    fill(lake, "dns_activity", [a for a in AGES if a <= timedelta(days=2)], query_hostname="")
    [reason] = hunt(lake)["reasons"]
    assert reason.startswith("dns_activity.query_hostname (values): nothing new since")


def test_one_row_a_minute_old_does_not_cover_a_window_of_one_day():
    lake = Engine()
    for table in FILLED:
        lake.put(table, age=timedelta(minutes=1), **FILLED[table])
    got = hunt(lake, card(days=1))
    assert got["verdict"] == "negative-weak-visibility"
    assert any("holds less than the window" in r for r in got["reasons"])


def test_a_card_with_no_observable_read_says_so():
    got = hunt(full_lake(), card([]))
    assert got["verdict"] == "negative-weak-visibility"
    assert got["reasons"] == ["only technique tags searched: the card has no observable to read"]


def test_a_technique_without_a_dot_finds_its_sub_techniques():
    lake = full_lake()
    lake.put("detection_finding", attack_techniques=["T1059.003"])
    assert hunt(lake, card(techniques=["T1059"]))["technique_findings"]
    # a card for one sub-technique does not take its siblings
    assert hunt(lake)["verdict"] == "negative-good-visibility"


def test_a_name_stored_with_its_root_dot_is_found():
    for name in (HOST + ".", "a." + HOST + "."):
        lake = full_lake()
        lake.put("dns_activity", query_hostname=name)
        assert hunt(lake)["verdict"] == "positive-finding"


def test_a_name_that_only_ends_in_the_domains_letters_is_not_found():
    lake = full_lake()
    lake.put("dns_activity", query_hostname="not" + HOST)
    assert hunt(lake)["verdict"] == "negative-good-visibility"


def test_a_backslash_in_a_value_is_matched_as_itself():
    value = "tools\\seed_x.exe"
    lake = full_lake()
    lake.put("process_activity", process_cmd_line="c:\\" + value)
    got = hunt(lake, card([{"kind": "cmdline", "value": value}]))
    assert got["verdict"] == "positive-finding"


def test_contains_folds_the_columns_case_in_the_statement():
    # the in-memory lake's LIKE ignores case by itself, a real engine's does not
    lake = full_lake()
    hunt(lake)
    assert any(re.search(r'lower\("?process_cmd_line"?\) LIKE', sql) for sql, _ in lake.statements)


def test_run_card_checks_the_card_itself():
    c = card()
    c["tlp"] = "clear"
    with pytest.raises(model.CardError):
        hunt(full_lake(), c)


@pytest.mark.parametrize("fails", ["AS hits", "AS oldest"])
def test_a_statement_with_no_answer_row_is_inconclusive(fails):
    lake = full_lake()
    real = lake.query
    lake.query = lambda sql, params=None: [] if fails in sql else real(sql, params)
    got = hunt(lake)
    assert got["verdict"] == "inconclusive" and any("no answer" in r for r in got["reasons"])


def test_the_largest_plan_fits_the_default_budget():
    c = card()
    obs = [
        {"kind": "ip", "value": ".".join(["192", "0", "2", str(i)])}
        for i in range(model.MAX_OBSERVABLES)
    ]
    c["plan"] = model.build_plan(c["techniques"], obs, 30)
    assert not any("budget" in r for r in hunt(full_lake(), c)["reasons"])


def tagged(lake, age=timedelta(hours=1), n=1):
    for _ in range(n):
        lake.put("detection_finding", age=age, attack_techniques=["T1078.004"])


def seen(got):
    [line] = [r for r in got["reasons"] if r.startswith("technique seen")]
    return line


def test_a_technique_tag_alone_is_not_a_positive_and_keeps_the_weak_reasons():
    lake = full_lake()
    tagged(lake)
    got = hunt(lake, card(state="blind"))
    assert got["verdict"] == "inconclusive"
    assert "nothing ties it to this lead" in seen(got)
    assert "T1078.004: coverage blind" in got["reasons"]


def test_a_technique_tag_with_an_indicator_is_a_positive():
    lake = full_lake()
    tagged(lake)
    lake.put("dns_activity", query_hostname=HOST)
    got = hunt(lake)
    assert got["verdict"] == "positive-finding" and seen(got)


def test_a_cve_id_alone_is_exposure_and_not_a_positive():
    lake = full_lake()
    fill(lake, "vulnerability_finding", cve_uid="CVE-2026-0001")
    got = hunt(lake, card([{"kind": "cve", "value": "CVE-2026-0001"}]))
    assert got["verdict"] == "inconclusive"
    assert any("CVE" in r and "exposure" in r for r in got["reasons"])


def test_the_count_is_given_for_the_window_and_the_same_length_of_time_before():
    lake = full_lake()
    since = datetime(2026, 7, 2, tzinfo=UTC)
    before = since - (NOW - since)  # as long as the window has run
    # a tagged row on each date of the time before, one just before the window, four more, two now
    for d in range((since - before).days + 1):
        at = before + timedelta(days=d, minutes=30)
        if at < since:
            tagged(lake, age=NOW - at)
    tagged(lake, age=NOW - (since - timedelta(minutes=30)))
    tagged(lake, age=timedelta(days=40), n=4)
    tagged(lake, n=2)
    lake.put("detection_finding", age=timedelta(days=40), attack_techniques=["T1486"])
    got = hunt(lake)
    counts = got["technique_counts"]
    assert counts["before_since"] == "2026-06-02T12:00:00Z"
    assert len([sql for sql, _ in lake.statements if "n_before" in sql]) == 1
    assert (counts["window"], counts["before"]) == (2, 35)
    assert "2 finding(s) in the window, 35 in the same length of time before" in seen(got)


def test_a_time_before_that_the_data_does_not_reach_is_said_not_counted():
    lake = full_lake()
    tagged(lake)
    got = hunt(lake)
    assert got["technique_counts"]["before"] is None
    assert "before: not measurable" in seen(got)


def test_no_technique_seen_means_no_count_statement():
    lake = full_lake()
    got = hunt(lake)
    assert got["verdict"] == "negative-good-visibility" and got["technique_counts"] is None
    assert not any("n_before" in sql for sql, _ in lake.statements)


def test_a_row_labelled_red_that_matches_is_found():
    lake = full_lake()
    lake.put("dns_activity", query_hostname=HOST, tlp="red")
    assert hunt(lake)["verdict"] == "positive-finding"


@pytest.mark.parametrize("ceiling", ["clear", "green", "amber", "amber+strict"])
def test_a_ceiling_that_would_hide_the_matching_row_gives_no_verdict(ceiling):
    lake = full_lake()
    lake.put("dns_activity", query_hostname=HOST, tlp="red")
    with pytest.raises(CeilingError, match="needs red"):
        hunt(lake, readers=[{**READERS[0], "ceiling": ceiling}])
    assert lake.statements == []


@pytest.mark.parametrize(
    "readers",
    [
        [],
        [{**READERS[0], "reader": "analyzer:other"}],
        READERS * 2,
        [{"reader": run.READER, "ceiling": "red"}],
        [{**READERS[0], "ceiling": "RED"}],
        [{**READERS[0], "write": True}],
        [{**READERS[0], "writes": ["novelty_finding"]}],
    ],
)
def test_without_a_whole_declaration_nothing_is_read(readers):
    lake = full_lake()
    with pytest.raises(CeilingError):
        hunt(lake, readers=readers)
    assert lake.statements == []


def _declared(ceiling="red", user=run.READER, readers=None):
    live = f"lake: {{domain: d, warehouse: w, catalog: c, user: '{user}', credential_file: f}}\n"
    entry = [{**READERS[0], "ceiling": ceiling}] if readers is None else readers
    return live + f"tlp_readers: {json.dumps(entry)}\n"


@pytest.mark.parametrize(
    "config",
    [
        _declared("amber"),
        _declared(user="analyzer:other"),
        _declared(readers=[]),
        _declared(readers="all"),
    ],
)
def test_the_config_without_the_red_declaration_of_its_account_exits_2(tmp_path, capsys, config):
    args = _files(tmp_path, config=config)
    assert cli.main(args, open_lake=lambda *a: pytest.fail("signed in")) == 2
    assert capsys.readouterr().out == ""


# our own lookups -------------------------------------------------------------------------------

LURE = "lure.bad-seed.example"
ENRICHER = ".".join(["192", "0", "2", "10"])
RESOLVER = ".".join(["192", "0", "2", "53"])
CLIENT = ".".join(["192", "0", "2", "77"])
OWN = {"sources": [ENRICHER, RESOLVER], "within_minutes": 30}
ASKED = timedelta(hours=3)  # the age of the enrichment
NAMES = ("", "_dmarc.", "default._bimi.", "_mta-sts.", "_smtp._tls.")


def lure_card():
    return card([{"kind": "domain", "value": LURE}])


def lookups(lake, n=46, source=ENRICHER, age=ASKED - timedelta(minutes=2), name=LURE):
    for i in range(n):
        lake.put(
            "dns_activity",
            age=age - timedelta(microseconds=i * 1000),
            query_hostname=NAMES[i % len(NAMES)] + name,
            src_endpoint=None if source is None else {"ip": source},
        )


def enriched(lake, key="domain:lure.bad-seed[.]example", age=ASKED):
    lake.n += 1
    row = {"ioc_key": key, "enriched_at": NOW - age}
    lake.fake.write_batch("enrichment", [row], idempotency_key=f"k{lake.n}")


def ours(lake, own=OWN, **kw):
    return hunt(lake, lure_card(), own_lookups=own, **kw)


def one_hit(got):
    [h] = got["observable_hits"]
    return h["count"], h["own"]


def test_only_our_own_lookups_are_no_hit_and_the_reason_says_so():
    lake = full_lake()
    enriched(lake)
    lookups(lake, 40)
    lookups(lake, 6, source=RESOLVER)
    got = ours(lake)
    assert got["verdict"] == "negative-good-visibility" and got["observable_hits"] == []
    assert got["reasons"] == ["46 rows are our own enrichment's lookups of domain, on 2026-07-31"]


def test_one_foreign_row_among_our_own_is_positive_and_counts_one():
    lake = full_lake()
    enriched(lake)
    lookups(lake)
    lookups(lake, 1, source=CLIENT, age=timedelta(days=4))
    got = ours(lake)
    [h] = got["observable_hits"]
    assert got["verdict"] == "positive-finding" and (h["count"], h["own"]) == (1, 46)
    assert h["first_seen"] == h["last_seen"] == "2026-07-27T12:00:00Z"


@pytest.mark.parametrize(
    "over",
    [
        {"age": ASKED - timedelta(minutes=31)},  # after the window
        {"age": ASKED + timedelta(minutes=2)},  # before the enrichment
        {"source": CLIENT},  # another client within the window
        {"source": None},
    ],
)
def test_a_row_that_fails_either_condition_is_not_ours(over):
    lake = full_lake()
    enriched(lake)
    lookups(lake, 1, **over)
    got = ours(lake)
    assert got["verdict"] == "positive-finding" and one_hit(got) == (1, 0)
    assert any("no source address" in r for r in got["reasons"]) == (over == {"source": None})


def test_a_resolvers_row_without_an_enrichment_is_not_ours():
    lake = full_lake()
    enriched(lake, key="domain:notlure.bad-seed[.]example")
    enriched(lake, key="domain:bad-seed[.]example")
    enriched(lake, key="url:hxxp://lure.bad-seed[.]example/a")
    lookups(lake, 2, source=RESOLVER)
    assert one_hit(ours(lake)) == (2, 0)


@pytest.mark.parametrize(
    ("key", "name"),
    [
        ("domain:" + LURE, LURE),
        ("domain:LURE[.]bad-seed(.)example", LURE),
        ("domain:lure[dot]bad-seed{.}example.", LURE),
        ("domain:cdn.lure.bad-seed[.]example", "cdn." + LURE),
    ],
)
def test_a_defanged_key_or_one_of_a_name_below_explains(key, name):
    lake = full_lake()
    enriched(lake, key=key)
    lookups(lake, 5, name=name)
    got = ours(lake)
    assert got["observable_hits"] == [] and got["verdict"] == "negative-good-visibility"


@pytest.mark.parametrize(
    ("key", "name"),
    [
        ("domain:www." + LURE, "c2.x9." + LURE),
        ("domain:" + LURE, "c2." + LURE),
        ("domain:www." + LURE, LURE),
        ("domain:www." + LURE, "_dmarc." + LURE),
    ],
)
def test_a_name_our_enrichment_does_not_ask_for_is_not_ours(key, name):
    lake = full_lake()
    enriched(lake, key=key)
    lookups(lake, 1, source=RESOLVER, age=ASKED - timedelta(minutes=10), name=name)
    assert one_hit(ours(lake)) == (1, 0)


def test_each_of_two_enrichments_explains_its_own_window():
    lake = full_lake()
    for name, age in ((LURE, ASKED), ("cdn." + LURE, timedelta(days=9))):
        enriched(lake, key="domain:" + name, age=age)
        lookups(lake, 2, age=age - timedelta(minutes=3), name=name)
    lookups(lake, 1, age=timedelta(days=5))
    assert one_hit(ours(lake)) == (1, 4)


def test_many_enrichments_of_many_lookups_still_fit_the_row_limit():
    lake = full_lake()
    for i in range(11):
        name = f"n{i}.{LURE}"
        age = ASKED + timedelta(days=i)
        enriched(lake, key="domain:" + name, age=age)
        lookups(lake, 46, age=age - timedelta(minutes=2), name=name)
    got = ours(lake)
    assert got["observable_hits"] == [] and got["verdict"] == "negative-good-visibility"


def test_only_a_dns_domains_hit_says_own():
    lake = full_lake()
    lookups(lake, 1)
    lake.put("http_activity", age=ASKED, host_name=LURE)
    hits = {h["table"]: h for h in ours(lake)["observable_hits"]}
    assert hits["dns_activity"]["own"] == 0 and "own" not in hits["http_activity"]


def test_two_domains_are_sorted_in_one_statement():
    other = "second.bad-seed.example"
    lake = full_lake()
    enriched(lake)
    lookups(lake, 3)
    lookups(lake, 2, name=other)
    c = card([{"kind": "domain", "value": v} for v in (LURE, other)])
    got = hunt(lake, c, own_lookups=OWN)
    [h] = got["observable_hits"]
    assert (h["value"], h["count"], h["own"]) == (other, 2, 0)
    assert len([s for s, _ in lake.statements if "UNION ALL" in s]) == 1
    assert got["statements"] == len(lake.statements)


def test_the_largest_card_of_domains_still_fits_one_statement():
    lake = full_lake()
    names = [f"d{i}.bad-seed.example" for i in range(model.MAX_OBSERVABLES)]
    for name in names:
        lookups(lake, 1, name=name)
    c = card([{"kind": "domain", "value": v} for v in names])
    got = hunt(lake, c, own_lookups=OWN)
    assert len(got["observable_hits"]) == len(names)
    assert not any("not sorted out" in r for r in got["reasons"])


def test_an_enrichment_table_that_cannot_be_read_hides_nothing():
    lake = full_lake()
    enriched(lake)
    lookups(lake)
    lake.fail_on = '"enrichment"'
    got = ours(lake)
    assert got["verdict"] == "positive-finding" and one_hit(got) == (46, 0)
    assert any("count as not ours" in r for r in got["reasons"])
    assert any("cancelled" in r for r in got["reasons"])


@pytest.mark.parametrize("kw", [{"max_rows": 3}, {"max_statements": 5}])
def test_an_answer_cut_or_past_the_budget_hides_nothing(kw):
    lake = full_lake()
    enriched(lake)
    lookups(lake, 10)
    # both domain reads are within a budget of 5: two windows and the findings before them
    got = ours(lake, **kw)
    assert got["verdict"] == "positive-finding" and one_hit(got) == (10, 0)
    assert any("count as not ours" in r for r in got["reasons"])


def test_a_web_request_from_our_own_source_always_counts():
    lake = full_lake()
    enriched(lake)
    lake.put("http_activity", age=ASKED, host_name=LURE, src_endpoint={"ip": ENRICHER})
    got = ours(lake)
    [h] = got["observable_hits"]
    assert got["verdict"] == "positive-finding" and h["count"] == 1 and "own" not in h


def test_no_hit_means_no_further_statement():
    lake = full_lake()
    ours(lake)
    assert not any("enrichment" in s for s, _ in lake.statements)


def test_without_the_setting_the_enrichment_is_not_read():
    lake = full_lake()
    enriched(lake)
    lookups(lake)
    got = hunt(lake, lure_card())
    [h] = got["observable_hits"]
    assert got["verdict"] == "positive-finding" and h["count"] == 46 and "own" not in h
    assert not any("enrichment" in s for s, _ in lake.statements)
    assert got["reasons"] == ["a hit means look at this, never compromised"]


def test_the_own_statement_binds_every_value_and_passes_the_gate(monkeypatch):
    seen = []
    monkeypatch.setattr(plan, "select_only", lambda sql: seen.append(sql) or sql)
    lake = full_lake()
    enriched(lake)
    lookups(lake, 1)
    ours(lake)
    assert len(seen) == len(lake.statements)
    sql = lake.statements[-1][0]
    assert '"lake_ro"."cti"."enrichment"' in sql
    assert not any(v in sql for v in (LURE, ENRICHER, RESOLVER))


@pytest.mark.parametrize(
    "value",
    [
        "{}",
        "[]",
        "{sources: []}",
        "{sources: all}",
        f"{{sources: ['{ENRICHER}/24']}}",
        f"{{sources: ['{ENRICHER}'], within_minutes: 0}}",
        f"{{sources: ['{ENRICHER}'], within_minutes: 1441}}",
        f"{{sources: ['{ENRICHER}'], minutes: 5}}",
    ],
)
def test_a_bad_own_lookups_setting_exits_2_before_any_sign_in(tmp_path, capsys, value):
    config = _declared().replace("tlp_readers", f"hunt: {{own_lookups: {value}}}\ntlp_readers")
    args = _files(tmp_path, config=config)
    assert cli.main(args, open_lake=lambda *a: pytest.fail("signed in")) == 2
    assert "own_lookups" in capsys.readouterr().err


def test_the_config_passes_own_lookups_to_the_hunt(tmp_path, capsys):
    config = (ROOT / "examples/hunt/config.yml").read_text().replace("# own_lookups", "own_lookups")
    lake = full_lake()
    enriched(lake, key="domain:updates.bad-seed[.]example")
    lookups(lake, 4, name=HOST)
    c = card([{"kind": "domain", "value": HOST}])
    assert cli.main(_files(tmp_path, c, config), open_lake=lambda *a: lake) == 0
    assert json.loads(capsys.readouterr().out)["observable_hits"] == []
