# SPDX-License-Identifier: Apache-2.0
"""The derived feeds (inbound pairs, rare domains) against a real SQL engine: the statements run
as written, in the engine's own dialect.  Invented names and documentation addresses only."""

from __future__ import annotations

import json
from datetime import UTC, date, datetime, timedelta

import pytest
import yaml
from retro_rig import addr

from homelabnext.retro import cli, tables
from homelabnext.retro.baseline import baseline_settings, measure_sql, run_day
from homelabnext.retro.model import RetroError, TooManyRows
from homelabnext.retro.tables import Store

duckdb = pytest.importorskip("duckdb")

DAY = date(2026, 12, 20)
NOW = datetime(2026, 12, 21, 4, 0, tzinfo=UTC)
INSIDE = addr(192, 0, 2, 5)
PEER = addr(198, 51, 100, 7)
OTHER = addr(203, 0, 113, 9)


class Engine:
    """Three attached catalogs' worth of tables in DuckDB; the job's DDL is made here."""

    sql_dialect = "struct"

    def __init__(self):
        self.db = duckdb.connect()
        self.db.execute("SET TimeZone='UTC'")
        for cat in ("readcat", "writecat"):
            self.db.execute(f"ATTACH ':memory:' AS {cat}")
        for name in ("readcat.soc", "readcat.cti", "writecat.retro"):
            self.db.execute(f"CREATE SCHEMA {name}")
        end = "STRUCT(ip VARCHAR, port BIGINT)"
        self.db.execute(
            f"CREATE TABLE readcat.soc.network_activity (time TIMESTAMP, src_endpoint {end}, "
            f"dst_endpoint {end}, protocol_name VARCHAR, status_id BIGINT)"
        )
        self.db.execute(
            f"CREATE TABLE readcat.soc.dns_activity (time TIMESTAMP, src_endpoint {end}, "
            "query_hostname VARCHAR)"
        )
        self.db.execute(
            "CREATE TABLE readcat.cti.nrd (domain VARCHAR, first_listed DATE, band VARCHAR, "
            "is_dga BOOLEAN)"
        )
        kinds = {"long": "BIGINT", "boolean": "BOOLEAN", "timestamp": "TIMESTAMP"}
        for name in tables.TABLES:
            cols = ", ".join(
                f'"{c.name}" {kinds.get(c.type, "VARCHAR")}'
                for c in tables.schema(name).columns
                if c.type != "struct"
            )
            self.db.execute(f"CREATE TABLE writecat.retro.{name} ({cols})")

    def query(self, sql, params=None):
        if sql.startswith("CREATE"):
            return []
        args = {}
        for k, v in (params or {}).items():
            args[k] = v.astimezone(UTC).replace(tzinfo=None) if isinstance(v, datetime) else v
        for k in sorted(args, key=len, reverse=True):
            sql = sql.replace(f":{k}", f"${k}")
        cur = self.db.execute(sql, args or None)
        names = [d[0] for d in cur.description or ()]
        return [dict(zip(names, row, strict=True)) for row in cur.fetchall()] if names else []

    def net(self, day, src, dst, port=443, proto="tcp", status=1):
        self.db.execute(
            "INSERT INTO readcat.soc.network_activity VALUES (?, {'ip': ?, 'port': 50000}, "
            "{'ip': ?, 'port': ?}, ?, ?)",
            [datetime(day.year, day.month, day.day, 9), src, dst, port, proto, status],
        )

    def dns(self, day, name, src=INSIDE):
        self.db.execute(
            "INSERT INTO readcat.soc.dns_activity VALUES (?, {'ip': ?, 'port': 5353}, ?)",
            [datetime(day.year, day.month, day.day, 9), src, name],
        )

    def nrd(self, domain):
        self.db.execute("INSERT INTO readcat.cti.nrd VALUES (?, ?, 'nrd7', false)", [domain, DAY])

    def rows(self, table):
        return self.query(f'SELECT * FROM "writecat"."retro"."{table}"')


def _settings(**over):
    return baseline_settings(
        {"inside": ["192.0.2.0/24"], "learning_days": 3, "history_days": 10, **over},
        ("own.example",),
    )


def _run(eng, s=None, day=DAY):
    store = Store(eng.query, write="writecat", read="readcat")
    return run_day(eng, store, s or _settings(), day=day, now=NOW)


def _back(n):
    return DAY - timedelta(days=n)


def test_a_new_inbound_pair_is_listed_and_a_known_one_is_not():
    eng = Engine()
    for n in (4, 2, 0):
        eng.net(_back(n), PEER, INSIDE, 443)
    eng.net(DAY, OTHER, INSIDE, 3389, "TCP")
    got = _run(eng)["ingress"]
    assert got == {"status": "ok", "history_days": 4, "pairs": 2, "new": 1}
    [new] = eng.rows("ingress_new")
    assert (new["dst_ip"], new["port"], new["protocol"], new["sources"]) == (INSIDE, 3389, "tcp", 1)
    known = [r for r in eng.rows("ingress_pair") if r["port"] == 443]
    assert known[0]["days_seen"] == 3


def test_what_is_not_an_inbound_use_is_left_out():
    eng = Engine()
    eng.net(_back(5), INSIDE, addr(192, 0, 2, 6))  # inside to inside (also gives history)
    eng.net(DAY, INSIDE, PEER)  # outward
    eng.net(DAY, PEER, INSIDE, 22, status=2)  # never answered
    eng.net(DAY, addr(169, 254, 1, 1), INSIDE, 67, "udp")  # link-local is no peer
    eng.net(DAY, "2001:db8::1", INSIDE, 80)
    assert _run(eng)["ingress"]["pairs"] == 0


def test_while_learning_nothing_is_new():
    eng = Engine()
    eng.net(_back(2), PEER, INSIDE)
    eng.net(DAY, PEER, INSIDE, 8443)
    got = _run(eng)["ingress"]
    assert got["status"] == "learning" and got["new"] == 0 and got["pairs"] == 2
    assert eng.rows("ingress_new") == []


def test_a_day_without_events_keeps_the_baseline():
    eng = Engine()
    eng.net(_back(5), PEER, INSIDE)
    eng.net(_back(1), PEER, INSIDE)
    _run(eng, day=_back(1))
    assert _run(eng)["ingress"]["status"] == "no data"
    assert len(eng.rows("ingress_pair")) == 1


def _lookups(eng):
    eng.dns(_back(6), "www.old.example.com")
    eng.dns(DAY, "cdn.old.example.com")  # its registrable domain was asked before
    eng.dns(DAY, "A.Fresh.Example.NET.")
    eng.dns(DAY, "b.fresh.example.net", OTHER)
    eng.dns(DAY, "shop.listed.co.uk")
    for n in range(3):
        eng.dns(DAY, "popular.example.org", addr(192, 0, 2, 20 + n))
    reverse = ".".join(["9", "2", "0", "192"]) + ".in-addr.arpa"
    for skip in (reverse, "printer." + "local", "wpad", ".lan", "a..invalid", "x.own.example"):
        eng.dns(DAY, skip)
    eng.nrd("listed.co.uk")


def test_rare_domains_are_new_few_and_joined_to_the_new_registrations():
    eng = Engine()
    _lookups(eng)
    got = _run(eng)["rare_domain"]
    assert got == {"status": "ok", "history_days": 6, "found": 2, "kept": 2}
    rows = {r["domain"]: r for r in eng.rows("rare_domain")}
    assert set(rows) == {"listed.co.uk", "example.net"}
    assert rows["listed.co.uk"]["band"] == "nrd7" and rows["example.net"]["band"] is None
    assert rows["example.net"]["hosts"] == 2


def test_the_list_has_a_limit_keeps_the_newly_registered_and_says_how_many_there_were():
    eng = Engine()
    _lookups(eng)
    got = _run(eng, _settings(max_rows_per_day=1))["rare_domain"]
    assert got["found"] == 2 and got["kept"] == 1
    assert [r["domain"] for r in eng.rows("rare_domain")] == ["listed.co.uk"]


def test_a_second_run_replaces_the_same_rows():
    eng = Engine()
    _lookups(eng)
    eng.net(_back(5), INSIDE, PEER)
    eng.net(DAY, PEER, INSIDE)
    _run(eng)
    _run(eng)
    assert len(eng.rows("rare_domain")) == 2
    assert len(eng.rows("ingress_pair")) == len(eng.rows("ingress_new")) == 1


def test_a_read_over_the_bound_is_refused_and_writes_nothing():
    eng = Engine()
    eng.net(DAY, PEER, INSIDE, 1)
    eng.net(DAY, PEER, INSIDE, 2)
    with pytest.raises(TooManyRows):
        _run(eng, _settings(max_rows=1))
    assert eng.rows("ingress_pair") == []


def test_a_day_that_has_not_ended_is_refused():
    with pytest.raises(RetroError):
        _run(Engine(), day=NOW.date())


def test_the_measuring_statements_count_per_day():
    eng = Engine()
    _lookups(eng)
    for n in (5, 0):
        eng.net(_back(n), PEER, INSIDE)
    eng.net(DAY, PEER, INSIDE, 3389)
    sql = measure_sql(_settings(), lake=eng, catalog="readcat", until=DAY + timedelta(1), days=2)
    [net] = eng.query(sql["ingress"])
    assert (net["history"], net["inbound_pairs"], net["new_pairs"]) == (5, 2, 1)
    [dns] = eng.query(sql["rare_domain"])
    assert (dns["rare_new"], dns["rare_new_in_nrd"]) == (2, 1)


@pytest.mark.parametrize(
    "section",
    [
        None,
        {"inside": []},
        {"inside": ["192.0.2.0/25"]},
        {"inside": ["2001:db8::/32"]},
        {"inside": ["192.0.2.0/24"], "max_hosts": 0},
        {"inside": ["192.0.2.0/24"], "learning_days": 40},
        {"inside": ["192.0.2.0/24"], "surprise": 1},
    ],
)
def test_a_bad_section_is_refused(section):
    with pytest.raises(RetroError):
        baseline_settings(section)


def test_the_command_runs_the_catch_up_days_and_prints_the_statements(tmp_path, capsys):
    path = tmp_path / "s.yml"
    lake = {
        "domain": "lab.test", "warehouse": "w", "catalog": "writecat",
        "read_catalog": "readcat", "credential_file": "unused",
    }  # fmt: skip
    path.write_text(yaml.safe_dump({"lake": lake, "baseline": {"inside": ["192.0.2.0/24"]}}))
    eng = Engine()
    args = ["baseline", "run", "--config", str(path), "--json", "--now", NOW.isoformat()]
    assert cli.main(args, open_engine=lambda *_: eng) == 0
    days = json.loads(capsys.readouterr().out)["days"]
    assert [d["day"] for d in days] == ["2026-12-18", "2026-12-19", "2026-12-20"]
    assert cli.main(["baseline", "sql", "--config", str(path), "--now", NOW.isoformat()]) == 0
    out = capsys.readouterr().out
    assert "-- ingress" in out and "-- rare_domain" in out and '"readcat"."cti"."nrd"' in out


def test_an_older_day_run_again_leaves_the_newer_baseline():
    eng = Engine()
    for n in (5, 1, 0):
        eng.net(_back(n), PEER, INSIDE)
    _run(eng)
    _run(eng, day=_back(1))
    [pair] = eng.rows("ingress_pair")
    assert pair["days_seen"] == 3


def test_a_return_after_a_gap_is_new_in_the_count_as_in_the_job():
    eng = Engine()
    for n in (12, 0):
        eng.net(_back(n), PEER, INSIDE)
        eng.dns(_back(n), "back.example.com")
    for n in range(11, 0, -1):
        eng.net(_back(n), INSIDE, PEER)  # history, nothing inbound
        eng.dns(_back(n), "steady.example.org")
    s = _settings(history_days=10)
    assert _run(eng, s)["ingress"]["new"] == 1
    assert _run(eng, s)["rare_domain"]["found"] == 1
    sql = measure_sql(s, lake=eng, catalog="readcat", until=DAY + timedelta(1), days=1)
    [net] = eng.query(sql["ingress"])
    [dns] = eng.query(sql["rare_domain"])
    assert net["new_pairs"] == 1 and dns["rare_new"] == 1
    # the count reads history_days before the days shown
    assert net["history"] >= s.learning_days
