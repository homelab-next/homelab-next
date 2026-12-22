# SPDX-License-Identifier: Apache-2.0
"""The retro sweep core and ``hnx retro sweep``: what it finds, what it refuses, what it never does.

Invented names only (host-a, example.com, 192.0.2.x, 198.51.100.x).  The in-memory lake knows no
catalog, so the wrapper cuts the ``"cat"."soc".`` prefix off every statement.
"""

from __future__ import annotations

import ast
import itertools
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from homelabnext import cli as hnx
from homelabnext.lake import FakeLake, load_schemas
from homelabnext.lake.errors import LakeError
from homelabnext.lake.tables import schema_from_json
from homelabnext.retro import cli as rcli
from homelabnext.retro.indicators import Ignore, load_indicators, normalise
from homelabnext.retro.model import Indicator, RetroError, Sighting, Skipped, TooManyRows
from homelabnext.retro.sweep import HUNTS, plan_spans, sweep, sweep_sql

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS = ROOT / "modules/lake-writer/roles/lake_writer/files/schemas"
PACKAGE = ROOT / "homelabnext/retro"
NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
CAT = "readcat"
SHA = "a" * 64


def addr(*parts):
    """An address built at run time, so the file holds no private or public literal."""
    return ".".join(map(str, parts))


V6 = ":".join


class Lake:
    sql_dialect = "json-text"

    def __init__(self, max_rows_hit: int | None = None) -> None:
        s = load_schemas()
        self.fake = FakeLake(
            [
                s["dns_activity"],
                s["network_activity"],
                schema_from_json(json.loads((SCHEMAS / "http_activity.v1.json").read_text())),
                schema_from_json(json.loads((SCHEMAS / "file_activity.v1.json").read_text())),
            ]
        )
        self.statements: list[tuple[str, dict]] = []
        self.n = 0

    def query(self, sql, params=None):
        self.statements.append((sql, dict(params or {})))
        return self.fake.query(sql.replace(f'"{CAT}"."soc".', ""), params)

    def _row(self, when, **cols):
        self.n += 1
        return {
            "uid": f"e{self.n}", "tlp": "red", "time": when, "class_uid": 1, "category_uid": 1,
            "activity_id": 1, "severity_id": 1, **cols,
        }  # fmt: skip

    def dns(self, when, name, src="192.0.2.10"):
        self.fake.write_batch(
            "dns_activity",
            [self._row(when, query_hostname=name, src_endpoint={"ip": src})],
            idempotency_key=f"d{self.n}",
        )

    def net(self, when, src, dst):
        self.fake.write_batch(
            "network_activity",
            [self._row(when, src_endpoint={"ip": src}, dst_endpoint={"ip": dst})],
            idempotency_key=f"n{self.n}",
        )

    def http(self, when, url, host, src="192.0.2.10"):
        self.fake.write_batch(
            "http_activity",
            [self._row(when, http_method="GET", url=url, host_name=host, src_endpoint={"ip": src})],
            idempotency_key=f"h{self.n}",
        )

    def file(self, when, sha, host="host-a"):
        self.fake.write_batch(
            "file_activity",
            [self._row(when, file_path="/tmp/x", file_hash_sha256=sha, host_name=host)],
            idempotency_key=f"f{self.n}",
        )


def run_sweep(lake, indicators, **kw):
    return sweep(lake.query, lake, indicators, now=NOW, catalog=CAT, **kw)


def ind(raw):
    r = normalise(raw)
    assert isinstance(r, Indicator), r
    return r


def test_each_event_counts_once_when_the_two_schemes_fall_in_different_chunks():
    lake = Lake()
    lake.http(NOW - timedelta(days=3), "/x", "bad.example.com")
    urls = [ind("http://bad.example.com/x"), ind("https://bad.example.com/x")]
    res = run_sweep(lake, urls, batch_size=1)
    assert sorted((s.value, s.events) for s in res.sightings) == [
        ("http://bad.example.com/x", 1),
        ("https://bad.example.com/x", 1),
    ]


@pytest.mark.parametrize(
    "raw, url, host",
    [
        ("http://bad.example.com", "/", "bad.example.com"),
        ("http://bad.example.com?a=1", "/?a=1", "bad.example.com"),
        ("HTTP://BAD.example.com/x#frag", "/x", "Bad.Example.com"),
    ],
)
def test_a_url_is_compared_in_the_form_a_request_shows_it(raw, url, host):
    lake = Lake()
    lake.http(NOW - timedelta(days=3), url, host)
    assert [s.events for s in run_sweep(lake, [ind(raw)]).sightings] == [1]


def test_a_hand_sweep_finds_a_url_in_path_only_and_full_url_rows():
    lake = Lake()
    when = NOW - timedelta(days=3)
    lake.http(when, "/x", "bad.example.com")
    lake.http(when, "HTTP://bad.example.com/x", "bad.example.com")
    lake.http(when, "/x", "good.example.com")
    res = run_sweep(lake, [ind("http://bad.example.com/x"), ind("https://bad.example.com/x")])
    assert sorted((s.value, s.events) for s in res.sightings) == [
        ("http://bad.example.com/x", 2),
        ("https://bad.example.com/x", 2),
    ]


@pytest.mark.parametrize(
    "raw",
    [
        "1.1.1.1",
        "8.8.4.4",
        V6(["2001", "4860", "4860", "", "8888"]),
        "dns.google",
        "a.cloudflare-dns.com",
    ],
)
def test_a_big_public_resolver_is_never_searched(raw):
    r = normalise(raw)
    assert isinstance(r, Skipped) and r.reason == "a big public resolver"


def test_planted_indicators_are_found_with_the_retro_labels():
    lake = Lake()
    when = NOW - timedelta(days=3)
    lake.dns(when, "Bad.Example.com.")
    lake.net(when, "192.0.2.10", "203.0.113.9")
    lake.http(when, "https://bad.example.com/x?a=1", "bad.example.com")
    lake.file(when, SHA)
    res = run_sweep(
        lake,
        [
            ind("bad.example.com"),
            ind(addr(93, 184, 216, 34)),
            ind(SHA),
            ind("https://bad.example.com/x?a=1"),
        ],
    )
    got = {(s.kind, s.table, s.column) for s in res.sightings}
    assert ("domain", "dns_activity", "query_hostname") in got
    assert ("domain", "http_activity", "host_name") in got
    assert ("sha256", "file_activity", "file_hash_sha256") in got
    assert ("url", "http_activity", "url") in got
    assert not [s for s in res.sightings if s.kind == "ip"]  # that address was never in the data
    for s in res.sightings:
        assert s.found_how == "retro"
        assert s.caught_at_the_time is False
        assert s.tlp == "red"
        assert s.as_dict()["found_how"] == "retro" and s.as_dict()["caught_at_the_time"] is False
    dns = next(s for s in res.sightings if s.table == "dns_activity")
    assert dns.entity == "192.0.2.10" and dns.events == 1


def test_an_address_is_found_on_either_side_and_events_are_merged_across_spans():
    lake = Lake()
    lake.net(NOW - timedelta(days=1), "192.0.2.10", "203.0.113.9")
    lake.net(NOW - timedelta(days=20), "192.0.2.10", "203.0.113.9")
    lake.net(NOW - timedelta(days=2), "203.0.113.9", "192.0.2.11")
    target = Indicator("ip", "203.0.113.9")  # a public-looking value, built directly
    res = run_sweep(lake, [target], span_days=7)
    by = {s.entity_kind: s for s in res.sightings}
    assert by["src_ip"].events == 2 and by["src_ip"].entity == "192.0.2.10"
    assert by["src_ip"].first_event < by["src_ip"].last_event
    assert by["dst_ip"].entity == "192.0.2.11"


def test_a_value_outside_the_lookback_is_not_found():
    lake = Lake()
    lake.dns(NOW - timedelta(days=45), "old.example.com")
    assert run_sweep(lake, [ind("old.example.com")], days=30).sightings == []
    found = run_sweep(lake, [ind("old.example.com")], days=60).sightings
    assert [s.value for s in found] == ["old.example.com"]


def test_a_lookback_above_365_is_refused_and_nothing_is_read():
    lake = Lake()
    with pytest.raises(RetroError, match="365"):
        run_sweep(lake, [ind("a.example.com")], days=366)
    assert lake.statements == []
    run_sweep(lake, [ind("a.example.com")], days=365)  # the edge itself is allowed


@pytest.mark.parametrize("days", [0, -1])
def test_a_lookback_below_one_is_refused(days):
    with pytest.raises(RetroError):
        plan_spans(NOW, days)


def test_every_statement_bounds_the_partition_column_by_whole_utc_days():
    lake = Lake()
    run_sweep(
        lake,
        [
            ind("a.example.com"),
            ind(addr(93, 184, 216, 34)),
            ind(SHA),
            ind("http://e.example.com/p"),
        ],
        days=30,
    )
    assert lake.statements
    for sql, params in lake.statements:
        assert re.search(r'"time" >= :since AND "time" < :until', sql), sql
        for k in ("since", "until"):
            t = params[k]
            assert (t.hour, t.minute, t.second, t.microsecond) == (0, 0, 0, 0) and t.tzinfo is UTC
        assert (params["until"] - params["since"]).days >= 1
        assert "SELECT *" not in sql and "ORDER BY" not in sql
    spans = plan_spans(NOW, 30, 7)
    assert spans[0][0] == datetime(2026, 11, 19, tzinfo=UTC)
    assert spans[-1][1] == datetime(2026, 12, 19, tzinfo=UTC)
    assert all(a[1] == b[0] for a, b in itertools.pairwise(spans))
    assert len(spans) == 5


def test_values_are_bound_and_a_quote_cannot_change_the_statement():
    lake = Lake()
    evil = Indicator("domain", "evil'; DROP TABLE dns_activity; --")
    res = run_sweep(lake, [evil])
    assert res.sightings == []
    for sql, _ in lake.statements:
        assert "DROP" not in sql and "evil" not in sql
    hunted = [p for sql, p in lake.statements if "IN (" in sql]
    assert hunted and any(evil.value in p.values() for p in hunted)
    # the same through the SQL builder: the statement text holds placeholders, never the value
    for h in HUNTS:
        text = sweep_sql(h, 3, lake=lake, catalog=CAT, max_rows=10)
        assert ":v0" in text and "evil" not in text  # every value is a parameter
        assert "DROP" not in text


@pytest.mark.parametrize(
    "value, why",
    [
        (addr(10, 1, 2, 3), "private"),
        (addr(172, 16, 0, 5), "private"),
        (addr(192, 168, 1, 1), "private"),
        ("127.0.0.1", "loopback"),
        ("169.254.1.1", "link-local"),
        ("192.0.2.7", "documentation"),
        ("198.51.100.7", "documentation"),
        ("203.0.113.7", "documentation"),
        ("2001:db8::1", "documentation"),
        ("::1", "loopback"),
        (V6(["fe80", "", "1"]), "link-local"),
        ("0.0.0.0", "unspecified"),
        ("https://192.0.2.7/a", "URL host"),
        ("d41d8cd98f00b204e9800998ecf8427e", "md5"),
        ("da39a3ee5e6b4b0d3255bfef95601890afd80709", "sha1"),
        ("not a value", "not a domain"),
        ("ftp://example.net/x", "http"),
    ],
)
def test_values_that_must_not_be_searched_are_skipped_with_a_reason(value, why):
    r = normalise(value)
    assert isinstance(r, Skipped)
    assert why in r.reason


def test_ignore_lists_skip_names_and_networks_and_say_so():
    ig = Ignore(domains=["Lab.Example.com."], networks=[addr(8, 8, 8, 0) + "/24"])
    for v in (
        "lab.example.com",
        "host.lab.example.com",
        "http://x.lab.example.com/a",
        addr(8, 8, 8, 9),
    ):
        r = normalise(v, ig)
        assert isinstance(r, Skipped) and "ignore list" in r.reason, v
    assert isinstance(normalise("notlab.example.com", ig), Indicator)  # a suffix is not a parent


def test_normalising_folds_case_and_refangs():
    assert normalise("Bad[.]Example.COM.") == Indicator("domain", "bad.example.com")
    assert normalise(SHA.upper()) == Indicator("sha256", SHA)
    assert normalise(addr(93, 184, 216, 35)) == Indicator("ip", addr(93, 184, 216, 35))
    assert normalise(V6(["2606", "4700", "4700", "0", "0", "0", "0", "1112"])) == Indicator(
        "ip", V6(["2606", "4700", "4700", "", "1112"])
    )


def test_a_list_file_is_read_once_per_value_and_skips_are_kept(tmp_path):
    f = tmp_path / "list.txt"
    f.write_text(
        "# a comment\nbad.example.com\nBAD.example.com  # again\n\n" + addr(10, 0, 0, 1) + "\n"
    )
    found, skipped = load_indicators(f)
    assert [i.value for i in found] == ["bad.example.com"]
    assert [s.value for s in skipped] == [addr(10, 0, 0, 1)]
    with pytest.raises(RetroError):
        load_indicators(tmp_path / "missing.txt")


def test_hitting_max_rows_raises_and_never_cuts_the_answer():
    lake = Lake()
    for i in range(5):
        lake.dns(NOW - timedelta(days=1), "bad.example.com", src=f"192.0.2.{10 + i}")
    with pytest.raises(TooManyRows):
        run_sweep(lake, [ind("bad.example.com")], max_rows=3)
    assert len(run_sweep(lake, [ind("bad.example.com")], max_rows=5).sightings) == 5


def test_a_table_that_holds_less_than_the_window_is_named():
    lake = Lake()
    lake.dns(NOW - timedelta(days=1), "other.example.com")
    res = run_sweep(lake, [ind("bad.example.com")], days=30)
    assert res.sightings == []
    assert "dns_activity" in res.short(res.spans[0][0])  # one day of data is not thirty clean days
    assert res.tables["http_activity"]["n"] == 0


def test_chunking_keeps_every_indicator():
    lake = Lake()
    for i in range(5):
        lake.dns(NOW - timedelta(days=1), f"h{i}.example.com")
    many = [ind(f"h{i}.example.com") for i in range(5)]
    res = run_sweep(lake, many, batch_size=2)
    assert sorted(s.value for s in res.sightings) == [i.value for i in many]


def test_the_engine_returning_an_unasked_value_is_ignored():
    class Liar(Lake):
        def query(self, sql, params=None):
            if "GROUP BY" in sql:
                return [
                    {
                        "value": "other.example.com",
                        "entity": "x",
                        "events": 1,
                        "first_event": NOW,
                        "last_event": NOW,
                    }
                ]
            return super().query(sql, params)

    assert run_sweep(Liar(), [ind("bad.example.com")]).sightings == []


# --------------------------------------------------------------------------- what it must not do
def _imports(path: Path) -> set[str]:
    out = set()
    for node in ast.walk(ast.parse(path.read_text())):
        if isinstance(node, ast.Import):
            out |= {a.name for a in node.names}
        elif isinstance(node, ast.ImportFrom):
            out |= {(node.module or "")} | {f"{node.module}.{a.name}" for a in node.names}
    return out


# The two tests that stood here ("the package imports no notify, event or webhook function" and "no
# statement writes and no writer is named") described the whole package when it only read.  The job
# now writes its own namespace, so they live on, as strict as can be, in test_retro_must_not.py.


def test_a_sighting_cannot_carry_another_provenance():
    kwargs = dict(  # noqa: C408
        indicator_id="x", kind="domain", value="a.example.com", table="t", column="c",
        entity_kind="src_ip", entity="e", events=1, first_event=NOW, last_event=NOW, found_at=NOW,
    )  # fmt: skip
    with pytest.raises(TypeError):
        Sighting(**kwargs, found_how="live")
    with pytest.raises(TypeError):
        Sighting(**kwargs, caught_at_the_time=True)


# --------------------------------------------------------------------------- the command
def settings(tmp_path, **retro):
    doc = {
        "lake": {
            "domain": "lab.test",
            "warehouse": "w",
            "catalog": CAT,
            "credential_file": "unused",
        }
    }
    if retro:
        doc["retro"] = retro
    p = tmp_path / "retro.yml"
    p.write_text(yaml.safe_dump(doc))
    return str(p)


def call(capsys, args, lake=None):
    code = rcli.main(
        args,
        open_lake=lambda live: lake if lake is not None else pytest.fail("the lake was opened"),
        clock=lambda: NOW,
    )
    out = capsys.readouterr()
    return code, out.out, out.err


def test_the_command_is_registered_and_prints_hits_skips_and_short_tables(tmp_path, capsys):
    assert "retro" in hnx.COMMANDS
    lake = Lake()
    lake.dns(NOW - timedelta(days=2), "bad.example.com")
    lst = tmp_path / "l.txt"
    lst.write_text("bad.example.com\n" + addr(10, 0, 0, 1) + "\n")
    code, out, err = call(
        capsys, ["sweep", "--config", settings(tmp_path), "--indicators-file", str(lst)], lake
    )
    assert code == 0, err
    assert re.search(r"(?m)(^|\s)bad\.example\.com(\s|$)", out) and "src_ip=192.0.2.10" in out
    assert f"skipped: {addr(10, 0, 0, 1)}" in out and "private" in out
    assert "nothing stored" in out and "short:" in out


def test_the_json_output_carries_the_labels(tmp_path, capsys):
    lake = Lake()
    lake.file(NOW - timedelta(days=2), SHA)
    lst = tmp_path / "l.txt"
    lst.write_text(SHA + "\n")
    code, out, _ = call(
        capsys,
        ["sweep", "--config", settings(tmp_path), "--indicators-file", str(lst), "--json"],
        lake,
    )
    doc = json.loads(out)
    assert code == 0 and doc["window"]["days"] == 30
    [s] = doc["sightings"]
    assert s["found_how"] == "retro" and s["caught_at_the_time"] is False and s["tlp"] == "red"


def test_the_command_refuses_a_deep_lookback_and_opens_nothing(tmp_path, capsys):
    lst = tmp_path / "l.txt"
    lst.write_text("bad.example.com\n")
    base = ["sweep", "--config", settings(tmp_path), "--indicators-file", str(lst)]
    code, _, err = call(capsys, [*base, "--days", "366"])
    assert code == 2 and "365" in err
    code, _, err = call(capsys, [*base, "--days", "365"], Lake())
    assert code == 0, err


def test_the_command_exit_codes_for_bad_input_and_an_unreadable_lake(tmp_path, capsys):
    lst = tmp_path / "l.txt"
    lst.write_text("bad.example.com\n")
    bad = tmp_path / "bad.yml"
    bad.write_text("lake: {domain: x}\n")
    assert call(capsys, ["sweep", "--config", str(bad), "--indicators-file", str(lst)])[0] == 2
    assert (
        call(
            capsys,
            ["sweep", "--config", settings(tmp_path), "--indicators-file", str(tmp_path / "no")],
        )[0]
        == 2
    )

    class Down:
        sql_dialect = "json-text"

        def query(self, sql, params=None):
            raise LakeError("the engine said no")

    code, _, err = call(
        capsys, ["sweep", "--config", settings(tmp_path), "--indicators-file", str(lst)], Down()
    )
    assert code == 100 and "could not read" in err
    unknown = tmp_path / "u.yml"
    unknown.write_text(
        yaml.safe_dump(
            {
                "lake": {"domain": "d", "warehouse": "w", "catalog": "c", "credential_file": "f"},
                "retro": {"surprise": 1},
            }
        )
    )
    assert call(capsys, ["sweep", "--config", str(unknown), "--indicators-file", str(lst)])[0] == 2


def test_the_command_has_no_store_option_and_stores_nothing(tmp_path, capsys):
    assert not [
        a
        for a in rcli._parser()
        ._subparsers._group_actions[0]
        .choices["sweep"]
        ._option_string_actions
        if "store" in a
    ]
    lake = Lake()
    lst = tmp_path / "l.txt"
    lst.write_text("bad.example.com\n")
    cfg = settings(tmp_path)
    before = sorted(tmp_path.iterdir())
    call(capsys, ["sweep", "--config", cfg, "--indicators-file", str(lst)], lake)
    assert sorted(tmp_path.iterdir()) == before
