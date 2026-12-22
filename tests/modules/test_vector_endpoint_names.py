# SPDX-License-Identifier: Apache-2.0
"""The vector module's endpoint names (``vector_endpoint_names``): a row's ``src_endpoint`` and
``dst_endpoint`` get the site's name for their address when the source gave none, and nothing else
about the row, its ``uid`` above all, depends on the map."""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

MODULE_CODE = (
    Path(__file__).resolve().parents[2] / "modules" / "vector" / "roles" / "vector" / "files"
)
sys.path.insert(0, str(MODULE_CODE))  # the module's own package, as the deployment puts it

from hnx_modules.vector import ocsf, sidecar

from homelabnext.logpipeline import RuntimeTable, SourceTable
from tests.modules.vector_addrs import DNS_CLIENT, DNS_RESOLVER, UNLISTED

NOW = datetime(2026, 11, 22, 12, 0, tzinfo=UTC)
ROUTE = "vector/sensor-stream"
# documentation IPv6 (RFC 3849), joined at run time like the IPv4 ones: short and long spellings
V6 = ":".join(["2001", "db8", "", "7"])
V6_LONG = ":".join(["2001", "0DB8", "0000", "0000", "0000", "0000", "0000", "0007"])
NAMES = {DNS_CLIENT: "desk.example.test", DNS_RESOLVER: "resolver.example.test"}


def dns(src=DNS_CLIENT, dst=DNS_RESOLVER) -> dict:
    return {
        "ts": 1795000000.5, "uid": "Cexample", "id.orig_h": src, "id.orig_p": 40000,
        "id.resp_h": dst, "id.resp_p": 53, "query": "www.example.test", "qtype_name": "A",
    }  # fmt: skip


def mapped(event, names=None, kind="sensor") -> dict:
    return dict(ocsf.map_event(event, kind, ROUTE, NOW, None, names))


def test_both_ends_are_named_and_the_uid_and_everything_else_stay_as_they_were():
    before, after = mapped(dns()), mapped(dns(), NAMES)
    row = after["dns_activity"]
    assert row["src_endpoint"]["hostname"] == "desk.example.test"
    assert row["dst_endpoint"]["hostname"] == "resolver.example.test"
    assert row["uid"] == before["dns_activity"]["uid"]
    for end in ("src_endpoint", "dst_endpoint"):
        del row[end]["hostname"]
    assert after == before


@pytest.mark.parametrize(
    "extra, table",
    [
        ({"proto": "tcp", "conn_state": "SF"}, "network_activity"),
        ({"method": "GET", "uri": "/"}, "http_activity"),
    ],
)
def test_connection_and_web_rows_are_named_too(extra, table):
    record = {k: v for k, v in dns().items() if k not in ("query", "qtype_name")} | extra
    row = mapped(record, NAMES)[table]
    assert row["src_endpoint"]["hostname"] == "desk.example.test"
    assert row["dst_endpoint"]["hostname"] == "resolver.example.test"


def test_an_unknown_address_stays_unnamed_and_a_neighbour_is_not_a_match():
    row = mapped(dns(src=UNLISTED, dst=DNS_RESOLVER + "0"), NAMES)["dns_activity"]
    assert "hostname" not in row["src_endpoint"] and "hostname" not in row["dst_endpoint"]


def test_a_name_the_source_gave_is_kept():
    line = f"CEF:0|V|P|1|100|flow|3|src={DNS_CLIENT} shost=own-name dst={DNS_RESOLVER}"
    row = mapped({"full_log": line}, NAMES, kind="syslog")["network_activity"]
    assert row["src_endpoint"]["hostname"] == "own-name"
    assert row["dst_endpoint"]["hostname"] == "resolver.example.test"


@pytest.mark.parametrize("spelled", [V6, V6_LONG])
def test_an_ipv6_address_matches_in_any_spelling(spelled):
    names = ocsf.endpoint_names(
        {"schema": ocsf.ENDPOINT_NAMES_SCHEMA, "names": {V6_LONG: "six.example.test"}}
    )
    row = mapped(dns(src=spelled), names)["dns_activity"]
    assert row["src_endpoint"] == {"ip": spelled, "port": 40000, "hostname": "six.example.test"}


def write_tables(directory: Path) -> None:
    (directory / "enrich.json").write_text(
        json.dumps(
            {
                "schema": sidecar.CONFIG_SCHEMA,
                "routes": {ROUTE: {"kind": "sensor", "observe": "recorded"}},
            }
        )
    )


def shipped(tables: sidecar.Tables) -> dict:
    rows = sidecar.process_envelope(
        {"route": ROUTE, "event": dns()}, tables.cfg, RuntimeTable(), SourceTable(), NOW
    )
    return dict(rows)["dns_activity"]


def document(names) -> str:
    return json.dumps({"schema": ocsf.ENDPOINT_NAMES_SCHEMA, "names": names})


def test_the_sidecar_reads_the_names_once_and_keeps_them_over_a_table_reload(tmp_path):
    write_tables(tmp_path)
    (tmp_path / "endpoints.json").write_text(document(NAMES))
    tables = sidecar.Tables(tmp_path)
    tables.refresh()
    assert shipped(tables)["src_endpoint"]["hostname"] == "desk.example.test"
    (tmp_path / "endpoints.json").write_text(document({}))
    tables._mtimes.clear()  # every reloaded table is read again
    tables.refresh()
    assert shipped(tables)["src_endpoint"]["hostname"] == "desk.example.test"


@pytest.mark.parametrize(
    "text",
    [
        None,
        "not json",
        "[]",
        json.dumps({"schema": "something-else", "names": {}}),
        document([]),
        document({"not-an-address": "a"}),
        document({DNS_CLIENT: ""}),
        document({DNS_CLIENT: 7}),
        document({V6: "a", V6_LONG: "b"}),
    ],
)
def test_a_missing_or_broken_file_costs_the_names_only_and_is_said_once(tmp_path, capsys, text):
    write_tables(tmp_path)
    if text is not None:
        (tmp_path / "endpoints.json").write_text(text)
    tables = sidecar.Tables(tmp_path)
    for _ in range(3):
        tables.refresh()
        assert "hostname" not in shipped(tables)["src_endpoint"]
    assert "endpoints.json" not in tables.errors  # the health check reads errors
    assert capsys.readouterr().err.count("endpoints.json: not loaded") == 1
