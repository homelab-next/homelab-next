# SPDX-License-Identifier: Apache-2.0
"""The vector module's raw-only sources (``vector_raw_only_sources``): a network monitor record that
a listed address opened gets its raw archive row and no typed row; everything else is as it was."""

from __future__ import annotations

import ipaddress
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

MODULE = Path(__file__).resolve().parents[2] / "modules" / "vector"
MODULE_CODE = MODULE / "roles" / "vector" / "files"
sys.path.insert(0, str(MODULE_CODE))  # the module's own package, as the deployment puts it

from hnx_modules.vector import ocsf, sidecar

from homelabnext.logpipeline import RuntimeTable, SourceTable
from tests.modules.vector_addrs import DNS_CLIENT, DNS_RESOLVER, UNLISTED

NOW = datetime(2026, 11, 22, 12, 0, tzinfo=UTC)
SENSOR, ALERTS, ARCHIVES = "vector/sensor-stream", "vector/siem-alerts", "vector/siem-archives"
# documentation IPv6 (RFC 3849), joined at run time like the IPv4 ones: short and long spellings
V6 = ":".join(["2001", "db8", "", "7"])
V6_LONG = ":".join(["2001", "0DB8", "0000", "0000", "0000", "0000", "0000", "0007"])

KINDS = {
    "dns_activity": {"query": "www.example.test", "qtype_name": "A"},
    "network_activity": {"proto": "tcp", "conn_state": "SF"},
    "http_activity": {"method": "GET", "uri": "/"},
}


def record(table, src=DNS_CLIENT, dst=DNS_RESOLVER, nested=False) -> dict:
    out = {"ts": 1795000000.5, "uid": "Cexample", **KINDS[table]}
    ids = {"orig_h": src, "orig_p": 40000, "resp_h": dst, "resp_p": 80}
    if nested:
        return out | {"id": ids}
    return out | {f"id.{k}": v for k, v in ids.items()}


def config(listed) -> dict:
    return sidecar.load_config(
        {
            "schema": sidecar.CONFIG_SCHEMA,
            "routes": {
                SENSOR: {"kind": "sensor", "observe": "recorded"},
                ALERTS: {"kind": "siem", "observe": "agent", "only": ["detection_finding"]},
                ARCHIVES: {"kind": "siem", "observe": "agent", "except": ["detection_finding"]},
            },
            "raw_only_sources": listed,
        }
    )


def shipped(event, listed=(DNS_CLIENT,), route=SENSOR, counters=None) -> list:
    return sidecar.process_envelope(
        {"route": route, "event": event},
        config(list(listed)),
        RuntimeTable(),
        SourceTable(),
        NOW,
        counters,
    )


def via_siem(rec) -> dict:
    return {"agent": {"id": "7", "name": "sensor-a"}, "full_log": json.dumps(rec)}


@pytest.mark.parametrize("nested", [False, True])
@pytest.mark.parametrize("table", KINDS)
@pytest.mark.parametrize("route, wrap", [(SENSOR, dict), (ARCHIVES, via_siem)])
def test_a_record_a_listed_source_opened_keeps_only_its_raw_row_unchanged(
    route, wrap, table, nested
):
    event = wrap(record(table, nested=nested))
    before = shipped(event, listed=(), route=route)
    assert [t for t, _ in before] == ["raw_archive", table]
    counters = sidecar.Counters()
    assert shipped(event, route=route, counters=counters) == before[:1]
    assert counters[route]["raw_only"] == 1 and counters[route]["rows"] == 1


@pytest.mark.parametrize("table", KINDS)
@pytest.mark.parametrize("route, wrap", [(SENSOR, dict), (ARCHIVES, via_siem)])
@pytest.mark.parametrize("src, dst", [(UNLISTED, DNS_RESOLVER), (UNLISTED, DNS_CLIENT)])
def test_another_source_and_a_listed_responder_keep_both_rows(route, wrap, table, src, dst):
    event = wrap(record(table, src=src, dst=dst))
    counters = sidecar.Counters()
    rows = shipped(event, route=route, counters=counters)
    assert [t for t, _ in rows] == ["raw_archive", table]
    assert "raw_only" not in counters[route]


@pytest.mark.parametrize("listed, spelled", [(V6, V6_LONG), (V6_LONG, V6), (V6_LONG, V6_LONG)])
def test_an_ipv6_address_matches_in_any_spelling(listed, spelled):
    event = record("network_activity", src=spelled)
    assert [t for t, _ in shipped(event, listed=(listed,))] == ["raw_archive"]


@pytest.mark.parametrize("route, table", [(ALERTS, "detection_finding"), (ARCHIVES, None)])
def test_a_siem_rule_hit_on_a_listed_sources_record_is_unchanged(route, table):
    event = via_siem(record("network_activity")) | {
        "rule": {"id": "5712", "level": 10, "description": "example", "groups": ["network-monitor"]}
    }
    counters = sidecar.Counters()
    rows = shipped(event, route=route, counters=counters)
    assert [t for t, _ in rows] == [table or "raw_archive"]  # each route writes its own tables
    before = dict(shipped(event, listed=(), route=route))
    assert dict(rows) == {k: v for k, v in before.items() if k != "network_activity"}
    # the alert route never wrote the connection row, so it left none out
    assert counters[route].get("raw_only", 0) == (0 if route == ALERTS else 1)


@pytest.mark.parametrize(
    "event",
    [
        {"event_type": "alert", "alert": {"signature_id": 1, "signature": "s", "severity": 2}},
        {"event_type": "flow", "proto": "TCP", "flow": {}},
        {"event_type": "http", "http": {"url": "/"}},
    ],
)
def test_ids_sensor_records_from_a_listed_source_are_unchanged(event):
    event = event | {"src_ip": DNS_CLIENT, "dest_ip": DNS_RESOLVER}
    rows = shipped(event)
    assert len(rows) == 2 and rows == shipped(event, listed=())


def test_a_sign_in_from_a_listed_source_is_unchanged():
    event = {
        "rule": {"id": "5715", "level": 3, "groups": ["sshd", "authentication_success"]},
        "data": {"srcip": DNS_CLIENT, "dstuser": "someone"},
        "full_log": "Accepted publickey for someone",
    }
    rows = shipped(event, route=ARCHIVES)
    assert [t for t, _ in rows] == ["raw_archive", "authentication"]
    assert rows == shipped(event, listed=(), route=ARCHIVES)


def test_no_list_and_an_empty_list_are_the_same():
    plain = {"schema": sidecar.CONFIG_SCHEMA, "routes": {SENSOR: {"kind": "sensor", "observe": "recorded"}}}  # fmt: skip
    assert sidecar.load_config(plain)["raw_only_sources"] == frozenset()
    event = record("network_activity")
    rows = ocsf.map_event(event, "sensor", SENSOR, NOW)
    assert shipped(event, listed=()) and [t for t, _ in rows] == ["raw_archive", "network_activity"]


@pytest.mark.parametrize("listed", ["not-a-list", [7], ["host-a"], [DNS_CLIENT + "/32"]])
def test_the_sidecar_refuses_what_is_not_a_list_of_addresses(listed):
    with pytest.raises(sidecar.ConfigError, match="raw_only_sources"):
        config(listed)


def _role_pattern() -> str:
    """The role's own pattern, its one Jinja join evaluated."""
    jinja2 = pytest.importorskip("jinja2")
    text = yaml.safe_load((MODULE / "roles/vector/vars/main.yml").read_text())["vector_ip_pattern"]
    return jinja2.Environment(autoescape=False).from_string(text).render()


def _spellings() -> list[str]:
    """Every way to write one to nine groups with at most two ``::``, and some non-addresses."""
    out = ["", ":", "::", ":::", "host-a", "1.2.3", "300.1.1.1", DNS_CLIENT, DNS_CLIENT + "/32", V6]
    for n in range(1, 10):
        groups = ["a"] * n
        out.append(":".join(groups))
        for i in range(n + 1):
            once = ":".join(groups[:i]) + "::" + ":".join(groups[i:])
            out += [once, once + ":", ":" + once, once + "::", once + "::b"]
    return [*out, V6_LONG, "12345::", "g::"]


def test_the_role_accepts_exactly_what_the_sidecar_accepts():
    pattern = re.compile(_role_pattern())
    for text in _spellings():
        try:
            ipaddress.ip_address(text)
            valid = True
        except ValueError:
            valid = False
        assert bool(pattern.match(text)) is valid, text
