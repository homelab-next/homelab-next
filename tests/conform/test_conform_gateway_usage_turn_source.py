# SPDX-License-Identifier: Apache-2.0
"""The own gateway's turn source (``inference`` feature ``turn-records``) on its recorded-shape
``GET /v1/usage``: the conformance checks pass, and the adapter's own rules hold -- the
allow-list (``model`` from the deployment, never the key, owner or TLP verdict), status and error
code from the HTTP status, cache figures null when not reported, ``count`` expanded into turns,
paging by time with turn-id de-duplication at the cap, and the read-only key over a guarded
transport."""

from __future__ import annotations

import json

import pytest

from conformance.fakes.gateway_usage_api import (
    KEY_ENV,
    NEVER,
    READER_KEY,
    TAGS,
    WINDOW,
    FakeUsage,
    records,
)
from conformance.protocols.inference import TurnRecordsGateway, TurnSource, is_name, turn_problems
from conformance.suites.inference import SUITE
from homelabnext.conform.adapters.gateway_usage import (
    MAX_COUNT,
    MAX_RECORDS,
    UsageError,
    UsageReader,
    make,
    turn_from_record,
)
from homelabnext.conform.core import run_checks
from homelabnext.status.model import parse_iso
from tests.conform.test_conform_turn_records import NOT_NAMES

TURN_CHECKS = [s.id for s in SUITE.specs if "turn-records" in s.requires]
PLAIN = "http://gateway.example.internal:4100"  # no-raw-endpoint: allow a URL the reader refuses
LO, HI = map(parse_iso, WINDOW)


class Subject:
    features = ("turn-records",)

    def __init__(self, source, window=WINDOW, tags=TAGS):
        self.source, self.window, self.tags = source, window, list(tags)

    def turn_records(self):
        return self.source, *map(parse_iso, self.window), self.tags


def test_the_adapter_passes_the_turn_records_checks_on_the_recorded_usage_log():
    with FakeUsage() as gw:
        source = make(base_url=gw.url, env=KEY_ENV)
        assert isinstance(source, TurnSource) and isinstance(Subject(source), TurnRecordsGateway)
        results = run_checks(SUITE, lambda: Subject(source), only=TURN_CHECKS)
    assert [(r.check, r.status) for r in results if r.status != "pass"] == []
    assert len(results) == len(TURN_CHECKS) >= 4


def test_each_turn_is_the_neutral_record_and_nothing_else_of_the_usage_log():
    with FakeUsage() as gw:
        got = list(make(base_url=gw.url, env=KEY_ENV).turns(LO, HI, TAGS))
        asked = {(r["path"], r["tag"]) for r in gw.requests}
    assert asked == {("/v1/usage", t) for t in TAGS}  # one read per tag
    assert all(turn_problems(t) == [] for t in got)
    text = json.dumps(got)
    assert not [v for v in NEVER if v in text]
    by_id = {t["turn_id"]: t for t in got}
    served = by_id["req-000000000000000000000004"]
    # model is the deployment that served the call (a fallback role's), the role the one asked for
    assert served["model"] == "fast-classifier-1" and served["model_role"] == "main-reasoner"
    assert (served["cache_read_tokens"], served["cache_hit"]) == (4, True)
    assert (served["status"], served["error_code"]) == ("success", None)
    stream = by_id["req-000000000000000000000002"]
    assert stream["ttft_ms"] == 12 and stream["cost_usd"] == pytest.approx(0.000074)
    # no cache figure reported: null, never 0 or False
    assert (stream["cache_read_tokens"], stream["cache_hit"]) == (None, None)
    assert by_id["req-000000000000000000000003"]["call_type"] == "embedding"
    failed = by_id["req-000000000000000000000006"]
    assert (failed["status"], failed["error_code"], failed["model"]) == ("failure", "502", None)
    assert failed["started_at"] == "2026-01-01T00:05:00Z"


def test_an_aggregated_refusal_becomes_count_turns_with_stable_ids():
    with FakeUsage() as gw:
        source = make(base_url=gw.url, env=KEY_ENV)
        first = [t for t in source.turns(LO, HI, ["run-0002"]) if t["status"] == "failure"]
        again = [t for t in source.turns(LO, HI, ["run-0002"]) if t["status"] == "failure"]
    refused = [t for t in first if t["turn_id"].startswith("req-000000000000000000000005")]
    assert [t["turn_id"] for t in refused] == [
        "req-000000000000000000000005",
        "req-000000000000000000000005.2",
        "req-000000000000000000000005.3",
    ]
    assert {(t["error_code"], t["model"], t["input_tokens"], t["cost_usd"]) for t in refused} == {
        ("403", None, None, None)
    }
    assert first == again


def test_an_untagged_overflow_record_and_another_tag_give_no_turns():
    with FakeUsage() as gw:
        got = list(make(base_url=gw.url, env=KEY_ENV).turns(LO, LO + 4 * 3600, TAGS))
    ids = {t["turn_id"] for t in got}
    assert "req-000000000000000000000008" not in ids  # gateway_tag null (aggregated_overflow)
    assert "req-000000000000000000000009" not in ids  # run-9999 was not asked for
    assert {t["gateway_tag"] for t in got} == set(TAGS)


def test_a_name_the_record_refuses_is_null_and_the_turn_is_kept():
    rec = next(r for r in records() if r["turn_id"] == "req-000000000000000000000007")
    (turn,) = turn_from_record(rec, ["run-0003"])
    assert turn["model"] is None and turn_problems(turn) == []
    assert (turn["cache_read_tokens"], turn["cache_hit"]) == (0, False)


@pytest.mark.parametrize(
    "change",
    [
        {"turn_id": "not an id"},
        {"ts": "yesterday"},
        {"ts": "2026-01-01T00:01:00"},  # no zone
        {"status": "200"},
        {"status": True},
        {"gateway_tag": None},
    ],
)
def test_a_record_without_a_usable_id_time_status_or_tag_gives_no_turn(change):
    rec = records()[0] | change
    assert turn_from_record(rec, ["run-0001"]) == []


@pytest.mark.parametrize("count", [0, -1, MAX_COUNT + 1, True, 1.5, "3"])
def test_a_count_that_is_not_the_gateways_is_refused(count):
    with pytest.raises(UsageError, match="count"):
        turn_from_record(records()[0] | {"count": count}, ["run-0001"])


def test_paging_at_the_cap_asks_again_from_the_last_second_and_drops_repeats():
    base = records()[0]
    recs = [
        base | {"turn_id": f"req-{i:024d}", "ts": f"2026-01-01T00:00:{i // 3:02d}.{i % 3}Z"}
        for i in range(30)
    ]
    with FakeUsage(recs, cap=7) as gw:
        got = list(make(base_url=gw.url, env=KEY_ENV).turns(LO, HI, ["run-0001"]))
        starts = [int(r["start"]) for r in gw.requests]
    assert sorted(t["turn_id"] for t in got) == sorted(r["turn_id"] for r in recs)
    assert len(got) == len({t["turn_id"] for t in got})
    assert starts == sorted(starts) and len(starts) > 1 and starts[0] == int(LO)


def test_more_records_in_one_second_than_the_cap_is_an_error():
    base = records()[0]
    recs = [base | {"turn_id": f"req-{i:024d}"} for i in range(5)]
    with FakeUsage(recs, cap=3) as gw, pytest.raises(UsageError, match="in the second"):
        list(make(base_url=gw.url, env=KEY_ENV).turns(LO, HI, ["run-0001"]))


def test_a_runaway_window_is_bounded_by_max_pages():
    base = records()[0]
    recs = [
        base | {"turn_id": f"req-{i:024d}", "ts": f"2026-01-01T00:{i:02d}:00Z"} for i in range(9)
    ]
    with FakeUsage(recs, cap=2) as gw, pytest.raises(UsageError, match="pages"):
        list(make(base_url=gw.url, env=KEY_ENV, max_pages=2).turns(LO, HI, ["run-0001"]))


@pytest.mark.parametrize(
    ("status", "needle"), [(401, "refused the key"), (403, "refused the key"), (500, "HTTP 500")]
)
def test_a_refusal_or_failure_of_the_route_is_a_usage_error(status, needle):
    with FakeUsage(status=status) as gw, pytest.raises(UsageError, match=needle):
        list(make(base_url=gw.url, env=KEY_ENV).turns(LO, HI, TAGS))


def test_a_wrong_key_is_a_usage_error_naming_no_value():
    env = {"HNX_SECRET_LLM_GATEWAY_KEY_TELEMETRY_READER": "fake-wrong-reader-key-0002"}
    with FakeUsage() as gw, pytest.raises(UsageError) as exc:
        list(make(base_url=gw.url, env=env).turns(LO, HI, TAGS))
    assert "fake-wrong-reader-key" not in str(exc.value)


@pytest.mark.parametrize(
    ("kw", "needle"),
    [
        ({"key": "secret:llm-gateway/admin-key"}, "admin key"),
        ({"key": "secret:gateway/admin-key"}, "admin key"),
        ({"key": "secret:llm-gateway/master-key"}, "admin key"),
        ({"key": "secret:llm_gateway/master.key"}, "admin key"),
        ({"key": "sk-a-literal-value"}, "secret name"),
        ({"base_url": "ftp://gateway.example.internal"}, "absolute https"),
        ({"base_url": "https://u:p@gateway.example.internal"}, "no credentials"),
        ({"base_url": PLAIN}, "plaintext"),
        ({"timeout": 0}, "timeout"),
        ({"timeout": True}, "timeout"),
        ({"max_pages": 0}, "max_pages"),
    ],
)
def test_unsafe_settings_are_refused_before_any_connection(kw, needle):
    kw = {"base_url": "https://gateway.example.internal"} | kw
    with pytest.raises(UsageError, match=needle):
        make(env=KEY_ENV, **kw)


def test_the_url_comes_from_the_endpoint_override_and_is_required():
    with pytest.raises(UsageError, match="HNX_ENDPOINT_LLM_GATEWAY"):
        make(env=KEY_ENV)
    source = make(env=KEY_ENV | {"HNX_ENDPOINT_LLM_GATEWAY": "https://gw.example.internal"})
    assert source.reader.url == "https://gw.example.internal/v1/usage"
    assert "fake-telemetry" not in repr(source)


def test_a_missing_key_is_named_by_its_variable():
    reader = UsageReader("https://gw.example.internal", env={})
    with pytest.raises(UsageError, match="HNX_SECRET_LLM_GATEWAY_KEY_TELEMETRY_READER"):
        reader.page(0, 1, "run-0001")


@pytest.mark.parametrize(
    "change",
    [
        {"status": 200},  # a served call is never aggregated
        {"status": 204},
        {"input_tokens": 6},
        {"output_tokens": 1},
        {"cache_read_tokens": 4},
        {"cost_usd": 0.001},
        {"input_tokens": False},  # a boolean is no count, even though False == 0
        {"cost_usd": False},
        {"output_tokens": True},
        {"cache_read_tokens": "0"},
    ],
)
def test_an_aggregated_record_that_is_not_a_spendless_refusal_is_refused(change):
    rec = next(r for r in records() if r["count"] == 3) | change
    with pytest.raises(UsageError, match="not a refusal"):
        turn_from_record(rec, ["run-0002"])


def test_an_aggregated_refusal_with_zero_spend_is_expanded():
    rec = next(r for r in records() if r["count"] == 3) | {"input_tokens": 0, "cost_usd": 0}
    assert len(turn_from_record(rec, ["run-0002"])) == 3


def test_a_page_over_the_gateways_cap_is_refused():
    base = records()[0]
    recs = [base | {"turn_id": f"req-{i:024d}"} for i in range(MAX_RECORDS + 1)]
    with FakeUsage(recs, cap=MAX_RECORDS + 1) as gw, pytest.raises(UsageError, match="cap of"):
        list(make(base_url=gw.url, env=KEY_ENV).turns(LO, HI, ["run-0001"]))


def test_one_read_yields_at_most_a_full_windows_turns():
    base = next(r for r in records() if r["count"] == 3)
    recs = [
        base | {"turn_id": f"req-{i:024d}", "gateway_tag": "run-0001", "count": MAX_COUNT}
        for i in range(2)
    ]
    with FakeUsage(recs) as gw:
        source = make(base_url=gw.url, env=KEY_ENV, max_pages=1)
        with pytest.raises(UsageError, match=f"more than {MAX_RECORDS} turns"):
            list(source.turns(LO, HI, ["run-0001"]))


@pytest.mark.parametrize(
    "var", ["HNX_SECRET_LLM_GATEWAY_ADMIN_KEY", "HNX_SECRET_LLM_GATEWAY_MASTER_KEY"]
)
def test_a_reader_key_whose_value_is_the_admin_keys_is_refused(var):
    env = KEY_ENV | {var: READER_KEY}
    with FakeUsage() as gw, pytest.raises(UsageError, match="admin key") as exc:
        list(make(base_url=gw.url, env=env).turns(LO, HI, TAGS))
    assert READER_KEY not in str(exc.value)
    assert not gw.requests  # refused before the key was sent


class _LyingFloat(float):
    """Says it is inside any range it is compared with, whatever its value."""

    def __gt__(self, other):
        return True

    def __lt__(self, other):
        return True

    def __ge__(self, other):
        return True

    def __le__(self, other):
        return True


class _LyingInt(int):
    """The same lie for the integer options."""

    def __gt__(self, other):
        return True

    def __lt__(self, other):
        return True

    def __ge__(self, other):
        return True

    def __le__(self, other):
        return True


@pytest.mark.parametrize(
    "timeout",
    [-1, 0.0, 601, 1e308, float("nan"), float("inf"), "5", _LyingFloat(-1.0), _LyingFloat(1e308)],
)
def test_the_reader_refuses_a_timeout_outside_its_range_before_any_connection(timeout):
    """-1 fails a read with a ValueError from the socket and 1e308 with an OverflowError, neither
    of them a turn source error; the range is checked on a plain float, so a subclass whose
    comparisons lie is judged by its value."""
    with pytest.raises(UsageError, match="0 < timeout <= 600"):
        UsageReader("https://gateway.example.com", timeout=timeout)


@pytest.mark.parametrize("timeout", [0.5, 1, 15.0, 600, _LyingFloat(15.0)])
def test_an_accepted_timeout_is_stored_as_a_plain_float(timeout):
    stored = UsageReader("https://gateway.example.com", timeout=timeout).timeout
    assert type(stored) is float and stored == float(timeout)


@pytest.mark.parametrize("max_pages", [_LyingInt(-1), True, 1e308, 10.0, "10"])
def test_max_pages_is_a_plain_positive_int(max_pages):
    with pytest.raises(UsageError, match="max_pages is positive"):
        UsageReader("https://gateway.example.com", max_pages=max_pages)


def test_an_accepted_max_pages_is_stored_as_a_plain_int():
    reader = UsageReader("https://gateway.example.com", max_pages=_LyingInt(3))
    assert type(reader.max_pages) is int and reader.max_pages == 3


@pytest.mark.parametrize(
    "key",
    [
        "secret:llm-gateway/admin_key",
        "secret:gateway/admin.key",
        "secret:llm-gateway/master_key",
        "secret:llm-gateway/master.key",
        "secret:llm_gateway/master-key",
        "secret:llm.gateway/master/key",
    ],
)
def test_every_spelling_of_an_admin_key_is_refused(key):
    """Each of these is delivered in an admin key's own variable, so each is that key."""
    with pytest.raises(UsageError, match="admin key"):
        UsageReader("https://gateway.example.com", key)


def test_the_adapter_and_the_record_share_one_name_rule():
    """The adapter maps a value the record would refuse to null, so a gateway's odd name costs
    that one field, never the whole window (a refused turn wedged every later sync)."""
    for value in [*NOT_NAMES, "hosted//models/x", "sonnet@vertex.example.com"]:
        for field, key in (
            ("deployment", "model"),
            ("model_role", "model_role"),
            ("call_type", "call_type"),
        ):
            (turn,) = turn_from_record(records()[0] | {field: value}, ["run-0001"])
            assert turn_problems(turn) == [], (field, value)
            assert turn[key] == (value if is_name(key, value) else None), (field, value)


# --- the trace fields (ADR-0047 decision 3) -----------------------------------------------------

TRACE = {
    "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
    "span_id": "00f067aa0ba902b7",
    "parent_span_id": "b7ad6b7169203331",
    "trace_verified": True,
    "tool_calls": 2,
}
_REC = {"gateway_tag": "run-1", "turn_id": "r1", "ts": "2026-01-01T00:00:00Z", "status": 200}


def test_a_record_with_trace_fields_keeps_all_five():
    (turn,) = turn_from_record({**_REC, **TRACE}, ["run-1"])
    assert {k: turn[k] for k in TRACE} == TRACE
    assert turn_problems(turn) == []
    (plain,) = turn_from_record(_REC, ["run-1"])
    assert not set(TRACE) & set(plain)


@pytest.mark.parametrize(
    "key, value",
    [
        ("trace_id", "0" * 32),
        ("trace_id", "4BF92F3577B34DA6A3CE929D0E0E4736"),
        ("span_id", "example"),
        ("parent_span_id", 7),
        ("tool_calls", -1),
    ],
)
def test_a_trace_value_outside_its_kind_is_null(key, value):
    (turn,) = turn_from_record({**_REC, **TRACE, key: value}, ["run-1"])
    assert turn[key] is None
    assert turn["trace_verified"] is (key != "trace_id")
    assert turn_problems(turn) == []


def test_refusals_counted_together_carry_the_trace_on_every_turn():
    rec = {**_REC, **TRACE, "status": 403, "count": 2, "span_id": None, "tool_calls": 0}
    turns = turn_from_record(rec, ["run-1"])
    assert [t["trace_id"] for t in turns] == [TRACE["trace_id"]] * 2
