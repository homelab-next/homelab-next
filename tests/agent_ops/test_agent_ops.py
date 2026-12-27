# SPDX-License-Identifier: Apache-2.0
"""``homelabnext.agent_ops``: the projection, the two criteria (each condition with its own test)
and one pass of the collector."""

import json
import urllib.parse
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

import pytest

from homelabnext.agent_ops import cli, collect, judge, settings, spans, spend
from homelabnext.lake.fake import FakeLake
from homelabnext.lake.tables import load_schemas

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "agent-ops"
SCHEMAS = MODULE / "roles" / "agent_ops" / "files" / "schemas"
TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
OTHER = "0af7651916cd43dd8448eb211c80319c"
NOW = datetime(2026, 1, 2, 12, tzinfo=UTC)
LIMITS = judge.Limits(measure_from=datetime(2026, 1, 1, tzinfo=UTC))


def run(**over):
    base = {
        "run_id": "run-0007",
        "trace_id": TRACE,
        "profile": "profile:triage",
        "state": "done",
        "created_at": "2026-01-02T08:00:00Z",
        "finished_at": "2026-01-02T08:05:00Z",
        "api_calls": 1,
        "cloud_fallback_used": False,
    }
    return base | over


def call(**over):
    base = {
        "turn_id": "req-0001",
        "ts": "2026-01-02T08:01:00Z",
        "owner": "profile:triage",
        "key": "agent-triage",
        "model_role": "triage-large",
        "status": 200,
        "duration_ms": 900,
        "trace_id": TRACE,
        "span_id": "00f067aa0ba902b7",
        "parent_span_id": None,
        "trace_verified": True,
        "input_tokens": 4000,
        "output_tokens": 300,
        "cost_usd": 0.0,
        "tool_calls": 2,
    }
    return base | over


def audit(**over):
    base = {
        "at": "2026-01-02T08:02:00Z",
        "caller": "profile:triage",
        "operation": "call",
        "outcome": "ok",
        "reason": "",
        "action": "lake.query",
        "request_id": "r-1",
    }
    return base | over


BUDGETS = {"max_input_tokens": 100000, "max_output_tokens": 20000, "max_tool_calls": 10}
PROFILES = {"profile:triage": {"budgets": BUDGETS, "gateway_key_alias": "agent-triage"}}
SPANS = [
    {"kind": "run", "trace_id": TRACE, "run_id": "run-0007"},
    {"kind": "model-call", "trace_id": TRACE, "run_id": "run-0007"},
]


def snap(**over):
    base = {
        "now": NOW,
        "runs": [run()],
        "spans": SPANS,
        "usage": [call()],
        "audit": [audit(trace_id=TRACE)],
        "dropped": 0,
        "profiles": PROFILES,
    }
    return judge.Snapshot(**(base | over))


def complete(limits=LIMITS, **over):
    return judge.judge("trace-complete", snap(**over), limits)


def budget(limits=LIMITS, **over):
    return judge.judge("within-budget", snap(**over), limits)


# -- the criteria ------------------------------------------------------------------------------


def test_a_whole_trace_passes_both():
    assert complete().status == "pass"
    assert budget().status == "pass"


def test_a_finished_run_without_a_run_span_is_red():
    got = complete(spans=SPANS[1:])
    assert got.status == "fail" and "run run-0007: no run span" in got.evidence


def test_api_calls_without_a_model_call_span_are_red():
    got = complete(spans=SPANS[:1])
    assert got.status == "fail" and "no model-call span" in got.evidence
    assert complete(spans=SPANS[:1], runs=[run(api_calls=None)]).status == "pass"


@pytest.mark.parametrize(
    "over", [{"usage": [call(trace_id=OTHER)]}, {"audit": [audit(trace_id=OTHER)]}]
)
def test_a_call_whose_trace_no_run_has_is_red(over):
    got = complete(**over)
    assert got.status == "fail" and "its trace is no run's" in got.evidence


@pytest.mark.parametrize("over", [{"usage": [call(trace_id=None)]}, {"audit": [audit()]}])
def test_a_call_without_a_trace_is_red_only_from_the_binding_day(over):
    assert complete(**over).status == "pass"
    after = judge.Limits(LIMITS.measure_from, binding_from="2026-01-02")
    before = judge.Limits(LIMITS.measure_from, binding_from="2026-01-03")
    assert complete(after, **over).status == "fail"
    assert complete(before, **over).status == "pass"


def test_a_call_of_a_service_is_no_agents():
    assert complete(usage=[call(), call(turn_id="x", owner="hub", trace_id=OTHER)]).status == "pass"


def test_an_overrun_is_red_and_names_the_budget():
    got = budget(usage=[call(input_tokens=300000)])
    assert got.status == "fail" and "input_tokens 300000 of 100000" in got.evidence


@pytest.mark.parametrize("criterion", ["trace-complete", "within-budget"])
def test_dropped_records_are_never_green_and_never_red(criterion):
    red = snap(spans=[], usage=[call(input_tokens=300000)], dropped=1)
    assert judge.judge(criterion, red, LIMITS).status == "unmeasured"


@pytest.mark.parametrize("check", [complete, budget])
def test_a_run_older_than_the_module_is_not_measured(check):
    late = judge.Limits(datetime(2026, 1, 3, tzinfo=UTC))
    got = check(late)
    assert got.status == "unmeasured" and "before the module" in got.evidence


@pytest.mark.parametrize(
    "over",
    [
        {"state": "running"},
        {"finished_at": "2026-01-02T11:30:00Z"},  # not yet settled
        {"finished_at": "2026-01-01T10:00:00Z"},  # out of the window
    ],
)
def test_a_run_going_unsettled_or_old_is_not_judged(over):
    assert complete(runs=[run(**over)], spans=[], usage=[], audit=[]).status == "pass"
    assert budget(runs=[run(**over)], usage=[call(input_tokens=300000)]).status == "pass"


def test_a_shadow_run_is_judged_like_any_other():
    assert complete(runs=[run(shadow=True)], spans=SPANS[1:]).status == "fail"


def test_a_profile_without_a_key_alias_is_left_out_not_red():
    plain = {"profile:triage": {"budgets": BUDGETS}}
    got = complete(spans=SPANS[:1], usage=[], audit=[], profiles=plain)
    assert got.status == "unmeasured" and "unverified" in got.evidence
    assert budget(profiles=plain).status == "unmeasured"


def test_a_profile_without_budgets_is_left_out_of_the_budget_check():
    none = {"profile:triage": {"gateway_key_alias": "agent-triage"}}
    got = budget(profiles=none)
    assert got.status == "unmeasured" and "no budget" in got.evidence
    both = [run(), run(run_id="run-8", trace_id=OTHER, profile="profile:other")]
    got = budget(runs=both, profiles=PROFILES | {"profile:other": {}})
    assert got.status == "pass" and "1 left out" in got.evidence


def test_what_cannot_be_judged_is_not_green():
    assert budget(profiles={}).status == "unmeasured"
    assert budget(usage=[]).status == "unmeasured"
    assert complete(runs=[run(trace_id=None)], usage=[], audit=[]).status == "unmeasured"
    assert budget(runs=[run(trace_id=None)]).status == "unmeasured"


def test_a_cloud_leg_is_red_on_what_is_recorded_and_otherwise_not_measured():
    cloud = [run(cloud_fallback_used=True)]
    assert complete(runs=cloud, spans=SPANS[:1]).status == "unmeasured"
    assert budget(runs=cloud).status == "unmeasured"
    assert budget(runs=cloud, usage=[call(input_tokens=300000)]).status == "fail"


@pytest.mark.parametrize(
    "case",
    json.loads((ROOT / "conformance" / "fixtures" / "runspend_vectors.json").read_text())["cases"],
    ids=lambda c: c["name"],
)
def test_the_allowance_is_the_controllers(case):
    used = spend.total(case["records"], "t", "run-1", "agent-x")
    assert spend.over(used, case["budgets"]) == case["over"]


# -- the projection ------------------------------------------------------------------------------


def event():
    path = ROOT / "schemas" / "events" / "examples" / "agent.job.finished.traced.json"
    return json.loads(path.read_text())


def test_the_three_spans():
    one = spans.run_span(event(), "red")
    assert one["kind"] == "run" and one["run_id"] == "run-0007" and one["tool_calls"] == 8
    assert one["span_id"] == spans.run_span(event(), "red")["span_id"]
    runs = {TRACE: {"run_id": "run-0007", "profile": "profile:triage"}}
    model = spans.model_span(call(), runs, "red")
    assert (model["kind"], model["run_id"], model["status"]) == ("model-call", "run-0007", "ok")
    orphan = spans.model_span(call(trace_id=OTHER), runs, "red")
    assert orphan["run_id"] is None
    assert spans.model_span(call(trace_id=None), runs, "red") is None
    broker = spans.broker_span(
        audit(trace_id=TRACE, outcome="denied", reason="no-grant"), runs, "red"
    )
    assert (broker["kind"], broker["status"], broker["code"]) == (
        "broker-request",
        "refused",
        "no-grant",
    )
    assert spans.broker_span(audit(), runs, "red") is None  # an audit record before 1.8


@pytest.mark.parametrize(
    "bad",
    [
        {"prompt": "summarise the incident"},
        {"model_role": "please summarise the incident"},
        {"error_code": "it said: no such file"},
    ],
)
def test_a_record_with_text_is_refused_whole_and_its_text_is_not_repeated(bad):
    with pytest.raises(spans.Refused) as caught:
        spans.model_span(call(**bad), {}, "red")
    assert next(iter(bad.values())) not in str(caught.value)


def test_the_tables_columns_are_the_span_schemas():
    want = json.loads((ROOT / "schemas" / "telemetry" / "agent_span.schema.json").read_text())
    assert set(load_schemas(SCHEMAS)["spans"].column_names) == set(want["properties"])


# -- the collector ------------------------------------------------------------------------------


class Delivery:
    subject, seq = "homelabnext.agent.job.finished", 1

    def __init__(self, data):
        self.data, self.done = data, []

    def ack(self):
        self.done.append("ack")

    def nack(self):
        self.done.append("nack")

    def term(self):
        self.done.append("term")


class Bus:
    def __init__(self, deliveries):
        self.pending = deliveries

    def consumer(self, *_args, **_kwargs):
        return self

    def fetch(self, _batch):
        out, self.pending = self.pending, []
        return out


class Sources:
    def __init__(self, usage, records=()):
        self._usage, self._audit = usage, list(records)

    def usage(self, _since, _until):
        return self._usage

    def audit(self, _since):
        return self._audit

    def jobs(self, _since):
        return [run()]


def test_a_window_read_twice_writes_nothing_twice():
    lake = FakeLake(load_schemas(SCHEMAS))
    sources = Sources([call(), call(turn_id="bad", span_id="1" * 16, prompt="text")])
    counts = []
    for _ in range(2):
        delivery = Delivery(json.dumps(event()).encode())
        counts.append(collect.collect(Bus([delivery]), sources, lake, "red", 3600, NOW))
        assert delivery.done == ["ack"]
    first, second = counts
    assert (first["runs"], first["calls"], first["refused"]) == (1, 1, 1)
    assert (second["runs"], second["calls"]) == (0, 0)
    rows = lake.query("SELECT kind FROM spans ORDER BY kind")
    assert Counter(r["kind"] for r in rows) == {"model-call": 1, "run": 1}


def test_a_lake_that_fails_leaves_the_run_record_on_the_bus():
    class Broken(FakeLake):
        def write_batch(self, *args, **kwargs):
            raise OSError("down")

    delivery = Delivery(json.dumps(event()).encode())
    collect.collect(Bus([delivery]), Sources([]), Broken(load_schemas(SCHEMAS)), "red", 3600, NOW)
    assert delivery.done == ["nack"]


# -- the command and its settings ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("fixture", "criterion"),
    [("no-run-span", "trace-complete"), ("overrun", "within-budget")],
)
def test_each_positive_control_is_red_and_only_for_its_own_criterion(fixture, criterion, capsys):
    path = str(MODULE / "fixtures" / f"{fixture}.json")
    assert cli.main(["check", "--control", path, "--criterion", criterion]) == 1
    other = ({"trace-complete", "within-budget"} - {criterion}).pop()
    assert cli.main(["check", "--control", path, "--criterion", other]) == 0


def test_an_unreadable_source_is_could_not_measure(tmp_path, capsys):
    config = tmp_path / "c.json"
    config.write_text(json.dumps(document(tmp_path)))
    assert cli.main(["check", "--config", str(config)]) == 100
    assert "could not measure" in capsys.readouterr().out


def document(tmp_path):
    return {
        "lake": {
            "domain": "example.com",
            "warehouse": "w",
            "catalog": "c",
            "password_secret": "secret:agent-ops/lake-password",
        },
        "gateway": {"url": "https://gateway.example.com"},
        "controller": {
            "url": "https://jobs.example.com",
            "token": "secret:agent-ops/read-token",
        },
        "events": {},
        "broker_audit": str(tmp_path),
        "profiles_dir": str(tmp_path),
        "schema_dir": str(SCHEMAS),
        "measure_from": "2026-01-01",
    }


@pytest.mark.parametrize(
    "change", [{"tlp": "clear"}, {"measure_from": "soon"}, {"surplus": 1}, {"settle_s": 1}]
)
def test_settings_are_strict(tmp_path, change):
    with pytest.raises(settings.SettingsError):
        settings.settings_from(document(tmp_path) | change)


def test_the_env_file_is_owner_only(tmp_path):
    path, env = tmp_path / "secrets.env", {}
    word = "one"
    path.write_text(f"HNX_SECRET_A={word}\nOTHER=two\n")
    path.chmod(0o640)
    with pytest.raises(settings.SettingsError):
        settings.load_env(path, env)
    path.chmod(0o400)
    settings.load_env(path, env)
    assert env == {"HNX_SECRET_A": "one"}


def live(tmp_path):
    from homelabnext.agent_ops.sources import Sources as Live

    return Live(settings.settings_from(document(tmp_path)))


def test_one_pass_over_many_jobs_makes_one_request_a_page(tmp_path, monkeypatch):
    """1,000 finished jobs and 5 new ones: three list pages and no detail call."""
    rows = [
        {
            "run_id": f"run-{seq}",
            "seq": seq,
            "agent_key": "triage",
            "state": "done",
            "created_at": "2026-01-02T08:00:00Z" if seq > 1000 else "2025-12-30T08:00:00Z",
            "finished_at": "2025-12-30T09:00:00Z",
            "trace_id": TRACE,
            "api_calls": 3,
            "task_description": "text that must not be kept",
        }
        for seq in range(1005, 0, -1)
    ]
    asked = []

    def controller(path):
        asked.append(path)
        url = urllib.parse.urlsplit(path)
        assert url.path == "/jobs", "no detail call"
        query = dict(urllib.parse.parse_qsl(url.query))
        before = int(query.get("before_seq", 10**9))
        page = [r for r in rows if r["seq"] < before][: int(query["limit"])]
        more = len(page) == int(query["limit"])
        return {"jobs": page, "next_before_seq": page[-1]["seq"] if more else None}

    source = live(tmp_path)
    monkeypatch.setattr(source, "_controller", controller)
    got = source.jobs(NOW)
    assert len(asked) == 3 and len(got) == 1005
    assert got[0] == run(run_id="run-1005", api_calls=3, cloud_fallback_used=None,
                         finished_at="2025-12-30T09:00:00Z")  # fmt: skip


def test_a_job_list_without_traces_is_not_measured(tmp_path, monkeypatch):
    from homelabnext.agent_ops.sources import NotMeasured

    source = live(tmp_path)
    row = {"run_id": "run-1", "agent_key": "triage", "created_at": "2026-01-02T08:00:00Z"}
    monkeypatch.setattr(source, "_controller", lambda _path: {"jobs": [row]})
    with pytest.raises(NotMeasured):
        source.jobs(NOW)


def test_a_loss_before_everything_read_blocks_nothing():
    before = datetime(2026, 1, 1, 10, tzinfo=UTC)
    assert complete(dropped=1, dropped_at=before).status == "pass"
    inside = datetime(2026, 1, 2, 9, tzinfo=UTC)
    assert complete(dropped=1, dropped_at=inside).status == "unmeasured"
    # a judged run that began before the window is read from its start
    long = [run(created_at="2026-01-01T09:00:00Z")]
    assert budget(runs=long, dropped=1, dropped_at=before).status == "unmeasured"
