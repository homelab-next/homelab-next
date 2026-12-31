# SPDX-License-Identifier: Apache-2.0
"""``hnx workflows st2``: the rendered StackStorm pack, its checks, and the runtime it calls.

Hermetic: no engine.  Rendered documents are checked against the fields st2 3.8 requires
(``st2.SHAPES``); rule criteria are evaluated by :func:`st2_matches`, a transcription of
``st2reactor/rules/filter.py`` and ``st2common/operators.py`` for the four operators the renderer
emits, against every event example and fixture in the repository.
"""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import re
import sys
import types
import urllib.parse
from datetime import UTC, datetime, timedelta

import pytest
import yaml
from wf_support import PACKS, ROOT, manifest, pack, universe

from conformance.fakes.event_bus import FakeEventBus
from conformance.protocols.broker import Denied
from homelabnext.broker import gate
from homelabnext.broker.server import BrokerServer, supported
from homelabnext.broker.service import BrokerService
from homelabnext.events.envelope import event_problems
from homelabnext.orchestration.model import CONTROLLER_EVENT_SOURCES, CONTROLLER_SOURCES
from homelabnext.workflows import (
    cli,
    load_doc,
    pack_digest,
    run_fixture,
    st2,
    st2_bridge,
    st2_runtime,
    triggered,
)
from homelabnext.workflows.st2 import evidence_tracked, render, render_repo
from homelabnext.workflows.st2_runtime import admit, admit_event, decode, encode, run_step, step
from homelabnext.workflows.tables import TableError, read_table
from tests import plain_broker_example

BINDING = ROOT / "workflows" / "stackstorm.yml"
OUT = BINDING.with_suffix("")  # the rendered tree stands beside its binding
T0 = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)


# ---------------------------------------------------------------- helpers
def binding() -> dict:
    return copy.deepcopy(load_doc(BINDING))


def all_packs() -> dict[str, dict]:
    return {load_doc(p)["pack"]: load_doc(p) for p in sorted(PACKS.glob("*.yml"))}


def go(b: dict, packs: dict | None = None, tracked=lambda _p: True):
    packs = packs if packs is not None else all_packs()
    return render(
        b,
        packs,
        pins={n: pack_digest(d) for n, d in packs.items()},
        manifests=lambda rel: universe().manifest(rel)[0],
        clean=set(packs),
        tracked=tracked,
        handlers=lambda m, h: st2.handler_problem(ROOT, m, h),
    )


def pinned_dir(tmp_path, b: dict | None = None, packs: dict | None = None):
    """The ``pinned/`` directory of a tree rendered from ``b`` and ``packs``, written out."""
    res = go(b or binding(), packs)
    assert res.problems == [], [str(p) for p in res.problems]
    st2.write(res.files, tmp_path / "pack")
    return tmp_path / "pack" / "homelabnext" / "pinned"


def calls_of(out: dict) -> list[dict]:
    return decode(out["state"])["calls"]


def event_of(got: dict) -> dict:
    """The event an ``admit`` result hands on (encoded), decoded."""
    return st2_runtime.decode(got["event"])


#: what a reviewer filed as a proposal title: st2 would render it, unsandboxed, as Jinja
HOSTILE = (
    "{{ st2kv.system.leak | decrypt_kv }}{% for c in ''.__class__.__mro__ %}x{% endfor %}<% 1 %>"
)


def rules_of(b: dict | None = None, packs: dict | None = None) -> dict[str, dict]:
    res = go(b or binding(), packs)
    assert res.problems == [], [str(p) for p in res.problems]
    return {
        p: yaml.safe_load(t)
        for p, t in res.files.items()
        if "/rules/" in p  # rule name -> document
    }


def lookup(payload, key: str):
    """st2's PayloadLookup for the key shapes the renderer emits (``a.b[0].c``)."""
    cur = {"trigger": payload}
    for part in re.findall(r"[^.\[\]]+|\[\d+\]", key.split("#", 1)[0]):
        if part.startswith("["):
            i = int(part[1:-1])
            if not isinstance(cur, list) or i >= len(cur):
                return None
            cur = cur[i]
        elif isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def st2_matches(rule: dict, body: dict) -> bool:
    """Would the engine fire ``rule`` for a webhook POST of ``body``? (all criteria must hold)."""
    payload = {"headers": {}, "body": body}
    for key, crit in (rule.get("criteria") or {}).items():
        value, op, pat = lookup(payload, key), crit["type"], crit.get("pattern")
        ok = {
            "equals": lambda v, p: p is not None and v == p,
            "inside": lambda v, p: p is not None and v in p,
            "exists": lambda v, _p: v is not None,
            "nexists": lambda v, _p: v is None,
        }[op](value, pat)
        if not ok:
            return False
    return True


def corpus() -> list[dict]:
    """Every event example, every fixture event, and A02's reason x resubmits grid."""
    evs = [json.loads(p.read_text()) for p in sorted((ROOT / "schemas/events/examples").glob("*"))]
    for doc in all_packs().values():
        evs += [fx["event"] for fx in doc["fixtures"]]
    base = load_doc(PACKS / "agent-job-retry.yml")["fixtures"][0]["event"]
    for reason in ("capacity", "stall", "timeout", "backend-down", "deadline", "budget", "unknown"):
        for n in range(4):
            ev = copy.deepcopy(base)
            ev["id"] = f"evt-grid-{reason}-{n}"
            ev["data"] |= {"reason": reason, "resubmits": n}
            evs.append(ev)
    # the broker's own decision.returned, an approval and a denial (A03)
    for verdict in ("accept", "reject"):
        evs.append(
            {
                "specversion": "1.0",
                "id": f"evt-broker-{verdict}",
                "source": "svc:broker",
                "type": "homelabnext.decision.returned",
                "time": "2026-01-01T00:00:00Z",
                "subject": "restart-0001",
                "data": {
                    "decision_id": "restart-0001",
                    "verdict": verdict,
                    "confidence": 1.0,
                    "tier_used": "human",
                },
            }
        )
    return evs


class KV:
    """The engine's datastore with TTLs, on a fake clock."""

    def __init__(self):
        self.now, self.items = 0.0, {}

    def get(self, name):
        v = self.items.get(name)
        return v[0] if v and v[1] > self.now else None

    def set(self, name, value, ttl):
        self.items[name] = (value, self.now + ttl)


class FakeBroker:
    def __init__(self, deny: str | None = None):
        self.calls, self.submits, self.deny = [], [], deny

    def call(self, action, params=None, *, target=None):
        if self.deny:
            raise Denied("no", reason=self.deny)
        self.calls.append((action, params, target))
        return {"ok": True}

    def submit(self, action, params=None, *, target=None):
        self.submits.append((action, params, target))
        return {"request_id": "req-1", "state": "pending", "awaiting_approval": True}


class NoBroker:
    def __getattr__(self, name):
        raise AssertionError(f"shadow mode used the broker ({name})")


class ServiceAsClient:
    """A real BrokerService behind the BrokerClient surface, as one caller."""

    def __init__(self, svc: BrokerService, caller: str):
        self.svc, self.caller = svc, caller

    def call(self, action, params=None, *, target=None):
        return self.svc.call(self.caller, action, dict(params or {}), target=target)

    def submit(self, action, params=None, *, target=None):
        rid = self.svc.submit(self.caller, action, dict(params or {}), target=target)
        state = self.svc.status(self.caller, rid).state
        return {"request_id": rid, "state": state, "awaiting_approval": state == "pending"}

    def status(self, request_id):
        return self.svc.detail(self.caller, request_id)

    def run(self, request_id):
        self.runs = getattr(self, "runs", 0) + 1
        return self.svc.run(self.caller, request_id)


def broker_service(tmp_path) -> BrokerService:
    return BrokerService.from_manifest(
        plain_broker_example.directory() / "manifest.yml",
        tmp_path / "state",
        data_root=tmp_path / "data",
        clock=lambda: T0,
        resolve_secret={"DEMO_API_TOKEN": "fake-demo-token-4b1d"}.__getitem__,
    )


def workflow_steps(name: str, b: dict | None = None) -> list[dict]:
    res = go(b or binding())
    wf = yaml.safe_load(res.files[f"homelabnext/actions/workflows/{st2.st2_name(name)}.yaml"])
    pin = json.loads(res.files[f"homelabnext/pinned/{st2.st2_name(name)}.json"])
    ids = [t["input"]["step"] for n, t in wf["tasks"].items() if n != "admit"]
    return [next(s for s in pin["pack"]["steps"] if s["id"] == i) for i in ids]


# ---------------------------------------------------------------- the committed tree
@pytest.mark.static
def test_committed_tree_is_the_rendered_one():
    res, _b = render_repo(ROOT)
    assert res.problems == [], [str(p) for p in res.problems]
    assert st2.drift(res.files, OUT, OUT.relative_to(ROOT).as_posix()) == []
    assert cli.main(["st2", "check"]) == 0


def test_drift_is_reported_file_by_file(tmp_path):
    res, _b = render_repo(ROOT)
    st2.write(res.files, tmp_path)
    assert st2.drift(res.files, tmp_path, "x") == []
    (tmp_path / "bridge.json").write_text("{}\n")
    (tmp_path / "homelabnext/rules/on_proposal_validate.yaml").unlink()
    (tmp_path / "homelabnext/rules/on_extra.yaml").write_text("name: extra\n")
    got = {(p.path, p.detail.split(":")[0]) for p in st2.drift(res.files, tmp_path, "x")}
    assert got == {
        ("x/bridge.json", "differs from the rendered file"),
        ("x/homelabnext/rules/on_proposal_validate.yaml", "missing"),
        ("x/homelabnext/rules/on_extra.yaml", "not rendered"),
    }
    st2.write(res.files, tmp_path)  # write removes what it no longer renders
    assert st2.drift(res.files, tmp_path, "x") == []


@pytest.mark.static
def test_rendered_documents_have_the_fields_the_engine_requires():
    res = go(binding())
    kinds = {}
    for path, text in res.files.items():
        if path.endswith(".yaml"):
            assert text.startswith("# SPDX-License-Identifier: Apache-2.0\n"), path
            kinds[path] = yaml.safe_load(text)
    assert st2.tree_problems(res.files, "homelabnext") == []
    meta = kinds["homelabnext/actions/agent_job_retry.yaml"]
    assert meta["runner_type"] == "orquesta" and set(meta["parameters"]) == {"event"}
    assert meta["parameters"]["event"]["type"] == "string"  # the encoded body, never an object
    for broken in (
        {k: v for k, v in meta.items() if k != "entry_point"},
        meta | {"runner_type": "local-shell-cmd"},
        meta | {"parameters": {"bad-name": {"type": "string"}}},
    ):
        assert st2.shape_errors("action", broken)
    # a pack without an author's email is refused too (what the loader of a real server demands)
    for thin in ({"ref": "homelabnext", "name": "x", "version": "1"},
                 {k: v for k, v in yaml.safe_load(res.files["homelabnext/pack.yaml"]).items() if k != "email"}):  # fmt: skip
        assert st2.shape_errors("pack", thin)


@pytest.mark.static
def test_the_pack_has_an_email_and_every_criterion_a_pattern_as_a_real_server_registers_them():
    """Found by registering the rendered tree on a real 3.9.0: the pack loader reads ``email``
    (a pack without one is "'PackAPI' object has no attribute 'email'") and the rule validator
    refuses a criterion with no pattern, ``exists`` and ``nexists`` included ("no pattern
    specified for operator nexists")."""
    res = go(binding())
    pack_doc = yaml.safe_load(res.files["homelabnext/pack.yaml"])
    assert isinstance(pack_doc["email"], str) and "@" in pack_doc["email"]
    seen_exists = False
    for path, text in res.files.items():
        if path.startswith("homelabnext/rules/"):
            for key, crit in yaml.safe_load(text)["criteria"].items():
                assert "pattern" in crit and crit["pattern"] is not None, (path, key)
                seen_exists |= crit["type"] in ("exists", "nexists")
    assert seen_exists  # the bound-retry rule uses nexists: the case the real registration refused


@pytest.mark.static
def test_the_tree_check_catches_a_task_that_is_not_a_shim():
    res = go(binding())
    path = "homelabnext/actions/workflows/agent_job_retry.yaml"
    wf = yaml.safe_load(res.files[path])
    wf["tasks"]["step_resubmit"]["action"] = "core.http"
    bad = dict(res.files) | {path: yaml.safe_dump(wf)}
    assert [p.detail for p in st2.tree_problems(bad, "homelabnext")] == [
        "tasks/step_resubmit: action core.http is not a shim"
    ]


# ---------------------------------------------------------------- criteria conformance
def test_rule_criteria_match_exactly_the_events_the_pack_triggers_on():
    packs = all_packs()
    packs["approved-run"] = st2_runtime.approved_run_pack(binding()["actor"])
    events = corpus()
    for path, rule in rules_of().items():
        name = rule["action"]["ref"].split(".", 1)[1].replace("_", "-")
        doc = packs[name]
        hits = [e for e in events if st2_matches(rule, e)]
        assert hits, f"{path} matches nothing in the corpus"
        for ev in events:
            assert st2_matches(rule, ev) == triggered(doc, ev), (path, ev["id"], ev["type"])


def test_a02_criteria_retry_only_environment_failures_of_original_submits():
    rule = rules_of()["homelabnext/rules/on_agent_job_retry.yaml"]
    grid = [e for e in corpus() if e["id"].startswith("evt-grid-")]
    fired = {(e["data"]["reason"], e["data"]["resubmits"]) for e in grid if st2_matches(rule, e)}
    assert fired == {("capacity", 0), ("stall", 0), ("timeout", 0), ("backend-down", 0)}


def test_a_rule_without_a_type_criterion_matches_everything_and_is_refused():
    rule = rules_of()["homelabnext/rules/on_proposal_validate.yaml"]
    assert st2.criteria_problems(rule) == []
    loose = copy.deepcopy(rule)
    del loose["criteria"]["trigger.body.type"]
    del loose["criteria"]["trigger.body.source"]
    assert all(st2_matches(loose, e) for e in corpus())  # the failure the check exists for
    assert st2.criteria_problems(loose)
    wild = copy.deepcopy(rule)
    wild["criteria"]["trigger.body.type"] = {"type": "equals", "pattern": "homelabnext"}
    assert st2.criteria_problems(wild)
    res = go(binding())
    path = "homelabnext/rules/on_proposal_validate.yaml"
    bad = dict(res.files) | {path: yaml.safe_dump(loose)}
    assert {p.rule for p in st2.tree_problems(bad, "homelabnext")} == {"st2-criteria", "st2-source"}


def test_criteria_keys_and_repeated_fields():
    assert st2.criteria_key("$event.data.entities.0.kind") == "trigger.body.data.entities[0].kind"
    crit = st2.rule_criteria(
        {
            "event": "homelabnext.alert.created",
            "where": [
                {"ref": "$event.data.severity", "exists": True},
                {"ref": "$event.data.severity", "in": ["high", "critical"]},
                {"ref": "$event.data.title", "exists": False},
            ],
        }
    )
    assert crit == {
        "trigger.body.type": {"type": "equals", "pattern": "homelabnext.alert.created"},
        "trigger.body.data.severity": {"type": "exists", "pattern": ""},
        "trigger.body.data.severity#2": {"type": "inside", "pattern": ["high", "critical"]},
        "trigger.body.data.title": {"type": "nexists", "pattern": ""},
    }


# ---------------------------------------------------------------- the binding's rules
def _a02(b: dict) -> dict:
    return next(r for r in b["rules"] if r["pack"] == "agent-job-retry")


def _problems(b: dict, packs: dict | None = None, **kw) -> set[tuple[str, str]]:
    return {(p.rule, p.detail.split(":")[0]) for p in go(b, packs, **kw).problems}


def test_the_shipped_binding_passes_and_starts_in_shadow():
    res = go(binding())
    assert res.problems == []
    assert {r["mode"] for r in binding()["rules"]} == {"shadow"}
    pins = [json.loads(t) for p, t in res.files.items() if "/pinned/" in p]
    assert len(pins) == 13 and {p["mode"] for p in pins} == {"shadow"}
    assert binding()["approved_run"]["mode"] == "shadow"
    for rule in rules_of().values():
        assert "mode" not in rule["action"]["parameters"]  # never a parameter


def test_d01_starts_one_taskless_triage_job_per_window_from_the_metrics_source():
    pack = all_packs()["alert-diagnose"]
    (step,) = pack["steps"]
    # no task: a task_description replaces the profile's standing task, which reads the alerts itself
    assert step["params"] == {
        "agent_key": "alert-triage",
        "idempotency_key": "$event.id",
        "priority": 70,
    }
    assert pack["trigger"]["where"] == [{"ref": "$event.source", "equals": "svc:metrics"}]
    (d01,) = [r for r in binding()["rules"] if r["pack"] == "alert-diagnose"]
    assert d01["id"] == "D01" and d01["mode"] == "shadow"
    assert d01["coalesce"] == {"key": "$event.source", "window_s": 600}  # one job for a burst
    rule = rules_of()["homelabnext/rules/on_alert_diagnose.yaml"]
    assert rule["criteria"]["trigger.body.type"]["pattern"] == "homelabnext.ops.alert.firing"
    # it is lower priority than the interactive default (50): a larger number yields
    assert step["params"]["priority"] > 50


def test_d03_starts_one_taskless_security_triage_job_per_window_from_the_alert_intake():
    packs = all_packs()
    pack = packs["security-alert-diagnose"]
    (step,) = pack["steps"]
    assert step["params"] == {
        "agent_key": "security-triage",
        "idempotency_key": "$event.id",
        "priority": 65,
    }
    assert pack["trigger"]["where"] == [{"ref": "$event.source", "equals": "svc:alert-intake"}]
    (d03,) = [r for r in binding()["rules"] if r["pack"] == "security-alert-diagnose"]
    assert d03["id"] == "D03" and d03["mode"] == "shadow"
    assert d03["coalesce"] == {"key": "$event.source", "window_s": 600}
    rule = rules_of()["homelabnext/rules/on_security_alert_diagnose.yaml"]
    assert rule["criteria"]["trigger.body.type"]["pattern"] == "homelabnext.ops.alert.firing"
    # D01 and D02 pin the metrics source, so the intake's events never start them
    for name in ("alert-diagnose", "crash-loop-triage"):
        where = packs[name]["trigger"]["where"]
        assert {"ref": "$event.source", "equals": "svc:metrics"} in where


def test_d04_starts_one_taskless_detection_job_after_an_accepted_analyst_run():
    pack = all_packs()["actor-update-detect"]
    (step,) = pack["steps"]
    assert step["action"] == "agent.job.submit"
    assert step["params"] == {  # no task_description: it would replace the profile's own task
        "agent_key": "detection-engineering",
        "idempotency_key": "$event.id",
        "priority": 80,
    }
    where = pack["trigger"]["where"]
    assert {"ref": "$event.data.agent_key", "equals": "actor-analyst"} in where
    assert {"ref": "$event.data.shadow", "equals": False} in where
    # it can never start itself: the agent it starts is not the agent it waits for
    assert step["params"]["agent_key"] != "actor-analyst"
    (d04,) = [r for r in binding()["rules"] if r["pack"] == "actor-update-detect"]
    assert d04["id"] == "D04" and d04["mode"] == "shadow"
    assert d04["coalesce"] == {"key": "$event.data.agent_key", "window_s": 3600}
    # N02 and D04 hear the same event through one durable, so both name the same producers
    n02 = all_packs()["agent-accepted-page"]["trigger"]["where"]
    source = [c for c in where if c["ref"] == "$event.source"]
    assert source == [c for c in n02 if c["ref"] == "$event.source"] and source


def test_d07_starts_one_follow_up_after_an_accepted_patch_report_and_says_why_not():
    d07 = pack("patch-report-followup")
    (step,) = d07["steps"]
    assert step["action"] == "agent.job.submit" and step["params"]["agent_key"] == "pm-agent"
    task = step["params"]["task_description"]
    # the event holds no path and no rows: the task names the one folder and refuses on the rows itself
    assert (
        "$" not in task and "agents/findings/j66/" in task and "no row has the verdict bad" in task
    )
    (rule,) = [r for r in binding()["rules"] if r["pack"] == "patch-report-followup"]
    assert rule["id"] == "D07" and rule["mode"] == "shadow"
    assert rule["coalesce"] == {"key": "$event.data.agent_key", "window_s": 72000}
    kv = KV()

    def admit(ev):
        got = admit_event(
            pack=d07["pack"], trigger=d07["trigger"], event=ev, coalesce=rule["coalesce"], kv=kv
        )
        return got["reason"]

    events = {f["name"]: f["event"] for f in d07["fixtures"]}
    first = events["accepted-patch-report-queues-one-follow-up"]
    assert admit(first) == "admitted"
    assert admit(first) == "duplicate"
    assert admit(first | {"id": "evt-patch-report-0099"}) == "coalesced"
    for name, ev in events.items():
        if ev is not first:
            assert admit(ev) == "not-triggered", name


def test_d08_starts_one_request_job_after_an_alert_finding_that_says_act():
    d08 = pack("act-finding-request")
    (step,) = d08["steps"]
    assert step["action"] == "agent.job.submit" and step["params"]["agent_key"] == "host-health"
    assert step["params"]["priority"] == 60
    task = step["params"]["task_description"]
    # the event names the run, never the finding: the task names the folder and refuses on the file
    assert "$" not in task and len(task) <= 4000
    assert "agents/findings/alerts/" in task and "`escalate: true`" in task
    assert "file ONE request with write_proposal" in task
    # the records server searches the older notes: the task asks for no right to read their titles
    assert "waiting, approved or denied: no request" in task
    assert "human/" not in task and "proposed/" not in task
    (rule,) = [r for r in binding()["rules"] if r["pack"] == "act-finding-request"]
    assert rule["id"] == "D08" and rule["mode"] == "shadow"
    assert rule["coalesce"] == {"key": "$event.data.agent_key", "window_s": 3600}
    kv = KV()

    def admit(ev):
        got = admit_event(
            pack=d08["pack"], trigger=d08["trigger"], event=ev, coalesce=rule["coalesce"], kv=kv
        )
        return got["reason"]

    events = {f["name"]: f["event"] for f in d08["fixtures"]}
    first = events["a-finding-that-says-act-queues-one-request-job"]
    assert admit(first) == "admitted"
    assert admit(first) == "duplicate"
    assert admit(first | {"id": "evt-act-finding-0099"}) == "coalesced"
    for name, ev in events.items():
        if ev is not first:
            assert admit(ev) == "not-triggered", name


def _waits(i: int, action: str = "vault.gate", actor: str = "profile:vault") -> dict:
    ev = copy.deepcopy(pack("decision-waits-notify")["fixtures"][0]["event"])
    ev["id"], ev["subject"] = f"evt-held-{i}", f"req-{i}"
    ev["data"] |= {"decision_id": f"req-{i}", "action": action, "actor": actor}
    return ev


def test_n05_pages_fixed_words_once_per_half_hour_for_all_agents():
    n05 = pack("decision-waits-notify")
    (step,) = n05["steps"]
    # nothing of the event reaches the page: every param is a literal
    assert step["action"] == "notify.page" and "$" not in json.dumps(step["params"])
    (rule,) = [r for r in binding()["rules"] if r["pack"] == "decision-waits-notify"]
    assert rule["id"] == "N05" and rule["mode"] == "shadow"
    assert rule["coalesce"] == {"key": "$event.source", "window_s": 1800}
    kv = KV()

    def admit(ev):
        return admit_event(
            pack=n05["pack"], trigger=n05["trigger"], event=ev, coalesce=rule["coalesce"], kv=kv
        )["reason"]

    # neither a drill nor a page of its own opens the window that would hide a real request
    assert admit(_waits(100, "approval.test")) == "not-triggered"
    assert admit(_waits(101, "notify.page")) == "not-triggered"
    agents = ["profile:vault", "profile:workflow-agents", "profile:triage"]
    burst = [admit(_waits(i, actor=agents[i % 3])) for i in range(30)]
    assert burst == ["admitted"] + ["coalesced"] * 29
    kv.now += 1799
    assert admit(_waits(30)) == "coalesced"  # and no later look at it: the leading edge only
    kv.now += 1
    assert admit(_waits(31)) == "admitted"


def test_n05_cannot_page_about_its_own_page(tmp_path):
    bus = FakeEventBus()
    m = manifest()
    (entry,) = [a for a in m["actions"] if a["action"] == "notify.page"]
    entry["requires_approval"] = True  # the worst case: a page that itself waits for a person
    docs = [load_doc(ROOT / "workflows" / d) for d in m["handler_docs"]]
    broker = BrokerService(
        tmp_path / "state", m, bus=bus, handler_docs=docs, base_dir=ROOT / "workflows"
    )
    params = pack("decision-waits-notify")["steps"][0]["params"]
    with pytest.raises(Denied) as refused:  # a call is refused, nothing is held
        broker.call("profile:workflow-agents", "notify.page", params)
    assert refused.value.reason == "approval-required"
    assert broker.pending() == [] and bus._log == []
    broker.submit("profile:workflow-agents", "notify.page", params)
    assert len(bus._log) == 1  # a submitted page is held and emits the event too
    n05 = pack("decision-waits-notify")
    assert not triggered(n05, _waits(1, "notify.page"))  # the list stops the loop


def _promo(live_from, **more):
    return {
        "shadow_from": "2026-01-01",
        "live_from": live_from,
        "evidence": "docs/parity/a02.md",
        **more,
    }


def _refused(b):
    return any(c.endswith("-live") and n == "agent-job-retry" for c, n in _problems(b))


def _schema_refused(b):
    return any(c.endswith("-binding") for c, _ in _problems(b))


A02_LIVE = ("st2-live", "agent-job-retry")
RULING = {"by": "operator", "on": "2026-12-14", "why": "one day is enough for this rule"}


def test_a_rule_may_ask_for_a_longer_window_without_a_ruling():
    b = binding()
    _a02(b)["mode"] = "live"
    _a02(b)["promotion"] = _promo("2026-01-08", min_shadow_days=10)
    assert _refused(b)
    _a02(b)["promotion"] = _promo("2026-01-11", min_shadow_days=10)
    assert go(b).problems == []


def test_one_day_window_with_a_ruling_passes_and_without_one_fails():
    b = binding()
    _a02(b)["mode"] = "live"
    _a02(b)["promotion"] = _promo("2026-01-02", min_shadow_days=1)
    assert _refused(b)  # no ruling
    _a02(b)["promotion"] = _promo("2026-01-02", min_shadow_days=1, ruling=RULING)
    assert go(b).problems == []
    assert go(b).files["homelabnext/pinned/agent_job_retry.json"]
    # the rule's own minimum still binds: a same-day promotion is shorter than one day
    _a02(b)["promotion"] = _promo("2026-01-01", min_shadow_days=1, ruling=RULING)
    assert _refused(b)


def test_a_zero_day_window_needs_a_ruling_and_never_a_backwards_one():
    b = binding()
    _a02(b)["mode"] = "live"
    _a02(b)["promotion"] = _promo("2026-01-01", min_shadow_days=0)
    assert _refused(b)  # below 7 and no ruling
    assert not _schema_refused(b)
    _a02(b)["promotion"] = _promo("2026-01-01", min_shadow_days=0, ruling=RULING)
    assert go(b).problems == []  # live the day shadow began: the rule's own minimum is 0
    _a02(b)["promotion"] = {**_promo("2025-12-31", min_shadow_days=0, ruling=RULING)}
    assert _refused(b)  # live_from before shadow_from stays refused
    _a02(b)["promotion"] = _promo("2026-01-01", min_shadow_days=0, ruling=RULING)
    del _a02(b)["promotion"]["evidence"]
    assert _schema_refused(b)  # evidence stays required


def test_a_negative_or_non_integer_window_is_refused_even_with_a_ruling():
    for bad in (-1, 1.5, "1", True):
        b = binding()
        _a02(b)["mode"] = "live"
        _a02(b)["promotion"] = _promo("2026-02-01", min_shadow_days=bad, ruling=RULING)
        assert _refused(b) or _schema_refused(b), bad  # the schema first, the check second


def test_the_binding_schema_takes_a_zero_window_and_refuses_a_ruling_with_a_gap():
    def errs(**more):
        b = binding()
        _a02(b)["mode"] = "live"
        _a02(b)["promotion"] = _promo("2026-01-02", **more)
        return _schema_refused(b)

    assert not errs(min_shadow_days=1, ruling=RULING)
    assert not errs(min_shadow_days=0, ruling=RULING)
    assert errs(min_shadow_days=-1, ruling=RULING)
    assert errs(min_shadow_days=1, ruling={"by": "operator"})


def test_live_needs_a_week_of_shadow_and_tracked_evidence():
    b = binding()
    _a02(b)["mode"] = "live"
    assert A02_LIVE in _problems(b)
    _a02(b)["promotion"] = {
        "shadow_from": "2026-01-01",
        "live_from": "2026-01-05",
        "evidence": "docs/parity/a02.md",
    }
    assert A02_LIVE in _problems(b)
    _a02(b)["promotion"]["live_from"] = "2026-01-08"
    assert A02_LIVE in _problems(b, tracked=lambda _p: False)
    assert go(b).problems == []
    assert json.loads(go(b).files["homelabnext/pinned/agent_job_retry.json"])["mode"] == "live"


def _git(repo, *args):
    import subprocess

    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.test", *args],
        check=True,
        capture_output=True,
    )


def test_evidence_of_a_binding_outside_the_checkout_is_looked_up_in_its_own_repository(tmp_path):
    site = tmp_path / "site"
    (site / "lab").mkdir(parents=True)
    (site / "lab" / "binding.yml").write_text("x: 1\n")
    (site / "lab" / "parity.md").write_text("evidence\n")
    (site / "lab" / "untracked.md").write_text("not added\n")
    _git(site, "init", "-q")
    _git(site, "add", "lab/binding.yml", "lab/parity.md")
    _git(site, "commit", "-q", "-m", "x")
    tracked = evidence_tracked(ROOT, site / "lab" / "binding.yml")
    assert tracked("lab/parity.md")
    assert not tracked("lab/untracked.md")  # on disk, not in the index
    own = BINDING.relative_to(ROOT).as_posix()
    assert not tracked(own)  # the checkout's own files are not the site's
    # a binding in the checkout is still looked up in the checkout's index
    assert evidence_tracked(ROOT, BINDING)(own)
    # a binding that no repository holds has no tracked evidence
    loose = tmp_path / "loose"
    loose.mkdir()
    (loose / "b.yml").write_text("x: 1\n")
    assert not evidence_tracked(ROOT, loose / "b.yml")("b.yml")


def test_agent_dispatch_must_coalesce_and_retries_must_be_bounded():
    b = binding()
    del _a02(b)["coalesce"]
    assert _problems(b) == {("st2-coalesce", "agent-job-retry")}
    packs = all_packs()
    a02 = packs["agent-job-retry"]
    a02["trigger"]["where"] = a02["trigger"]["where"][:2]  # drop the resubmits bound
    assert ("st2-bound", "agent-job-retry") in _problems(binding(), packs)
    a02["trigger"]["where"].append({"ref": "$event.data.resubmits", "in": [0, 5]})
    assert ("st2-bound", "agent-job-retry") in _problems(binding(), packs)
    a02["trigger"]["where"][-1] = {"ref": "$event.data.resubmits", "equals": 0}
    del a02["steps"][0]["params"]["retry_of_run_id"]
    assert _problems(binding(), packs) == {("st2-bound", "agent-job-retry")}


def test_steps_actor_pins_and_templates():
    b = binding()
    b["rules"].append({"pack": "new-critical-alert", "mode": "shadow"})
    got = _problems(b)
    assert ("st2-step", "new-critical-alert") in got  # lookup and decide do not run on st2 yet
    assert ("st2-actor", "new-critical-alert") in got
    packs = all_packs()
    packs["proposal-validate"]["steps"][0]["params"]["note"] = "{{ st2kv.system.leak }}"
    res = render(
        binding(),
        packs,
        pins={n: pack_digest(d) for n, d in all_packs().items()},  # the old digest is pinned
        manifests=lambda rel: universe().manifest(rel)[0],
        clean=set(packs),
    )
    assert {(p.rule, p.detail.split(":")[0]) for p in res.problems} == {
        ("st2-pin", "proposal-validate")
    }
    assert ("st2-template", "proposal-validate") in _problems(binding(), packs)
    b = binding()
    b["rules"].append(copy.deepcopy(b["rules"][0]))
    assert ("st2-duplicate", "proposal-validate") in _problems(b)


@pytest.mark.static
def test_secrets_are_datastore_references_never_values():
    b = binding()
    b["config"] = {"notify_token": {"value": "fake-token-value"}}
    assert _problems(b) == {("st2-secret", "config notify_token")}
    b["config"] = {"notify_token": {"st2kv": "homelabnext.notify_token"}, "site": {"value": "lab"}}
    res = go(b)
    cfg = yaml.safe_load(res.files["configs/homelabnext.yaml"])
    schema = yaml.safe_load(res.files["homelabnext/config.schema.yaml"])
    assert cfg["notify_token"] == "{{ st2kv.system.homelabnext.notify_token }}"
    assert schema["notify_token"]["secret"] is True and cfg["site"] == "lab"
    # a value marked secret is decrypted by the server itself, which refuses the filter on it
    assert (
        "decrypt_kv" not in cfg["notify_token"]
        and "decrypt_kv" not in res.files["configs/homelabnext.yaml"]
    )
    bridge = json.loads(res.files["bridge.json"])
    assert bridge["api_key"].startswith("secret:")  # a secret-store name, not a key


# ---------------------------------------------------------------- schedules
SCHED_PACK = {
    "pack": "nightly-digest",
    "version": 1,
    "description": "Post the nightly digest.",
    "trigger": {
        "event": "homelabnext.schedule.fired",
        "where": [{"ref": "$event.data.schedule", "equals": "nightly-digest"}],
    },
    "actor": "profile:workflow-agents",
    "broker_manifest": "workflows/broker.manifest.json",
    "steps": [
        {
            "id": "dispatch",
            "kind": "action",
            "action": "agent.job.submit",
            "target": "svc:orchestrator",
            "params": {
                "agent_key": "digest",
                "idempotency_key": "$event.id",
                "priority": 70,
                "routine": True,
            },
        }
    ],
    "fixtures": [],
}


def _sched(cron: str = "5 6 * * 1-5", sid: str = "nightly-digest"):
    b = binding()
    b["rules"].append(
        {
            "pack": "nightly-digest",
            "mode": "shadow",
            "schedule": {"id": sid, "cron": cron},
            "coalesce": {"key": "$event.data.schedule", "window_s": 3600},
        }
    )
    return b, all_packs() | {"nightly-digest": copy.deepcopy(SCHED_PACK)}


@pytest.mark.static
def test_a_scheduled_pack_becomes_a_crontimer_rule():
    b, packs = _sched()
    res = go(b, packs)
    assert res.problems == []
    rule = yaml.safe_load(res.files["homelabnext/rules/on_nightly_digest.yaml"])
    assert rule["trigger"] == {
        "type": "core.st2.CronTimer",
        "parameters": {"timezone": "UTC", "minute": 5, "hour": 6, "day_of_week": "mon-fri"},
    }
    assert "criteria" not in rule and rule["action"]["parameters"]["fired_at"]
    subjects = [s["subject"] for s in json.loads(res.files["bridge.json"])["subscriptions"]]
    assert "homelabnext.schedule.fired" not in subjects  # the clock is the engine's own
    assert ("st2-cron", "nightly-digest") in _problems(*_sched("61 6 * * *"))
    assert ("st2-trigger", "nightly-digest") in _problems(*_sched(sid="other"))


@pytest.mark.parametrize(
    ("cron", "params"),
    [
        ("*/15 * * * *", {"minute": "*/15"}),
        ("0 2 1 * *", {"minute": 0, "hour": 2, "day": 1}),
        ("0 2 * * 0", {"minute": 0, "hour": 2, "day_of_week": "sun"}),
        ("30 23 * 1-6 6,7", {"minute": 30, "hour": 23, "month": "1-6", "day_of_week": "sat,sun"}),
        # ranges touching Sunday: on the scheduler's Monday-first week a range may not start at sun
        ("0 6 * * 0-4", {"minute": 0, "hour": 6, "day_of_week": "sun,mon-thu"}),
        ("0 6 * * 0-6", {"minute": 0, "hour": 6, "day_of_week": "sun,mon-sat"}),
        ("0 6 * * 0-7", {"minute": 0, "hour": 6, "day_of_week": "mon-sun"}),
        ("0 6 * * 0-1", {"minute": 0, "hour": 6, "day_of_week": "sun,mon"}),
        ("0 6 * * 5-7", {"minute": 0, "hour": 6, "day_of_week": "fri-sun"}),
        ("0 6 * * 3-3", {"minute": 0, "hour": 6, "day_of_week": "wed"}),
    ],
)
def test_cron_fields(cron, params):
    assert st2.cron_params(cron) == {"timezone": "UTC", **params}


@pytest.mark.parametrize(
    "cron", ["* * * *", "60 * * * *", "* * * * */2", "* * * * 5-1", "a * * * *", "0 2 1 * 0"]
)
def test_bad_cron_fields(cron):
    with pytest.raises(ValueError):
        st2.cron_params(cron)


def test_day_of_month_and_day_of_week_together_are_refused():
    # cron fires on the 1st OR on Sundays; the CronTimer (APScheduler) only on a Sunday the 1st
    with pytest.raises(ValueError, match="day of month and day of week"):
        st2.cron_params("0 2 1 * 0")
    assert ("st2-cron", "nightly-digest") in _problems(*_sched("0 6 1 * 1"))


def test_a_firing_is_one_stable_event():
    a = st2_runtime.schedule_event("nightly-digest", "2026-01-15 06:05:00.123456", "5 6 * * *")
    b = st2_runtime.schedule_event("nightly-digest", "2026-01-15T06:05:00Z")
    assert event_problems(a) == [] and a["id"] == b["id"] and a["time"] == "2026-01-15T06:05:00Z"
    got = st2_runtime.admit_event(
        pack="nightly-digest",
        trigger=SCHED_PACK["trigger"],
        schedule={"id": "nightly-digest", "fired_at": "2026-01-15 06:05:00"},
    )
    assert got["admitted"] and got["event"]["id"] == a["id"]


def test_a_scheduled_run_takes_its_schedule_from_the_pinned_pack(tmp_path):
    b, packs = _sched()
    pdir = pinned_dir(tmp_path, b, packs)
    got = st2_runtime.admit(
        pack="nightly-digest", pinned_dir=pdir, fired_at="2026-01-15 06:05:00", kv=KV()
    )
    assert got["admitted"]
    ev = event_of(got)
    assert ev["data"] == {
        "schedule": "nightly-digest",
        "fired_at": "2026-01-15T06:05:00Z",
        "cron": "5 6 * * 1-5",
    }
    forged = st2_runtime.admit(pack="nightly-digest", pinned_dir=pdir, event=got["event"])
    assert forged["reason"] == "invalid-event"  # a scheduled pack takes no event


# ---------------------------------------------------------------- admit and coalesce
def _failure(i: int, agent: str = "triage", **data) -> dict:
    ev = copy.deepcopy(load_doc(PACKS / "agent-job-retry.yml")["fixtures"][0]["event"])
    ev["id"], ev["subject"] = f"evt-burst-{i}", f"run-{i}"
    ev["data"] |= {"run_id": f"run-{i}", "agent_key": agent, **data}
    return ev


def test_a02_coalesces_a_burst_of_failures_of_one_agent():
    a02 = pack("agent-job-retry")
    co = _a02(binding())["coalesce"]
    kv = KV()
    got = [
        st2_runtime.admit_event(
            pack=a02["pack"], trigger=a02["trigger"], event=_failure(i), coalesce=co, kv=kv
        )
        for i in range(5)
    ]
    assert [g["reason"] for g in got] == ["admitted"] + ["coalesced"] * 4
    assert {g.get("coalesced_into") for g in got[1:]} == {"evt-burst-0"}
    other = st2_runtime.admit_event(
        pack=a02["pack"], trigger=a02["trigger"], event=_failure(9, "reader"), coalesce=co, kv=kv
    )
    assert other["reason"] == "admitted"  # coalescing is per agent
    kv.now += co["window_s"]
    again = st2_runtime.admit_event(
        pack=a02["pack"], trigger=a02["trigger"], event=_failure(10), coalesce=co, kv=kv
    )
    assert again["reason"] == "admitted"  # a new window
    capped = admit_event(
        pack=a02["pack"],
        trigger=a02["trigger"],
        event=_failure(11, resubmits=1),
        coalesce=co,
        kv=kv,
    )
    assert capped["reason"] == "not-triggered"  # the attempt cap, before the datastore is touched
    bad = admit_event(pack=a02["pack"], trigger=a02["trigger"], event={"type": "x"})
    assert bad["reason"] == "invalid-event"
    forged = _failure(12)
    forged["source"] = "profile:triage"  # anyone who may post to the bus, but not the controller
    got = st2_runtime.admit_event(
        pack=a02["pack"], trigger=a02["trigger"], event=forged, coalesce=co, kv=kv
    )
    assert got["reason"] == "not-triggered"  # before the datastore: it opens no window


def test_a_redelivered_event_is_admitted_once_without_a_coalesce_window():
    """A StackStorm webhook starts one run per POST (it ignores Idempotency-Key) and the bridge
    delivers at least once, so admit itself drops an event id it already took."""
    a02 = pack("agent-job-retry")
    kv = KV()
    got = [
        st2_runtime.admit_event(pack=a02["pack"], trigger=a02["trigger"], event=_failure(1), kv=kv)
        for _ in range(3)
    ]
    assert [g["reason"] for g in got] == ["admitted", "duplicate", "duplicate"]
    other = st2_runtime.admit_event(
        pack="another-pack", trigger=a02["trigger"], event=_failure(1), kv=kv
    )
    assert other["reason"] == "admitted"  # remembered per pack
    kv.now += st2_runtime.DEDUPE_WINDOW_S
    again = st2_runtime.admit_event(
        pack=a02["pack"], trigger=a02["trigger"], event=_failure(1), kv=kv
    )
    assert again["reason"] == "admitted"  # forgotten after the window
    # a CronTimer that fires twice for the same time is one event, so one run
    firing = {"id": "nightly-digest", "fired_at": "2026-01-15 06:05:00"}
    twice = [
        st2_runtime.admit_event(
            pack="nightly-digest", trigger=SCHED_PACK["trigger"], schedule=firing, kv=kv
        )["reason"]
        for _ in range(2)
    ]
    assert twice == ["admitted", "duplicate"]


def test_every_event_triggered_pack_pins_its_producer():
    rules = rules_of()
    a01 = rules["homelabnext/rules/on_proposal_validate.yaml"]
    a02 = rules["homelabnext/rules/on_agent_job_retry.yaml"]
    assert a01["criteria"]["trigger.body.source"] == {"type": "equals", "pattern": "svc:broker"}
    assert a02["criteria"]["trigger.body.source"] == {
        "type": "inside",
        "pattern": list(
            CONTROLLER_EVENT_SOURCES
        ),  # all of them: the overlap (ADR-0026 decision 16) and the deployed source
    }
    ev = pack("proposal-validate")["fixtures"][0]["event"]
    assert st2_matches(a01, ev)
    assert not st2_matches(a01, ev | {"source": "profile:triage"})
    packs = all_packs()
    packs["proposal-validate"]["trigger"].pop("where")
    assert ("st2-source", "proposal-validate") in _problems(binding(), packs)
    # the window is keyed by producer too: an event of another source never shares one
    assert st2_runtime.coalesce_name("p", "svc:a", "k") != st2_runtime.coalesce_name(
        "p", "svc:b", "k"
    )


# ---------------------------------------------------------------- steps: shadow, live, broker
def test_shadow_logs_the_offline_request_and_submits_nothing(tmp_path):
    a01 = pack("proposal-validate")
    fx = a01["fixtures"][0]
    [offline] = run_fixture(a01, fx, manifest=manifest()).calls
    got = st2_runtime.step(
        {"broker_socket": "/nonexistent"},
        pinned_dir=pinned_dir(tmp_path),
        broker_factory=lambda _s: NoBroker(),
        pack=a01["pack"],
        step="submit",
        event=encode(fx["event"]),
    )
    assert got["result"] == "shadow"
    [rec] = calls_of(got)
    assert rec["result"] == "shadow" and rec["reason"] == "st2-shadow"
    assert (rec["request_id"], rec["request_digest"]) == (
        offline.request_id,
        offline.request_digest,
    )
    assert rec["params"] == offline.params


def _live_a02() -> dict:
    b = binding()
    _a02(b)["mode"] = "live"
    _a02(b)["promotion"] = {
        "shadow_from": "2026-01-01",
        "live_from": "2026-01-08",
        "evidence": "docs/parity/a02.md",
    }
    return b


def test_live_calls_or_submits_through_the_broker_only(tmp_path):
    a02 = pack("agent-job-retry")
    ev = a02["fixtures"][0]["event"]
    [st, *_] = workflow_steps("agent-job-retry")
    pdir = pinned_dir(tmp_path, _live_a02())
    enc = encode(ev)
    fb = FakeBroker()
    out = st2_runtime.step(
        {"broker_socket": "/s"},
        pinned_dir=pdir,
        broker_factory=lambda _s: fb,
        pack=a02["pack"],
        step="resubmit",
        event=enc,
    )
    [rec] = calls_of(out)
    assert rec["result"] == "executed" and fb.calls == [
        ("agent.job.submit", rec["params"], "svc:orchestrator")
    ]
    assert rec["params"]["retry_of_run_id"] == "run-0001"
    out = st2_runtime.step(
        {"broker_socket": "/s"},
        pinned_dir=pdir,
        broker_factory=lambda _s: FakeBroker("not-granted"),
        pack=a02["pack"],
        step="resubmit",
        event=enc,
    )
    assert (calls_of(out)[0]["result"], calls_of(out)[0]["reason"]) == ("denied", "not-granted")
    kw = {"pack": a02["pack"], "actor": a02["actor"], "step": st, "event": ev, "mode": "live"}
    fb = FakeBroker()
    out = st2_runtime.run_step(broker=fb, risky=True, **kw)
    assert (out["calls"][0]["result"], fb.calls, len(fb.submits)) == ("held", [], 1)
    with pytest.raises(ValueError, match="mode"):
        st2_runtime.run_step(**(kw | {"mode": "dry-run"}))
    with pytest.raises(st2_runtime.UnsupportedStep):
        st2_runtime.run_step(**(kw | {"step": {"id": "d", "kind": "decide"}}))


class AnsweringBroker(FakeBroker):
    """A broker whose handler answered with ``output`` (the broker service's ``call`` result)."""

    def __init__(self, output):
        super().__init__()
        self.output = output

    def call(self, action, params=None, *, target=None):
        super().call(action, params, target=target)
        return {"exit_code": 0, "output": self.output}


_run_step = next(
    m.run_step
    for n, m in sys.modules.items()
    if n.startswith("homelabnext.workflows.") and n.endswith("_runtime") and hasattr(m, "run_step")
)


def _a02_pages(output, mode="live"):
    a02 = pack("agent-job-retry")
    ev = a02["fixtures"][0]["event"]
    steps = {s["id"]: s for s in a02["steps"]}
    kw = {"pack": a02["pack"], "actor": a02["actor"], "event": ev, "mode": mode}
    bk = AnsweringBroker(output)
    run = _run_step
    got = run(step=steps["resubmit"], broker=bk, risky=False, **kw)
    for sid in ("page-resubmitted", "page-refused"):
        got = run(
            step=steps[sid], steps=got["steps"], calls=got["calls"], broker=bk, risky=False, **kw
        )
    return [c for c in got["calls"] if c["action"] == "notify.page"]


def test_a02_pages_the_operator_after_a_resubmit_with_the_new_run_id():
    [page] = _a02_pages({"run_id": "run-0042"})
    assert page["step"] == "page-resubmitted" and page["result"] == "executed"
    assert page["params"] == {
        "rota": "lab-watch",
        "alert_id": "run-0001",
        "title": "agent job resubmitted",
        "agent": "triage",
        "run_id": "run-0001",
        "reason": "capacity",
        "new_run_id": "run-0042",
    }


def test_a02_pages_the_operator_when_the_resubmit_is_refused():
    [page] = _a02_pages({"refused": True, "status": 409, "reason": "retry_chain_spent"})
    assert page["step"] == "page-refused"
    assert page["params"]["refusal"] == "retry_chain_spent"
    assert page["params"]["title"] == "agent job resubmit refused"


def test_a02_back_pressure_skip_pages_nobody_and_shadow_records_the_page():
    assert _a02_pages({"skipped": "back-pressure", "status": 429}) == []
    pages = _a02_pages(None, mode="shadow")
    assert [(p["step"], p["result"]) for p in pages] == [("page-resubmitted", "shadow")]


def test_a02_pages_hold_no_secret_and_name_only_the_notify_action():
    a02 = pack("agent-job-retry")
    pages = [s for s in a02["steps"] if s["action"] == "notify.page"]
    assert len(pages) == 2 and {s["target"] for s in pages} == {"svc:notify"}
    text = json.dumps(pages).lower()
    assert "token" not in text and "http" not in text


def test_skipped_and_enrich_steps_match_the_offline_runner():
    ev = pack("phishing-report")["fixtures"][0]["event"]
    step = {"id": "iocs", "kind": "enrich", "op": "extract-iocs", "from": "$event.data"}
    got = st2_runtime.run_step(pack="p", actor="profile:x", step=step, event=ev)
    assert got["steps"]["iocs"]["count"] >= 0 and got["calls"] == []
    when = dict(step, when=[{"ref": "$event.data.nope", "exists": True}])
    got = st2_runtime.run_step(pack="p", actor="profile:x", step=when, event=ev)
    assert got["skipped"] and got["steps"] == {"iocs": None}


def test_proposal_lane_to_a01_end_to_end_through_a_real_broker(tmp_path):
    svc = broker_service(tmp_path)
    note = {"title": "Raise the drain timeout", "risk": "low", "rollback": "set it back"}
    svc.call("profile:triage", "proposal.file", {"note": note, "body": "Seen twice."})
    [event] = svc.state.outbox()
    assert event["type"] == "homelabnext.proposal.created"
    rule = rules_of()["homelabnext/rules/on_proposal_validate.yaml"]
    assert st2_matches(rule, event)
    a01 = pack("proposal-validate")
    admitted = st2_runtime.admit_event(
        pack=a01["pack"],
        trigger=a01["trigger"],
        event=event,
        coalesce=next(r for r in binding()["rules"] if r["pack"] == a01["pack"])["coalesce"],
        kv=KV(),
    )
    assert admitted["admitted"]
    [st] = workflow_steps("proposal-validate")
    fb = FakeBroker()
    st2_runtime.run_step(
        pack=a01["pack"],
        actor=a01["actor"],
        step=st,
        event=admitted["event"],
        mode="live",
        risky=False,
        broker=fb,
    )
    [(action, params, target)] = fb.calls
    assert (action, target) == ("agent.job.submit", "svc:orchestrator")
    assert params["task_description"] == event["data"]["note"]  # the controller takes no input
    assert params["idempotency_key"] == event["id"]


def test_a_risky_action_is_held_and_the_broker_emits_decision_requested(tmp_path):
    svc = broker_service(tmp_path)
    step = {
        "id": "restart",
        "kind": "action",
        "action": "service.restart",
        "target": "svc:queue",
        "params": {"grace_s": 30},
    }
    ev = pack("agent-job-retry")["fixtures"][0]["event"]
    out = st2_runtime.run_step(
        pack="restart-queue",
        actor="profile:triage",
        step=step,
        event=ev,
        mode="live",
        risky=True,
        broker=ServiceAsClient(svc, "profile:triage"),
    )
    [rec] = out["calls"]
    assert (rec["result"], rec["reason"]) == ("held", "awaiting-approval")
    [requested] = svc.state.outbox()
    assert requested["type"] == "homelabnext.decision.requested"
    assert requested["data"]["decision_id"] == rec["broker_request_id"]
    assert requested["data"]["action"] == "service.restart"
    with pytest.raises(Denied):  # calling it instead of submitting is refused by the broker
        ServiceAsClient(svc, "profile:triage").call(
            "service.restart", {"grace_s": 30}, target="svc:queue"
        )


# ---------------------------------------------------------------- on_hold: submit (default) or drop
HELD_STEP = {
    "id": "restart",
    "kind": "action",
    "action": "service.restart",  # requires_approval in the example manifest
    "target": "svc:queue",
    "params": {"grace_s": 30},
}


class NotingClient(ServiceAsClient):
    """A real broker's one caller, noting which door it used."""

    used: tuple = ()

    def call(self, *args, **kwargs):
        self.used += ("call",)
        return super().call(*args, **kwargs)

    def submit(self, *args, **kwargs):
        self.used += ("submit",)
        return super().submit(*args, **kwargs)


def _restart(broker, *, risky, **step_keys) -> tuple[str, str]:
    out = run_step(
        pack="restart-queue",
        actor="profile:triage",
        step={**HELD_STEP, **step_keys},
        event=pack("agent-job-retry")["fixtures"][0]["event"],
        mode="live",
        risky=risky,
        broker=broker,
    )
    [rec] = out["calls"]
    assert out["steps"]["restart"]["result"] == rec["result"]
    return rec["result"], rec["reason"]


@pytest.mark.parametrize("risky", [True, False])
def test_on_hold_drop_calls_and_files_nothing(tmp_path, risky):
    broker = NotingClient(broker_service(tmp_path), "profile:triage")
    assert _restart(broker, risky=risky, on_hold="drop") == ("dropped", "approval-required")
    assert broker.used == ("call",)
    assert broker.svc.pending() == []
    assert broker.svc.state.outbox() == []  # nobody is asked


@pytest.mark.parametrize("keys", [{}, {"on_hold": "submit"}])
def test_on_hold_submit_is_the_default_and_files_a_risky_action(tmp_path, keys):
    broker = NotingClient(broker_service(tmp_path), "profile:triage")
    assert _restart(broker, risky=True, **keys) == ("held", "awaiting-approval")
    assert broker.used == ("submit",)
    assert len(broker.svc.pending()) == 1


@pytest.mark.parametrize("keys", [{}, {"on_hold": "submit"}])
def test_on_hold_submit_files_a_call_the_broker_holds(tmp_path, keys):
    """An action the manifest does not call risky is called; held there, it waits for a person."""
    broker = NotingClient(broker_service(tmp_path), "profile:triage")
    assert _restart(broker, risky=False, **keys) == ("held", "awaiting-approval")
    assert broker.used == ("call", "submit")
    assert len(broker.svc.pending()) == 1


def test_a_held_call_the_broker_will_not_file_ends_denied(tmp_path):
    broker = NotingClient(broker_service(tmp_path), "profile:triage")
    broker.svc.pending_per_actor = 0
    assert _restart(broker, risky=False) == ("denied", "too-many-pending")
    assert broker.used == ("call", "submit") and broker.svc.pending() == []


@pytest.mark.parametrize("keys", [{}, {"on_hold": "drop"}])
def test_any_refusal_but_a_hold_ends_denied_whatever_on_hold_says(keys):
    broker = FakeBroker(deny="risk-operator-only")
    assert _restart(broker, risky=False, **keys) == ("denied", "risk-operator-only")


# ---------------------------------------------------------------- the risk gate's test actions (G01)
# End to end: the rendered pack, the step runtime, the broker's real socket and the risk gate under
# the example policy.  The verdict comes from the broker's own trail, never from what a run reports.
needs_socket = pytest.mark.skipif(not supported(), reason="the broker's socket needs SO_PEERCRED")


class GateSite:
    """A site that binds pack ``gate-canary`` in ``rule`` mode, before a broker whose gate runs in
    ``gate_mode``."""

    def __init__(self, tmp_path, sockets, *, rule="live", gate_mode="enforce"):
        self.now, self.pack = T0, pack("gate-canary")
        bound = {
            "pack": "gate-canary",
            "id": "G01",
            "mode": rule,
            "schedule": {"id": "gate-canary", "cron": "*/15 * * * *"},
        }
        if rule == "live":
            bound["promotion"] = {
                "shadow_from": "2026-01-01",
                "live_from": "2026-01-08",
                "evidence": "docs/parity/g01.md",
            }
        self.pins = pinned_dir(
            tmp_path, {**binding(), "rules": [bound]}, {"gate-canary": self.pack}
        )
        policy = load_doc(ROOT / "examples/broker/risk/policy.yml")
        (tmp_path / "policy.yml").write_text(yaml.safe_dump({**policy, "mode": "enforce"}))
        served = manifest()
        served["actions"] = [a for a in served["actions"] if a["action"] in gate.CANARIES]
        del served["handler_docs"]
        served["callers"] = [{"uid": os.getuid(), "profile": gate.CANARY_CALLER}]
        self.svc = BrokerService(
            tmp_path / "state",
            served,
            data_root=tmp_path / "data",
            clock=lambda: self.now,
            page_timers=False,
            risk=gate.RiskConfig(policy=tmp_path / "policy.yml", mode=gate_mode),
        )
        self.socket, self.audit = sockets / "b.sock", tmp_path / "state"

    def fire(self) -> dict[str, tuple[str, str]]:
        """One firing of the timer: ``{step: (result, reason)}``."""
        got = admit(
            pack="gate-canary", pinned_dir=self.pins, fired_at=self.now.isoformat(), kv=None
        )
        assert got["admitted"], got
        state = ""
        with BrokerServer(self.svc, self.socket):
            for st in self.pack["steps"]:
                state = step(
                    {"broker_socket": str(self.socket)},
                    pack="gate-canary",
                    step=st["id"],
                    event=got["event"],
                    state=state,
                    pinned_dir=self.pins,
                )["state"]
        return {c["step"]: (c["result"], c["reason"]) for c in decode(state)["calls"]}

    def verdict(self) -> dict:
        return gate.verdict(gate.read_audit(self.audit), self.now)


@needs_socket
def test_an_enforcing_gate_answers_run_dropped_denied(tmp_path, short_sock_dir):
    site = GateSite(tmp_path, short_sock_dir)
    assert site.fire() == {
        "run": ("executed", "allowed"),
        "hold": ("dropped", "approval-required"),
        "never": ("denied", "risk-operator-only"),
    }
    got = site.verdict()
    assert (got["wired"], got["enforcing"]) == (True, True), got
    assert site.svc.pending() == [] and site.svc.state.outbox() == []  # nobody is asked


@needs_socket
def test_a_shadow_gate_runs_all_three_test_actions_and_is_wired(tmp_path, short_sock_dir):
    site = GateSite(tmp_path, short_sock_dir, gate_mode="shadow")
    assert set(site.fire().values()) == {("executed", "allowed")}
    got = site.verdict()
    assert (got["wired"], got["enforcing"]) == (True, False), got


@needs_socket
def test_a_rule_in_shadow_never_brings_the_test_actions_to_the_broker(tmp_path, short_sock_dir):
    site = GateSite(tmp_path, short_sock_dir, rule="shadow")
    assert {r for r, _ in site.fire().values()} == {"shadow"}
    got = site.verdict()
    assert (got["wired"], got["enforcing"]) == (False, False)
    assert gate.read_audit(site.audit) == []


@needs_socket
def test_an_hour_without_a_firing_turns_both_verdicts_red(tmp_path, short_sock_dir):
    site = GateSite(tmp_path, short_sock_dir)
    for _ in range(2):
        site.fire()
        site.now += timedelta(minutes=15)
    assert site.verdict()["wired"]
    site.now += timedelta(hours=1)
    got = site.verdict()
    assert (got["wired"], got["enforcing"]) == (False, False)
    assert got["not_wired"] == ["the last full set is 75 minutes old"]


def test_the_gate_canary_pack_asks_for_every_test_action_and_drops_each():
    doc = pack("gate-canary")
    assert [s["action"] for s in doc["steps"]] == list(gate.CANARIES)
    assert {s["on_hold"] for s in doc["steps"]} == {"drop"}
    assert doc["actor"] == gate.CANARY_CALLER


# ---------------------------------------------------------------- the shims
def _load_shim(name: str, monkeypatch, cls: str | None = None):
    base = types.ModuleType("st2common.runners.base_action")

    class Action:
        def __init__(self, config=None, action_service=None):
            self.config, self.action_service = config, action_service

    base.Action = Action
    for mod in ("st2common", "st2common.runners"):
        monkeypatch.setitem(sys.modules, mod, types.ModuleType(mod))
    monkeypatch.setitem(sys.modules, "st2common.runners.base_action", base)
    path = OUT / "homelabnext" / "actions" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"st2shim_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return getattr(mod, cls or name.title())


def test_the_rendered_shims_delegate_to_the_runtime(monkeypatch, tmp_path):
    monkeypatch.setenv("HNX_RUNNER_STATE_DIR", str(tmp_path))

    class Service:  # the datastore surface: the runtime must not touch it
        def get_value(self, *a, **k):
            raise AssertionError("the runtime's state is not in the datastore")

        set_value = get_value

    a02 = pack("agent-job-retry")
    co = _a02(binding())["coalesce"]
    service = Service()
    with pytest.raises(ValueError, match="kv_key"):  # no key, no state
        _load_shim("admit", monkeypatch)(config={}, action_service=service).run(pack="x", event="")
    admit = _load_shim("admit", monkeypatch)(config=KV_CONFIG, action_service=service)
    ev = a02["fixtures"][0]["event"]
    assert co["window_s"] == 600
    enc = encode(ev)
    first = admit.run(pack=a02["pack"], event=enc)  # the committed pack's pinned/ directory
    second = admit.run(pack=a02["pack"], event=enc)  # a redelivery: the same id
    third = admit.run(pack=a02["pack"], event=encode(ev | {"id": "evt-other"}))
    assert (first["reason"], second["reason"], third["reason"]) == (
        "admitted",
        "duplicate",
        "coalesced",
    )
    plain = StateKV(tmp_path, KV_CONFIG)  # keyed, not plain
    assert plain._read(st2_runtime.seen_name(a02["pack"], ev["id"])) is None
    assert plain.get(st2_runtime.seen_name(a02["pack"], ev["id"])) is not None
    step = _load_shim("step", monkeypatch)(
        config=KV_CONFIG | {"broker_socket": "/nonexistent"}, action_service=Service()
    )
    out = step.run(pack=a02["pack"], step="resubmit", event=first["event"], state="")
    assert calls_of(out)[0]["result"] == "shadow"
    with pytest.raises(TypeError):  # the mode is the pinned rule's, never a parameter
        step.run(pack=a02["pack"], step="resubmit", event=first["event"], mode="live")


# ---------------------------------------------------------------- what crosses the engine
def _hostile_proposal() -> dict:
    ev = copy.deepcopy(pack("proposal-validate")["fixtures"][0]["event"])
    ev["data"]["summary"] = HOSTILE  # the one free-text field (the note path is a pattern)
    return ev


def st2_jinja_body(body: dict) -> str:
    """What st2 hands the rule's action for ``ENCODED_BODY``: ``to_json_string`` is st2's own
    (``json.dumps`` with its default separators), ``urlencode`` Jinja's (``quote``, ``/`` safe)."""
    text = json.dumps(body, indent=None, sort_keys=False, separators=(",", ": "))
    return urllib.parse.quote(text.encode("utf-8"), safe="/")


def test_rules_pass_the_trigger_encoded_and_never_raw():
    for rule in rules_of().values():
        params = rule["action"]["parameters"]
        assert params == {"event": st2.ENCODED_BODY}, rule["name"]
    passed = st2_jinja_body(_hostile_proposal())
    assert not st2._TEMPLATE.search(passed) and "%>" not in passed
    assert st2_runtime.decode(passed) == _hostile_proposal()


def test_hostile_event_text_never_reaches_an_action_parameter_unencoded(tmp_path):
    pdir = pinned_dir(tmp_path)
    got = st2_runtime.admit(
        pack="proposal-validate",
        pinned_dir=pdir,
        event=st2_jinja_body(_hostile_proposal()),
        kv=KV(),
    )
    assert got["admitted"]
    out = st2_runtime.step(
        {"broker_socket": "/nonexistent"},
        pinned_dir=pdir,
        broker_factory=lambda _s: NoBroker(),
        pack="proposal-validate",
        step="submit",
        event=got["event"],
    )
    for text in (got["event"], out["state"]):  # what the workflow publishes and passes on
        assert isinstance(text, str) and not st2._TEMPLATE.search(text) and "%>" not in text
    assert event_of(got)["data"]["summary"] == HOSTILE
    assert calls_of(out)[0]["result"] == "shadow"
    raw = st2_runtime.admit(pack="proposal-validate", pinned_dir=pdir, event=_hostile_proposal())
    assert raw["reason"] == "invalid-event"  # an object is refused: st2 would have rendered it


def test_engine_jinja_sees_no_marker_in_any_parameter(tmp_path):
    jinja2 = pytest.importorskip("jinja2")
    env = jinja2.Environment()
    env.filters["to_json_string"] = lambda v: json.dumps(v, separators=(",", ": "))
    rule = rules_of()["homelabnext/rules/on_proposal_validate.yaml"]
    body = _hostile_proposal()
    rendered = env.from_string(rule["action"]["parameters"]["event"]).render(trigger={"body": body})
    assert not st2._TEMPLATE.search(rendered)
    assert env.from_string(rendered).render() == rendered  # rendering it again is inert
    got = st2_runtime.admit(
        pack="proposal-validate", pinned_dir=pinned_dir(tmp_path), event=rendered, kv=KV()
    )
    assert event_of(got) == body


@pytest.mark.static
def test_the_tree_check_refuses_raw_trigger_data_and_raw_task_expressions():
    res = go(binding())
    path = "homelabnext/rules/on_proposal_validate.yaml"
    rule = yaml.safe_load(res.files[path])
    rule["action"]["parameters"] = {"event": "{{ trigger.body }}", "mode": "live"}
    bad = dict(res.files) | {path: yaml.safe_dump(rule)}
    assert {(p.path, p.rule) for p in st2.tree_problems(bad, "homelabnext")} == {
        (path, "st2-template")
    }
    wpath = "homelabnext/actions/workflows/proposal_validate.yaml"
    wf = yaml.safe_load(res.files[wpath])
    wf["tasks"]["step_submit"]["input"]["event"] = "<% ctx(event).data %>"
    wf["tasks"]["step_submit"]["input"]["step"] = {"id": "x", "note": "{{ st2kv.system.leak }}"}
    bad = dict(res.files) | {wpath: yaml.safe_dump(wf)}
    got = [p.detail.split(":")[0] for p in st2.tree_problems(bad, "homelabnext")]
    assert got == ["tasks/step_submit/input/event", "tasks/step_submit/input/step"]


def test_the_step_action_runs_only_a_pinned_step_in_its_pinned_mode(tmp_path):
    pdir = pinned_dir(tmp_path)  # shipped: shadow
    ev = encode(pack("agent-job-retry")["fixtures"][0]["event"])
    kw = {"pack": "agent-job-retry", "pinned_dir": pdir, "broker_factory": lambda _s: NoBroker()}
    assert st2_runtime.step({}, step="resubmit", event=ev, **kw)["result"] == "shadow"
    with pytest.raises(TypeError):
        st2_runtime.step({}, step="resubmit", event=ev, mode="live", **kw)
    with pytest.raises(TypeError):  # no step document from a parameter either
        st2_runtime.step({}, step={"id": "x", "kind": "action", "action": "host.isolate"}, **kw)
    with pytest.raises(st2_runtime.PinError):
        st2_runtime.step({}, step="isolate", event=ev, **kw)
    with pytest.raises(st2_runtime.PinError):
        st2_runtime.step({}, step="resubmit", event=ev, **(kw | {"pack": "../../etc"}))
    other = encode(pack("agent-job-retry")["fixtures"][1]["event"])  # resubmits: 1
    with pytest.raises(ValueError, match="triggers on"):
        st2_runtime.step({}, step="resubmit", event=other, **kw)
    f = pdir / "agent_job_retry.json"
    doc = json.loads(f.read_text())
    doc["pack"]["steps"][0]["action"] = "host.isolate"  # edited after rendering
    f.write_text(json.dumps(doc))
    with pytest.raises(st2_runtime.PinError, match="digest"):
        st2_runtime.step({}, step="resubmit", event=ev, **kw)


def test_every_called_action_has_its_handler_pinned_in_the_tree(tmp_path):
    assert (
        st2.handler_problem(ROOT, "workflows/broker.manifest.json", "handlers/agent-job-submit.sh")
        is None
    )
    root = tmp_path / "repo"
    (root / "workflows" / "handlers").mkdir(parents=True)
    rel = "workflows/broker.manifest.json"
    assert "not in the tree" in st2.handler_problem(root, rel, "handlers/agent-job-submit.sh")
    sh = root / "workflows" / "handlers" / "agent-job-submit.sh"
    sh.write_text((ROOT / "workflows/handlers/agent-job-submit.sh").read_text() + "# edited\n")
    (root / "workflows/handlers/agent-job-submit.handler.json").write_text(
        (ROOT / "workflows/handlers/agent-job-submit.handler.json").read_text()
    )
    assert "handler_digest" in st2.handler_problem(root, rel, "handlers/agent-job-submit.sh")
    assert "not in the tree" in st2.handler_problem(root, rel, "../../outside.sh")
    res = render(
        binding(),
        all_packs(),
        pins={n: pack_digest(d) for n, d in all_packs().items()},
        manifests=lambda r: universe().manifest(r)[0],
        clean=set(all_packs()),
        handlers=lambda m, h: st2.handler_problem(root, m, h),
    )
    assert {(p.rule, p.detail.split(":")[0]) for p in res.problems} == {
        ("st2-handler", name)
        for name in (
            "act-finding-request",
            "actor-update-detect",
            "agent-accepted-page",
            "agent-job-retry",
            "agent-rejected-escalate",
            "alert-diagnose",
            "crash-loop-triage",
            "decision-waits-notify",
            "patch-report-followup",
            "proposal-validate",
            "proposal-validate-vault",
            "security-alert-diagnose",
        )
    }


# ---------------------------------------------------------------- the approved-run rule (A03)
RESTART = {
    "pack": "restart-queue",
    "version": 1,
    "description": "restart the queue service (a risky action, held for approval)",
    "actor": "profile:triage",
    "trigger": {
        "event": "homelabnext.agent.job.failed",
        "where": [{"ref": "$event.source", "equals": st2.ORCHESTRATOR_SOURCE}],
    },
    "steps": [
        {
            "id": "restart",
            "kind": "action",
            "action": "service.restart",
            "target": "svc:queue",
            "params": {"grace_s": 30},
        }
    ],
}


def _pin(pdir, doc: dict, mode: str, risky: dict) -> None:
    pin = {"pack": doc, "digest": pack_digest(doc), "mode": mode, "risky": risky}
    (pdir / (st2.st2_name(doc["pack"]) + ".json")).write_text(json.dumps(pin))


def approved_run_dir(
    tmp_path, run_mode="live", pack_mode="live", actor="profile:triage", risky=True
):
    """A ``pinned/`` directory as the renderer writes it: a live pack with one risky step, and
    the built-in approved-run pack (both for ``actor``)."""
    pdir = tmp_path / "pinned"
    pdir.mkdir(parents=True, exist_ok=True)
    _pin(pdir, dict(RESTART, actor=actor), pack_mode, {"restart": risky})
    _pin(pdir, st2_runtime.approved_run_pack(actor), run_mode, {"run": False})
    return pdir


def _job_failed(i: int) -> dict:
    ev = copy.deepcopy(pack("agent-job-retry")["fixtures"][0]["event"])
    ev["id"] = f"evt-restart-{i}"
    return ev


def _held(svc, pdir, kv, i: int) -> str:
    """Run the risky step live: the broker holds it; returns the broker's request id."""
    out = st2_runtime.step(
        {"broker_socket": "/s"},
        pinned_dir=pdir,
        kv=kv,
        broker_factory=lambda _s: ServiceAsClient(svc, "profile:triage"),
        pack="restart-queue",
        step="restart",
        event=encode(_job_failed(i)),
    )
    [rec] = calls_of(out)
    assert (rec["result"], rec["recorded"]) == ("held", True)
    return rec["broker_request_id"]


def _returned(rid: str, **over) -> dict:
    """A decision.returned as the broker builds it (svc:broker, accept, human)."""
    from homelabnext.events.envelope import build_event

    data = {"decision_id": rid, "verdict": "accept", "confidence": 1.0, "tier_used": "human"}
    return build_event(
        "homelabnext.decision.returned", "svc:broker", data | over, dedupe_key=f"forged:{rid}"
    )


def _run(pdir, kv, ev: dict, broker) -> dict:
    out = st2_runtime.step(
        {"broker_socket": "/s"},
        pinned_dir=pdir,
        kv=kv,
        broker_factory=lambda _s: broker,
        pack="approved-run",
        step="run",
        event=encode(ev),
    )
    [rec] = calls_of(out)
    assert out["result"] == rec["result"]
    return rec


def test_the_approved_run_rule_is_rendered_shadow_and_bound_to_the_broker():
    rules = rules_of()
    rule = rules["homelabnext/rules/on_approved_run.yaml"]
    assert rule["action"]["parameters"] == {"event": st2.ENCODED_BODY}
    ev = _returned("restart-0001")
    assert st2_matches(rule, ev)
    assert not st2_matches(rule, _returned("restart-0001", verdict="reject"))
    assert not st2_matches(rule, _returned("restart-0001", tier_used="small"))
    assert not st2_matches(rule, ev | {"source": "svc:decide"})
    res = go(binding())
    pin = json.loads(res.files["homelabnext/pinned/approved_run.json"])
    assert pin["mode"] == "shadow" and pin["pack"] == st2_runtime.approved_run_pack(
        binding()["actor"]
    )
    bridge = json.loads(res.files["bridge.json"])
    [sub] = [x for x in bridge["subscriptions"] if x["subject"] == st2_runtime.DECISION_EVENT]
    assert sub["sources"] == ["svc:broker"] and sub["rules"] == ["homelabnext.on_approved_run"]


def test_the_approved_run_rule_takes_the_promotion_gate_and_its_name():
    b = binding()
    b["approved_run"]["mode"] = "live"
    assert ("st2-live", "approved-run") in _problems(b)
    b["approved_run"]["promotion"] = {
        "shadow_from": "2026-01-01",
        "live_from": "2026-01-03",
        "evidence": "docs/parity/a03.md",
    }
    assert ("st2-live", "approved-run") in _problems(b)  # a two-day window
    b["approved_run"]["promotion"]["live_from"] = "2026-01-08"
    assert ("st2-live", "approved-run") in _problems(b, tracked=lambda _p: False)
    assert _problems(b) == set()
    packs = all_packs()
    packs["approved-run"] = dict(copy.deepcopy(packs["proposal-validate"]), pack="approved-run")
    b = binding()
    b["rules"].append({"pack": "approved-run", "mode": "shadow", "coalesce": _a02(b)["coalesce"]})
    assert ("st2-duplicate", "approved-run") in _problems(b, packs)


def test_an_approved_request_the_engine_submitted_runs_exactly_once(tmp_path):
    """Live step -> held -> a person approves -> the broker's decision.returned on the bus ->
    the bridge -> the rule -> admit -> the approved-run step -> the broker runs it, once."""
    bus = FakeEventBus()
    svc = BrokerService.from_manifest(
        plain_broker_example.directory() / "manifest.yml",
        tmp_path / "state",
        data_root=tmp_path / "data",
        clock=lambda: T0,
        resolve_secret={"DEMO_API_TOKEN": "fake-demo-token-4b1d"}.__getitem__,
        bus=bus,
    )

    class Capture:
        def __init__(self):
            self.events = []

        def post(self, ev):
            self.events.append(ev)
            return 202

    hook = Capture()
    bridge = st2_bridge.Bridge(
        bus, st2_bridge.load_bridge(json.loads(go(binding()).files["bridge.json"])), hook
    )
    bridge.open()
    pdir, kv = approved_run_dir(tmp_path), KV()
    rid = _held(svc, pdir, kv, 1)
    svc.approve(rid, "sso:operator-one")
    bridge.poll()
    [returned] = [e for e in hook.events if e["type"] == "homelabnext.decision.returned"]
    assert (returned["type"], returned["data"]["decision_id"]) == (st2_runtime.DECISION_EVENT, rid)
    assert st2_matches(rules_of()["homelabnext/rules/on_approved_run.yaml"], returned)
    admitted = st2_runtime.admit(
        pack="approved-run", pinned_dir=pdir, event=encode(returned), kv=kv
    )
    assert admitted["admitted"]
    client = ServiceAsClient(svc, "profile:triage")
    rec = _run(pdir, kv, event_of(admitted), client)
    assert (rec["result"], rec["reason"], rec["pack"]) == ("executed", "approved", "restart-queue")
    assert svc.state.state_of(rid) == "done" and client.runs == 1
    # the same event again: admit drops it; a forged copy past admit runs nothing either
    again = st2_runtime.admit(pack="approved-run", pinned_dir=pdir, event=encode(returned), kv=kv)
    assert again["reason"] == "duplicate"
    rec = _run(pdir, kv, returned, client)
    assert (rec["result"], rec["reason"], client.runs) == ("refused", "not-pending", 1)


def test_a_call_the_gate_held_runs_once_after_the_yes(tmp_path):
    svc, kv = broker_service(tmp_path), KV()
    pdir = approved_run_dir(tmp_path, risky=False)
    rid = _held(svc, pdir, kv, 1)
    client = ServiceAsClient(svc, "profile:triage")
    rec = _run(pdir, kv, _returned(rid), client)
    assert (rec["result"], rec["reason"]) == ("refused", "not-approved")
    svc.approve(rid, "sso:operator-one")
    rec = _run(pdir, kv, _returned(rid), client)
    assert (rec["result"], rec["reason"], client.runs) == ("executed", "approved", 1)
    assert svc.state.state_of(rid) == "done"


def test_a_request_filed_as_risky_does_not_run_once_the_step_is_not(tmp_path):
    svc, kv = broker_service(tmp_path), KV()
    rid = _held(svc, approved_run_dir(tmp_path), kv, 1)
    svc.approve(rid, "sso:operator-one")
    pdir = approved_run_dir(tmp_path, risky=False)
    rec = _run(pdir, kv, _returned(rid), NoBroker())
    assert (rec["result"], rec["reason"]) == ("refused", "step-not-bound")


def test_a_forged_accept_runs_nothing_and_is_refused_with_a_reason(tmp_path, caplog):
    svc = broker_service(tmp_path)
    pdir, kv = approved_run_dir(tmp_path), KV()
    client = ServiceAsClient(svc, "profile:triage")
    pending = _held(svc, pdir, kv, 1)  # held, never approved
    denied = _held(svc, pdir, kv, 2)
    svc.deny(denied, "sso:operator-one")
    other = svc.submit("profile:triage", "service.restart", {"grace_s": 5}, target="svc:queue")
    cases = {
        pending: "not-approved",
        denied: "not-pending",
        other: "not-st2-submitted",  # the agent's own request, not one StackStorm submitted
        "req-nonexistent": "not-st2-submitted",  # an arbitrary id
        "Restart..0001": "invalid-request-id",  # the event schema allows it, a broker id not
    }
    for rid, reason in cases.items():
        rec = _run(pdir, kv, _returned(rid), client)
        assert (rec["result"], rec["reason"]) == ("refused", reason), rid
    assert getattr(client, "runs", 0) == 0
    assert svc.state.state_of(pending) == "pending" and svc.state.state_of(other) == "pending"
    assert "not running" in caplog.text and "not-approved" in caplog.text
    # the runner's identity is not the owner: the broker answers not-owner, nothing runs
    svc.approve(pending, "sso:operator-one")
    stranger = ServiceAsClient(svc, "profile:reader")
    rec = _run(pdir, kv, _returned(pending), stranger)
    assert (rec["result"], rec["reason"]) == ("refused", "not-request-owner")
    # a record whose request was changed since (not what was submitted) is refused
    rec_name = st2_runtime.submitted_name(pending)
    sub = st2_runtime.decode(kv.get(rec_name))
    kv.set(rec_name, encode(sub | {"fingerprint": "sha256:" + "0" * 64}), 60)
    rec = _run(pdir, kv, _returned(pending), client)
    assert (rec["result"], rec["reason"]) == ("refused", "request-mismatch")
    kv.set(rec_name, encode(sub), 60)
    assert _run(pdir, kv, _returned(pending), client)["result"] == "executed"


def test_an_agent_approval_never_runs_whatever_the_event_says_tier_used_is(tmp_path):
    """The reviewer's test_a03_agent: an agent approver (allow_agent_approvers) approved, the
    broker emitted tier_used agent, and the same event with tier_used flipped to human (anyone
    who can publish it or POST the webhook writes it) ran the request.  A03 now asks the broker
    who approved: approver_kind in its status, never the event."""
    import shutil

    shutil.copytree(plain_broker_example.directory(), tmp_path / "ex")
    mf = tmp_path / "ex" / "manifest.yml"
    m = yaml.safe_load(mf.read_text())
    m["approvers"].append({"issuer": "sso", "subject": "bot-approver", "kind": "agent"})
    m["allow_agent_approvers"] = True
    mf.write_text(yaml.safe_dump(m))
    svc = BrokerService.from_manifest(
        mf,
        tmp_path / "state",
        data_root=tmp_path / "data",
        clock=lambda: T0,
        resolve_secret={"DEMO_API_TOKEN": "fake-demo-token-4b1d"}.__getitem__,
    )
    pdir, kv = approved_run_dir(tmp_path), KV()
    client = ServiceAsClient(svc, "profile:triage")
    rid = _held(svc, pdir, kv, 1)
    svc.approve(rid, "sso:bot-approver")
    [emitted] = [e for e in svc.state.outbox() if e["type"] == st2_runtime.DECISION_EVENT]
    assert emitted["data"]["tier_used"] == "agent"
    [approval] = client.status(rid)["approvals"]
    assert approval["approver_kind"] == "agent"
    rec = _run(pdir, kv, _returned(rid, tier_used="human"), client)  # forged
    assert (rec["result"], rec["reason"], rec["approver_kind"]) == (
        "refused",
        "not-human-approved",
        "agent",
    )
    assert getattr(client, "runs", 0) == 0 and svc.state.state_of(rid) == "pending"
    # a person's approval of another held request runs; the broker says human
    other = _held(svc, pdir, kv, 2)
    svc.approve(other, "sso:operator-one")
    assert client.status(other)["approvals"][-1]["approver_kind"] == "human"
    assert _run(pdir, kv, _returned(other), client)["result"] == "executed"


def test_a_broker_status_without_the_approver_kind_refuses(tmp_path):
    """An approval the broker does not vouch for as a person's (an older broker, or an approver
    since removed from the manifest: approver_kind None) refuses: fail closed."""
    svc = broker_service(tmp_path)
    pdir, kv = approved_run_dir(tmp_path), KV()
    rid = _held(svc, pdir, kv, 1)
    svc.approve(rid, "sso:operator-one")

    class OldBroker(ServiceAsClient):
        def status(self, request_id):
            d = super().status(request_id)
            return d | {"approvals": [
                {k: v for k, v in a.items() if k != "approver_kind"} for a in d["approvals"]
            ]}  # fmt: skip

    client = OldBroker(svc, "profile:triage")
    rec = _run(pdir, kv, _returned(rid), client)
    assert (rec["result"], rec["reason"]) == ("refused", "not-human-approved")
    assert getattr(client, "runs", 0) == 0


StateKV = st2_runtime.StateKV
KV_CONFIG = {"broker_socket": "/s", "kv_key": "fake-kv-key-" + "0" * 32}


def test_the_state_names_are_keyed_so_a_writer_cannot_forge_or_pre_seed_them(tmp_path):
    """Anyone able to write the state file can compute a plain-hash name from a predictable input (a
    broker request id, a schedule's event id).  The actions key every runtime name with the pack
    config's kv_key: a forged submit record and a pre-seeded seen key are never read."""
    sdir = tmp_path / "state"
    sdir.mkdir()
    for config in (None, {}, {"kv_key": "short"}):
        with pytest.raises(ValueError, match="kv_key"):
            StateKV(sdir, config)
    with pytest.raises(ValueError, match="state directory"):
        StateKV(tmp_path / "missing", KV_CONFIG)
    with pytest.raises(ValueError, match="state directory"):
        StateKV("relative", KV_CONFIG)
    svc = broker_service(tmp_path)
    kv = StateKV(sdir, KV_CONFIG)
    pdir = approved_run_dir(tmp_path)
    rid = _held(svc, pdir, kv, 1)
    plain = st2_runtime.submitted_name(rid)
    assert kv._read(plain) is None and kv._read(kv.stored_name(plain)) is not None
    other = StateKV(sdir, {"kv_key": "fake-other-key-" + "1" * 32})
    assert other.stored_name(plain) != kv.stored_name(plain)
    # the reviewer's forge: a record for another request, written where a plain hash points
    forged = svc.submit("profile:triage", "service.restart", {"grace_s": 5}, target="svc:queue")
    client = ServiceAsClient(svc, "profile:triage")
    record = {
        "pack": "restart-queue",
        "step": "restart",
        "action": "service.restart",
        "fingerprint": st2_runtime.fingerprint(client.status(forged)["request"]),
    }
    kv._write(st2_runtime.submitted_name(forged), encode(record), 60)
    svc.approve(forged, "sso:operator-one")
    rec = _run(pdir, kv, _returned(forged), client)
    assert (rec["result"], rec["reason"]) == ("refused", "not-st2-submitted")
    assert svc.state.state_of(forged) == "pending"
    # a pre-seeded seen key does not suppress the event
    ev = _job_failed(2)
    kv._write(st2_runtime.seen_name("restart-queue", ev["id"]), "x", 60)
    got = st2_runtime.admit_event(pack="restart-queue", trigger=RESTART["trigger"], event=ev, kv=kv)
    assert got["admitted"]
    # the genuine record still runs once approved
    svc.approve(rid, "sso:operator-one")
    assert _run(pdir, kv, _returned(rid), client)["result"] == "executed"


@pytest.mark.static
def test_the_rendered_config_carries_the_kv_key_as_a_datastore_secret():
    res = go(binding())
    schema = yaml.safe_load(res.files["homelabnext/config.schema.yaml"])
    assert schema["kv_key"] | {"description": ""} == {
        "type": "string",
        "secret": True,
        "required": True,
        "description": "",
    }
    values = yaml.safe_load(res.files["configs/homelabnext.yaml"])
    assert values["kv_key"] == "{{ st2kv.system.homelabnext.kv_key }}"
    for shim in ("admit", "step"):
        assert "runner_state(self.config)" in (res.files[f"homelabnext/actions/{shim}.py"])
    b = binding()
    b["config"] = {"kv_key": {"st2kv": "elsewhere"}}
    assert ("st2-binding", "config: kv_key is the runtime's own datastore secret") in {
        (p.rule, p.detail) for p in go(b).problems
    }


def test_the_approved_run_needs_a_live_bound_pack_and_shadow_never_opens_the_socket(tmp_path):
    svc = broker_service(tmp_path)
    kv = KV()
    pdir = approved_run_dir(tmp_path)
    rid = _held(svc, pdir, kv, 1)
    svc.approve(rid, "sso:operator-one")
    shadow = approved_run_dir(tmp_path / "s", run_mode="shadow")
    rec = _run(shadow, kv, _returned(rid), NoBroker())
    assert (rec["result"], rec["reason"], rec["pack"]) == ("shadow", "st2-shadow", "restart-queue")
    not_live = approved_run_dir(tmp_path / "n", pack_mode="shadow")
    rec = _run(not_live, kv, _returned(rid), NoBroker())
    assert (rec["result"], rec["reason"]) == ("refused", "pack-not-live")
    unbound = tmp_path / "u" / "pinned"
    unbound.mkdir(parents=True)
    _pin(unbound, st2_runtime.approved_run_pack("profile:triage"), "live", {"run": False})
    rec = _run(unbound, kv, _returned(rid), NoBroker())
    assert (rec["result"], rec["reason"]) == ("refused", "pack-not-bound")
    # a reject, or another producer, does not even reach the step
    for ev in (_returned(rid, verdict="reject"), _returned(rid) | {"source": "svc:decide"}):
        got = st2_runtime.admit(pack="approved-run", pinned_dir=pdir, event=encode(ev), kv=kv)
        assert got["reason"] == "not-triggered"
    assert svc.state.state_of(rid) == "pending"


def test_a_broker_run_step_runs_only_as_the_built_in_pack(tmp_path):
    pdir = approved_run_dir(tmp_path)
    sneaky = dict(st2_runtime.approved_run_pack("profile:triage"), pack="sneaky")
    _pin(pdir, sneaky, "live", {"run": False})
    with pytest.raises(st2_runtime.PinError, match="approved-run"):
        st2_runtime.step(
            {"broker_socket": "/s"},
            pinned_dir=pdir,
            kv=KV(),
            broker_factory=lambda _s: NoBroker(),
            pack="sneaky",
            step="run",
            event=encode(_returned("restart-0001")),
        )


@pytest.mark.static
def test_the_tree_check_refuses_a_rule_that_lost_its_producer_or_its_accept():
    res = go(binding())
    assert st2.tree_problems(res.files, "homelabnext") == []
    path = "homelabnext/rules/on_approved_run.yaml"
    for key, check in (
        ("trigger.body.source", "st2-source"),
        ("trigger.body.data.verdict", "st2-criteria"),
        ("trigger.body.data.tier_used", "st2-criteria"),
    ):
        rule = yaml.safe_load(res.files[path])
        del rule["criteria"][key]
        bad = dict(res.files) | {path: yaml.safe_dump(rule)}
        assert [(p.path, p.rule) for p in st2.tree_problems(bad, "homelabnext")] == [
            (path, check)
        ], key
    rule = yaml.safe_load(res.files["homelabnext/rules/on_agent_job_retry.yaml"])
    rule["criteria"]["trigger.body.source"]["type"] = "exists"
    bad = dict(res.files) | {"homelabnext/rules/on_agent_job_retry.yaml": yaml.safe_dump(rule)}
    assert {p.rule for p in st2.tree_problems(bad, "homelabnext")} >= {"st2-source"}


# ---------------------------------------------------------------- the controller's job contract
HANDLER = ROOT / "workflows" / "handlers" / "agent-job-submit.sh"
TOKEN = "fake-controller-jobs-token-0001"  # scrub-allow: fake placeholder


def _bound_problems(mutate) -> set[tuple[str, str]]:
    packs = all_packs()
    mutate(packs)
    return {p for p in _problems(binding(), packs) if p[0] == "st2-bound"}


def test_dispatch_sends_only_what_the_controller_takes():
    a01, a02 = ("st2-bound", "proposal-validate"), ("st2-bound", "agent-job-retry")
    assert _bound_problems(lambda p: None) == set()

    def a02_source(p):
        p["agent-job-retry"]["trigger"]["where"][0]["equals"] = "svc:orchestration"

    def a01_input(p):
        p["proposal-validate"]["steps"][0]["params"]["input"] = {"note": "$event.data.note"}

    def a02_payload(p):
        p["agent-job-retry"]["steps"][0]["params"]["task_description"] = "$event.data.run_id"

    def a02_resubmits(p):
        p["agent-job-retry"]["steps"][0]["params"]["resubmits"] = 1

    def a01_reason(p):
        p["proposal-validate"]["steps"][0]["params"]["reason"] = "capacity"

    assert _bound_problems(a02_source) == {a02}  # not the controller's own source id
    assert _bound_problems(a01_input) == {a01}  # 400 input_unsupported
    assert _bound_problems(a02_payload) == {a02}  # 422 payload_override
    assert _bound_problems(a02_resubmits) == {a02}  # the controller counts the lineage
    assert _bound_problems(a01_reason) == {a01}  # reason only with retry_of_run_id


def test_a_job_retry_pins_every_one_of_the_controllers_sources():
    """ADR-0026 decision 16: the retry rule accepts svc:orchestrator and svc:llm-orchestrator for
    the one-release overlap, and svc:agent-jobs, the source the orchestration module's controller
    emits under as deployed (svc:<orchestration_logical_id>); pinning fewer of them, or another
    producer, is a bound problem."""
    assert CONTROLLER_SOURCES == (
        "svc:orchestrator",
        "svc:llm-orchestrator",
    )  # the telemetry default
    assert CONTROLLER_EVENT_SOURCES == (
        "svc:orchestrator",
        "svc:llm-orchestrator",
        "svc:agent-jobs",
    )

    def packs_of(ids):
        def mutate(p):
            p["agent-job-retry"]["trigger"]["where"][0] = {"ref": "$event.source", "in": ids}

        return {name for _, name in _bound_problems(mutate)}

    assert packs_of(["svc:agent-jobs", "svc:llm-orchestrator", "svc:orchestrator"]) == set()
    assert packs_of(["svc:llm-orchestrator", "svc:orchestrator"]) == {"agent-job-retry"}
    assert packs_of(["svc:orchestrator"]) == {"agent-job-retry"}
    assert packs_of(["svc:agent-jobs"]) == {"agent-job-retry"}
    assert packs_of([*CONTROLLER_EVENT_SOURCES, "svc:status-hub"]) == {"agent-job-retry"}


def test_the_rendered_retry_rule_and_bridge_accept_the_deployed_controllers_source():
    """The deployed controller publishes agent.job.failed as svc:agent-jobs (the orchestration
    role's svc:<orchestration_logical_id>); a bridge or rule pinning only svc:orchestrator and
    svc:llm-orchestrator quarantines every one of them, and no failed job is ever retried."""
    bridge = json.loads((OUT / "bridge.json").read_text())
    (failed,) = [
        s for s in bridge["subscriptions"] if s["subject"] == "homelabnext.agent.job.failed"
    ]
    assert "svc:agent-jobs" in failed["sources"]
    rule = yaml.safe_load((OUT / "homelabnext/rules/on_agent_job_retry.yaml").read_text())
    assert "svc:agent-jobs" in rule["criteria"]["trigger.body.source"]["pattern"]


def test_an_arbitrary_two_producer_source_list_is_refused():
    """``$event.source in:`` is accepted only as a declared overlap set (runner.OVERLAP_SOURCES):
    a pack listing any two producers is a source problem, so a rule cannot widen its producers."""

    def mutate(p):
        p["agent-job-retry"]["trigger"]["where"][0] = {
            "ref": "$event.source",
            "in": ["svc:orchestrator", "svc:status-hub"],
        }

    packs = all_packs()
    mutate(packs)
    problems = {p for p in _problems(binding(), packs) if p[1] == "agent-job-retry"}
    assert {c.split("-", 1)[1] for c, _ in problems} >= {"source", "bound"}, problems


@pytest.mark.parametrize(
    ("where", "want"),
    [
        ([{"ref": "$event.source", "equals": "svc:a"}], ["svc:a"]),
        (
            [{"ref": "$event.source", "in": list(CONTROLLER_EVENT_SOURCES)}],
            list(CONTROLLER_EVENT_SOURCES),
        ),
        (
            [{"ref": "$event.source", "in": list(reversed(CONTROLLER_EVENT_SOURCES))}],
            list(reversed(CONTROLLER_EVENT_SOURCES)),
        ),
        # two producers that are not one declared overlap set pin nothing
        ([{"ref": "$event.source", "in": ["svc:a", "svc:b"]}], []),
        ([{"ref": "$event.source", "in": [CONTROLLER_EVENT_SOURCES[0]]}], []),
        (
            [
                {
                    "ref": "$event.source",
                    "in": [*CONTROLLER_EVENT_SOURCES, CONTROLLER_EVENT_SOURCES[0]],
                }
            ],
            [],
        ),
        ([{"ref": "$event.source", "in": []}], []),
        ([{"ref": "$event.source", "in": ["svc:a", ""]}], []),
        ([{"ref": "$event.source", "in": "svc:a"}], []),
        ([{"ref": "$event.data.x", "equals": "svc:a"}], []),
    ],
)
def test_a_trigger_pins_its_producers_by_equals_or_an_overlap_list(where, want):
    from homelabnext.workflows.runner import pinned_sources

    assert pinned_sources({"where": where}) == want


@pytest.mark.parametrize(
    ("source", "pinned"),
    [
        ({"type": "equals", "pattern": "svc:a"}, True),
        ({"type": "inside", "pattern": list(CONTROLLER_EVENT_SOURCES)}, True),
        ({"type": "inside", "pattern": ["svc:a", "svc:b"]}, False),
        ({"type": "inside", "pattern": []}, False),
        ({"type": "inside", "pattern": ["svc:a", ""]}, False),
        ({"type": "inside", "pattern": "svc:a"}, False),
        ({"type": "contains", "pattern": "svc"}, False),
    ],
)
def test_a_rendered_rule_pins_its_producer_by_equals_or_an_overlap_list(source, pinned):
    import inspect

    renderer = inspect.getmodule(render)
    rule = {
        "trigger": {"type": renderer.WEBHOOK_TRIGGER},
        "criteria": {"trigger.body.source": source},
    }
    got = [c for c, _ in renderer.pin_problems(rule, "r") if c.endswith("-source")]
    assert len(got) == (0 if pinned else 1), got


@pytest.mark.static
def test_every_fixture_request_is_one_the_handler_schema_accepts():
    from homelabnext.broker.validation import inline_errors

    schema = json.loads(HANDLER.with_name("agent-job-submit.handler.json").read_text())
    schema = schema["params_schema"]
    seen = 0
    for doc in all_packs().values():
        for fx in doc["fixtures"]:
            for call in fx.get("expect", {}).get("calls", []):
                if call["action"] == "agent.job.submit":
                    assert inline_errors(schema, call["params"]) == [], (doc["pack"], fx["name"])
                    seen += 1
    assert seen >= 2
    base = {"agent_key": "triage", "idempotency_key": "k", "priority": 40}
    for bad in (
        base | {"input": {"note": "x"}},
        base | {"resubmits": 0},
        base | {"reason": "capacity"},
        base | {"retry_of_run_id": "run-1", "task_description": "x"},
        base | {"task_description": "{{ st2kv.system.leak }}"},
    ):
        assert inline_errors(schema, bad), bad


@pytest.mark.parametrize(
    ("code", "body", "exit_code", "refused"),
    [
        (202, '{"run_id": "run-9"}', 0, None),
        (200, '{"run_id": "run-1", "replayed": true}', 0, None),  # an idempotent replay
        (409, '{"reason": "already_retried", "retried_by_run_id": "run-2"}', 0, None),
        (409, '{"reason": "retry_chain_spent"}', 0, "retry_chain_spent"),
        (422, '{"reason": "not_retryable", "failure_class": "deadline"}', 0, "not_retryable"),
        (422, '{"reason": "idempotency_key_mismatch"}', 0, "idempotency_key_mismatch"),
        (404, '{"reason": "unknown_run"}', 0, "unknown_run"),
        (400, '{"reason": "input_unsupported"}', 1, None),
        (401, '{"reason": "unauthorized"}', 1, None),  # the token is missing or wrong
        (403, '{"reason": "forbidden"}', 1, None),  # the token lacks the jobs scope
        (429, "the agent already has an unfinished shadow job", 0, None),  # back-pressure: a skip
        (503, "", 1, None),
        (None, "", 1, None),  # no answer
    ],
)
def test_the_submit_handler_maps_the_controllers_answers(tmp_path, code, body, exit_code, refused):
    import os
    import subprocess

    fake = tmp_path / "bin" / "curl"
    fake.parent.mkdir()
    if code is None:
        script = "#!/bin/sh\ncat >/dev/null\necho 'curl: (7) refused' >&2\nexit 7\n"
    else:
        script = (
            f'#!/bin/sh\nprintf "%s\\n" "$@" > "{tmp_path}/args"\ncat > "{tmp_path}/stdin"\n'
            f'for a in "$@"; do case $a in @-) ;; @*) cat "${{a#@}}" >> "{tmp_path}/hdrs"; '
            f'stat -c %a "${{a#@}}" > "{tmp_path}/mode";; esac; done\n'
            f"printf '%s\\n%s' '{body}' '{code}'\n"
        )
    fake.write_text(script)
    fake.chmod(0o755)
    run_tmp = tmp_path / "run-tmp"
    run_tmp.mkdir()
    env = {
        "PATH": f"{fake.parent}{os.pathsep}/usr/bin{os.pathsep}/bin",
        "ORCHESTRATOR_JOBS_URL": "https://controller.example.invalid/jobs",
        "ORCHESTRATOR_JOBS_TOKEN": TOKEN,
        "TMPDIR": str(run_tmp),
    }
    params = (
        b'{"agent_key": "triage", "idempotency_key": "run-0001", "retry_of_run_id": "run-0001"}'
    )
    got = subprocess.run(["/bin/sh", str(HANDLER)], input=params, env=env, capture_output=True)
    assert got.returncode == exit_code, got.stderr
    if code is not None:
        args = (tmp_path / "args").read_text()
        assert "Idempotency-Key: run-0001" in args.splitlines()
        assert (tmp_path / "stdin").read_bytes() == params  # the body goes on unchanged
        # the token travels in a private header file: never in argv, never on stderr
        assert (tmp_path / "hdrs").read_text() == f"Authorization: Bearer {TOKEN}\n"
        assert (tmp_path / "mode").read_text().strip() == "600"
        assert TOKEN not in args and TOKEN.encode() not in got.stderr + got.stdout
        assert list(run_tmp.iterdir()) == []  # removed after the POST
    if code in (401, 403):
        assert b"refused the token" in got.stderr
    if exit_code == 0:
        out = json.loads(got.stdout)
        if code == 429:
            assert out == {"skipped": "back-pressure", "status": 429}
        elif refused:
            assert out == {"refused": True, "status": code, "reason": refused}
            assert b"refused by the controller" in got.stderr
        else:
            assert out == json.loads(body)


def test_the_submit_handler_refuses_params_without_a_key(tmp_path):
    import subprocess

    env = {
        "PATH": "/usr/bin:/bin",
        "ORCHESTRATOR_JOBS_URL": "https://controller.example.invalid/j",
        "ORCHESTRATOR_JOBS_TOKEN": TOKEN,
    }
    got = subprocess.run(
        ["/bin/sh", str(HANDLER)], input=b'{"agent_key": "x"}', env=env, capture_output=True
    )
    assert got.returncode == 1 and b"no idempotency_key" in got.stderr


@pytest.mark.parametrize(
    ("actor", "exit_code", "sent"),
    [
        ("profile:analyst", 0, "On-Behalf-Of: profile:analyst\n"),
        (None, 0, ""),  # no broker: no actor to name
        ("alpha\nX-Injected: 1", 1, None),
        ("two words", 1, None),
        ("alpha,beta", 1, None),
    ],
)
def test_the_submit_handler_names_the_brokers_actor(tmp_path, actor, exit_code, sent):
    import os
    import subprocess

    fake = tmp_path / "bin" / "curl"
    fake.parent.mkdir()
    fake.write_text(
        "#!/bin/sh\ncat >/dev/null\n"
        f'for a in "$@"; do case $a in @-) ;; @*) cat "${{a#@}}" > "{tmp_path}/hdrs";; esac; done\n'
        "printf '%s\\n%s' '{}' 201\n"
    )
    fake.chmod(0o755)
    env = {
        "PATH": f"{fake.parent}{os.pathsep}/usr/bin{os.pathsep}/bin",
        "ORCHESTRATOR_JOBS_URL": "https://controller.example.invalid/jobs",
        "ORCHESTRATOR_JOBS_TOKEN": TOKEN,
        "TMPDIR": str(tmp_path),
    }
    if actor is not None:
        env["HNX_BROKER_ACTOR"] = actor
    params = b'{"agent_key": "x", "idempotency_key": "k-1", "priority": 40}'
    got = subprocess.run(["/bin/sh", str(HANDLER)], input=params, env=env, capture_output=True)
    assert got.returncode == exit_code, got.stderr
    if sent is None:
        assert not (tmp_path / "hdrs").exists()  # nothing was posted
    else:
        assert (tmp_path / "hdrs").read_text() == f"Authorization: Bearer {TOKEN}\n{sent}"


@pytest.mark.parametrize("token", [None, "", "fake-token\r\nX-Injected: 1"])
def test_the_submit_handler_needs_one_token_and_declares_it(token):
    import subprocess

    env = {"PATH": "/usr/bin:/bin", "ORCHESTRATOR_JOBS_URL": "https://controller.example.invalid/j"}
    if token is not None:
        env["ORCHESTRATOR_JOBS_TOKEN"] = token
    params = b'{"agent_key": "x", "idempotency_key": "k-1", "priority": 40}'
    got = subprocess.run(["/bin/sh", str(HANDLER)], input=params, env=env, capture_output=True)
    assert got.returncode == 1 and b"ORCHESTRATOR_JOBS_TOKEN" in got.stderr
    doc = json.loads(HANDLER.with_name("agent-job-submit.handler.json").read_text())
    assert "ORCHESTRATOR_JOBS_TOKEN" in doc["secrets"]  # so the broker hands it over


def test_a02_skips_a_run_already_retried_and_keys_on_the_run():
    a02 = ("st2-bound", "agent-job-retry")

    def no_auto_skip(p):
        where = p["agent-job-retry"]["trigger"]["where"]
        where[:] = [c for c in where if c["ref"] != "$event.data.auto_retry_scheduled"]

    def event_key(p):
        p["agent-job-retry"]["steps"][0]["params"]["idempotency_key"] = "$event.id"

    assert _bound_problems(no_auto_skip) == {a02}
    assert _bound_problems(event_key) == {a02}  # 422 idempotency_key_mismatch territory
    doc = pack("agent-job-retry")
    ev = _job_failed(9)
    ev["data"] |= {"auto_retry_scheduled": True}
    assert not triggered(doc, ev)
    rule = rules_of()["homelabnext/rules/on_agent_job_retry.yaml"]
    assert not st2_matches(rule, ev)
    got = st2_runtime.admit_event(pack=doc["pack"], trigger=doc["trigger"], event=ev, kv=KV())
    assert got["reason"] == "not-triggered"


def test_the_controller_source_is_one_constant():
    import inspect

    from homelabnext.orchestration import CONTROLLER_SOURCE

    # the bound check pins the producer the telemetry defaults to; two literals could drift apart
    renderer = inspect.getmodule(render)
    assert renderer.ORCHESTRATOR_SOURCE == CONTROLLER_SOURCE
    assert CONTROLLER_SOURCE not in inspect.getsource(renderer)


def test_the_state_file_holds_values_until_their_ttl_and_never_touches_the_datastore(tmp_path):
    """The runtime's state is a file on the runner's volume: a rule-run execution then needs no
    datastore grant but the one view of the pack config's key (role vars: hnx_runner)."""
    sdir = tmp_path / "state"
    sdir.mkdir()
    now = [1000.0]
    kv = StateKV(sdir, KV_CONFIG, clock=lambda: now[0])
    name = st2_runtime.seen_name("restart-queue", "evt-1")
    assert kv.get(name) is None
    kv.set(name, "v", 60)
    assert kv.get(name) == "v"
    again = StateKV(sdir, KV_CONFIG, clock=lambda: now[0])  # another process, same file
    assert again.get(name) == "v"
    now[0] += 61
    assert kv.get(name) is None and again.get(name) is None
    kv.set(name, "w", 60)
    assert kv.get(name) == "w"
    res_files = go(binding()).files
    shim = res_files["homelabnext/actions/admit.py"]
    assert "action_service.get_value" not in shim and "self.action_service" not in shim


# ---------------------------------------------------------------- lookup tables and the watchers
# (the table reader itself, the watcher packs and the page handler: tests/workflows/test_workflows_tables.py)
WATCHERS = {
    "watch-cti-freshness": ["N-20", "N-21"],
    "watch-llm-server": ["N-07", "N-08", "N-09", "N-10"],
    "watch-honeypot-lake": ["N-22"],
}


def _watch_binding(table_path: str) -> dict:
    """The committed binding plus the three watcher rules (W01-W03, shadow, hourly at :15) and
    the table they read: what a site binds (the committed one names none of them)."""
    b = binding()
    decl = {"path": table_path, "format": "invariants-results", "max_age_s": 7800, "keys": WATCHERS}
    b["tables"] = {"table:lab.checks": decl}
    for n, name in enumerate(WATCHERS, start=1):
        sched = {"id": name, "cron": "15 * * * *"}
        b["rules"].append({"pack": name, "id": f"W{n:02d}", "mode": "shadow", "schedule": sched})
    return b


def _results(tmp_path, statuses: dict[str, str]):
    path = tmp_path / "tables" / "lab-checks.hourly.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    res = {
        cid: {"status": st, "evidence": "e", "checked_at": "2026-01-15"}
        for cid, st in statuses.items()
    }
    path.write_text(json.dumps({"schema": "homelabnext.invariants.results/1", "results": res}))
    return path


def _all(status: str = "pass") -> dict[str, str]:
    return {cid: status for ids in WATCHERS.values() for cid in ids}


def _watch_step(pdir, name: str, sid: str, ev: dict, state: str = "") -> dict:
    return st2_runtime.step(
        {"broker_socket": "/nonexistent"},
        pinned_dir=pdir,
        broker_factory=lambda _s: NoBroker(),
        pack=name,
        step=sid,
        event=encode(ev),
        state=state,
    )


def _watch_run(pdir, name: str) -> tuple[dict, list[dict]]:
    """admit then every step of the watcher, as the rendered workflow runs them: the admitted
    event and the calls recorded."""
    got = st2_runtime.admit(pack=name, pinned_dir=pdir, fired_at="2026-01-15 10:15:00", kv=KV())
    assert got["admitted"], got
    ev, out = event_of(got), {"state": ""}
    for sid in ("check", "page", "page-missing"):
        out = _watch_step(pdir, name, sid, ev, out["state"])
    return ev, calls_of(out)


def test_the_committed_binding_binds_no_watcher_and_declares_no_table():
    """The watchers are the site's rules (like C01-C23): a rendered rule adds files the
    product-name baseline refuses, so the committed binding names none of them."""
    b = binding()
    assert "tables" not in b and not {r["pack"] for r in b["rules"]} & set(WATCHERS)


@pytest.mark.static
def test_a_lookup_runs_only_against_a_declared_table_whose_declaration_is_pinned():
    b = _watch_binding("/opt/hnx-tables/lab-checks/lab-checks.hourly.json")
    res = go(b)
    assert res.problems == [], [str(p) for p in res.problems]
    for name in WATCHERS:
        n = name.replace("-", "_")
        pin = json.loads(res.files[f"homelabnext/pinned/{n}.json"])
        # the run reads the declaration from the installed pack, never from a parameter
        assert pin["tables"] == b["tables"] and pin["mode"] == "shadow"
        rule = yaml.safe_load(res.files[f"homelabnext/rules/on_{n}.yaml"])
        assert rule["trigger"]["parameters"] == {"timezone": "UTC", "minute": 15}
    # a pack without a lookup pins no table
    assert "tables" not in json.loads(res.files["homelabnext/pinned/proposal_validate.json"])
    undeclared = copy.deepcopy(b)
    del undeclared["tables"]

    # (problem names are compared without their engine prefix: `step` is st2-step)
    def kinds(problems, name):
        return {c.split("-", 1)[1] for c, n in problems if n == name}

    assert all(kinds(_problems(undeclared), name) == {"step"} for name in WATCHERS)
    other = copy.deepcopy(b)
    other["tables"] = {"table:other.rows": b["tables"]["table:lab.checks"]}
    assert all("step" in kinds(_problems(other), name) for name in WATCHERS)
    # the binding schema refuses a relative path, a dot part, and invariants-results without keys
    for bad in (
        {"path": "rel/x.json", "format": "json-map"},
        {"path": "/opt/hnx-tables/../x.json", "format": "json-map"},
        {"path": "/opt/hnx-tables/x.json", "format": "invariants-results"},
        {"path": "/opt/hnx-tables/x.json", "format": "json-map", "keys": {"a": ["N-01"]}},
        {"path": "/opt/hnx-tables/x.json", "format": "csv"},
    ):
        b["tables"] = {"table:lab.checks": bad}
        assert {c.split("-", 1)[1] for c, _ in _problems(b)} == {"binding"}, bad


def test_a_watcher_records_the_page_it_would_send_when_a_criterion_is_red(tmp_path):
    path = _results(tmp_path, _all() | {"N-08": "fail", "N-10": "error"})
    b = _watch_binding(str(path))
    pdir = pinned_dir(tmp_path, b)
    ev, [rec] = _watch_run(pdir, "watch-llm-server")
    assert (rec["step"], rec["action"], rec["result"]) == ("page", "notify.page", "shadow")
    assert rec["reason"].endswith("-shadow")  # recorded, nothing sent
    assert rec["params"] == {
        "rota": "lab-watch",
        "alert_id": "watch-llm-server",
        "title": "watch-llm-server: N-08 fail, N-10 error",
    }
    # the shadow record is the request the offline runner makes for the same row
    rows = read_table(b["tables"]["table:lab.checks"], clock=lambda: path.stat().st_mtime)
    fx = {"name": "x", "event": ev, "lookups": {"table:lab.checks": rows}, "expect": {}}
    [offline] = run_fixture(pack("watch-llm-server"), fx, manifest=manifest()).calls
    assert (rec["request_id"], rec["request_digest"]) == (
        offline.request_id,
        offline.request_digest,
    )
    # a green row is quiet, and so are the other watchers while this one is red
    assert _watch_run(pdir, "watch-cti-freshness")[1] == []
    assert _watch_run(pdir, "watch-honeypot-lake")[1] == []


@pytest.mark.parametrize(
    ("status", "title"),
    [
        ("skip", "watch-honeypot-lake: N-22 skip"),  # a deferred check is not a pass
        ("bogus", "watch-honeypot-lake: N-22 unrecognised"),
        (None, "watch-honeypot-lake: N-22 missing"),  # dropped from the register: page
    ],
)
def test_anything_but_pass_pages_and_so_does_a_missing_criterion(tmp_path, status, title):
    statuses = {k: v for k, v in _all().items() if k != "N-22"}
    if status:
        statuses["N-22"] = status
    pdir = pinned_dir(tmp_path, _watch_binding(str(_results(tmp_path, statuses))))
    [rec] = _watch_run(pdir, "watch-honeypot-lake")[1]
    assert rec["step"] == "page" and rec["params"]["title"] == title


def test_a_key_the_binding_does_not_map_pages_as_missing(tmp_path):
    b = _watch_binding(str(_results(tmp_path, _all())))
    del b["tables"]["table:lab.checks"]["keys"]["watch-cti-freshness"]
    [rec] = _watch_run(pinned_dir(tmp_path, b), "watch-cti-freshness")[1]
    assert rec["step"] == "page-missing" and rec["result"] == "shadow"
    assert rec["params"]["title"] == "watch-cti-freshness: no row in table:lab.checks"


def test_an_unreadable_table_fails_the_run_and_never_reads_as_no_row(tmp_path):
    path = _results(tmp_path, _all())
    pdir = pinned_dir(tmp_path, _watch_binding(str(path)))
    ev, calls = _watch_run(pdir, "watch-honeypot-lake")
    assert calls == []
    path.write_text('{"schema": "homelabnext.invariants.results/1", "res')  # a run mid-write
    with pytest.raises(TableError, match="not JSON"):
        _watch_step(pdir, "watch-honeypot-lake", "check", ev)
    path.unlink()
    with pytest.raises(TableError, match="cannot be opened"):
        _watch_step(pdir, "watch-honeypot-lake", "check", ev)
    # a pinned document whose table declaration is gone is a defect, never a quiet miss
    pin = pdir / "watch_honeypot_lake.json"
    doc = json.loads(pin.read_text())
    del doc["tables"]
    pin.write_text(json.dumps(doc))
    with pytest.raises(ValueError, match="does not declare"):
        _watch_step(pdir, "watch-honeypot-lake", "check", ev)


# ---------------------------------------------------------------- the container crash triage action
def test_the_triage_action_is_read_only_and_returns_the_classifier_result(monkeypatch):
    action = _load_shim("container_crash_triage", monkeypatch, cls="ContainerCrashTriage")()
    inspect_data = {
        "RestartCount": 6,
        "State": {"ExitCode": 1, "OOMKilled": False},
        "HostConfig": {"RestartPolicy": {"Name": "unless-stopped"}},
    }
    result = action.run(
        inspect_json=json.dumps(inspect_data),
        log_tail="java.lang.OutOfMemoryError: Metaspace",
    )
    assert result["class"] == "jvm_oom_metaspace"
    assert result["confidence"] == "high"
    assert "metaspace" in result["suggested_change"].lower()
    assert result["evidence"] == ["java.lang.OutOfMemoryError: Metaspace"]


def test_the_triage_action_takes_only_observations():
    meta = yaml.safe_load(
        (OUT / "homelabnext" / "actions" / "container_crash_triage.yaml").read_text()
    )
    assert meta["runner_type"] == "python-script"
    assert meta["enabled"] is True
    assert set(meta["parameters"]) == {"inspect_json", "log_tail"}
    assert all(item["required"] for item in meta["parameters"].values())
