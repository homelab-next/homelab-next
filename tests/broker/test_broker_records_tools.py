# SPDX-License-Identifier: Apache-2.0
"""The records tools of the broker's MCP front and the three records reads behind them (ADR-0044
decision 11, plan step 6)."""

from __future__ import annotations

import inspect
import os
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from test_broker_mcp import BROKER_TOOLS as TODAY
from test_broker_mcp import _client, _is_error, _json
from test_broker_server import _service

from conformance.protocols.broker import BrokerError, Denied
from homelabnext.broker.client import BrokerClient
from homelabnext.broker.mcp_tools import RECORDS_TOOLS, TOOLS, build_server
from homelabnext.broker.server import BrokerServer, supported
from homelabnext.broker.service import BrokerService, validate_manifest

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "broker"
TRIAGE, SCRIBE = "profile:triage", "profile:scribe"
RECORDS_TOOL_NAMES = {
    *("finding_file", "records_read", "records_list", "task_file", "task_update", "task_close"),
    *("hold_place", "hold_release", "deconfliction_register", "deconfliction_close"),
    *("deconfliction_match", "recall_status", "recall_ack"),
}
DOC = yaml.safe_load((EXAMPLES / "manifest.yml").read_text(encoding="utf-8"))
READS = ["records.read", "records.list", "deconfliction.match"]


@pytest.fixture
def tmp_path(short_sock_dir):
    return short_sock_dir


def grants(ceiling: str | None = "red", scribe: str | None = "amber") -> list[dict]:
    triage = dict(DOC["grants"][0])
    other = {"profile": SCRIBE, "actions": triage["actions"], "max_tier": "execute"}
    for grant, label in ((triage, ceiling), (other, scribe)):
        grant.pop("tlp_ceiling", None)
        if label:
            grant["tlp_ceiling"] = label
    return [triage, other, DOC["grants"][1]]


def service(tmp_path, **changes) -> BrokerService:
    """The example broker as it is, this process's uid being triage."""
    tmp_path.mkdir(exist_ok=True)
    home = tmp_path / "broker"
    shutil.copytree(EXAMPLES, home)
    callers = [
        {"uid": os.getuid(), "profile": TRIAGE},
        {"uid": os.getuid() + 1, "profile": SCRIBE},
    ]
    doc = {**DOC, "dev_identity": False, "callers": callers}
    doc |= {"grants": grants(), **changes}
    (home / "manifest.yml").write_text(yaml.safe_dump(doc), encoding="utf-8")
    return BrokerService.from_manifest(
        home / "manifest.yml", tmp_path / "state", data_root=tmp_path / "data"
    )


def filed(svc, action, note, who=TRIAGE, **params) -> str:
    out = svc.call(who, action, {"note": note, **params})
    return Path(out["path"]).name


def finding(title, **more):
    return {"type": "finding", "title": title, "area": "backup", "severity": "low", **more}


def ledger(title, **more):
    return {
        "type": "deconfliction",
        "title": title,
        "mode": "purple",
        "window_start": "2020-01-01T00:00:00Z",
        "window_end": "2020-03-01T00:00:00Z",
        "targets": ["guest:range-01"],
        "techniques": ["T1110.003"],
        "sources": ["guest:attacker-01"],
        "expected_telemetry": ["failed sign-ins"],
        "expected_detections": ["det:auth-failure-burst"],
        "blue_instruction": "Record it and do not contain the host",
        "blind": False,
        **more,
    }


def test_each_records_tool_is_one_action_and_takes_no_identity(tmp_path):
    svc = service(tmp_path)
    listed = {row["action"] for row in svc.actions_for(TRIAGE)}
    assert {action for action, _, _ in RECORDS_TOOLS.values()} <= listed
    assert set(RECORDS_TOOLS) == RECORDS_TOOL_NAMES
    assert set(TOOLS) == TODAY | RECORDS_TOOL_NAMES
    identity = {
        *("actor", "caller", "as", "profile", "by", "requesting_agent", "executed_by"),
        *("placed_by", "created", "decided_at", "decided_by", "decision", "status"),
    }
    for name, (_, _, shape) in RECORDS_TOOLS.items():
        assert not identity & set(inspect.signature(shape).parameters), name


def test_the_catalog_classes_the_reads_read_and_the_rest_record_write():
    from homelabnext.agent.readers import default_classes
    from homelabnext.mcp import servers

    root = Path(__file__).resolve().parents[2]
    rec = yaml.safe_load((root / "examples/mcp/hnx-broker.yml").read_text(encoding="utf-8"))
    assert servers.broker_front_problems(rec) == []
    classes = {t["name"]: t["classes"] for t in rec["tools"]}
    reads = {"records_read", "records_list", "deconfliction_match", "recall_status"}
    for name in RECORDS_TOOLS:
        assert classes[name] == (["read"] if name in reads else ["record-write"]), name
    # no records tool makes the front one a reader of untrusted content could not hold
    forbidden = default_classes().reader_forbidden
    for name in RECORDS_TOOLS:
        assert not set(classes[name]) & forbidden, name


PROPOSAL = {"title": "Raise the threshold", "risk": "low", "rollback": "revert"}


def test_the_examples_and_what_validate_refuses(tmp_path):
    for name in ("manifest.yml", "manifest.production.yml"):
        doc = yaml.safe_load((EXAMPLES / name).read_text(encoding="utf-8"))
        assert validate_manifest(doc, EXAMPLES)[1] == []
    problems = validate_manifest({**DOC, "grants": grants(ceiling=None)}, EXAMPLES)[1]
    assert any("declares no tlp_ceiling" in p for p in problems)
    actions = [
        {**a, "tier": "write"} if a["action"] == "records.read" else a for a in DOC["actions"]
    ]
    problems = validate_manifest({**DOC, "actions": actions}, EXAMPLES)[1]
    assert any("tier read" in p for p in problems)
    actions = [*DOC["actions"], {**DOC["actions"][-1], "action": "records.purge"}]
    actions[-1]["handler"] = "builtin/records"
    assert any("is for" in p for p in validate_manifest({**DOC, "actions": actions}, EXAMPLES)[1])


def test_a_note_above_the_ceiling_is_its_label_only(tmp_path):
    svc = service(tmp_path)
    secret = filed(svc, "finding.file", finding("Quartz coverage gap", tlp="red"))
    open_ = filed(svc, "finding.file", finding("Open gap", tlp="green", related=[secret]))
    held = filed(
        svc,
        "hold.place",
        {"type": "hold", "title": "Wait on quartz", "target": secret, "reason": "r", "tlp": "red"},
    )
    listed = svc.call(SCRIBE, "records.list", {"directory": "findings"})
    assert listed["above_ceiling"] == 1
    assert [r["name"] for r in listed["records"]] == [open_]
    assert "quartz" not in str(listed).lower()
    assert svc.call(SCRIBE, "records.read", {"name": secret}) == {
        "name": secret,
        "tlp": "red",
        "hidden": True,
    }
    seen = svc.call(SCRIBE, "records.read", {"name": open_})
    assert seen["frontmatter"]["related"] == ["(not shown to you)"]
    assert "quartz" not in str(seen).lower()
    mine = svc.call(TRIAGE, "records.read", {"name": secret})
    assert mine["held_by"] == [held] or held in mine["held_by"][0]


def test_no_declared_ceiling_reads_nothing(tmp_path):
    svc = service(tmp_path)
    # validate refuses such a manifest; the service refuses the read too
    for grant in svc.manifest["grants"]:
        grant.pop("tlp_ceiling", None)
    with pytest.raises(Denied) as err:
        svc.call(TRIAGE, "records.list", {"directory": "findings"})
    assert err.value.reason == "records-no-ceiling"


def test_a_list_says_when_it_is_cut_and_what_it_looked_at(tmp_path):
    svc = service(tmp_path)
    assert svc.call(TRIAGE, "records.list", {"directory": "tasks", "state": "open"}) == {
        "directory": "tasks",
        "state": "open",
        "total": 0,
        "records": [],
        "above_ceiling": 0,
        "cut": False,
    }
    names = {filed(svc, "finding.file", finding(f"Gap {n}")) for n in range(3)}
    first = svc.call(TRIAGE, "records.list", {"directory": "findings", "limit": 2})
    assert (first["cut"], first["next_offset"], first["total"]) == (True, 2, 3)
    rest = svc.call(TRIAGE, "records.list", {"directory": "findings", "limit": 2, "offset": 2})
    assert not rest["cut"]
    assert {r["name"] for r in first["records"] + rest["records"]} == names
    with pytest.raises(BrokerError):
        svc.call(TRIAGE, "records.list", {"directory": "../x"})
    with pytest.raises(Denied) as err:
        svc.call(TRIAGE, "records.read", {"name": "2020-01-01-triage-none.md"})
    assert err.value.reason == "record-not-found"


def tasking(assigned="triage", **more) -> dict:
    return {**TASK, "title": "Run the spray", "assigned_to": assigned, **more}


def approved(svc, **more) -> str:
    """A task a person approved, the tasking a blind entry names."""
    name = filed(svc, "task.file", tasking(**{"targets": ["guest:range-01"], **more}))
    lanes = svc.data_root / "records"
    (lanes / "decided" / "approved").mkdir(parents=True, exist_ok=True)
    (lanes / "tasks" / name).rename(lanes / "decided" / "approved" / name)
    return name


def test_a_blind_entry_is_there_for_its_author_and_the_graders_until_closed(tmp_path):
    svc = service(tmp_path, grants=grants(scribe="red"))
    task = approved(svc)
    blind = filed(svc, "deconfliction.register", ledger("Quiet", blind=True, related=[task]))
    ask = {"at": "2020-02-01T00:00:00Z", "target": "guest:range-01"}
    assert svc.call(TRIAGE, "deconfliction.match", ask)["total"] == 1
    assert svc.call(SCRIBE, "deconfliction.match", ask)["total"] == 0
    assert svc.call(SCRIBE, "records.list", {"directory": "deconfliction"})["total"] == 0
    with pytest.raises(Denied) as err:
        svc.call(SCRIBE, "records.read", {"name": blind})
    assert err.value.reason == "record-not-found"
    other = {"at": "2020-02-01T00:00:00Z", "technique": "T0000"}
    assert svc.call(TRIAGE, "deconfliction.match", other)["total"] == 0
    after = {"at": "2021-01-01T00:00:00Z", "target": "guest:range-01"}
    assert svc.call(TRIAGE, "deconfliction.match", after)["total"] == 0
    for bad in ({"at": "2020-02-01T00:00:00Z"}, {"at": "noon", "target": "guest:range-01"}):
        with pytest.raises(BrokerError):
            svc.call(TRIAGE, "deconfliction.match", bad)
    revision = svc.call(TRIAGE, "records.read", {"name": blind})["revision"]
    svc.call(
        TRIAGE,
        "deconfliction.close",
        {
            "record": blind,
            "event": "close",
            "verdict": "detected",
            "time_to_detect_s": 5,
            "outcome": "seen",
            "expected_revision": revision,
        },
    )
    assert svc.call(SCRIBE, "deconfliction.match", ask)["total"] == 1


def test_match_never_compares_an_entry_above_the_ceiling(tmp_path):
    svc = service(tmp_path)
    filed(
        svc,
        "deconfliction.register",
        ledger(
            "Secret",
            tlp="red",
            targets=["guest:secret-77"],
            techniques=["T9999"],
            sources=["guest:secret-src"],
        ),
    )
    at = "2020-02-01T00:00:00Z"
    for key, there in (
        ("target", "guest:secret-77"),
        ("technique", "T9999"),
        ("source", "guest:secret-src"),
    ):
        hit = svc.call(SCRIBE, "deconfliction.match", {"at": at, key: there})
        miss = svc.call(SCRIBE, "deconfliction.match", {"at": at, key: "nothing"})
        assert hit == miss and hit["matches"] == [] and hit["total"] == 0
        assert "above your ceiling are never matched" in hit["ceiling"]
        assert svc.call(TRIAGE, "deconfliction.match", {"at": at, key: there})["total"] == 1


TASK = {
    "type": "task",
    "title": "Look",
    "assigned_to": "scribe",
    "done_when": "the question is answered",
    "expires": "2099-01-01T00:00:00Z",
    "tlp": "green",
}


def test_one_action_writes_only_its_own_events(tmp_path):
    svc = service(tmp_path)
    task = filed(svc, "task.file", TASK)
    hold = {"type": "hold", "title": "Wait", "target": task, "reason": "r"}
    entry = ledger("Spray")
    wrong = [
        ("task.update", {"note": TASK, "slug": "other"}),
        ("task.close", {"note": TASK, "slug": "other"}),
        ("task.file", {"record": task, "event": "update", "note": "n"}),
        ("task.update", {"record": task, "event": "close", "evidence": "e"}),
        ("hold.release", {"note": hold}),
        ("hold.place", {"record": task, "event": "released"}),
        ("deconfliction.close", {"note": entry}),
        ("deconfliction.register", {"record": task, "event": "close"}),
    ]
    for action, params in wrong:
        with pytest.raises(Denied) as err:
            svc.call(TRIAGE, action, params)
        assert err.value.reason == "record-event-not-allowed", action
    assert svc.call(TRIAGE, "records.list", {"directory": "tasks"})["total"] == 1
    assert svc.call(TRIAGE, "records.list", {"directory": "holds"})["total"] == 0
    assert svc.call(TRIAGE, "records.list", {"directory": "deconfliction"})["total"] == 0


def test_validate_refuses_a_records_action_the_table_does_not_know():
    lane = next(a for a in DOC["actions"] if a["action"] == "task.update")
    actions = [*DOC["actions"], {**lane, "action": "task.rename"}]
    problems = validate_manifest({**DOC, "actions": actions}, EXAMPLES)[1]
    assert any("task.rename: no entry" in p for p in problems)


def test_a_blind_entry_needs_a_tasking_that_names_the_caller_and_its_targets(tmp_path):
    svc = service(tmp_path, deconfliction={"graders": [SCRIBE]})
    covering = {"targets": ["guest:range-01", "guest:range-02"]}
    unrelated = filed(svc, "proposal.file", {"type": "proposal", **PROPOSAL})
    lanes = svc.data_root / "records"
    (lanes / "decided" / "approved").mkdir(parents=True, exist_ok=True)
    (lanes / "inbox" / unrelated).rename(lanes / "decided" / "approved" / unrelated)
    closed = filed(svc, "task.file", tasking(title="Over", **covering), who=SCRIBE)
    svc.call(SCRIBE, "task.close", {"record": closed, "event": "close", "evidence": "done"})
    refused = {
        "nothing": None,
        "not there": "2020-01-01-triage-none.md",
        "an approved proposal": unrelated,
        "not a grader's": filed(svc, "task.file", tasking(title="Mine", **covering)),
        "another's": filed(svc, "task.file", tasking("scribe", **covering), who=SCRIBE),
        "no target": filed(svc, "task.file", tasking(title="Bare"), who=SCRIBE),
        "other target": filed(
            svc, "task.file", tasking(title="Else", targets=["guest:x"]), who=SCRIBE
        ),
        "closed": closed,
        "approved, another's": approved(svc, assigned_to="scribe", title="Theirs"),
    }
    for why, related in refused.items():
        more = {} if related is None else {"related": [related]}
        with pytest.raises(Denied) as err:
            filed(svc, "deconfliction.register", ledger("Quiet", blind=True, **more))
        assert err.value.reason == "deconfliction-blind-untasked", why
    filed(svc, "deconfliction.register", ledger("Loud", blind=False))
    graded = filed(svc, "task.file", tasking(title="Go", **covering), who=SCRIBE)
    filed(svc, "deconfliction.register", ledger("Quiet", blind=True, related=[graded]))
    filed(svc, "deconfliction.register", ledger("Still", blind=True, related=[approved(svc)]))


def test_finding_names_is_quick_on_a_long_text():
    from homelabnext.broker.records_read import redacted

    hidden = frozenset({"2026-01-01-triage-none.md"})
    for text in ("a" * 1_000_000, "a-" * 500_000, ".md" * 300_000, "a.md " * 200_000):
        began = time.process_time()
        assert redacted(text, hidden) == text
        assert time.process_time() - began < 0.5, text[:8]


def test_a_text_is_redacted_outside_the_lock(tmp_path, monkeypatch):
    from homelabnext.broker import records_read

    svc = service(tmp_path)
    name = filed(svc, "finding.file", finding("Long", tlp="green"), body="a" * 60_000)
    real, held = records_read.redacted, []

    def watching(*args):
        held.append(svc._records.lock._is_owned())
        return real(*args)

    monkeypatch.setattr(records_read, "redacted", watching)
    began = time.process_time()
    assert len(svc.call(SCRIBE, "records.read", {"name": name})["body"].strip()) == 60_000
    assert time.process_time() - began < 1
    assert held and not any(held)


def test_a_label_raised_by_hand_hides_the_name_at_once(tmp_path):
    svc = service(tmp_path)
    other = filed(svc, "finding.file", finding("Quartz gap", tlp="green"))
    name = filed(svc, "finding.file", finding("Note", tlp="green"), body=f"See {other}.")
    assert other in svc.call(SCRIBE, "records.read", {"name": name})["body"]
    path = svc.data_root / "records" / "findings" / other
    path.write_text(path.read_text().replace("tlp: green", "tlp: red"))
    assert "quartz" not in str(svc.call(SCRIBE, "records.read", {"name": name})).lower()


def test_a_refused_action_names_no_hold_above_the_callers_ceiling(tmp_path):
    svc = service(tmp_path)
    holds = svc.data_root / "records" / "holds"
    holds.mkdir(exist_ok=True)
    (holds / "2026-01-01-triage-quartz.md").write_text("broken", encoding="utf-8")
    ask = {"request_id": "r", "action": "service.restart", "related": None, "actor": SCRIBE}
    ask["related"] = "2020-01-01-triage-none.md"
    reason, said = svc._records_refusal(ask, {}, reader=SCRIBE)
    assert reason == "record-held" and "a hold above your ceiling" in said
    assert "quartz" not in said
    assert "quartz" in svc._records_refusal(ask, {}, reader=TRIAGE)[1]
    assert "quartz" in svc._records_refusal(ask, {}, reader=None)[1]  # a person asks


def test_the_start_reads_the_records_so_the_first_list_does_not(tmp_path, monkeypatch):
    from homelabnext.records import state

    first = service(tmp_path)
    for n in range(30):
        filed(first, "finding.file", finding(f"Gap {n}"))
    home = tmp_path / "broker"
    svc = BrokerService.from_manifest(
        home / "manifest.yml", tmp_path / "state", data_root=tmp_path / "data"
    )
    folded, real = [], state.fold

    def counting(tree, **kwargs):
        folded.append(len(tree.notes))
        return real(tree, **kwargs)

    monkeypatch.setattr(state, "fold", counting)
    ask = {"directory": "findings", "limit": 2}
    assert svc.call(TRIAGE, "records.list", ask)["total"] == 30
    assert sum(folded) <= 4, folded


def test_a_state_filter_does_not_tell_the_state_of_a_hidden_record(tmp_path):
    svc = service(tmp_path)
    filed(svc, "finding.file", finding("Quartz", tlp="red"))
    filed(svc, "finding.file", finding("Open", tlp="green"))
    answers = [
        svc.call(SCRIBE, "records.list", {"directory": "findings", **more})
        for more in ({}, {"state": "filed"}, {"state": "approved"})
    ]
    assert [a["above_ceiling"] for a in answers] == [1, 1, 1]
    assert [a["total"] for a in answers] == [1, 1, 0]
    assert not any(r.get("hidden") for a in answers for r in a["records"])


def test_an_event_and_free_text_do_not_name_a_hidden_record(tmp_path):
    svc = service(tmp_path)
    secret = filed(svc, "finding.file", finding("Quartz gap", tlp="red"))
    task = filed(svc, "task.file", TASK, body=f"See {secret}.")
    svc.call(TRIAGE, "task.update", {"record": task, "event": "update", "note": f"was {secret}"})
    seen = svc.call(SCRIBE, "records.read", {"name": task})
    assert "quartz" not in str(seen).lower(), seen
    assert seen["events"][0]["note"] == "was (not shown to you)"
    assert "quartz" not in str(svc.call(SCRIBE, "records.list", {"directory": "tasks"})).lower()


def test_the_reads_pass_a_hold_on_everything_and_name_no_hidden_one(tmp_path, monkeypatch):
    svc = service(tmp_path)
    found = filed(svc, "finding.file", finding("Open gap", tlp="green"))
    holds = svc.data_root / "records" / "holds"
    holds.mkdir(exist_ok=True)
    (holds / "2026-01-01-triage-quartz.md").write_text("broken", encoding="utf-8")
    asks = (
        ("records.read", {"name": found}),
        ("records.list", {"directory": "findings"}),
        ("deconfliction.match", {"at": "2020-02-01T00:00:00Z", "target": "guest:range-01"}),
    )
    for action, params in asks:
        assert "quartz" not in str(svc.call(SCRIBE, action, params)).lower(), action
    assert svc.call(SCRIBE, "records.read", {"name": found})["held_by"]
    with pytest.raises(BrokerError) as err:
        filed(
            svc,
            "hold.place",
            {"type": "hold", "title": "No", "target": "records.read", "reason": "r"},
        )
    assert err.value.reason == "hold-target-not-allowed"  # nothing for an agent to hold
    # the fleet stop refuses an agent's every request, as it does today's other reads
    monkeypatch.setattr(svc.fleet, "stopped", lambda: True)
    with pytest.raises(Denied) as err:
        svc.call(SCRIBE, "records.list", {"directory": "findings"})
    assert err.value.reason == "fleet-stopped"


def test_a_second_list_folds_its_page_only(tmp_path, monkeypatch):
    from homelabnext.records import state

    svc = service(tmp_path)
    for n in range(30):
        filed(svc, "finding.file", finding(f"Gap {n}"))
    ask = {"directory": "findings", "limit": 2, "state": "filed"}
    assert svc.call(TRIAGE, "records.list", ask)["total"] == 30
    folded = []
    real = state.fold

    def counting(tree, **kwargs):
        folded.append(len(tree.notes))
        return real(tree, **kwargs)

    monkeypatch.setattr(state, "fold", counting)
    assert svc.call(TRIAGE, "records.list", ask)["total"] == 30
    assert sum(folded) <= 4, folded


@pytest.mark.skipif(not supported(), reason="the broker socket authenticates peers on Linux only")
def test_the_story_over_the_socket(tmp_path, monkeypatch):
    pytest.importorskip("mcp")
    import anyio

    monkeypatch.setenv("HNX_BROKER_SECRET_DEMO_API_TOKEN", "fake-mcp-token")
    srv = BrokerServer(service(tmp_path), tmp_path / "run" / "broker.sock").start()

    async def run():
        async with _client(build_server(BrokerClient(srv.path))) as s:

            async def call(tool, **args):
                return _json(await s.call_tool(tool, args))

            out = await call("finding_file", note=finding("Backup gap"), body="Seen twice.")
            name = Path(out["path"]).name
            listed = await call("records_list", directory="findings", state="filed")
            assert [r["name"] for r in listed["records"]] == [name]
            read = await call("records_read", name=name)
            assert read["body"].strip() == "Seen twice." and read["held_by"] == []

            note = {
                "title": "Look into the gap",
                "assigned_to": "triage",
                "done_when": "the guest is in a backup job",
                "expires": datetime(2099, 1, 1, tzinfo=UTC).isoformat(),
            }
            task = Path((await call("task_file", note=note))["path"]).name
            await call("task_update", record=task, note="started")
            hold = await call("hold_place", target=task, title="Wait", reason="not today")
            hold = Path(hold["path"]).name
            assert (await call("records_read", name=task))["held_by"] != []
            await call("hold_release", record=hold)
            assert (await call("records_read", name=task))["held_by"] == []
            await call("task_close", record=task, evidence="it is in the job")
            done = await call("records_read", name=task)
            assert done["state"] == "closed"
            assert [e["event"] for e in done["events"]] == ["update", "close"]

            again = await s.call_tool("task_close", {"record": task, "evidence": "x"})
            assert _is_error(again) and "refused (" in again.content[0].text

            entry = await call("deconfliction_register", note=ledger("Spray"))
            entry = Path(entry["path"]).name
            hit = await call(
                "deconfliction_match", at="2020-02-01T00:00:00Z", source="guest:attacker-01"
            )
            assert [m["name"] for m in hit["matches"]] == [entry]
            seen = (await call("records_read", name=entry))["revision"]
            await call(
                "deconfliction_close",
                record=entry,
                verdict="missed",
                outcome="nothing fired",
                expected_revision=seen,
            )
            assert (await call("records_read", name=entry))["state"] == "closed"

    try:
        anyio.run(run)
    finally:
        srv.close()


@pytest.mark.skipif(not supported(), reason="the broker socket authenticates peers on Linux only")
def test_without_a_records_lane_the_tools_are_those_of_before(tmp_path, monkeypatch):
    pytest.importorskip("mcp")
    import anyio

    monkeypatch.setenv("HNX_BROKER_SECRET_DEMO_API_TOKEN", "fake-mcp-token")
    srv = BrokerServer(_service(tmp_path), tmp_path / "run" / "broker.sock").start()

    async def run():
        async with _client(build_server(BrokerClient(srv.path))) as s:
            tools = {t.name: t for t in (await s.list_tools()).tools}
            assert set(tools) == TODAY
            assert tools["proposal_file"].description == TOOLS["proposal_file"]
            assert "records" not in _json(await s.call_tool("broker_actions", {}))

    try:
        anyio.run(run)
    finally:
        srv.close()


def test_a_task_is_for_a_profile_the_manifest_maps(tmp_path):
    svc = service(tmp_path)
    for name in ("nobody", "reader"):  # reader has a grant and no caller: no agent answers to it
        with pytest.raises(BrokerError) as err:
            filed(svc, "task.file", tasking(name))
        assert err.value.reason == "task-assignee-unknown", name
    filed(svc, "task.file", tasking("scribe"))
    assert svc.call(TRIAGE, "records.list", {"directory": "tasks"})["total"] == 1


def test_a_reader_profile_holds_no_recall_write(tmp_path):
    svc = service(tmp_path)
    for action in ("recall.ack", "finding.file"):
        with pytest.raises(Denied):
            svc.call("profile:reader", action, {})
    # and a grant of it under the reader's tier is still refused at the call
    more = {**DOC["grants"][1], "actions": ["service.status", "recall.ack"]}
    other = service(tmp_path / "two", grants=[*grants()[:2], more])
    with pytest.raises(Denied) as err:
        other.call("profile:reader", "recall.ack", {})
    assert err.value.reason != "action-not-granted"


@pytest.mark.skipif(not supported(), reason="the broker socket authenticates peers on Linux only")
def test_a_recall_is_answered_through_the_tools_alone(tmp_path, monkeypatch):
    pytest.importorskip("mcp")
    import anyio

    monkeypatch.setenv("HNX_BROKER_SECRET_DEMO_API_TOKEN", "fake-mcp-token")
    callers = [{"uid": os.getuid(), "profile": TRIAGE, "recall": True}]
    svc = service(tmp_path, callers=callers)
    srv = BrokerServer(svc, tmp_path / "run" / "broker.sock").start()
    parts = {"triage": "stop and report", "all": "wait"}
    name = svc.records_relay(
        "recall-raise", "sso:operator-one", {"title": "Patch now", "parts": parts, "drill": False}
    )["name"]

    async def run():
        async with _client(build_server(BrokerClient(srv.path))) as s:

            async def call(tool, **args):
                return _json(await s.call_tool(tool, args))

            async def refused(tool, reason, **args):
                out = await s.call_tool(tool, args)
                said = out.content[0].text
                assert _is_error(out) and f"refused ({reason})" in said, said
                assert f"[recall: {name}]" in said, said

            assert (await call("broker_actions"))["recall"] == name
            await refused("finding_file", "recall-unacked", note=finding("Early"))
            await refused("records_read", "record-not-found", name="2020-01-01-triage-none.md")
            status = await call("recall_status")
            assert status["recall"] == name
            (mine,) = status["recalls"]
            assert (mine["part"], mine["acked"]) == ("stop and report", False)
            acked = await call("recall_ack", body="Stopped.")
            assert acked["recall"] == name
            await refused("recall_ack", "lane-exists")
            await refused("finding_file", "recall-unnamed", note=finding("Unnamed"))
            filed_ = await call("finding_file", note=finding("Done", recall=name))
            assert filed_["recall"] == name
            assert (await call("recall_status"))["recalls"][0]["acked"] is True

    try:
        anyio.run(run)
    finally:
        srv.close()


def test_what_describes_the_actions_knows_the_recall_ones(tmp_path):
    from homelabnext.codemode import model

    svc = service(tmp_path)
    rows = {row["action"]: row for row in svc.actions_for(TRIAGE)}
    assert rows["recall.status"]["params_schema"]["properties"] == {}
    assert set(rows["recall.ack"]["params"]) == {"recall", "body"}
    lane = svc._action("recall.ack").handler
    assert set(model._lane_params(lane)["properties"]) == {"recall", "body"}


def test_a_recall_and_its_acks_give_each_caller_its_own_part(tmp_path):
    callers = [
        {"uid": os.getuid(), "profile": TRIAGE, "recall": True},
        {"uid": os.getuid() + 1, "profile": SCRIBE},
    ]
    every = {**DOC["grants"][1], "profile": "profile:controller", "actions": ["records.read"]}
    every |= {"tlp_ceiling": "red", "recall_sees_all": True}
    svc = service(tmp_path, callers=callers, grants=[*grants(scribe="red"), every])
    parts = {"triage": "isolate the sensor", "other": "watch the gateway"}
    asked = {"title": "Patch now", "parts": parts, "drill": False, "body": "Everyone: the lot."}
    recall = svc.records_relay("recall-raise", "sso:operator-one", asked)["name"]
    ack = Path(svc.call(TRIAGE, "recall.ack", {"body": "Sensor isolated."})["path"]).name

    def read(who, name):
        out = svc.call(who, "records.read", {"name": name})
        return out, str(out)

    mine, said = read(TRIAGE, recall)
    assert mine["frontmatter"]["parts"] == {"triage": "isolate the sensor"}
    assert "watch the gateway" not in said and "the lot" not in said
    assert mine["left_out"] == "the parts of others and the text are left out"
    for name in (recall, ack):  # not addressed: the record is not there for them
        with pytest.raises(Denied) as refused:
            svc.call(SCRIBE, "records.read", {"name": name})
        assert refused.value.reason == "record-not-found"
    all_, said = read("profile:controller", recall)
    assert all_["frontmatter"]["parts"] == parts and "the lot" in said
    assert "Sensor isolated." in read(TRIAGE, ack)[1]
    assert "Sensor isolated." in read("profile:controller", ack)[1]
    listed = svc.call(SCRIBE, "records.list", {"directory": "incidents"})
    assert (listed["records"], listed["total"], listed["left_out"]) == ([], 0, 2)
    assert "patch-now" not in str(listed) and "Patch now" not in str(listed)
    named = finding("Seen", recall=recall)
    path = svc.call(TRIAGE, "finding.file", {"note": named, "body": f"Under {recall}."})["path"]
    assert recall in read(TRIAGE, Path(path).name)[1]
    assert recall not in read(SCRIBE, Path(path).name)[1]
    seen = svc.call(TRIAGE, "records.list", {"directory": "incidents"})
    assert "left_out" not in seen and recall in str(seen) and "Patch now" in str(seen)
    over = {"name": recall, "note": "The gateway was clean."}
    svc.records_relay("recall-resolve", "sso:operator-one", over)
    assert "was clean" not in read(TRIAGE, recall)[1]
    assert "was clean" in read("profile:controller", recall)[1]
