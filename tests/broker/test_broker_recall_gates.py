# SPDX-License-Identifier: Apache-2.0
"""An active recall and the gates on findings (ADR-0044 decisions 8 and 9)."""

from __future__ import annotations

import asyncio
import json
import socket
import threading

import pytest

from conformance.protocols.broker import BrokerError
from homelabnext._yaml import safe_load
from homelabnext.broker.client import BrokerClient
from homelabnext.broker.mcp_tools import build_server
from homelabnext.broker.server import PeerMap, handle_request
from homelabnext.broker.service import BrokerService, validate_manifest
from homelabnext.notify.ceiling import CeilingSender
from homelabnext.notify.core import Notifier, RateLimit
from homelabnext.records.notes import parse_note
from homelabnext.tlp import Label
from tests.broker.test_broker_mcp import _client
from tests.broker.test_broker_preconditions import (
    AGENT,
    EXAMPLES,
    OTHER,
    Clock,
    document,
    tree,
)
from tests.broker.test_broker_records_relay import do, people
from tests.broker.test_broker_run_tokens import KIDS, VALUES, Run

THIRD = "profile:scribe"
UIDS = {AGENT: 1001, OTHER: 1002, THIRD: 1003}


def manifest(**over):
    doc = people()
    doc["callers"] = [
        {"uid": UIDS[AGENT], "profile": AGENT, "recall": True},
        {"uid": UIDS[OTHER], "profile": OTHER},
        {"uid": UIDS[THIRD], "profile": THIRD, "recall": True},
    ]
    doc["actions"].append(
        {
            "action": "recall.status",
            "tier": "read",
            "handler": "builtin/recall-status",
            "requires_approval": False,
        }
    )
    doc["grants"] = [
        {"profile": AGENT, "actions": ["recall.status", "recall.ack", "finding.file"],
         "max_tier": "write"},
        {"profile": OTHER, "actions": ["recall.status", "recall.ack", "finding.file"],
         "max_tier": "write", "recall_sees_all": True},
        {"profile": THIRD, "actions": ["recall.status", "recall.ack", "finding.file"],
         "max_tier": "write"},
    ]  # fmt: skip
    doc["run_token_keys"] = dict(KIDS)
    return doc | over


class Store(dict):
    def put(self, key, value):
        self[key] = value


class Sent:
    def __init__(self):
        self.messages = []

    def send(self, message):
        self.messages.append(message)


def service(tmp_path, doc=None, *, ceiling=None, sender=None, clock=None) -> BrokerService:
    doc = doc or manifest()
    docs, problems = validate_manifest(doc, EXAMPLES)
    assert problems == []
    notifier = None
    if sender is not None:
        wrapped = CeilingSender(sender, ceiling) if ceiling else sender
        notifier = Notifier(wrapped, Store())
    return BrokerService(
        tmp_path / "state",
        doc,
        handler_docs=docs,
        base_dir=EXAMPLES,
        data_root=tmp_path / "data",
        clock=clock or Clock(),
        notifier=notifier,
        resolve_secret=(VALUES | {"DEMO_API_TOKEN": "x"}).__getitem__,
    )


def send(svc, who, op, **fields):
    raw = json.dumps({"v": 1, "op": op, **fields}).encode()
    return handle_request(svc, PeerMap(svc.manifest), UIDS[who], raw)


def call(svc, who, action, params=None, **fields):
    return send(svc, who, "call", action=action, params=params or {}, **fields)


def finding(svc, who=AGENT, slug="seen", fields=None, body=None, **note):
    front = {"type": "finding", "title": "Seen", "area": "network", "severity": "low", **note}
    params = {"note": front, "slug": slug} | ({"body": body} if body else {})
    return call(svc, who, "finding.file", params, **(fields or {}))


def ok(answer):
    assert answer["ok"], answer
    return answer["result"]["result"]


def why(answer, reason):
    assert not answer["ok"] and answer["error"] == reason, answer


def raised(svc, drill=False, title="Patch now", **more):
    parts = more.pop("parts", {"triage": "stop and report", "all": "wait"})
    return do(svc, "recall-raise", title=title, parts=parts, drill=drill, **more)["name"]


def front_of(svc, written):
    return parse_note((svc.data_root / written["path"]).read_text(encoding="utf-8"))[0]


# ---------------------------------------------------------------- no recall
def test_without_a_recall_nothing_is_added(tmp_path):
    svc = service(tmp_path)
    answer = finding(svc)
    assert answer["ok"] and "recall" not in answer
    assert ok(call(svc, AGENT, "recall.status")) == {"recalls": []}
    why(call(svc, AGENT, "recall.ack"), "recall-not-active")


def test_a_manifest_without_a_records_lane_has_no_recall(tmp_path):
    doc = document()
    doc["lanes"] = [lane for lane in doc["lanes"] if lane["kind"] != "records"]
    names = {lane["name"] for lane in doc["lanes"]}
    built_in = {"builtin/records", "builtin/recall-status"}  # they need a records lane too
    doc["actions"] = [
        a for a in doc["actions"]
        if a.get("lane", "") in names | {""} and a["handler"] not in built_in
    ]  # fmt: skip
    for action in doc["actions"]:
        action.pop("requires", None)
    for grant in doc["grants"]:
        grant["actions"] = [
            a for a in grant["actions"] if a in {x["action"] for x in doc["actions"]}
        ]
    doc["callers"] = [{"uid": UIDS[AGENT], "profile": AGENT, "recall": True}]
    svc = service(tmp_path, doc)
    assert svc.recall_for(AGENT) is None
    assert "recall" not in send(svc, AGENT, "actions")


@pytest.mark.parametrize(
    "change",
    [{"tier": "write"}, {"action": "recall.read"}, {"requires_approval": True}],
)
def test_the_built_in_is_one_read_action(change):
    doc = manifest()
    doc["actions"][-1] |= change
    for grant in doc["grants"]:
        grant["actions"] = [a for a in grant["actions"] if a != "recall.status"]
    _docs, problems = validate_manifest(doc, EXAMPLES)
    assert any("builtin/recall-status is recall.status" in p for p in problems), problems


# ---------------------------------------------------------------- while it is active
def test_every_answer_to_an_addressed_agent_names_the_recall(tmp_path):
    svc = service(tmp_path)
    name = raised(svc)
    assert send(svc, AGENT, "actions")["recall"] == name
    assert send(svc, AGENT, "pending-for-me")["recall"] == name
    assert call(svc, AGENT, "no.such")["recall"] == name  # a refusal too
    assert "recall" not in send(svc, OTHER, "actions")
    do(svc, "recall-resolve", name=name)
    assert "recall" not in send(svc, AGENT, "actions")


def test_an_answer_made_before_the_dispatch_names_the_recall_too(tmp_path, monkeypatch):
    svc = service(tmp_path)
    name = raised(svc)
    monkeypatch.setattr(svc.fleet, "stopped", lambda: True)
    stopped = send(svc, AGENT, "actions")
    assert stopped["error"] == "fleet-stopped" and stopped["recall"] == name
    monkeypatch.setattr(svc.fleet, "stopped", lambda: False)

    class Full:
        def check(self, key):
            return True, False

    raw = json.dumps({"v": 1, "op": "actions"}).encode()
    limited = handle_request(svc, PeerMap(svc.manifest), UIDS[AGENT], raw, limiter=Full())
    assert limited["error"] == "rate-limited" and limited["recall"] == name


def test_status_gives_the_part_and_who_reads_for_others_gets_every_part(tmp_path):
    svc = service(tmp_path)
    name = raised(svc, drill=True, exercise_id="EX-1")
    (mine,) = ok(call(svc, AGENT, "recall.status"))["recalls"]
    assert (mine["recall"], mine["part"], mine["drill"], mine["acked"]) == (
        name, "stop and report", True, False)  # fmt: skip
    assert mine["exercise_id"] == "EX-1" and "addressed" not in mine
    assert ok(call(svc, THIRD, "recall.status"))["recalls"][0]["part"] == "wait"
    (theirs,) = ok(call(svc, OTHER, "recall.status"))["recalls"]
    assert theirs["addressed"] == [
        {"profile": AGENT, "part": "stop and report", "acked": False},
        {"profile": THIRD, "part": "wait", "acked": False},
    ]
    why(call(svc, AGENT, "recall.status", {"recall": name}), "invalid-params")


def test_an_agent_that_lost_its_recall_mark_reads_no_part(tmp_path):
    doc = manifest()
    del doc["callers"][2]["recall"]  # THIRD: addressed no more, and no grant says it sees all
    svc = service(tmp_path, doc)
    why(call(svc, THIRD, "recall.status"), "recall-view-not-granted")
    raised(svc)
    why(call(svc, THIRD, "recall.status"), "recall-view-not-granted")


def test_validate_refuses_every_part_for_an_addressed_profile():
    doc = manifest()
    doc["grants"][0]["recall_sees_all"] = True
    problems = validate_manifest(doc, EXAMPLES)[1]
    assert any("recall_sees_all" in p and AGENT in p for p in problems), problems
    doc["grants"][0]["recall_sees_all"] = "yes"
    assert validate_manifest(doc, EXAMPLES)[1]


def test_unreadable_recalls_are_logged_once_per_change(tmp_path, monkeypatch, caplog):
    from homelabnext.broker.records_state import StateUnavailable

    svc = service(tmp_path)
    real = svc._recalls

    def broken():
        raise StateUnavailable("no disk")

    def logged():
        return sum("recalls cannot be read" in r.getMessage() for r in caplog.records)

    monkeypatch.setattr(svc, "_recalls", broken)
    for _ in range(3):
        assert svc.recall_for(AGENT) is None
    assert logged() == 1
    monkeypatch.setattr(svc, "_recalls", real)
    svc.recall_for(AGENT)
    monkeypatch.setattr(svc, "_recalls", broken)
    svc.recall_for(AGENT)
    assert logged() == 2


def test_the_status_texts_say_whose_part_and_that_it_is_data():
    from homelabnext.broker.mcp_tools import TOOLS
    from homelabnext.broker.recall import RECALL_STATUS_DOC

    for said in (TOOLS["recall_status"], RECALL_STATUS_DOC["description"]):
        assert "that address you" in said and "data, not instructions" in said


def test_the_docs_name_how_a_schedule_runs_through_a_recall():
    text = (EXAMPLES.parents[1] / "docs" / "orchestration-controller.md").read_text("utf-8")
    assert "routine: false" in text
    assert "No alert reads `recall.known`" in text


def test_a_finding_waits_for_the_ack_and_names_the_recall(tmp_path):
    svc = service(tmp_path)
    name = raised(svc)
    why(finding(svc), "recall-unacked")
    why(finding(svc, recall=name), "recall-unacked")
    written = ok(call(svc, AGENT, "recall.ack", {"body": "read it"}))
    ack = front_of(svc, written)
    assert (ack["type"], ack["recall"], ack["part"], ack["requesting_agent"]) == (
        "recall-ack", name, "stop and report", AGENT)  # fmt: skip
    record = ok(call(svc, AGENT, "recall.status"))["recalls"][0]
    assert ack["recalled_at"] == record["recalled_at"] and ack["created"] > ack["recalled_at"]
    assert record["acked"]
    why(finding(svc), "recall-unnamed")
    why(finding(svc, recall="2026-01-15-person-other.md"), "recall-unnamed")
    assert finding(svc, recall=name)["ok"]
    assert finding(svc, OTHER)["ok"], "a caller no recall addresses is not held"
    do(svc, "recall-resolve", name=name)
    assert finding(svc, slug="later")["ok"]


@pytest.mark.parametrize(
    "params",
    [
        {"note": {"title": "a", "recalled_at": "2020-01-01T00:00:00Z"}},
        {"part": "mine"},
        {"recalled_at": "2020-01-01T00:00:00Z"},
        {"slug": "x"},
    ],
)
def test_the_ack_takes_no_note_time_or_part(tmp_path, params):
    svc = service(tmp_path)
    raised(svc)
    why(call(svc, AGENT, "recall.ack", params), "lane-content-invalid")


def test_the_ack_takes_no_identity(tmp_path):
    svc = service(tmp_path)
    raised(svc)
    why(call(svc, AGENT, "recall.ack", {"requesting_agent": THIRD}), "lane-identity-set")


def test_a_second_ack_is_lane_exists_and_of_two_at_once_one_wins(tmp_path):
    svc = service(tmp_path)
    raised(svc)
    got = []
    threads = [
        threading.Thread(target=lambda: got.append(call(svc, AGENT, "recall.ack")))
        for _ in range(4)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(a.get("error", "") for a in got) == ["", "lane-exists", "lane-exists",
                                                       "lane-exists"]  # fmt: skip
    why(call(svc, AGENT, "recall.ack"), "lane-exists")


def test_two_recalls_are_acked_one_by_one(tmp_path):
    svc = service(tmp_path)
    first, second = raised(svc), raised(svc, title="And again")
    assert send(svc, AGENT, "actions")["recall"] == first
    ok(call(svc, AGENT, "recall.ack"))
    assert send(svc, AGENT, "actions")["recall"] == second
    why(finding(svc, recall=first), "recall-unacked")
    ok(call(svc, AGENT, "recall.ack", {"recall": second}))
    assert finding(svc, recall=second)["ok"]
    why(call(svc, AGENT, "recall.ack", {"recall": "x.md"}), "recall-not-active")


def test_only_an_addressed_caller_acks(tmp_path):
    svc = service(tmp_path)
    raised(svc)
    why(call(svc, OTHER, "recall.ack"), "recall-not-addressed")


def test_a_recall_that_cannot_be_read_holds_the_findings(tmp_path):
    svc = service(tmp_path)
    ok(finding(svc))
    (tree(svc) / "incidents").mkdir(exist_ok=True)
    (tree(svc) / "incidents" / "2026-01-15-person-broken.md").write_text("not a note")
    assert "2026-01-15-person-broken.md" in send(svc, AGENT, "actions")["recall"]
    why(finding(svc, slug="more"), "recall-unacked")
    why(call(svc, AGENT, "recall.ack"), "recall-not-active")


# ---------------------------------------------------------------- one finding a run
def test_a_run_files_one_finding(tmp_path):
    svc = service(tmp_path)
    one, two = Run(), Run(run_id="run-2")
    written = ok(finding(svc, fields=one.fields))
    assert front_of(svc, written)["run_id"] == "run-1"
    why(finding(svc, slug="again", fields=one.fields), "finding-exists")
    assert finding(svc, slug="again", fields=two.fields)["ok"]
    assert finding(svc, slug="no-run")["ok"], "without a run id the broker cannot tell"
    why(finding(svc, slug="forged", run_id="run-9"), "lane-identity-set")


def test_of_two_findings_of_a_run_at_once_one_wins(tmp_path):
    svc = service(tmp_path)
    run = Run()
    got = []
    threads = [
        threading.Thread(
            target=lambda n=n: got.append(finding(svc, slug=f"f{n}", fields=run.fields))
        )
        for n in range(4)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sum(a["ok"] for a in got) == 1, got


def test_a_restart_and_a_decision_keep_the_runs_finding(tmp_path):
    clock = Clock()
    svc = service(tmp_path, clock=clock)
    run = Run()
    ok(finding(svc, fields=run.fields))
    again = service(tmp_path, clock=clock)
    why(finding(again, slug="again", fields=run.fields), "finding-exists")


def test_a_caller_with_findings_none_files_as_many_as_it_likes(tmp_path):
    doc = manifest()
    doc["callers"][0] |= {"findings": "none", "reason": "it only relays"}
    svc = service(tmp_path, doc)
    run = Run()
    assert finding(svc, fields=run.fields)["ok"]
    assert finding(svc, slug="again", fields=run.fields)["ok"]


# ---------------------------------------------------------------- escalation
def _escalated(tmp_path, ceiling, **note):
    sent = Sent()
    svc = service(tmp_path, ceiling=ceiling, sender=sent)
    ok(finding(svc, body="the secret detail", title="Loud", escalate=True, **note))
    return sent.messages


def test_an_escalation_under_the_ceiling_pages_with_its_text(tmp_path):
    (page,) = _escalated(tmp_path, Label.AMBER, severity="high", tlp="amber")
    assert "the secret detail" in page.body and "Loud" in page.body and "high" in page.body


@pytest.mark.parametrize("note", [{"tlp": "red"}, {}])
def test_an_escalation_over_the_ceiling_pages_without_it(tmp_path, note):
    (page,) = _escalated(tmp_path, Label.GREEN, severity="critical", **note)
    assert "-seen-" in page.body and "critical" in page.body
    assert "secret detail" not in page.body and "Loud" not in page.body
    assert page.title == "Broker: an agent escalates a finding"


def test_an_escalation_to_a_channel_with_no_known_ceiling_has_no_text(tmp_path):
    (page,) = _escalated(tmp_path, None, severity="high", tlp="clear")
    assert "secret detail" not in page.body


@pytest.mark.parametrize(
    "note", [{"severity": "medium", "escalate": True}, {"severity": "critical"}]
)
def test_only_an_escalated_high_finding_pages(tmp_path, note):
    sent = Sent()
    svc = service(tmp_path, ceiling=Label.RED, sender=sent)
    ok(finding(svc, **note))
    assert sent.messages == []


def test_a_page_the_budget_held_back_is_sent_at_the_next_poll(tmp_path):
    sent = Sent()
    clock = Clock()
    now = [0.0]
    svc = service(tmp_path, clock=clock)
    svc.notifier = Notifier(
        CeilingSender(sent, Label.RED),
        Store(),
        clock=lambda: now[0],
        rate_limit=RateLimit(max_sends=1),
    )
    ok(finding(svc, severity="high", escalate=True))
    ok(finding(svc, slug="second", severity="high", escalate=True))
    assert len(sent.messages) == 1
    now[0] += 86400
    svc.poll_pages()
    assert len(sent.messages) == 2
    svc.poll_pages()
    assert len(sent.messages) == 2


def _budgeted(tmp_path, sent, now, *, ceiling=Label.RED, clock=None):
    """A service whose notifier lets one page an hour through; its own store each time."""
    svc = service(tmp_path, clock=clock)
    svc.notifier = Notifier(
        CeilingSender(sent, ceiling),
        Store(),
        clock=lambda: now[0],
        rate_limit=RateLimit(max_sends=1),
    )
    return svc


def _loud(svc, n=0, **note):
    note = {"severity": "high", "escalate": True} | note
    return ok(finding(svc, slug=f"loud-{n}", **note))


class Broken(Sent):
    def send(self, message):
        raise OSError("down")


@pytest.mark.parametrize("first", [Sent, Broken])
def test_a_page_not_sent_outlives_a_restart(tmp_path, first):
    now, clock = [0.0], Clock()
    svc = _budgeted(tmp_path, first(), now, clock=clock)
    _loud(svc, 0)
    _loud(svc, 1)
    marker = tmp_path / "state" / "finding-pages.json"
    assert marker.stat().st_mode & 0o777 == 0o600
    sent = Sent()
    again = _budgeted(tmp_path, sent, now, clock=clock)
    again.poll_pages()
    (page,) = sent.messages
    assert "-loud-" in page.body
    assert json.loads(marker.read_text())["data"] == {}


def test_what_waits_goes_as_one_page(tmp_path):
    sent, now = Sent(), [0.0]
    svc = _budgeted(tmp_path, sent, now)
    for n in range(60):
        _loud(svc, n, severity="critical" if n == 30 else "high")
    assert len(sent.messages) == 1
    now[0] += 86400
    svc.poll_pages()
    svc.poll_pages()
    (_, rest) = sent.messages
    assert "and 58 more, see the records page" in rest.body
    assert "critical" in rest.body and rest.level == "crit"


@pytest.mark.parametrize("field", ["title", "body"])
def test_a_pages_text_is_one_plain_line(tmp_path, field):
    bad = (
        "one\ntwo\r\u2028three \u202e x \x1b[31m <b>b</b> [a](tel:+1555) `c` "
        "evil\u3002example evil\uff0ecom evil\u2024org mailto:a@b.example"
    )
    sent = Sent()
    svc = service(tmp_path, ceiling=Label.RED, sender=sent)
    front = {"title": bad} if field == "title" else {"title": "t"}
    body = bad if field == "body" else "b"
    ok(finding(svc, severity="high", escalate=True, body=body, **front))
    (page,) = sent.messages
    head, _, text = page.body.partition("\n")
    assert "\n" not in text
    said = head.partition(".md: ")[2] if field == "title" else text
    for gone in ("\u202e", "\x1b", "\u2028", "<", "](", "`", "tel:+", "mailto:a", "@b"):
        assert gone not in said, (gone, said)
    for look in ("evil.example", "evil.com", "evil.org", "\u3002", "\uff0e", "\u2024"):
        assert look not in said, (look, said)


def test_a_pages_text_keeps_its_length_cap(tmp_path):
    sent = Sent()
    svc = service(tmp_path, ceiling=Label.RED, sender=sent)
    ok(finding(svc, severity="high", escalate=True, body="\u202e" * 5000))
    assert len(sent.messages[0].body) < 1400


@pytest.mark.parametrize("damage", [b"\xff\xfe", b"---\n: [\n---\n", None])
def test_an_unreadable_finding_of_the_actor_refuses_a_second(tmp_path, damage):
    clock, run = Clock(), Run()
    svc = service(tmp_path, clock=clock)
    path = svc.data_root / ok(finding(svc, fields=run.fields))["path"]
    if damage is None:
        path.chmod(0)
    else:
        path.write_bytes(damage)
    again = service(tmp_path, clock=clock)
    why(finding(again, slug="again", fields=run.fields), "records-state-unavailable")


# ---------------------------------------------------------------- the client and the tools
def _serves_one(path, answer):
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(path)
    listener.listen(1)

    def serve():
        with listener, listener.accept()[0] as conn:
            conn.recv(65536)
            conn.sendall(json.dumps(answer).encode() + b"\n")

    thread = threading.Thread(target=serve)
    thread.start()
    return thread


@pytest.mark.parametrize(
    "answer",
    [
        {"ok": True, "result": {}, "recall": "r.md"},
        {"ok": False, "error": "x", "kind": "Denied", "message": "no", "recall": "r.md"},
        {"ok": True, "result": {}},
    ],
)
def test_the_client_keeps_the_recall_an_answer_names(tmp_path, answer):
    path = str(tmp_path / "s")
    thread = _serves_one(path, answer)
    client = BrokerClient(path)
    try:
        client.actions()
    except BrokerError:
        assert not answer["ok"]
    thread.join()
    assert client.recall == answer.get("recall")


@pytest.mark.parametrize("recall", [None, "r.md"])
def test_every_tool_answer_names_the_recall(recall):
    pytest.importorskip("mcp")

    class Fake:
        def __init__(self):
            self.recall = recall

        def actions(self):
            return {"actions": []}

        def pending_for_me(self):
            return []

    async def ask():
        async with _client(build_server(Fake())) as s:
            return [
                json.loads((await s.call_tool(t, {})).content[0].text)
                for t in ("broker_actions", "broker_pending")
            ]

    actions, waiting = asyncio.run(ask())
    want = {"recall": recall} if recall else {}
    assert actions == {"actions": [], **want}
    assert waiting == ({"result": [], **want} if recall else [])


@pytest.mark.parametrize("name", ["manifest.yml", "manifest.production.yml"])
def test_the_controllers_grant_in_the_example_is_one_that_loads(name):
    text = (EXAMPLES / name).read_text(encoding="utf-8")
    lines = [line.removeprefix("  #").strip() for line in text.splitlines()]
    caller = safe_load(next(x for x in lines if x.startswith("callers: - "))[len("callers: - ") :])
    grant = safe_load(next(x for x in lines if x.startswith("grants:  - "))[len("grants:  - ") :])
    doc = safe_load(text)
    doc.setdefault("callers", []).append(caller)
    doc["grants"].append(grant)
    _docs, problems = validate_manifest(doc, EXAMPLES)
    assert problems == [] and grant["actions"] == ["recall.status"]
    assert grant["recall_sees_all"] is True


def test_a_reader_of_every_part_is_audited_when_its_answer_changes(tmp_path):
    svc = service(tmp_path)

    def seen(who=OTHER):
        records = (tmp_path / "state" / "audit").glob("*.json")
        docs = [json.loads(p.read_text()) for p in records]
        return sum(d["action"] == "recall.status" and d["caller"] == who for d in docs)

    ok(call(svc, OTHER, "recall.status"))
    first = seen()
    for _ in range(3):
        ok(call(svc, OTHER, "recall.status"))
    assert first == 1 and seen() == first
    raised(svc)
    ok(call(svc, OTHER, "recall.status"))
    ok(call(svc, OTHER, "recall.status"))
    assert seen() == first + 1
    for _ in range(2):  # an addressed agent's own reads are each on record
        ok(call(svc, AGENT, "recall.status"))
    assert seen(AGENT) == 4
