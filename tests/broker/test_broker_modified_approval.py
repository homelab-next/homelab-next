# SPDX-License-Identifier: Apache-2.0
"""An approval with changes: the approver edits the proposal text, and the approval binds both the
request as filed (its digest, never altered) and ``sha256(modified_text)``.  An approval as filed
is unchanged, a tampered or oversized or binary text is refused, and single use still holds."""

from __future__ import annotations

import hashlib
import json
import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from conformance.protocols.broker import BrokerError, Denied, InvalidArguments
from homelabnext.agent.schemas import schema_errors
from homelabnext.broker import (
    decide,
    modified_text_digest,
    modified_text_max,
    modified_text_problem,
)
from homelabnext.broker.service import BrokerService

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples" / "broker" / "manifest.yml"
T0 = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
AGENT = "profile:triage"
APPROVER = "sso:operator-one"
ORIGINAL = "Title: restart the queue\n\nRestart svc:queue with a 30 s grace.\n"
EDITED = "Title: restart the queue\n\nRestart svc:queue with a 60 s grace.\n"


class Clock:
    def __init__(self) -> None:
        self.t = T0

    def __call__(self) -> datetime:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += timedelta(seconds=seconds)


@pytest.fixture
def svc(tmp_path):
    """The example broker with ``memory.write`` (a text-carrying action) made approval-gated."""
    shutil.copytree(EXAMPLE.parent, tmp_path / "broker")
    manifest = tmp_path / "broker" / "manifest.yml"
    text = manifest.read_text()
    gated = text.replace(
        "lane: memory, requires_approval: false", "lane: memory, requires_approval: true"
    )
    assert gated != text
    manifest.write_text(gated)
    return BrokerService.from_manifest(
        manifest,
        tmp_path / "state",
        data_root=tmp_path / "data",
        clock=Clock(),
        resolve_secret={"DEMO_API_TOKEN": "fake-demo-token-4b1d"}.__getitem__,
    )


def _file(svc) -> str:
    svc.clock.advance(1)
    return svc.submit(AGENT, "memory.write", {"name": "queue-notes.md", "content": ORIGINAL})


def _digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def _audit(svc, op="approve"):
    return [d for d in svc.state.audit_records() if d["operation"] == op]


def test_approve_as_filed_is_unchanged(svc):
    rid = _file(svc)
    appr = svc.approve(rid, APPROVER)
    assert not {"modified_text", "modified_digest", "modified_param"} & set(appr)
    assert schema_errors("broker", "approval", appr) == []
    detail = svc.detail(AGENT, rid)
    assert detail["modified"] is False and "approved_text" not in detail
    assert detail["original_digest"] == detail["request"]["digest"]
    assert "modified_digest" not in _audit(svc)[-1]


def test_approve_with_changes_records_both_digests_and_keeps_the_original(svc):
    rid = _file(svc)
    original = svc.state.get_request(rid)["request"]
    appr = svc.approve(rid, APPROVER, modified_text=EDITED, modified_param="content")
    assert schema_errors("broker", "approval", appr) == []
    assert appr["request_digest"] == original["digest"]
    assert appr["modified_digest"] == _digest(EDITED) == modified_text_digest(EDITED)
    assert appr["modified_text"] == EDITED and appr["modified_param"] == "content"
    # the request as filed is untouched, and so is its digest
    assert svc.state.get_request(rid)["request"] == original
    assert original["params"]["content"] == ORIGINAL
    rec = _audit(svc)[-1]
    assert rec["request_digest"] == original["digest"]
    assert rec["modified_digest"] == _digest(EDITED)
    assert schema_errors("broker", "audit", rec) == []
    assert EDITED not in json.dumps(rec) and ORIGINAL not in json.dumps(rec)
    detail = svc.detail(AGENT, rid)
    assert detail["modified"] is True and detail["approved_text"] == EDITED
    assert detail["original_digest"] == original["digest"]
    assert detail["modified_digest"] == _digest(EDITED)
    assert detail["modified_param"] == "content" and detail["approval_id"] == appr["approval_id"]
    assert detail["request"]["params"]["content"] == ORIGINAL
    assert svc.pending()[0]["approved"] is True


def test_a_supplied_modified_digest_must_match_the_text(svc):
    rid = _file(svc)
    ok = svc.approve(
        rid, APPROVER, modified_text=EDITED, modified_param="content",
        modified_digest=_digest(EDITED),
    )  # fmt: skip
    assert ok["modified_digest"] == _digest(EDITED)
    rid = _file(svc)
    with pytest.raises(InvalidArguments) as info:
        svc.approve(
            rid, APPROVER, modified_text=EDITED + "x", modified_param="content",
            modified_digest=_digest(EDITED),
        )  # fmt: skip
    assert info.value.reason == "modified-digest-mismatch"
    assert "grace" not in str(info.value)  # the text is never echoed back
    assert [p["approval_state"] for p in svc.pending() if p["request_id"] == rid] == ["none"]
    refusal = _audit(svc)[-1]
    assert refusal["outcome"] == "invalid" and refusal["reason"] == "modified-digest-mismatch"


def test_an_approval_edited_on_disk_is_void(svc):
    """The text is bound by its digest: changed after it was filed, the approval no longer holds."""
    rid = _file(svc)
    appr = svc.approve(rid, APPROVER, modified_text=EDITED, modified_param="content")
    [path] = list((svc.state.root / "approvals" / rid).glob("*.json"))
    doc = json.loads(path.read_text())
    doc["modified_text"] = EDITED.replace("60", "600")
    path.write_text(json.dumps(doc))
    assert svc.approval_state(rid, svc.state.get_request(rid)["request"]) == "invalid"
    detail = svc.detail(AGENT, rid)
    assert detail["modified"] is False and detail["modified_invalid"] is True
    assert "approved_text" not in detail and appr["approval_id"] == detail["approval_id"]
    with pytest.raises(Denied) as info:
        svc.run(AGENT, rid)
    assert info.value.reason == "approval-digest-mismatch"


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   \n",
        "a\x00b",
        "a\x1bb",
        "a\rb",
        "a\x7fb",
        "a\x85b",
        "lone \ud800 surrogate",
        b"bytes",
        None,
    ],
)
def test_binary_and_empty_text_is_refused(svc, text):
    rid = _file(svc)
    with pytest.raises(InvalidArguments) as info:
        svc.approve(rid, APPROVER, modified_text=text, modified_param="content")
    assert info.value.reason == "modified-text-invalid"
    assert svc.pending()[0]["approval_state"] == "none"


def test_oversized_text_is_refused_at_the_limit_in_bytes(svc):
    limit = modified_text_max()
    assert (
        limit
        == json.loads((ROOT / "schemas/broker/approval.schema.json").read_text())["properties"][
            "modified_text"
        ]["maxLength"]
    )
    assert modified_text_problem("x" * limit) is None
    assert modified_text_problem("x" * (limit + 1))
    assert modified_text_problem("é" * (limit // 2 + 1))  # two bytes each: too many bytes
    rid = _file(svc)
    with pytest.raises(InvalidArguments) as info:
        svc.approve(rid, APPROVER, modified_text="x" * (limit + 1), modified_param="content")
    assert info.value.reason == "modified-text-invalid"
    ok = svc.approve(rid, APPROVER, modified_text="x" * limit, modified_param="content")
    assert schema_errors("broker", "approval", ok) == []


@pytest.mark.parametrize("param", [None, "", "nope", "../content"])
def test_the_param_must_name_a_text_param_of_the_request(svc, param):
    rid = _file(svc)
    with pytest.raises(InvalidArguments) as info:
        svc.approve(rid, APPROVER, modified_text=EDITED, modified_param=param)
    assert info.value.reason == "modified-param-invalid"


def test_text_without_a_param_and_a_param_without_text_are_refused(svc):
    rid = _file(svc)
    with pytest.raises(InvalidArguments):
        svc.approve(rid, APPROVER, modified_text=EDITED)
    with pytest.raises(InvalidArguments):
        svc.approve(rid, APPROVER, modified_param="content")


def test_the_approver_rules_apply_to_an_approval_with_changes(svc):
    rid = _file(svc)
    for who, reason in (
        ("sso:triage", "approval-self-approved"),
        ("sso:stranger", "approval-approver-not-allowed"),
    ):
        with pytest.raises(Denied) as info:
            svc.approve(rid, who, modified_text=EDITED, modified_param="content")
        assert info.value.reason == reason
    assert svc.detail(AGENT, rid)["modified"] is False


def test_a_denial_carries_no_text(svc):
    rid = _file(svc)
    with pytest.raises(InvalidArguments):
        svc._decide_request(rid, APPROVER, "denied", None, EDITED, "content", None)
    assert svc.pending()[0]["approval_state"] == "none"  # still waiting: nothing was filed
    svc.deny(rid, APPROVER)


def test_replay_protection_is_unchanged(svc):
    """An approval with changes is single use like any: it runs once, then is consumed."""
    rid = _file(svc)
    svc.approve(rid, APPROVER, modified_text=EDITED, modified_param="content")
    svc.clock.advance(5)
    svc.run(AGENT, rid)
    assert svc.status(AGENT, rid).state == "done"
    with pytest.raises(BrokerError) as info:
        svc.run(AGENT, rid)
    assert info.value.reason == "not-pending"
    # and the approval document itself cannot be replayed against another run of the same request
    req = svc.state.get_request(rid)["request"]
    appr = svc.state.approvals(rid)[-1]
    view = dict(svc._view(), mode="enforce")
    first = decide(view, req, appr, now="2026-01-15T10:00:30Z", store=svc.approvals)
    assert first["reason"] == "approval-replayed"  # consumed by the run above


def test_the_wire_op_carries_the_fields(tmp_path):
    from homelabnext.broker.server import RELAY_OPS

    assert {"modified_text", "modified_param", "modified_digest"} <= RELAY_OPS["approve"]
    assert not {"modified_text", "modified_param"} & RELAY_OPS["deny"]
