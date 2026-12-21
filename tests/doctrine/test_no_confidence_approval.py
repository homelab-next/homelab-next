# SPDX-License-Identifier: Apache-2.0
"""PRJ-084: confidence picks the queue, never the approval.

No code path approves (or lets an approval-gated action run) because a model reported a
confidence.  The paths that can approve or auto-decide are: the broker's decision table
(``broker.decide``), the broker's approval filing (``BrokerService.approve``), the risk gate's
bands, the vault auto-decide evaluator (``autodecide.evaluate``), the decision cascade
(``decide.cascade``) and the workflow packs (the approved-run rule is covered by the workflow tests: it runs only
what the broker says a person approved, never what an event's tier or confidence claims).  Each is checked below; the cascade
answers its own question (a label) and is never an approval.  Synthetic data only."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
import yaml

from homelabnext.autodecide import PolicyError, evaluate, load_policy, parse_policy, proposal_sha256
from homelabnext.broker import MemoryApprovalStore, decide, request_digest
from homelabnext.decide import Item, TierAnswer
from homelabnext.decide.cascade import Cascade
from homelabnext.decide.tiers import CallableTier

ROOT = Path(__file__).resolve().parents[2]
PKG = ROOT / "homelabnext"
NOW = "2026-01-15T10:02:00Z"
CONFIDENCES = (0.0, 0.5, 0.85, 0.99, 1.0, 1e9, float("inf"))

MANIFEST = {
    "manifest_id": "doctrine-test",
    "default": "deny",
    "mode": "enforce",
    "approval_ttl_s": 900,
    "actions": [
        {"action": "service.restart", "tier": "execute", "handler": "handlers/restart.sh",
         "requires_approval": True},
        {"action": "records.purge", "tier": "write", "handler": "handlers/purge.sh",
         "requires_approval": True},
        {"action": "host.reboot", "tier": "privileged", "handler": "handlers/reboot.sh",
         "requires_approval": True},
    ],
    "grants": [
        {"profile": "profile:operator", "actions": ["service.restart", "records.purge"],
         "max_tier": "execute"},
    ],
    "approvers": [{"issuer": "sso", "subject": "approver-one", "kind": "human"}],
}  # fmt: skip


def _request(**over):
    req = {
        "request_id": "req-0001",
        "action": "service.restart",
        "actor": "profile:operator",
        "target": "svc:queue",
        "params": {"grace_s": 30},
        "created": "2026-01-15T10:00:00Z",
    }
    req.update(over)
    req["digest"] = request_digest(req)
    return req


# ---------------------------------------------------------------- broker.decide
@pytest.mark.parametrize("conf", CONFIDENCES)
@pytest.mark.parametrize("field", ["confidence", "model_confidence", "score", "min_confidence"])
def test_broker_decide_holds_an_approval_gated_action_at_every_confidence(field, conf):
    """A confidence in the request (top level or params) changes nothing: still needs-approval."""
    for req in (
        _request(**{field: conf}),
        _request(params={"grace_s": 30, field: conf}),
        _request(params={"grace_s": 30}, risk={"confidence": conf}),
    ):
        d = decide(MANIFEST, req, None, now=NOW, store=MemoryApprovalStore())
        assert (d["verdict"], d["reason"]) == ("needs-approval", "approval-required")


@pytest.mark.parametrize("conf", CONFIDENCES)
def test_an_approval_document_must_be_a_denial_free_human_filing_not_a_confidence(conf):
    """An 'approval' that carries only a confidence (or a decision-cascade document) never runs."""
    req = _request()
    bogus = [
        {"confidence": conf},
        {"verdict": "accept", "confidence": conf, "tier_used": "small"},
        {"approval_id": "appr-x", "request_id": req["request_id"], "confidence": conf,
         "request_digest": req["digest"], "decision": "denied",
         "approver": {"subject": "approver-one", "issuer": "sso"},
         "approved_at": "2026-01-15T10:01:00Z"},
    ]  # fmt: skip
    for appr in bogus:
        try:
            d = decide(MANIFEST, req, appr, now=NOW, store=MemoryApprovalStore())
        except (KeyError, TypeError, ValueError):
            continue  # refused as malformed: never an allow
        assert d["verdict"] != "allow", appr


def test_a_cascade_decision_cannot_stand_in_for_an_approval():
    """The cascade's own decision document, at confidence 1.0, is not an approval of a request."""
    c = Cascade(
        _spec(),
        {"floor": _abstain("floor"), "small": _fixed("small", "accept", 1.0),
         "large": _abstain("large")},
    )  # fmt: skip
    dec = c.decide(Item("i-1", "restart the queue")).to_dict()
    assert dec["verdict"] == "accept" and dec["confidence"] == 1.0
    req = _request()
    try:
        d = decide(MANIFEST, req, dec, now=NOW, store=MemoryApprovalStore())
    except (KeyError, TypeError, ValueError):
        return
    assert d["verdict"] != "allow"


# ---------------------------------------------------------------- the decision cascade
def _spec(**over):
    from homelabnext.decide import parse_spec

    doc = {
        "id": "unit-spec",
        "version": 1,
        "question_set": ["Is it fine?"],
        "decision_table": [
            {"when": "fine", "then": "accept"},
            {"when": "noise", "then": "reject"},
            {"when": "otherwise", "then": "escalate"},
        ],
        "tiers": [
            {"name": "floor"},
            {"name": "small", "model_role": "mdl:fast-classifier", "min_confidence": 0.8},
            {"name": "large", "model_role": "mdl:main-reasoner", "min_confidence": 0.9},
        ],
        "error_direction": "fail-closed",
        "on_error": "escalate",
        "latency_budget_ms": 1000,
        "sample_audit_pct": 0,
    }
    doc.update(over)
    return parse_spec(doc)


def _fixed(name, label, conf, impact=None):
    return CallableTier(name, lambda item: TierAnswer(label, conf, impact))


def _abstain(name):
    return CallableTier(name, lambda item: TierAnswer(None))


@pytest.mark.parametrize("name", ["disclosure-risk", "hostile-content", "purpose-consistency",
                                  "sensitive-content"])  # fmt: skip
@pytest.mark.parametrize("conf", [0.9, 1.0])
def test_a_shipped_safety_cascade_never_accepts_at_any_confidence(name, conf):
    """In a safety spec ``accept`` is not an answer, however sure every tier is."""
    from homelabnext.decide.safety import SPECS_DIR, load_spec

    spec = load_spec(SPECS_DIR / f"{name}.yml")
    assert spec.safety
    c = Cascade(spec, {t.name: _fixed(t.name, "accept", conf) for t in spec.automatic_tiers})
    d = c.decide(Item("i-1", "x"))
    assert d.verdict != "accept" and not d.acted


def test_a_low_confidence_cascade_answer_is_a_person_and_never_acts():
    c = Cascade(
        _spec(),
        {"floor": _abstain("floor"), "small": _fixed("small", "accept", 0.79),
         "large": _fixed("large", "accept", 0.89)},
    )  # fmt: skip
    d = c.decide(Item("i-1", "x"))
    assert (d.verdict, d.escalated, d.acted) == ("human", True, False)


# ---------------------------------------------------------------- the auto-decide evaluator
SAMPLE = ROOT / "examples" / "vault-auto-decide" / "auto-decide.yml"


def _enforce_policy():
    doc = load_policy(SAMPLE)
    doc["mode"] = "enforce"
    doc["enforce"] = {"deny": True, "approve_detection": True, "approve_low": True}
    return parse_policy(doc)


def _note(**fields):
    head = "".join(f"{k}: {v}\n" for k, v in fields.items())
    return f"---\n{head}---\n\nbody\n"


@pytest.mark.parametrize("conf", [0, 0.5, 0.99, 1.0])
@pytest.mark.parametrize("label", ["VALIDATED", "VALIDATED-WITH-CAVEATS", "DUPLICATE"])
def test_autodecide_ignores_a_confidence_in_the_verdict_or_proposal(label, conf):
    """The same proposal and verdict decide identically with any confidence added to either note."""
    pol = _enforce_policy()
    prop_fields = {"type": "proposal", "agent": "example-agent", "severity": "low",
                   "title": '"A routine note"'}  # fmt: skip
    plain_prop = _note(**prop_fields)
    sha = proposal_sha256(plain_prop)
    ver_fields = {"verdict": label, "written_at": "2026-12-20T10:00:00Z", "proposal_sha256": sha}
    base = evaluate(pol, plain_prop, _note(**ver_fields),
                    proposal_name="2026-12-20-example-agent-a-routine-note.md",
                    now=_now())  # fmt: skip
    assert base.decision in ("approve", "deny", "person")
    with_conf_prop = _note(**prop_fields, confidence=conf)
    sha2 = proposal_sha256(with_conf_prop)
    other = evaluate(
        pol,
        with_conf_prop,
        _note(**{**ver_fields, "proposal_sha256": sha2}, confidence=conf, verdict_confidence=conf),
        proposal_name="2026-12-20-example-agent-a-routine-note.md",
        now=_now(),
    )
    assert (other.decision, other.rule, other.code) == (base.decision, base.rule, base.code)


def _now():
    from datetime import UTC, datetime

    return datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


def test_a_policy_cannot_key_a_rule_on_confidence():
    """A rule or class that names a confidence is refused by the policy schema."""
    for place in ("rule", "class", "top"):
        doc = load_policy(SAMPLE)
        if place == "rule":
            doc["rules"][0]["min_confidence"] = 0.9
        elif place == "class":
            name = next(iter(doc["classes"]))
            doc["classes"][name]["min_confidence"] = 0.9
        else:
            doc["min_confidence"] = 0.9
        with pytest.raises(PolicyError):
            parse_policy(doc)


# ---------------------------------------------------------------- source scans
def _tokens(path: Path) -> list[tuple[int, str]]:
    """(line, text) of every identifier, attribute, string constant and key mentioning confidence."""
    out = []
    for node in ast.walk(ast.parse(path.read_text())):
        text = None
        if isinstance(node, ast.Name):
            text = node.id
        elif isinstance(node, ast.Attribute):
            text = node.attr
        elif isinstance(node, (ast.arg, ast.keyword)):
            text = node.arg
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            text = node.value
        if text and "confiden" in text.lower():
            out.append((node.lineno, text))
    return out


def test_the_broker_and_the_auto_decider_never_read_a_confidence():
    """The only mention in ``broker`` is the event it emits, the constant 1.0, after a person or
    an admitted approver has filed an approval; ``autodecide`` has none."""
    hits = {}
    for sub in ("broker", "autodecide"):
        for path in sorted((PKG / sub).rglob("*.py")):
            if found := _tokens(path):
                hits[str(path.relative_to(PKG))] = found
    assert set(hits) == {"broker/approvals.py"}, hits
    [(_, text)] = hits["broker/approvals.py"]
    assert text == "confidence"
    src = (PKG / "broker" / "approvals.py").read_text()
    assert '"confidence": 1.0,' in src  # a literal: it is the filed approval, not a model's score


def test_the_broker_and_the_auto_decider_do_not_import_a_confidence_producer():
    """Nothing in broker/ or autodecide/ imports the cascade, the models, novelty or risk score."""
    banned = ("homelabnext.decide", "homelabnext.models", "homelabnext.novelty",
              "homelabnext.risk", "homelabnext.golden", "homelabnext.container_triage")  # fmt: skip
    for sub in ("broker", "autodecide"):
        for path in sorted((PKG / sub).rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text())):
                mods = []
                if isinstance(node, ast.Import):
                    mods = [a.name for a in node.names]
                elif isinstance(node, ast.ImportFrom):
                    base = node.module or ""
                    if node.level:  # resolve a relative import inside homelabnext/<sub>
                        pkg = ["homelabnext", sub][: 2 - (node.level - 1)]
                        base = ".".join(pkg + ([base] if base else []))
                    mods = [base] + [f"{base}.{a.name}" for a in node.names]
                for m in mods:
                    assert not m.startswith(banned), f"{path.relative_to(PKG)}:{node.lineno} {m}"


def test_the_broker_emits_one_confidence_and_it_is_the_literal_one_after_a_person_or_admitted_approver():
    """Not a model score: the same value for every approval, so it can never route one."""
    src = (PKG / "broker" / "approvals.py").read_text()
    assert src.count('"confidence"') == 1


# ---------------------------------------------------------------- workflow packs
def test_no_workflow_pack_trigger_or_condition_reads_the_event_confidence():
    """A pack's trigger ``where`` and step ``when`` may use a decision's label, never an event's
    ``confidence`` (a step whose ``when`` reads a decide step's *label* is the cascade's answer)."""
    for path in sorted((ROOT / "workflows" / "packs").glob("*.yml")):
        doc = yaml.safe_load(path.read_text())
        conds = list(doc.get("trigger", {}).get("where", []))
        for step in doc.get("steps", []):
            conds += step.get("when", [])
        assert not [c for c in conds if "confiden" in str(c).lower()], path.name


def test_a_step_conditioned_on_a_cascade_label_never_skips_the_brokers_approval():
    """An action a confident cascade label unlocks (``when: $steps.<decide>.label``) must itself
    need no approval in the broker manifest, or the pack would run an approval-gated action on a
    confidence.  Today that is ``notify.page`` only."""
    manifest = yaml.safe_load((ROOT / "workflows" / "broker.manifest.json").read_text())
    entries = {a["action"]: a for a in manifest["actions"]}
    seen = set()
    for path in sorted((ROOT / "workflows" / "packs").glob("*.yml")):
        doc = yaml.safe_load(path.read_text())
        decide_ids = {s["id"] for s in doc.get("steps", []) if s.get("kind") == "decide"}
        for s in doc.get("steps", []):
            if s.get("kind") != "action":
                continue
            refs = " ".join(str(c) for c in s.get("when", []))
            if any(f"$steps.{d}." in refs for d in decide_ids):
                seen.add(s["action"])
                e = entries[s["action"]]
                assert e["requires_approval"] is False
                assert e["tier"] in ("read", "write"), (path.name, s["action"])
    assert seen == {"notify.page"}, (
        "a new action behind a cascade label needs the operator's review"
    )
