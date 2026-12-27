# SPDX-License-Identifier: Apache-2.0
"""The risk gate in the live decision path (ADR-0054 step 5): every tier in every mode, what fails
closed, the emergency switch toggled under a running broker, the audit record, and history
replay."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from conformance.protocols.broker import Denied
from homelabnext.agent.schemas import schema_errors
from homelabnext.broker import gate, risk
from homelabnext.broker.cli import main
from homelabnext.broker.gate import RiskConfig
from homelabnext.broker.service import BrokerService
from tests import plain_broker_example

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE_POLICY = ROOT / "examples" / "broker" / "risk" / "policy.yml"
EXAMPLE = plain_broker_example.directory() / "manifest.yml"
T0 = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
AGENT = "profile:triage"
APPROVER = "sso:operator-one"
#: a value that must never reach a risk record, built so no scanner reads it as a credential
PARAM_VALUE = "-".join(["fake", "param", "value", "7d2c"])

#: action -> its attributes; the scores are 0, 4, 6 and 9
ACTIONS = {
    "note.quiet": (0, 0, 0, 0),
    "note.tell": (1, 1, 1, 1),
    "note.hold": (2, 2, 2, 0),
    "note.never": (2, 3, 2, 2),
}
TIER_OF = dict(zip(ACTIONS, risk.TIERS, strict=True))


class Clock:
    def __init__(self) -> None:
        self.t = T0

    def __call__(self) -> datetime:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += timedelta(seconds=seconds)


class Notifier:
    def __init__(self) -> None:
        self.sent: list = []
        self.down = False
        self.pairs: dict = {}

    def register_pair(self, title, recovery) -> None:
        self.pairs[title] = recovery

    def report(self, key, state, msg, scope=None) -> bool:
        if self.down:
            raise OSError("the notify service is down")
        self.sent.append(msg)
        return True

    def notices(self):
        return [m for m in self.sent if m.key.startswith("broker-risk-notice-")]


def lane_manifest(**action_changes):
    declared = []
    for name, values in ACTIONS.items():
        entry = {
            "action": name,
            "tier": "write",
            "handler": "builtin/lane",
            "lane": "notes",
            "requires_approval": False,
            "risk": dict(zip(risk.ATTRIBUTES, values, strict=True)),
        }
        entry.update(action_changes.get(name.split(".")[1], {}))
        declared.append(entry)
    return {
        "manifest_id": "gate-test",
        "default": "deny",
        "mode": "enforce",
        "approvers": [{"issuer": "sso", "subject": "operator-one", "kind": "human"}],
        "lanes": [
            {
                "name": "notes",
                "kind": "files",
                "root": "notes",
                "filename_pattern": r"^[a-z0-9][a-z0-9-]{0,62}\.md$",
                "max_bytes": 1024,
            }
        ],
        "actions": declared,
        "grants": [{"profile": AGENT, "actions": list(ACTIONS), "max_tier": "write"}],
    }


def write_policy(path: Path, **changes) -> Path:
    doc = yaml.safe_load(EXAMPLE_POLICY.read_text())
    doc.update(mode="enforce", applies_to=[AGENT], overrides=[], hard_deny=[])
    doc.update(changes)
    path.write_text(yaml.safe_dump(doc))
    return path


def service(tmp_path, mode="enforce", *, manifest=None, notifier=None, clock=None, policy=None):
    policy = policy or tmp_path / "policy.yml"
    if not policy.exists() and policy.name == "policy.yml":
        write_policy(policy)
    config = RiskConfig(policy=policy, mode=mode, emergency_file=tmp_path / "emergency")
    return BrokerService(
        tmp_path / "state",
        manifest or lane_manifest(),
        data_root=tmp_path / "data",
        notifier=notifier,
        clock=clock or Clock(),
        page_timers=False,
        risk=config,
    )


def params(n=0):
    return {"name": f"note-{n}.md", "content": PARAM_VALUE}


def records(svc, **match):
    docs = list(svc.state.audit_records())
    for doc in docs:
        assert schema_errors("broker", "audit", doc) == [], doc
    return [d for d in docs if all(d.get(k) == v for k, v in match.items())]


def written(tmp_path):
    return sorted(p.name for p in (tmp_path / "data").rglob("*.md"))


def refusal(svc, action, n=0, caller=AGENT):
    try:
        svc.call(caller, action, params(n))
    except Denied as exc:
        return exc.reason, str(exc)
    return None, ""


# ---------------------------------------------------------------- every tier in every mode
@pytest.mark.parametrize("mode", ["off", "shadow", "enforce"])
@pytest.mark.parametrize("action", list(ACTIONS))
def test_every_tier_in_every_mode(tmp_path, mode, action):
    notifier = Notifier()
    svc = service(tmp_path, mode, notifier=notifier)
    tier = TIER_OF[action]
    reason, message = refusal(svc, action)
    expected = {"needs_approval": "approval-required", "operator_only": "risk-operator-only"}
    expected = expected.get(tier) if mode == "enforce" else None
    assert reason == expected
    assert bool(written(tmp_path)) == (expected is None)
    if expected:
        assert tier in message
        assert "score" in message
    assert bool(notifier.notices()) == (mode == "enforce" and tier == "auto_notify")
    blocks = [d["risk"] for d in records(svc, operation="call") if "risk" in d]
    if mode == "off":
        assert blocks == []
        return
    assert blocks
    block = blocks[0]
    assert (block["tier"], block["mode"], block["existing"]) == (tier, mode, "allow")
    verdict = {"needs_approval": "needs-approval", "operator_only": "deny"}.get(tier, "allow")
    assert block["gate"] == verdict
    assert block["verdict"] == (verdict if mode == "enforce" else "allow")
    assert block["would_differ"] == (verdict != "allow")


def test_a_shadow_policy_keeps_an_enforcing_broker_in_shadow(tmp_path):
    svc = service(tmp_path, policy=write_policy(tmp_path / "policy.yml", mode="shadow"))
    assert refusal(svc, "note.never")[0] is None
    block = records(svc, outcome="ok")[0]["risk"]
    assert (block["mode"], block["configured_mode"], block["enforced"]) == (
        "shadow",
        "enforce",
        False,
    )


def test_a_caller_the_policy_does_not_apply_to_keeps_todays_rules(tmp_path):
    svc = service(tmp_path, policy=write_policy(tmp_path / "policy.yml", applies_to=[]))
    assert refusal(svc, "note.never")[0] is None
    block = records(svc, outcome="ok")[0]["risk"]
    assert (block["gated"], block["would_differ"], block["tier"]) == (False, False, "operator_only")


def test_the_gate_never_lifts_a_deny(tmp_path):
    svc = service(tmp_path)
    assert refusal(svc, "note.quiet", caller="profile:stranger")[0] == "not-granted"
    block = records(svc, outcome="denied")[0]["risk"]
    assert (block["existing"], block["gate"], block["would_differ"]) == ("deny", "deny", False)


# ---------------------------------------------------------------- the existing approval path
def test_a_held_request_runs_once_through_the_existing_approval(tmp_path):
    svc = service(tmp_path)
    rid = svc.submit(AGENT, "note.hold", params())
    assert svc.pending()[0]["approval_state"] == "none"
    with pytest.raises(Denied) as held:
        svc.run(AGENT, rid)
    assert held.value.reason == "approval-required"
    svc.approve(rid, APPROVER)
    assert svc.pending()[0]["approved"] is True
    svc.run(AGENT, rid)
    assert written(tmp_path) == ["note-0.md"]
    ran = records(svc, operation="run", outcome="ok")[0]["risk"]
    assert (ran["approval_used"], ran["verdict"]) == (True, "allow")


def test_an_approval_expires_after_900_seconds(tmp_path):
    clock = Clock()
    svc = service(tmp_path, clock=clock)
    rid = svc.submit(AGENT, "note.hold", params())
    svc.approve(rid, APPROVER)
    clock.advance(901)
    with pytest.raises(Denied) as late:
        svc.run(AGENT, rid)
    assert late.value.reason == "approval-expired"
    assert written(tmp_path) == []


def test_a_held_request_stays_held_when_the_policy_is_loosened(tmp_path):
    svc = service(tmp_path)
    rid = svc.submit(AGENT, "note.hold", params())
    write_policy(tmp_path / "policy.yml", applies_to=[])
    with pytest.raises(Denied) as held:
        svc.run(AGENT, rid)
    assert held.value.reason == "approval-required"
    svc.approve(rid, APPROVER)  # and can still be decided
    svc.run(AGENT, rid)


def test_a_gate_held_request_stays_held_after_the_gate_is_turned_off(tmp_path):
    rid = service(tmp_path).submit(AGENT, "note.hold", params())
    off = service(tmp_path, "off")
    with pytest.raises(Denied) as held:
        off.run(AGENT, rid)
    assert held.value.reason == "approval-required"
    off.approve(rid, APPROVER)
    off.run(AGENT, rid)


def test_a_submitted_relaxable_request_runs_without_an_approval(tmp_path):
    manifest = lane_manifest(quiet={"requires_approval": True})
    manifest["actions"][0]["risk"]["relaxable"] = True
    svc = service(tmp_path, manifest=manifest)
    rid = svc.submit(AGENT, "note.quiet", params())
    assert svc.pending() == []
    svc.run(AGENT, rid)
    assert written(tmp_path) == ["note-0.md"]


def test_run_judges_again_and_operator_only_beats_an_approval(tmp_path):
    svc = service(tmp_path)
    rid = svc.submit(AGENT, "note.hold", params())
    svc.approve(rid, APPROVER)
    write_policy(tmp_path / "policy.yml", hard_deny=[{"action": "note.hold", "why": "changed"}])
    with pytest.raises(Denied) as refused:
        svc.run(AGENT, rid)
    assert refused.value.reason == "risk-operator-only"
    assert written(tmp_path) == []


def test_a_relaxable_execute_action_runs_unapproved_only_under_an_enforcing_policy(tmp_path):
    manifest = lane_manifest(
        quiet={"requires_approval": True},
    )
    manifest["actions"][0]["risk"]["relaxable"] = True
    for mode, reason in (("shadow", "approval-required"), ("enforce", None)):
        where = tmp_path / mode
        where.mkdir()
        svc = service(where, mode, manifest=manifest)
        assert refusal(svc, "note.quiet")[0] == reason
        assert records(svc, operation="call")[0]["risk"]["would_differ"] is True


# ---------------------------------------------------------------- fail closed
@pytest.mark.parametrize("broken", ["missing", "invalid", "not-utf8"])
def test_an_unusable_policy_in_enforce_holds_and_relaxes_nothing(tmp_path, broken):
    policy = tmp_path / "broken.yml"
    if broken == "invalid":
        policy.write_text("mode: enforce\n")
    elif broken == "not-utf8":
        policy.write_bytes(b"\xff\xfe\x00")
    manifest = lane_manifest(quiet={"requires_approval": True})
    manifest["actions"][0]["risk"]["relaxable"] = True
    del manifest["actions"][1]["risk"]  # note.tell declares nothing
    svc = service(tmp_path, manifest=manifest, policy=policy, notifier=Notifier())
    assert refusal(svc, "note.tell")[0] == "risk-operator-only"  # undeclared
    assert refusal(svc, "note.never")[0] == "risk-operator-only"  # 9 or more
    assert refusal(svc, "note.hold", 1)[0] == "approval-required"  # 6 or more
    assert refusal(svc, "note.quiet", 2)[0] == "approval-required"  # relaxable is not honoured
    block = records(svc, action="note.hold")[0]["risk"]
    assert block["policy_error"] in ("policy-unreadable", "policy-invalid")


def test_an_unusable_policy_holds_a_declared_execute_action(tmp_path):
    svc = BrokerService.from_manifest(
        EXAMPLE,
        tmp_path / "state",
        data_root=tmp_path / "data",
        page_timers=False,
        risk=RiskConfig(policy=tmp_path / "none.yml", mode="enforce"),
    )
    with pytest.raises(Denied) as held:
        svc.call(AGENT, "service.restart", {"grace_s": 30}, target="svc:queue")
    assert held.value.reason == "approval-required"
    assert records(svc, action="service.restart")[0]["risk"]["tier"] == "needs_approval"


def test_an_unusable_policy_in_shadow_changes_nothing(tmp_path):
    svc = service(tmp_path, "shadow", policy=tmp_path / "none.yml")
    assert refusal(svc, "note.never")[0] is None


def test_a_policy_changed_on_disk_is_used_at_once(tmp_path):
    svc = service(tmp_path)
    assert refusal(svc, "note.quiet")[0] is None
    (tmp_path / "policy.yml").write_text("not: a policy\n")
    assert refusal(svc, "note.never", 1)[0] == "risk-operator-only"
    write_policy(tmp_path / "policy.yml", applies_to=[])
    assert refusal(svc, "note.never", 2)[0] is None


def test_the_approval_path_being_down_never_lets_a_held_action_run(tmp_path, monkeypatch):
    notifier = Notifier()
    notifier.down = True  # nobody can be paged
    svc = service(tmp_path, notifier=notifier)
    assert refusal(svc, "note.hold")[0] == "approval-required"
    rid = svc.submit(AGENT, "note.hold", params())
    with pytest.raises(Denied):
        svc.run(AGENT, rid)

    def unreadable(_rid):
        raise OSError("the approvals cannot be read")

    monkeypatch.setattr(svc.state, "approvals", unreadable)
    with pytest.raises(OSError):
        svc.run(AGENT, rid)
    assert written(tmp_path) == []


@pytest.mark.parametrize("mode, reason", [("enforce", "risk-gate-error"), ("shadow", None)])
def test_a_failure_of_the_gate_itself(tmp_path, monkeypatch, mode, reason):
    svc = service(tmp_path, mode)

    def boom(*_a, **_k):
        raise RuntimeError("bug")

    monkeypatch.setattr(svc.gate, "judge", boom)
    assert refusal(svc, "note.quiet")[0] == reason
    records(svc)


# ---------------------------------------------------------------- notices
def test_without_a_notifier_notify_is_held(tmp_path):
    svc = service(tmp_path)
    assert refusal(svc, "note.tell")[0] == "approval-required"


def test_notices_are_coalesced_per_action_and_retried(tmp_path):
    clock, notifier = Clock(), Notifier()
    svc = service(tmp_path, clock=clock, notifier=notifier)
    notifier.down = True
    svc.call(AGENT, "note.tell", params(0))  # runs: the send failing never fails the run
    assert written(tmp_path) == ["note-0.md"]
    notifier.down = False
    assert svc.flush_notices() == 1
    svc.call(AGENT, "note.tell", params(1))
    svc.call(AGENT, "note.tell", params(2))
    assert len(notifier.notices()) == 1
    clock.advance(901)
    svc.poll_pages()
    last = notifier.notices()[-1]
    assert last.body.startswith("2 runs of note.tell")
    assert "score 4" in last.body
    assert PARAM_VALUE not in "".join(m.body for m in notifier.notices())


# ---------------------------------------------------------------- rate limit
def test_the_seventh_unapproved_run_in_an_hour_is_held_and_a_restart_remembers(tmp_path):
    clock = Clock()
    svc = service(tmp_path, clock=clock)
    for n in range(6):
        svc.call(AGENT, "note.quiet", params(n))
    assert refusal(svc, "note.quiet", 6)[0] == "approval-required"
    again = service(tmp_path, clock=clock)
    assert refusal(again, "note.quiet", 7)[0] == "approval-required"
    assert records(again, outcome="denied")[-1]["risk"]["rate_limit_hit"] is True
    clock.advance(3601)
    assert refusal(again, "note.quiet", 8)[0] is None


def test_a_submitted_run_counts_but_a_submit_does_not(tmp_path):
    svc = service(tmp_path, clock=Clock())
    rids = [svc.submit(AGENT, "note.quiet", params(n)) for n in range(7)]
    for rid in rids[:6]:
        svc.run(AGENT, rid)
    with pytest.raises(Denied) as held:
        svc.run(AGENT, rids[6])
    assert held.value.reason == "approval-required"


# ---------------------------------------------------------------- the emergency switch
def test_the_switch_is_read_on_every_request(tmp_path):
    manifest = lane_manifest()
    # an exec-shaped declaration on a lane would never be raised, so drive the switch with a
    # handler entry the lockdown floor applies to
    for entry in manifest["actions"][:2]:
        entry["handler"] = "handlers/none.sh"
        del entry["lane"]
        entry["risk"] = {"reversibility": 1, "blast_radius": 0, "sensitivity": 0, "reach": 1}
    manifest["actions"][1]["risk"]["class"] = "notify"
    policy = write_policy(tmp_path / "policy.yml", lockdown_exempt=["note.tell"])
    svc = service(tmp_path, manifest=manifest, policy=policy)
    entries = {a["action"]: a for a in manifest["actions"]}

    def judged(action):
        return svc.gate.judge(
            entries[action],
            action,
            AGENT,
            existing="allow",
            target=None,
            notifier=True,
            now=T0.timestamp(),
        ).record

    assert judged("note.quiet")["verdict"] == "allow"
    gate.emergency_on(tmp_path / "emergency", "drill")
    held, exempt = judged("note.quiet"), judged("note.tell")
    assert (held["verdict"], held["emergency"]) == ("needs-approval", True)
    assert (exempt["verdict"], exempt["emergency"]) == ("allow", True)
    # through the service: the same broker, no restart
    rid = svc.submit(AGENT, "note.hold", params())
    assert records(svc, request_id=rid)[0]["risk"]["emergency"] is True
    gate.emergency_off(tmp_path / "emergency")
    assert judged("note.quiet")["verdict"] == "allow"


def test_an_unreadable_switch_counts_as_on(tmp_path):
    (tmp_path / "file").write_text("")
    assert gate.emergency_state(tmp_path / "file" / "below") is None
    assert gate.emergency_state(None) is False


def test_the_emergency_cli(tmp_path, capsys):
    path = tmp_path / "emergency"
    run = ["gate", "emergency"]
    assert main([*run, "status", "--file", str(path)]) == 0
    assert "off" in capsys.readouterr().out
    assert main([*run, "on", "--file", str(path), "--why", "drill"]) == 0
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert "drill" in path.read_text()
    assert main([*run, "on", "--file", str(path)]) == 0
    assert "already" in capsys.readouterr().out
    assert main([*run, "off", "--file", str(path)]) == 0
    assert not path.exists()
    assert main([*run, "off", "--file", str(path)]) == 0
    assert main([*run, "off", "--file", str(tmp_path)]) == 2  # never removes a directory


# ---------------------------------------------------------------- configuration
@pytest.mark.parametrize(
    "kwargs, needle",
    [
        ({"mode": "on"}, "risk_mode must be"),
        ({"mode": "shadow"}, "needs risk_policy"),
        ({"mode": "enforce"}, "needs risk_policy"),
        ({"emergency_file": "relative/path"}, "absolute"),
    ],
)
def test_a_config_that_would_silently_do_nothing_is_refused(kwargs, needle):
    with pytest.raises(ValueError, match=needle):
        RiskConfig(**kwargs)


def test_off_is_the_default_and_builds_no_gate(tmp_path):
    assert RiskConfig().mode == "off"
    svc = service(tmp_path, "off")
    assert svc.gate is None
    assert "risk" not in svc.call(AGENT, "note.never", params())
    assert all("risk" not in d for d in records(svc))


def test_the_cli_refuses_a_mode_without_a_policy(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("HNX_BROKER_RISK_MODE", "enforce")
    code = main(["pending", "--manifest", str(EXAMPLE), "--state", str(tmp_path / "s")])
    assert code == 2
    assert "needs risk_policy" in capsys.readouterr().err


# ---------------------------------------------------------------- the audit record
FIELDS = {
    "attributes", "score", "tier", "reasons", "floors", "overrides", "rate_limit_hit",
    "emergency", "mode", "policy_sha256", "engine_version", "existing", "verdict",
    "would_differ",
}  # fmt: skip


def test_the_record_has_its_fields_and_no_param_value(tmp_path):
    svc = service(tmp_path, "shadow")
    svc.call(AGENT, "note.hold", params(), target="svc:demo")
    for doc in records(svc, operation="call"):
        block = doc["risk"]
        assert set(block) >= FIELDS
        assert block["attributes"] == dict(zip(risk.ATTRIBUTES, ACTIONS["note.hold"], strict=True))
        assert block["policy_sha256"].startswith("sha256:")
        assert block["engine_version"] == risk.ENGINE_VERSION
        assert block["target"] == "svc:demo"
        text = json.dumps(block)
        assert PARAM_VALUE not in text
        assert "note-0.md" not in text
        assert doc["request_id"] and doc["caller"] == AGENT and doc["action"] == "note.hold"


def test_a_malformed_target_is_not_recorded(tmp_path):
    svc = service(tmp_path, "shadow")
    with pytest.raises(Exception, match="target"):
        svc.call(AGENT, "note.quiet", params(), target=PARAM_VALUE)
    assert PARAM_VALUE not in json.dumps([d["risk"] for d in records(svc)])


# ---------------------------------------------------------------- replay and counters
def synthetic(tmp_path):
    svc = service(tmp_path, "shadow", clock=Clock())
    for n, action in enumerate(["note.quiet", "note.tell", "note.hold", "note.never"]):
        svc.call(AGENT, action, params(n))
    svc.run(AGENT, svc.submit(AGENT, "note.quiet", params(9)))
    return svc


def test_counters(tmp_path):
    svc = synthetic(tmp_path)
    got = gate.counters(records(svc))
    totals = {(r["tier"], r["mode"]): r["value"] for r in got["risk_decisions_total"]}
    assert totals[("auto", "shadow")] == 3  # a call, a submit and its run
    assert totals[("operator_only", "shadow")] == 1
    assert got["risk_would_differ_total"] == 3  # tell has no notifier, hold, never


def test_replay_on_a_trail(tmp_path):
    svc = synthetic(tmp_path)
    trail = records(svc)
    strict = risk.load_policy(
        write_policy(
            tmp_path / "strict.yml", bands={"auto_max": 0, "notify_max": 3, "approve_max": 4}
        )
    )
    got = gate.replay(trail, strict)
    assert got["requests"] == 5
    assert got["tiers"] == {
        "auto": 2,
        "auto_notify": 0,
        "needs_approval": 1,
        "operator_only": 2,
    }
    flips = {(f["action"], f["recorded"], f["replayed"]) for f in got["flips"]}
    assert ("note.hold", "needs_approval", "operator_only") in flips
    assert got["most_held"][0]["count"] == 1
    assert gate.replay(trail, strict, since=T0 + timedelta(days=1))["requests"] == 0


def test_replay_judges_history_from_before_the_gate_with_a_manifest(tmp_path):
    old = [
        {"at": "2026-01-15T10:00:00Z", "operation": "call", "request_id": "req-1",
         "action": "note.hold", "outcome": "ok"},
        {"at": "2026-01-15T10:00:01Z", "operation": "call", "request_id": "req-2",
         "action": "note.gone", "outcome": "denied", "reason": "default-deny"},
    ]  # fmt: skip
    policy = risk.load_policy(write_policy(tmp_path / "p.yml"))
    assert gate.replay(old, policy)["skipped"] == 2
    got = gate.replay(old, policy, manifest=lane_manifest())
    assert (got["requests"], got["skipped"]) == (1, 1)
    assert got["tiers"]["needs_approval"] == 1


def test_replay_and_status_cli_read_a_state_directory_or_a_file(tmp_path, capsys):
    svc = synthetic(tmp_path)
    before = sorted(p.name for p in (tmp_path / "state" / "audit").iterdir())
    policy = str(tmp_path / "policy.yml")
    audit = str(tmp_path / "state")
    assert main(["gate", "replay", "--audit", audit, "--policy", policy]) == 0
    assert "5 requests judged" in capsys.readouterr().out
    lines = tmp_path / "trail.jsonl"
    lines.write_text("\n".join(json.dumps(r) for r in records(svc)))
    assert main(["gate", "replay", "--audit", str(lines), "--policy", policy, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["requests"] == 5
    assert main(["gate", "status", "--audit", audit]) == 0
    out = capsys.readouterr().out
    assert 'risk_decisions_total{tier="auto",mode="shadow"} 3' in out
    assert "risk_would_differ_total 3" in out
    assert main(["gate", "replay", "--audit", str(tmp_path / "none"), "--policy", policy]) == 2
    assert sorted(p.name for p in (tmp_path / "state" / "audit").iterdir()) == before
