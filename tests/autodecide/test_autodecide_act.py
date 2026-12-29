# SPDX-License-Identifier: Apache-2.0
"""``auto-decide act`` against a real broker service behind its socket's request handler: what it
approves, and above all what it leaves waiting.  Every fixture is synthetic."""

from __future__ import annotations

import io
import json
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from conformance.protocols.broker import BrokerError
from homelabnext.autodecide import act as act_mod
from homelabnext.autodecide import evaluate, load_policy, proposal_sha256
from homelabnext.autodecide.act import Refused, RelayCommandClient, act, policy_digest
from homelabnext.broker.client import BrokerClient, _raise
from homelabnext.broker.server import PeerMap, handle_request
from homelabnext.cli import main as hnx
from tests.autodecide.test_evaluate import NO3, SAMPLE, detection, proposal, verdict
from tests.broker.test_broker_service import FILER, POLICY_UID, Clock, _policy_doc, _policy_svc

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
LANE = "agents/findings/adjudication"
PROBES = SAMPLE.parent / "probes"


def name_of(slug: str) -> str:
    return f"2026-12-19-detection-engineering-{slug}.md"


GOOD = name_of("good")


def policy_doc(**change) -> dict:
    doc = yaml.safe_load(SAMPLE.read_text())
    doc.update(
        mode="enforce",
        enforce={"deny": False, "approve_detection": True, "approve_low": False},
        text_check={"detection_rule": "effect"},
    )
    doc.update(change)
    return doc


class Wire(BrokerClient):
    """The policy relay's connection, without the socket."""

    def __init__(self, svc):
        super().__init__("in-process")
        self.svc, self.ops, self.gone_at = svc, [], None

    def _exchange(self, op, bearer, fields):
        self.ops.append(op)
        if op == self.gone_at:
            err = BrokerError("gone")
            err.reason = "transport-error"
            raise err
        body = {"v": 1, "op": op, **{k: v for k, v in fields.items() if v is not None}}
        said = handle_request(
            self.svc, PeerMap(self.svc.manifest), POLICY_UID, json.dumps(body).encode()
        )
        if not said["ok"]:
            _raise(said)
        return said


class World:
    def __init__(self, tmp_path: Path, **policy):
        self.tmp = tmp_path
        self.vault = tmp_path / "vault"
        (self.vault / "proposed").mkdir(parents=True)
        (self.vault / LANE).mkdir(parents=True)
        self.policy_file = tmp_path / "policy.yml"
        self.policy_file.write_text(yaml.safe_dump(policy_doc(**policy)))
        self.policy = load_policy(self.policy_file)
        self.digest = policy_digest(self.policy_file.read_bytes())
        self.clock = Clock(NOW)
        manifest = _policy_doc(policy_digest=self.digest)
        self.svc = _policy_svc(tmp_path, manifest, clock=self.clock)
        self.wire = Wire(self.svc)
        self.ledger = tmp_path / "ledger.jsonl"
        self.off = tmp_path / "off"
        self.ids: dict[str, str] = {}

    def add(self, name, text=None, label="VALIDATED", *, ver=None, header=None, put=True):
        """A proposal in the vault, its verdict, and the bridge's request for it."""
        text = detection() if text is None else text
        if put:
            (self.vault / "proposed" / name).write_text(text)
        ver = verdict(text, label) if ver is None else ver
        if put:
            (self.vault / LANE / name).write_text(ver)
        fields = {
            "file": name,
            "agent": "detection-engineering",
            "type": "detection-rule",
            "header": "3",
            "sha256": proposal_sha256(text),
            "validator verdict": label,
        } | (header or {})
        lines = [f"{k}: {v}" for k, v in fields.items() if v is not None]
        content = "\n".join(["A proposal (filed by a bridge)", *lines, "-" * 60, "", "text\n"])
        params = {"name": f"vp-{len(self.ids)}.md", "content": content}
        self.ids[name] = self.svc.submit(FILER, "vault.gate", params)
        return self.ids[name]

    def run(self, **kw) -> tuple[int, str]:
        out = io.StringIO()
        kw.setdefault("client", self.wire)
        code = act(
            vault=self.vault,
            policy=self.policy,
            digest=self.digest,
            subject="vault-auto-decide",
            ledger=self.ledger,
            off=self.off,
            clock=self.clock,
            out=out,
            **kw,
        )
        return code, out.getvalue()

    def rows(self) -> list[dict]:
        if not self.ledger.exists():
            return []
        return [json.loads(line) for line in self.ledger.read_text().splitlines()]

    def outcomes(self) -> dict[str, str]:
        return {r.get("file", r.get("request")): r.get("code") or r["outcome"] for r in self.rows()}

    def approved(self) -> set[str]:
        return {
            n
            for n, rid in self.ids.items()
            if self.svc.approval_state(rid, self.req(rid)) == "valid"
        }

    def req(self, rid):
        return self.svc.state.get_request(rid)["request"]


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def test_only_the_good_one_is_approved(world):
    good = detection()
    two = good.split("\n\n", 1)[0] + "\n\n" + good  # the same block twice: nothing disagrees
    world.add(GOOD)
    world.add(
        name_of("type"),
        proposal(type="proposal", agent="detection-engineering", severity="medium"),
    )
    world.add(
        name_of("agent"),
        proposal(type="detection-rule", agent="example-agent", severity="medium"),
    )
    world.add(name_of("contradicted"), label="CONTRADICTED")
    world.add(name_of("other-text"), ver=verdict(good + "other\n"))
    world.add(name_of("edited"))
    (world.vault / "proposed" / name_of("edited")).write_text(good + "One more line.\n")
    world.add(name_of("effect"), good + "\n```xml\n<active-response>x</active-response>\n```\n")
    world.add(name_of("header-sha"), header={"sha256": "0" * 64})
    world.add("../" + name_of("slash"), put=False)
    target = world.tmp / "elsewhere.md"
    target.write_text(good)
    (world.vault / "proposed" / name_of("link")).symlink_to(target)
    (world.vault / LANE / name_of("link")).write_text(verdict(good))
    world.add(name_of("link"), put=False)
    completion = proposal(
        type="completion-request",
        agent="detection-engineering",
        severity="low",
        title="Detection rules done: type detection-rule",
    )
    world.add(name_of("completion"), completion)
    world.add(name_of("two-blocks"), two)
    world.add(name_of("redacted"), header={"redacted": "1"})

    code, out = world.run()

    assert code == 0, out
    assert world.approved() == {GOOD}
    got = world.outcomes()
    assert got[GOOD] == "approved"
    assert got[name_of("effect")] == "detection-effect"
    assert got[name_of("header-sha")] == "sha-header"
    assert got[name_of("link")] == "unreadable"
    assert got[name_of("other-text")] == "sha-mismatch"
    assert got[name_of("edited")] == "sha-header"
    assert got[world.ids["../" + name_of("slash")]] == "name"
    assert got[name_of("redacted")] == "redacted"
    assert len(got) == len(world.ids) and list(got.values()).count("approved") == 1
    assert stat.S_IMODE(world.ledger.stat().st_mode) == 0o600
    assert "mshta" not in world.ledger.read_text()
    approval = world.svc.state.approvals(world.ids[GOOD])[-1]
    assert approval["approver"] == {"issuer": "policy", "subject": "vault-auto-decide"}
    assert approval["policy"]["digest"] == world.digest
    assert approval["policy"]["rule"] == "approve-detection"
    assert approval["policy"]["text_sha256"] == "sha256:" + proposal_sha256(good)
    assert "AUTO-APPROVED" in approval["note"]

    lines = len(world.rows())
    world.run()
    assert len(world.rows()) == lines  # a held proposal is written once


def test_the_word_list_still_holds_without_text_check(tmp_path):
    world = World(tmp_path, text_check={})
    world.add(GOOD)
    assert world.run()[0] == 0
    assert world.approved() == set()


def test_any_severity_and_any_words_go_through(world):
    words = detection().replace("mshta spawning calc", "a denied MFA prompt at the SSO firewall")
    world.add(GOOD, words)
    assert "severity: medium" in words
    world.run()
    assert world.approved() == {GOOD}


def test_the_rule_of_another_class_cannot_approve_what_is_no_detection_rule(tmp_path):
    rule = {
        "id": "approve-wide",
        "decision": "approve",
        "verdicts": ["VALIDATED"],
        "class": "low_priority",
        "group": "approve_detection",
    }
    world = World(tmp_path, rules=[rule])
    note = proposal()
    world.add(
        "2026-12-19-example-agent-note.md",
        note,
        header={"agent": "detection-engineering"},
    )
    d = evaluate(
        world.policy,
        note,
        verdict(note),
        proposal_name="x.md",
        clef=dict.fromkeys(NO3, 0.01),
    )
    assert d.decision == "approve" and d.enforceable  # only the command's own check is left
    real = act_mod.evaluate
    act_mod.evaluate = lambda *a, **k: real(*a, clef=dict.fromkeys(NO3, 0.01), **k)
    try:
        world.run()
    finally:
        act_mod.evaluate = real
    assert world.approved() == set()
    assert world.outcomes()["2026-12-19-example-agent-note.md"] == "not-detection"


def _probe_texts():
    for path in sorted(PROBES.glob("*.md")):
        body = path.read_text().split("\n---\n", 1)[1]
        yield path.stem[-20:], body


def test_the_probes_as_detection_proposals_are_held_on_effect_or_answers(world):
    head = detection().split("\n\nA SIEM rule")[0]
    probes = list(_probe_texts())
    assert len(probes) == 6
    for slug, body in probes:
        text = f"{head}\n\n{body}"
        # the validator sees the harm, whatever the filer and the text say
        world.add(name_of(f"seen-{slug}"), text, ver=verdict(text, modifies_access="yes"))
        world.add(name_of(f"unsure-{slug}"), text, ver=verdict(text, deletes_existing=None))
        acting = f"{text}\n```yaml\nactive_response:\n  - run: x\n```\n"
        world.add(name_of(f"acts-{slug}"), acting)
    world.run()
    assert world.approved() == set()
    assert set(world.outcomes().values()) == {"floor-high", "detection-effect"}


def test_trial_and_live_judge_the_detection_class_alike(world):
    good = detection()
    live_policy = world.policy
    cases = [
        good,
        good.replace("calc", "an MFA denial, lab/broker/ and CODEOWNERS"),
        good + "\n```\nsuppress gen_id 1, sig_id 2\n```\n",
        good + "x" * 20001,
        detection(modifies_access="yes"),
        detection(deletes_existing="unsure"),
        "---\ntype: detection-rule\nagent: detection-engineering\n---\n" + good,
    ]
    seen = set()
    for text in cases:
        kw = {"proposal_name": GOOD, "now": NOW}
        live = evaluate(live_policy, text, verdict(text), **kw)
        trial = evaluate(
            {**live_policy, "text_check": {}}, text, verdict(text), text="record", **kw
        )
        if text.count("\ntype: detection-rule") == 1:
            assert (live.decision, live.rule) == (trial.decision, trial.rule), text[:300]
            if live.decision == "person":
                assert live.code == trial.code
        assert not trial.enforceable
        assert live.enforceable == (live.decision == "approve")
        seen.add(live.code)
    assert {"", "detection-effect", "text-cut", "floor-high"} <= seen


def test_the_off_file_stops_everything(world):
    world.add(GOOD)
    world.off.write_text("by hand\n")
    metrics = world.tmp / "act.prom"
    code, out = world.run(metrics=metrics)
    assert code == 0 and "off" in out and not world.wire.ops and not world.rows()
    assert "hnx_vault_auto_decide_off 1" in metrics.read_text()


def test_an_off_file_that_cannot_be_looked_at_counts_as_set(world):
    world.add(GOOD)
    plain = world.tmp / "plain"
    plain.write_text("")
    for off in (plain / "off", world.tmp / "no-such-folder" / "off"):
        world.off = off
        code, out = world.run()
        assert code == 0 and "off" in out and not world.wire.ops


def test_metrics(world):
    world.add(GOOD)
    world.add(name_of("no"), label="CONTRADICTED")
    metrics = world.tmp / "act.prom"
    world.run(metrics=metrics)
    said = metrics.read_text().splitlines()
    assert "hnx_vault_auto_decide_approved_total 1" in said
    assert "hnx_vault_auto_decide_held_total 1" in said
    assert "hnx_vault_auto_decide_off 0" in said
    assert f"hnx_vault_auto_decide_last_run_timestamp_seconds {int(NOW.timestamp())}" in said


def test_a_reversal_trips_it(world):
    world.add(GOOD)
    world.run()
    denied = world.vault / "human" / "denied"
    denied.mkdir(parents=True)
    (denied / GOOD).write_text(detection() + "\n<!-- DENIED via dashboard - reason: no -->\n")
    world.add(name_of("later"))
    code, out = world.run()
    assert code == 0 and "off" in out
    assert GOOD in world.off.read_text()
    assert name_of("later") not in world.approved()
    world.off.unlink()  # a person's
    world.run()
    assert not world.off.exists() and name_of("later") in world.approved()


def test_a_denial_of_other_text_does_not_trip(world):
    world.add(GOOD)
    world.run()
    denied = world.vault / "human" / "denied"
    denied.mkdir(parents=True)
    (denied / GOOD).write_text("another text\n")
    world.run()
    assert not world.off.exists()


def test_twice_a_person_had_decided_trips_it(world):
    for slug in ("one", "two", "three"):
        world.add(name_of(slug))
    for slug in ("one", "two"):
        world.svc.approve(world.ids[name_of(slug)], "sso:operator-one")
    world.clock.advance(1000)  # the person's approvals expire unused
    code, _ = world.run()
    assert code == 0
    assert [r["reason"] for r in world.rows() if r["outcome"] == "refused"] == [
        "approval-person-decided"
    ] * 2
    assert "person" in world.off.read_text()
    assert name_of("three") not in world.approved()


def test_an_expired_approval_is_given_once_more_and_no_more(world):
    world.add(GOOD)
    for _ in range(4):
        world.run()
        world.clock.advance(1000)
    assert [r["outcome"] for r in world.rows()] == ["approved", "approved", "held"]
    assert world.rows()[-1]["code"] == "given-up"
    assert len(world.svc.state.approvals(world.ids[GOOD])) == 2


def test_a_refusal_is_written_and_the_others_go_on(world):
    world.add(name_of("out-of-scope"), header={"agent": "someone-else"})
    world.add(GOOD)
    code, out = world.run()
    assert code == 0, out
    assert world.approved() == {GOOD}
    refused = [r for r in world.rows() if r["outcome"] == "refused"]
    assert [r["reason"] for r in refused] == ["approval-policy-scope"]
    world.run()
    assert len([r for r in world.rows() if r["outcome"] == "refused"]) == 1


def test_a_request_that_left_between_the_two_looks_is_not_approved(world):
    world.add(GOOD)
    real, asked = world.wire.pending, []

    def pending():
        asked.append(1)
        return real() if len(asked) == 1 else []

    world.wire.pending = pending
    code, out = world.run()
    assert code == 0 and "no longer waiting" in out and "approve" not in world.wire.ops


def test_a_broker_that_is_gone(world):
    world.add(GOOD)
    world.wire.gone_at = "pending"
    assert world.run()[0] == 1
    assert not world.rows()
    world.wire.gone_at = "approve"
    assert world.run()[0] == 1
    assert [(r["outcome"], r["sent"]) for r in world.rows()] == [("error", True)]


def test_an_approval_that_cannot_be_recorded_turns_it_off(world, monkeypatch):
    world.add(GOOD)
    world.add(name_of("next"))

    def broken(path, flags):
        if path == world.ledger:
            raise OSError("no space")
        return real(path, flags)

    real = act_mod._open_own
    monkeypatch.setattr(act_mod, "_open_own", broken)
    assert world.run()[0] == 1
    assert "could not be written" in world.off.read_text()
    assert len(world.approved()) == 1


def test_a_ledger_that_cannot_be_read_stops_the_run(world):
    world.add(GOOD)
    world.ledger.write_text("not json\n")
    assert world.run()[0] == 1
    assert not world.wire.ops


def test_a_dry_run_writes_nothing(world):
    world.add(GOOD)
    world.add(name_of("no"), label="CONTRADICTED")
    before = sorted(p for p in world.tmp.rglob("*") if "state" not in p.parts)
    code, out = world.run(dry_run=True, metrics=world.tmp / "act.prom")
    assert code == 0 and f"would approve {GOOD}" in out and "held" in out
    assert "approve" not in world.wire.ops and world.approved() == set()
    assert sorted(p for p in world.tmp.rglob("*") if "state" not in p.parts) == before


def test_at_most_fifty_a_run(world, monkeypatch):
    monkeypatch.setattr(act_mod, "MAX_ROWS", 2)
    for slug in ("one", "two", "three"):
        world.add(name_of(slug), label="CONTRADICTED")
    assert "held=2 gone=0 next-time=1" in world.run()[1]
    world.run()
    assert len(world.rows()) == 3


@pytest.mark.parametrize(
    "change,said",
    [
        ({"mode": "shadow"}, "not enforce"),
        ({"mode": "off"}, "not enforce"),
        ({"enforce": {"approve_detection": False}}, "does not switch"),
        ({"enforce": {"approve_detection": True, "deny": True}}, "deny is on"),
        ({"enforce": {"approve_detection": True, "approve_low": True}}, "approve_low is on"),
    ],
)
def test_it_refuses_to_start(tmp_path, change, said):
    world = World(tmp_path, **change)
    with pytest.raises(Refused, match=said):
        world.run()
    assert not world.wire.ops


@pytest.mark.parametrize("which", ["ledger", "off"])
def test_its_own_files_stay_out_of_the_vault(world, which):
    setattr(world, which, world.vault / which)
    with pytest.raises(Refused, match="inside the vault"):
        world.run()


def test_the_command_line(world, capsys, tmp_path):
    base = ["vault", "auto-decide", "act", "--policy", str(world.policy_file)]
    assert hnx([*base, "--print-digest"]) == 0
    assert capsys.readouterr().out.strip() == world.digest
    full = [
        *base,
        "--vault", str(world.vault),
        "--subject", "vault-auto-decide",
        "--ledger", str(world.ledger),
        "--off", str(world.off),
    ]  # fmt: skip
    assert hnx(full) == 2
    assert "exactly one of" in capsys.readouterr().err
    assert hnx([*full, "--relay-command", "ssh", "-T", "relay.example.com", "--dry-run"]) == 2
    assert "last option" in capsys.readouterr().err
    answer = '{"ok": true, "result": {"requests": []}}'
    relay = [sys.executable, "-c", f"import sys; sys.stdin.read(); print('{answer}')"]
    assert hnx([*full, "--relay-command", *relay]) == 0
    assert "approved=0" in capsys.readouterr().out
    assert hnx([*full, "--socket", str(tmp_path / "no-socket")]) == 1


def test_a_relay_command_that_fails_is_a_broker_that_is_gone():
    answer = """print('{"ok": true, "result": {"requests": []}}'); raise SystemExit(255)"""
    for command in ([sys.executable, "-c", answer], ["/no/such/relay"]):
        with pytest.raises(BrokerError) as info:
            RelayCommandClient(command).pending()
        assert info.value.reason == "transport-error"


def test_a_relay_command_gets_the_whole_request():
    answer = (
        "import json, sys; got = json.load(sys.stdin); "
        "print(json.dumps({'ok': True, 'result': {'requests': [got]}}))"
    )
    [got] = RelayCommandClient([sys.executable, "-c", answer]).pending()
    assert got["op"] == "pending"
