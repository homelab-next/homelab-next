# SPDX-License-Identifier: Apache-2.0
"""The gate's test actions (docs/broker.md "The test actions"): what the committed decision table and
example policy answer to them, and that the verdict read back from the trail turns red for each
way the gate can stop being in the way."""

from __future__ import annotations

import json
import os
import re
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from conformance.protocols.broker import Denied, InvalidArguments
from homelabnext.agent.schemas import schema_errors
from homelabnext.broker import gate
from homelabnext.broker.cli import main
from homelabnext.broker.gate import CANARIES, CANARY_CALLER, RiskConfig
from homelabnext.broker.service import TRANSPORT_PEER, BrokerService

ROOT = Path(__file__).resolve().parents[2]
TABLE = ROOT / "workflows" / "broker.manifest.json"
POLICY = ROOT / "examples" / "broker" / "risk" / "policy.yml"
T0 = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
RUN, HOLD, NEVER = CANARIES


@contextmanager
def over_the_socket(peer="uid:990"):
    token = TRANSPORT_PEER.set(peer)
    try:
        yield
    finally:
        TRANSPORT_PEER.reset(token)


class Lab:
    """A broker serving the decision table's test actions under a copy of the example policy."""

    def __init__(self, tmp_path: Path, mode: str = "enforce", **risk_changes) -> None:
        self.now = T0
        self.root = tmp_path
        self.policy = tmp_path / "policy.yml"
        self.emergency = tmp_path / "emergency"
        self.write_policy(mode="enforce")
        manifest = json.loads(TABLE.read_text())
        manifest["actions"] = [a for a in manifest["actions"] if a["action"] in CANARIES]
        for entry in manifest["actions"]:
            entry["risk"].update(risk_changes.get(entry["action"].split("-")[1], {}))
        del manifest["handler_docs"]
        manifest["grants"] = [
            {"profile": CANARY_CALLER, "actions": list(CANARIES), "max_tier": "write"}
        ]
        config = RiskConfig()
        if mode != "off":
            config = RiskConfig(policy=self.policy, mode=mode, emergency_file=self.emergency)
        self.broker = BrokerService(
            tmp_path / "state",
            manifest,
            data_root=tmp_path / "data",
            clock=lambda: self.now,
            page_timers=False,
            risk=config,
        )

    def write_policy(self, **changes) -> None:
        doc = yaml.safe_load(POLICY.read_text())
        doc.update(changes)
        self.policy.write_text(yaml.safe_dump(doc))

    def ask(self, action, caller=CANARY_CALLER) -> str:
        """What the caller is told."""
        file = {"name": f"{action.split('-')[1]}.txt", "content": self.now.isoformat()}
        try:
            self.broker.call(caller, action, file)
        except Denied as exc:
            return exc.reason
        return "ran"

    def round(self) -> list[str]:
        with over_the_socket():
            return [self.ask(action) for action in CANARIES]

    def verdict(self, **kw):
        unread: list[str] = []
        records = gate.read_audit(self.root / "state", unread=unread)
        return gate.verdict(records, self.now, unread=unread, **kw)

    def lane(self):
        return sorted(p for p in (self.root / "data").rglob("*") if p.is_file())


# ---------------------------------------------------------------- the three answers
def test_enforcing_gives_the_three_answers_and_files_no_request(tmp_path):
    lab = Lab(tmp_path)
    assert lab.round() == ["ran", "approval-required", "risk-operator-only"]
    got = lab.verdict()
    assert (got["wired"], got["enforcing"]) == (True, True)
    assert got["not_wired"] == got["not_enforcing"] == []
    assert (got["mode"], got["policy_loaded"], got["emergency"]) == ("enforce", True, False)
    assert lab.broker.pending() == []
    assert [p.name for p in lab.lane()] == ["run.txt"]


def test_shadow_is_wired_and_not_enforcing(tmp_path):
    lab = Lab(tmp_path, "shadow")
    assert lab.round() == ["ran", "ran", "ran"]
    got = lab.verdict()
    assert (got["mode"], got["wired"], got["enforcing"]) == ("shadow", True, False)
    assert got["not_enforcing"] == [
        "gate.canary-run: answered ok, but not by an enforcing gate",
        "gate.canary-hold: answered ok, expected approval-required",
        "gate.canary-never: answered ok, expected risk-operator-only",
    ]


def test_a_day_of_rounds_keeps_three_files_and_never_meets_a_limit(tmp_path):
    lab = Lab(tmp_path, "shadow")
    for _ in range(96):
        assert lab.round() == ["ran", "ran", "ran"]
        lab.now += timedelta(minutes=15)
    files = lab.lane()
    assert [p.name for p in files] == ["hold.txt", "never.txt", "run.txt"]
    assert sum(p.stat().st_size for p in files) <= 3 * 64
    assert lab.broker.pending() == []


# ---------------------------------------------------------------- what turns a verdict red
def test_a_missing_policy_file_turns_both_red(tmp_path):
    for mode in ("shadow", "enforce"):
        (tmp_path / mode).mkdir()
        lab = Lab(tmp_path / mode, mode)
        lab.round()
        assert lab.verdict()["wired"]
        lab.policy.unlink()
        lab.now += timedelta(minutes=15)
        lab.round()
        got = lab.verdict()
        assert (got["wired"], got["enforcing"], got["policy_loaded"]) == (False, False, False)
        assert all("judged without the policy (policy-unreadable)" in w for w in got["not_wired"])


@pytest.mark.parametrize(
    "changed, enforcing, why",
    [
        ({"run": {"reach": 2, "sensitivity": 2}}, False, f"{RUN}: scored 4 (auto_notify), not auto"),
        # held all the same, but only because this broker has no notifier: the answer is right and
        # the score is not
        ({"hold": {"reversibility": 0}}, True, f"{HOLD}: scored 4 (auto_notify), not needs_approval"),
        ({"hold": {"reversibility": 0, "sensitivity": 0}}, False,
         f"{HOLD}: scored 2 (auto), not needs_approval"),
        ({"never": {"reach": 2, "sensitivity": 2}}, True, f"{NEVER}: scored 4 (auto_notify), not auto"),
    ],
)  # fmt: skip
def test_a_changed_risk_line_is_seen(tmp_path, changed, enforcing, why):
    lab = Lab(tmp_path, **changed)
    lab.round()
    got = lab.verdict()
    assert (got["wired"], got["not_wired"]) == (False, [why])
    assert got["enforcing"] is enforcing


def test_a_deny_list_without_the_test_action_turns_both_red(tmp_path):
    lab = Lab(tmp_path)
    lab.write_policy(mode="enforce", hard_deny=[])
    assert lab.round()[2] == "ran"
    got = lab.verdict()
    assert got["not_wired"] == ["gate.canary-never: judged auto, expected operator_only"]
    assert got["not_enforcing"] == ["gate.canary-never: answered ok, expected risk-operator-only"]


def test_silence_turns_both_red_after_45_minutes(tmp_path):
    lab = Lab(tmp_path)
    lab.round()
    lab.now += timedelta(minutes=44, seconds=59)
    assert lab.verdict()["wired"] and lab.verdict()["enforcing"]
    lab.now += timedelta(seconds=1)
    got = lab.verdict()
    assert got["not_wired"] == got["not_enforcing"] == ["the last full set is 45 minutes old"]
    assert (got["wired"], got["enforcing"]) == (False, False)


def test_one_action_gone_quiet_makes_the_set_old(tmp_path):
    lab = Lab(tmp_path)
    lab.round()
    lab.now += timedelta(minutes=50)
    with over_the_socket():
        lab.ask(RUN)
        lab.ask(NEVER)
    got = lab.verdict()
    assert got["not_wired"] == ["the last full set is 50 minutes old"]
    assert got["canary_set_at"].startswith("2026-01-15T10:00:00")


def test_a_gate_turned_off_is_seen(tmp_path):
    lab = Lab(tmp_path)
    lab.round()
    lab.now += timedelta(minutes=15)
    lab.broker = Lab(tmp_path, "off").broker
    lab.broker.clock = lambda: lab.now
    lab.round()
    got = lab.verdict()
    assert (got["mode"], got["policy_loaded"]) == (None, False)
    assert "gate.canary-hold: not judged by any gate" in got["not_wired"]
    assert not got["enforcing"]


OTHER = "profile:someone-else"  # its requests are refused by the manifest, and judged all the same


def test_a_later_request_that_shows_the_gate_is_gone_overrules_a_fresh_set(tmp_path):
    lab = Lab(tmp_path)
    lab.round()
    lab.now += timedelta(minutes=1)
    lab.ask(RUN, OTHER)
    assert (lab.verdict()["wired"], lab.verdict()["enforcing"]) == (True, True)

    kept = lab.policy.read_text()
    lab.write_policy(mode="shadow")
    lab.now += timedelta(minutes=1)
    lab.ask(RUN, OTHER)
    got = lab.verdict()
    assert (got["wired"], got["enforcing"], got["mode"]) == (True, False, "shadow")
    assert got["not_enforcing"] == [
        "the last request (2026-01-15T10:02:00.000000Z) was judged in mode shadow"
    ]

    lab.policy.unlink()
    lab.now += timedelta(minutes=1)
    lab.ask(RUN, OTHER)
    got = lab.verdict()
    assert (got["wired"], got["enforcing"], got["policy_loaded"]) == (False, False, False)
    assert (
        got["not_wired"]
        == got["not_enforcing"]
        == [
            "the last request (2026-01-15T10:03:00.000000Z) was judged without the policy "
            "(policy-unreadable)"
        ]
    )

    lab.policy.write_text(kept)
    lab.now += timedelta(minutes=1)
    lab.ask(RUN, OTHER)
    assert (lab.verdict()["wired"], lab.verdict()["enforcing"]) == (True, True)

    off = Lab(tmp_path, "off").broker
    off.clock = lambda: lab.now + timedelta(minutes=1)
    lab.broker = off
    lab.ask(RUN, OTHER)
    lab.now += timedelta(minutes=1)
    got = lab.verdict()
    assert (got["wired"], got["enforcing"], got["mode"], got["judged_at"]) == (
        False, False, None, None)  # fmt: skip
    assert got["not_wired"] == [
        "the last request (2026-01-15T10:05:00.000000Z) was not judged by any gate"
    ]


def test_a_refusal_the_gate_never_sees_says_nothing_about_it(tmp_path):
    lab = Lab(tmp_path)
    lab.round()
    lab.now += timedelta(minutes=1)
    refused = [("no.such-action", {}), (RUN, {"name": "other.txt", "content": "x"}), (RUN, {})]
    for action, args in refused:  # refused by the broker itself: judged first, each of them
        with pytest.raises((Denied, InvalidArguments)):
            lab.broker.call(CANARY_CALLER, action, args)
    # the transport's own refusal, of a body that names a request
    lab.broker.audit_refusal(OTHER, "call", "denied", "not-allowed", action=RUN, request_id="req-1")
    got = lab.verdict()
    assert (got["wired"], got["enforcing"]) == (True, True), got
    assert got["judged_at"] == "2026-01-15T10:01:00.000000Z"


@pytest.mark.parametrize("left", ["", '{"at": "2026-01-15T10:1', "[]", "{}", '{"at": null}'])
def test_a_young_record_that_cannot_be_read_turns_both_red(tmp_path, left):
    lab = Lab(tmp_path)
    lab.round()
    lab.now += timedelta(minutes=15)
    before = set(os.listdir(tmp_path / "state" / "audit"))
    lab.round()
    [*_, newest] = sorted(set(os.listdir(tmp_path / "state" / "audit")) - before)
    (tmp_path / "state" / "audit" / newest).write_text(left)
    got = lab.verdict()
    why = "1 record(s) of the last 45 minutes cannot be read"
    assert why in got["not_wired"] and why in got["not_enforcing"]
    assert (got["wired"], got["enforcing"]) == (False, False)
    for _ in range(3):  # and it is over when it is older than a set may be
        lab.now += timedelta(minutes=15, seconds=1)
        lab.round()
    assert (lab.verdict()["wired"], lab.verdict()["enforcing"]) == (True, True)


def test_a_clock_set_back_turns_both_red_until_it_has_caught_up(tmp_path):
    lab = Lab(tmp_path)
    lab.round()
    lab.now -= timedelta(minutes=10)
    lab.round()
    got = lab.verdict()
    [why] = got["not_wired"]
    assert why.endswith("record(s) are stamped ahead of the clock: it was set back")
    assert got["not_enforcing"] == [why]
    lab.now += timedelta(minutes=10)
    assert (lab.verdict()["wired"], lab.verdict()["enforcing"]) == (True, True)
    lab.now -= timedelta(hours=3)  # a wrong clock put right: its records are not waited for
    lab.round()
    assert (lab.verdict()["wired"], lab.verdict()["enforcing"]) == (True, True)


def test_the_policy_must_apply_to_the_caller(tmp_path):
    lab = Lab(tmp_path)
    lab.write_policy(mode="enforce", applies_to=["profile:someone-else"])
    lab.round()
    assert lab.verdict()["not_wired"] == [
        f"{action}: the policy does not apply to {CANARY_CALLER}" for action in CANARIES
    ]


def test_answers_of_another_caller_or_path_prove_nothing(tmp_path):
    lab = Lab(tmp_path)
    for action in CANARIES:
        lab.ask(action)  # in process: not the way a response asks
    got = lab.verdict()
    assert got["not_wired"] == [f"no answer to {RUN}, {HOLD}, {NEVER} in the records read"]
    assert got["canary_set_at"] is None
    lab.round()
    assert not lab.verdict(caller="profile:workflow-soc")["wired"]
    assert lab.verdict()["wired"]


def test_a_manifest_that_holds_the_test_action_itself_proves_no_gate(tmp_path):
    lab = Lab(tmp_path)
    for entry in lab.broker.manifest["actions"]:
        entry["requires_approval"] = True
    lab.round()
    got = lab.verdict()
    assert (
        "gate.canary-hold: the manifest alone says needs-approval, expected allow"
        in (got["not_wired"])
    )


def test_the_emergency_switch_shows_and_leaves_the_verdict(tmp_path):
    lab = Lab(tmp_path)
    gate.emergency_on(lab.emergency, "test")
    assert lab.round() == ["ran", "approval-required", "risk-operator-only"]
    got = lab.verdict()
    assert (got["emergency"], got["wired"], got["enforcing"]) == (True, True, True)


# ---------------------------------------------------------------- the commands
@pytest.fixture
def live(tmp_path):
    """A written trail; ``run`` is the command line on the same clock."""
    lab = Lab(tmp_path, "shadow")
    lab.round()
    lab.run = lambda argv: main(argv, clock=lambda: lab.now)
    return lab


def test_status_prints_both_and_fails_only_when_asked(live, capsys):
    where = ["gate", "status", "--audit", str(live.root / "state")]
    assert live.run(where) == 0
    out = capsys.readouterr().out
    assert re.search(r"^wired: yes \(last full set 0 min ago, 20", out, re.M)
    assert re.search(r"^enforcing: NO \(last full set 0 min ago", out, re.M)
    assert "risk_decisions_total" in out
    assert live.run([*where, "--check", "wired"]) == 0
    assert live.run([*where, "--check", "enforcing"]) == 1
    assert live.run([*where, "--check", "wired", "--canary-caller", "profile:triage"]) == 1
    capsys.readouterr()
    assert live.run([*where, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["verdict"]["wired"] is True


def test_metrics_page(live, tmp_path, capsys):
    where = ["gate", "metrics", "--audit", str(live.root / "state")]
    assert live.run(where) == 0
    printed = capsys.readouterr().out
    rows = dict(line.split(" ") for line in printed.splitlines() if not line.startswith("#"))
    assert rows["hnx_broker_gate_mode"] == "1"
    assert rows["hnx_broker_gate_policy_loaded"] == "1"
    assert rows["hnx_broker_gate_emergency"] == "0"
    assert (rows["hnx_broker_gate_wired"], rows["hnx_broker_gate_enforcing"]) == ("1", "0")
    set_at = int(rows["hnx_broker_gate_canary_set_timestamp_seconds"])
    assert set_at == int(live.now.timestamp())
    page = tmp_path / "gate.prom"
    assert live.run([*where, "--out", str(page)]) == 2, "it writes into a file it was given, only"
    page.write_text("x" * gate.METRICS_PAGE_BYTES)
    inode = page.stat().st_ino
    assert live.run([*where, "--out", str(page)]) == 0
    text = page.read_text()
    assert page.stat().st_ino == inode and len(text) == gate.METRICS_PAGE_BYTES
    assert "x" * 3 not in text and text.startswith("# HELP hnx_broker_gate_mode ")
    link = tmp_path / "link.prom"
    link.symlink_to(page)
    assert live.run([*where, "--out", str(link)]) == 2


def test_metrics_open_a_day_of_the_trail_and_no_more(live, monkeypatch):
    audit = live.root / "state" / "audit"
    old = (live.now - timedelta(days=2)).strftime(gate.AUDIT_STAMP)
    (audit / f"{old}-1-1-aa.json").write_text("{}")
    opened = []
    real = Path.read_text
    monkeypatch.setattr(Path, "read_text", lambda p, **kw: opened.append(p.name) or real(p, **kw))
    assert live.run(["gate", "metrics", "--audit", str(live.root / "state")]) == 0
    assert len(opened) == len(os.listdir(audit)) - 1


@pytest.mark.parametrize("command", ["status", "metrics"])
def test_the_commands_count_a_record_they_cannot_read(live, command, capsys):
    audit = live.root / "state" / "audit"
    (audit / f"{live.now.strftime(gate.AUDIT_STAMP)}-1-1-aa.json").write_text("[")
    assert live.run(["gate", command, "--audit", str(live.root / "state")]) == 0
    text = capsys.readouterr().out
    assert ("wired: NO" if command == "status" else "hnx_broker_gate_wired 0\n") in text


def test_an_unreadable_trail_is_an_error_not_a_silent_page(tmp_path, capsys):
    assert main(["gate", "metrics", "--audit", str(tmp_path / "none")], clock=lambda: T0) == 2
    assert "none" in capsys.readouterr().err


def test_the_records_the_verdict_reads_are_the_brokers_own_shape(tmp_path):
    lab = Lab(tmp_path)
    lab.round()
    for doc in gate.read_audit(tmp_path / "state"):
        assert schema_errors("broker", "audit", doc) == []
