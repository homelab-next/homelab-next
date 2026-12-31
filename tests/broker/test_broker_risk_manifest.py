# SPDX-License-Identifier: Apache-2.0
"""Risk declarations in the broker manifest (manifest 1.10, ADR-0054): what ``hnx broker
validate`` refuses and warns about, :func:`homelabnext.broker.risk.evaluate_action` over every
action of the tree's manifests, and the decision-table check on scores."""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path

import pytest
import yaml

from homelabnext.broker import decision_table_problems, risk
from homelabnext.broker.cli import main
from homelabnext.broker.risk import GateContext, evaluate_action, load_policy
from homelabnext.broker.service import load_manifest, validate_manifest

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "examples" / "broker" / "risk" / "policy.yml"
TABLE = ROOT / "workflows" / "broker.manifest.json"
LANES = ROOT / "examples" / "broker" / "risk" / "manifest.lanes.yml"
EXAMPLE = ROOT / "examples" / "broker" / "manifest.yml"
PRODUCTION = ROOT / "examples" / "broker" / "manifest.production.yml"

QUIET = GateContext(recent_unapproved=0, lockdown=False)
LOCKED = GateContext(recent_unapproved=0, lockdown=True)

# (action): (score, computed tier, final tier, tier with the emergency switch on)
HOLD = "needs_approval"
_LANE_WRITES = {
    "memory.write": (1, "auto", "auto", "auto"),
    "finding.write": (1, "auto", "auto", "auto"),
    "proposal.file": (2, "auto", "auto", "auto"),
}
_RECORD_WRITES = dict.fromkeys(
    (
        *("task.file", "task.update", "task.close", "hold.place", "hold.release", "finding.file"),
        *("deconfliction.register", "deconfliction.close", "recall.ack"),
    ),
    (1, "auto", "auto", "auto"),
)
_RECORD_READS = dict.fromkeys(
    ("records.read", "records.list", "deconfliction.match", "recall.status"),
    (1, "auto", "auto", "auto"),
)
_READS = {
    "service.status": (0, "auto", "auto", "auto"),
    "dns.lookup": (0, "auto", "auto", "auto"),
    "dhcp.leases": (1, "auto", "auto", "auto"),
    "hypervisor.guests": (1, "auto", "auto", "auto"),
}
_RESTART = {"service.restart": (4, "auto_notify", HOLD, HOLD)}
EXPECTED = {
    TABLE: {
        "agent.job.submit": (2, "auto", "auto", HOLD),
        "alert.close": (2, "auto", "auto", HOLD),  # held while the emergency switch is on
        "case.open": (2, "auto", "auto", "auto"),
        "container.triage": (1, "auto", "auto", "auto"),
        # a low score and still a person's yes for each run: it is not relaxable
        "container.restart": (2, "auto", HOLD, HOLD),
        "checks.run": (2, "auto", "auto", "auto"),
        "checks.probe": (2, "auto", "auto", HOLD),  # the one check that sends traffic
        "notify.page": (3, "auto_notify", "auto", "auto"),
        "notify.post": (2, "auto", "auto", "auto"),
        "dns.block-domains": (7, HOLD, HOLD, HOLD),
        "host.isolate": (5, "auto_notify", HOLD, HOLD),
        "escalation.file": (2, "auto", "auto", HOLD),  # same vector as agent.job.submit
        "gate.canary-run": (0, "auto", "auto", "auto"),
        "gate.canary-hold": (6, HOLD, HOLD, HOLD),
        "gate.canary-never": (0, "auto", "operator_only", "operator_only"),
    },
    LANES: {
        **_LANE_WRITES,
        "approval.test": (1, "auto", HOLD, HOLD),
        "vault.gate": (4, "auto_notify", HOLD, HOLD),
    },
    EXAMPLE: {**_LANE_WRITES, **_RECORD_WRITES, **_RECORD_READS, **_READS, **_RESTART},
    PRODUCTION: {
        **_LANE_WRITES,
        **_RECORD_WRITES,
        **_RECORD_READS,
        "service.status": _READS["service.status"],
        **_RESTART,
    },
}


def read(path):
    text = path.read_text(encoding="utf-8")
    return json.loads(text) if path.suffix == ".json" else yaml.safe_load(text)


@pytest.mark.parametrize("path", list(EXPECTED), ids=lambda p: p.name)
def test_every_action_of_the_trees_manifests(path):
    manifest, policy = read(path), load_policy(POLICY)
    assert sorted(a["action"] for a in manifest["actions"]) == sorted(EXPECTED[path])
    for action, (score, computed, tier, locked) in EXPECTED[path].items():
        got = evaluate_action(manifest, policy, action, QUIET)
        assert (got.score, got.computed_tier, got.tier) == (score, computed, tier), action
        assert evaluate_action(manifest, policy, action, LOCKED).tier == locked, action


@pytest.mark.parametrize("path", [LANES, EXAMPLE, PRODUCTION], ids=lambda p: p.name)
def test_the_example_manifests_are_servable_and_declare_everything(path):
    manifest, _ = load_manifest(path)
    assert risk.risk_findings(manifest, load_policy(POLICY)) == ([], [])


def test_the_decision_table_declares_everything():
    table = read(TABLE)
    assert risk.manifest_problems(table) == []
    assert risk.risk_findings(table, load_policy(POLICY)) == ([], [])


# ---------------------------------------------------------------- deny by default
def test_an_unlisted_action_is_denied_even_in_shadow():
    assert load_policy(POLICY).shadow
    got = evaluate_action(read(TABLE), POLICY, "host.power-off", QUIET)
    assert (got.tier, got.score, got.blocks) == ("operator_only", None, True)
    assert got.reasons == ("default-deny: the manifest does not list the action",)


def test_an_action_listed_twice_is_denied():
    manifest = read(TABLE)
    manifest["actions"].append(copy.deepcopy(manifest["actions"][0]))
    got = evaluate_action(manifest, str(POLICY), "agent.job.submit", QUIET)
    assert got.tier == "operator_only"
    assert "more than once" in got.reasons[0]


def test_a_listed_action_without_risk_is_the_highest_tier():
    manifest = read(TABLE)
    del manifest["actions"][0]["risk"]
    got = evaluate_action(manifest, POLICY, "agent.job.submit", QUIET)
    assert (got.tier, got.score) == ("operator_only", None)
    assert got.reasons[0].startswith("risk-undeclared")


def test_an_unreadable_emergency_switch_counts_as_on():
    got = evaluate_action(read(TABLE), POLICY, "agent.job.submit", GateContext(0, None))
    assert got.tier == HOLD


def test_the_context_carries_the_rate_and_the_target():
    manifest = read(TABLE)
    busy = evaluate_action(manifest, POLICY, "case.open", GateContext(6, False))
    assert (busy.tier, busy.rate_limit_hit) == (HOLD, True)
    sealed = evaluate_action(manifest, POLICY, "case.open", GateContext(0, False, "svc:secrets"))
    assert sealed.tier == HOLD


def test_relaxable_lets_a_low_score_run():
    manifest = read(EXAMPLE)
    entry = next(a for a in manifest["actions"] if a["action"] == "service.restart")
    entry["risk"]["relaxable"] = True
    assert evaluate_action(manifest, POLICY, "service.restart", QUIET).tier == "auto_notify"


def test_a_class_alone_exempts_nothing_from_the_emergency_switch():
    manifest = read(TABLE)
    entry(manifest, "agent.job.submit")["risk"]["class"] = "notify"
    assert evaluate_action(manifest, POLICY, "agent.job.submit", LOCKED).tier == HOLD


# ---------------------------------------------------------------- validation
def base():
    return read(EXAMPLE)


def entry(manifest, action):
    return next(a for a in manifest["actions"] if a["action"] == action)


def problems_of(manifest):
    return validate_manifest(manifest, EXAMPLE.parent)[1]


@pytest.mark.parametrize(
    "change",
    [
        lambda r: r.update(reach=4),
        lambda r: r.update(reversibility=-1),
        lambda r: r.update(sensitivity="1"),
        lambda r: r.update(blast_radius=True),
        lambda r: r.pop("reach"),
        lambda r: r.update(severity=1),
        lambda r: r.update(relaxable="yes"),
        lambda r: r.update({"class": "restart"}),
    ],
)
def test_validate_refuses_a_bad_risk_block(change):
    manifest = base()
    change(entry(manifest, "memory.write")["risk"])
    assert any(p.startswith("manifest: ") for p in problems_of(manifest))


def test_validate_refuses_a_float_the_schema_takes_for_an_integer():
    manifest = base()
    entry(manifest, "memory.write")["risk"]["reach"] = 1.0
    assert problems_of(manifest) == ["memory.write: risk: reach must be a whole number from 0 to 3"]


@pytest.mark.parametrize(
    "action, tier, kind, needle",
    [
        ("service.restart", "execute", "notify", "never given to tier execute"),
        ("notify.page", "execute", "notify", "never given to tier execute"),
        ("case.open", "privileged", "case_open", "never given to tier privileged"),
        ("dns.lookup", "read", "notify", "only for a notify.* action"),
        ("case.close", "write", "case_open", "only for case.open"),
        ("notify.page", "write", "case_open", "only for case.open"),
    ],
)
def test_an_exempt_class_only_on_a_paging_or_case_opening_action(action, tier, kind, needle):
    values = {"reversibility": 1, "blast_radius": 0, "sensitivity": 0, "reach": 1, "class": kind}
    manifest = {"actions": [{"action": action, "tier": tier, "risk": values}]}
    found = risk.manifest_problems(manifest)
    assert len(found) == 1
    assert needle in found[0]


@pytest.mark.parametrize(
    "action, kind",
    [("notify.page", "notify"), ("case.open", "case_open"), ("case.open-from-alert", "case_open")],
)
def test_the_classes_that_pass(action, kind):
    values = {"reversibility": 1, "blast_radius": 0, "sensitivity": 0, "reach": 1, "class": kind}
    manifest = {"actions": [{"action": action, "tier": "write", "risk": values}]}
    assert risk.manifest_problems(manifest) == []


def undeclared():
    """The example manifest with no risk block at all: what a 1.9 manifest is."""
    manifest = base()
    for a in manifest["actions"]:
        del a["risk"]
    return manifest


def test_a_manifest_without_risk_stays_valid_and_warns_for_what_runs_something():
    manifest = undeclared()
    assert problems_of(manifest) == []
    problems, warnings = risk.risk_findings(manifest)
    assert problems == []
    assert sorted(w.split(":")[0] for w in warnings) == [
        "deconfliction.match",
        "dhcp.leases",
        "dns.lookup",
        "hypervisor.guests",
        "recall.status",
        "records.list",
        "records.read",
        "service.restart",
        "service.status",
    ]


def policy_with(**changes):
    return risk.parse_policy({**yaml.safe_load(POLICY.read_text()), **changes})


def test_a_policy_can_require_the_declarations():
    problems, warnings = risk.risk_findings(undeclared(), policy_with(require_declarations=True))
    assert len(problems) == 9
    assert warnings == []


def test_an_enforcing_policy_refuses_an_undeclared_action_a_gated_caller_holds():
    policy = policy_with(mode="enforce", applies_to=["profile:reader"])
    problems, warnings = risk.risk_findings(undeclared(), policy)
    assert [p.split(":")[0] for p in problems] == ["service.status"]
    assert len(warnings) == 8
    assert risk.risk_findings(undeclared(), policy_with(applies_to=["profile:reader"]))[0] == []


def test_the_policys_exemptions_are_checked_against_the_manifest():
    problems, _ = risk.risk_findings(base(), policy_with(lockdown_exempt=["service.restart"]))
    assert problems == ["service.restart: tier execute is never in lockdown_exempt"]
    _, warnings = risk.risk_findings(base(), policy_with(lockdown_exempt=["proposal.file"]))
    assert warnings == ["proposal.file: in the policy's lockdown_exempt but declares no risk class"]


def write_lanes(tmp_path):
    """The lane example without its first declaration: servable with no handler files."""
    manifest = read(LANES)
    del manifest["actions"][0]["risk"]
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps(manifest))
    return path


def test_validate_has_no_warning_for_a_declared_manifest_or_a_lane_write(tmp_path, capsys):
    assert main(["validate", str(EXAMPLE), "--risk-policy", str(POLICY)]) == 0
    assert capsys.readouterr().err == ""
    path = write_lanes(tmp_path)
    assert main(["validate", str(path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["warnings"] == []  # a lane write runs nothing


def test_validate_with_a_policy(tmp_path, capsys):
    path = write_lanes(tmp_path)
    strict = tmp_path / "policy.yml"
    doc = yaml.safe_load(POLICY.read_text())
    doc.update(mode="enforce", applies_to=["profile:triage"])
    strict.write_text(yaml.safe_dump(doc))
    assert main(["validate", str(path), "--risk-policy", str(strict)]) == 1
    assert "memory.write: declares no risk" in capsys.readouterr().out
    assert main(["validate", str(path), "--risk-policy", str(tmp_path / "none")]) == 1
    assert "risk policy" in capsys.readouterr().out


def test_validate_warns_on_stderr(tmp_path, capsys):
    shutil.copytree(EXAMPLE.parent / "handlers", tmp_path / "handlers")
    target = tmp_path / "manifest.yml"
    target.write_text(yaml.safe_dump(undeclared()))
    assert main(["validate", str(target)]) == 0
    out = capsys.readouterr()
    assert "ok (21 actions" in out.out
    assert "warning: service.restart: runs something and declares no risk" in out.err


# ---------------------------------------------------------------- the decision table
@pytest.mark.parametrize(
    "action, change, needle",
    [
        ("dns.block-domains", {"blast_radius": 2}, "blast_radius 2 is below 3"),
        ("dns.block-domains", {"relaxable": True}, "relaxable"),
        ("agent.job.submit", {"class": "notify"}, "class notify"),
    ],
)
def test_a_served_score_below_the_tables_is_refused(action, change, needle):
    served = read(TABLE)
    entry(served, action)["risk"].update(change)
    found = decision_table_problems(served, read(TABLE))
    assert len(found) == 1
    assert needle in found[0]


def test_a_stricter_served_declaration_passes():
    served = read(TABLE)
    entry(served, "case.open")["risk"]["reach"] = 3
    del entry(served, "notify.page")["risk"]
    assert decision_table_problems(served, read(TABLE)) == []
