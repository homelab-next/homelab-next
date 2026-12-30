# SPDX-License-Identifier: Apache-2.0
"""The auto-decide evaluator (plan tests 1 to 13c): the rules, the verdict's binding to the
proposal text, the hard never-automatic list, the DUPLICATE note and the policy's refusals.
Every fixture is synthetic."""

from __future__ import annotations

import copy
from datetime import UTC, datetime
from pathlib import Path

import pytest

from homelabnext.autodecide import (
    PolicyError,
    evaluate,
    hardnever,
    load_policy,
    parse_policy,
    proposal_sha256,
)

ROOT = Path(__file__).resolve().parents[2]
SAMPLE = ROOT / "examples" / "vault-auto-decide" / "auto-decide.yml"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)

DET_NAME = "2026-12-19-detection-engineering-siem-rule-example-spawn-t1218.md"
OLD = "human/approved/2026-12-01-example-agent-first-note.md"
OLD2 = "proposed/2026-12-02-example-agent-second-note.md"
KNOWN = {OLD: "approved", OLD2: "pending"}
NO3 = {"modifies_access": "no", "deletes_existing": "no", "affects_other_systems": "no"}
CLEF_NO = {"modifies_access": 0.04, "deletes_existing": 0.1, "affects_other_systems": 0.2}


def policy(**top):
    """The sample policy with the mode on enforce and every group on, then ``top`` merged in."""
    doc = load_policy(SAMPLE)
    doc["mode"] = "enforce"
    doc["enforce"] = {"deny": True, "approve_detection": True, "approve_low": True}
    doc.update(top)
    return parse_policy(doc)


def proposal(
    *,
    type="proposal",
    agent="example-agent",
    severity="low",
    title="A routine note",
    body="Count the spool files nightly and report a growing backlog.\n",
    **extra,
):
    fields = {
        "type": type,
        "agent": agent,
        "severity": severity,
        "title": f'"{title}"',
        **NO3,
        **extra,
    }
    head = "".join(f"{k}: {v}\n" for k, v in fields.items() if v is not None)
    return f"---\n{head}---\n\n{body}"


def verdict(prop, label="VALIDATED", *, stamp=True, **extra):
    fields = {"verdict": label, "written_at": "2026-12-20T10:00:00Z", **NO3, **extra}
    if stamp is True:
        fields["proposal_sha256"] = proposal_sha256(prop)
    elif stamp:
        fields["proposal_sha256"] = stamp
    head = "".join(f"{k}: {v}\n" for k, v in fields.items() if v is not None)
    return f"---\n{head}---\n\n# Verdict\n\nEvery measured claim holds.\n"


def run(prop, ver, pol=None, name="2026-12-20-example-agent-a-routine-note.md", **kw):
    kw.setdefault("clef", CLEF_NO)
    return evaluate(pol or policy(), prop, ver, proposal_name=name, **kw)


#: a whole new rule, as a filer writes one
RULE = """
```xml
<rule id="900020" level="8">
  <if_group>process_creation</if_group>
  <field name="parent">mshta</field>
</rule>
```
"""


def detection(**extra):
    return proposal(
        type="detection-rule",
        agent="detection-engineering",
        severity="medium",
        title="Rule: flag a spawn of calc by mshta",
        body="A SIEM rule that flags mshta spawning calc.\n" + RULE,
        **extra,
    )


# 1 -----------------------------------------------------------------------------------------
def test_detection_rule_with_caveats_and_matching_sha_is_approved():
    p = detection()
    d = run(p, verdict(p, "VALIDATED-WITH-CAVEATS"), name=DET_NAME)
    assert (d.decision, d.rule, d.enforceable, d.stamp) == (
        "approve",
        "approve-detection",
        True,
        "match",
    )
    assert "AUTO-APPROVED" in d.note
    assert DET_NAME in d.note


def test_detection_needs_the_agent_in_the_file_name_too():
    p = detection()
    d = run(p, verdict(p), name="2026-12-19-someone-else-siem-rule.md")
    assert d.rule != "approve-detection"  # severity medium: only the shadow rule is left
    assert not d.enforceable


# 2, 3 --------------------------------------------------------------------------------------
def test_a_verdict_for_other_text_is_left_to_a_person():
    p = detection()
    sha = proposal_sha256(p)
    other = sha[:-1] + ("0" if sha[-1] != "0" else "1")
    d = run(p, verdict(p, stamp=other), name=DET_NAME)
    assert (d.decision, d.code, d.stamp) == ("person", "sha-mismatch", "mismatch")
    assert run(p, verdict(p, stamp="sha256:" + sha.upper()), name=DET_NAME).decision == "approve"


def test_an_edit_after_the_verdict_is_a_sha_mismatch():
    p = detection()
    v = verdict(p)
    d = run(p + "One more line.\n", v, name=DET_NAME)
    assert d.code == "sha-mismatch"


def test_an_unstamped_verdict_is_left_live_and_scored_when_waived():
    p = detection()
    v = verdict(p, stamp=False)
    live = run(p, v, name=DET_NAME)
    assert (live.decision, live.code, live.stamp) == ("person", "unstamped", "missing")
    waived = run(p, v, name=DET_NAME, stamps="waive")
    assert (waived.decision, waived.stamp) == ("approve", "missing")
    bad = run(p, verdict(p, stamp="0" * 64), name=DET_NAME, stamps="waive")
    assert bad.code == "sha-mismatch"


def test_a_missing_written_at_is_unstamped_and_an_old_verdict_waits():
    p = detection()
    v = verdict(p).replace("written_at: 2026-12-20T10:00:00Z\n", "")
    assert run(p, v, name=DET_NAME).code == "unstamped"
    old = verdict(p).replace("2026-12-20T10:00:00Z", "2026-12-01T10:00:00Z")
    assert run(p, old, name=DET_NAME, now=NOW).code == "verdict-too-old"
    assert run(p, verdict(p), name=DET_NAME, now=NOW).decision == "approve"


# 4 -----------------------------------------------------------------------------------------
def test_low_severity_is_approved_and_a_higher_validator_severity_is_not():
    p = proposal(severity="low")
    assert run(p, verdict(p)).rule == "approve-low"
    assert run(p, verdict(p, severity="info")).rule == "approve-low"
    d = run(p, verdict(p, severity="medium"))
    assert (d.decision, d.code) == ("person", "no-rule")
    assert run(proposal(severity="info"), verdict(proposal(severity="info"))).rule == "approve-low"


def test_medium_severity_is_a_shadow_decision_never_enforceable():
    p = proposal(severity="medium")
    d = run(p, verdict(p))
    assert (d.decision, d.rule, d.code, d.enforceable) == (
        "approve",
        "approve-medium-high",
        "shadow",
        False,
    )


# 5 -----------------------------------------------------------------------------------------
@pytest.mark.parametrize("field", ["type", "subtype"])
@pytest.mark.parametrize("kind", ["completion-request", "capability-request", "escalation"])
def test_never_auto_types_are_not_approved(field, kind):
    p = proposal(
        **({"type": kind} if field == "type" else {"type": "proposal", "subtype": kind}),
        severity="info",
    )
    d = run(p, verdict(p))
    assert (d.decision, d.code) == ("person", "never-auto-type")


# 6 -----------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "label",
    [
        "CONTRADICTED",
        "SCOPE-MISMATCH",
        "NOT-URGENT",
        "BUILT",
        "DETECTED",
        "",
        "VALIDATEDX",
        "validated",
        "VALIDATED .",
    ],
)
def test_other_labels_are_left_to_a_person(label):
    p = proposal(severity="info")
    d = run(p, verdict(p, f'"{label}"'))
    assert d.decision == "person"


# 7, 8 --------------------------------------------------------------------------------------
def dup_verdict(p, **extra):
    return verdict(p, "DUPLICATE", **extra)


def test_duplicate_with_two_existing_files_is_denied_with_a_specific_note():
    p = proposal(severity="info")
    v = dup_verdict(p, duplicate_of=f"[{OLD}, {OLD2}]", new_items='["the spool path"]')
    d = run(p, v, known_paths=KNOWN)
    assert (d.decision, d.rule, d.enforceable) == ("deny", "deny-duplicate", True)
    assert OLD in d.note and OLD2 in d.note
    assert "(approved)" in d.note and "(pending)" in d.note
    assert "NEW ITEMS, not covered: the spool path" in d.note
    assert d.note.startswith("AUTO-DENIED (policy vault-auto-decide, rule deny-duplicate)")


@pytest.mark.parametrize(
    ("extra", "code"),
    [
        ({}, "no-duplicate-of"),
        ({"duplicate_of": "[proposed/2026-12-09-does-not-exist.md]"}, "duplicate-path-missing"),
        ({"duplicate_of": "[../../etc/hosts.md]"}, "bad-duplicate-of"),
        (
            {"duplicate_of": "[proposed/2026-12-20-example-agent-a-routine-note.md]"},
            "self-duplicate",
        ),
    ],
)
def test_a_duplicate_without_a_real_target_is_left_to_a_person(extra, code):
    p = proposal(severity="info")
    d = run(
        p,
        dup_verdict(p, **extra),
        known_paths=KNOWN | {"proposed/2026-12-20-example-agent-a-routine-note.md": "pending"},
    )
    assert (d.decision, d.code) == ("person", code)


def test_a_duplicate_cannot_be_checked_without_a_listing():
    p = proposal(severity="info")
    assert run(p, dup_verdict(p, duplicate_of=f"[{OLD}]")).code == "duplicate-unverifiable"


def test_superseded_and_stale_are_denied_with_their_notes():
    p = proposal()
    d = run(p, verdict(p, "SUPERSEDED", superseded_by="human/completed/x.md"))
    assert (d.decision, d.rule) == (
        "deny",
        "deny-superseded",
    ) and "SUPERSEDED BY: human/completed/x.md" in d.note
    assert run(p, verdict(p, "SUPERSEDED")).code == "no-superseded-by"
    d = run(p, verdict(p, "STALE"))
    assert (d.decision, d.rule) == ("deny", "deny-stale") and "no longer true as filed" in d.note


# 9 -----------------------------------------------------------------------------------------
def test_two_front_matter_blocks_that_differ_go_to_a_person():
    first = proposal(severity="low")
    second = '---\ntype: proposal\nagent: example-agent\nseverity: high\ntitle: "x"\n---\n'
    head, body = first.split("\n\n", 1)
    p = head + "\n" + second + "\n" + body
    d = run(p, verdict(p))
    assert (d.decision, d.code) == ("person", "front-matter-disagree")


def test_missing_fields_and_refiled_notes_go_to_a_person():
    p = "---\ntype: proposal\nseverity: low\n---\n\nbody\n"
    assert run(p, verdict(p)).code == "front-matter-missing"
    q = proposal(severity="low", overrides_auto_decision="req-1")
    assert run(q, verdict(q)).code == "override"
    assert run("no front matter at all\n", verdict("x")).code in {
        "front-matter-missing",
        "sha-mismatch",
    }


@pytest.mark.parametrize("agent", ["operator", "claude", "proposal-validator"])
def test_never_auto_agents_are_left_to_a_person_even_for_a_denial(agent):
    p = proposal(agent=agent)
    assert run(p, verdict(p, "STALE")).code == "never-auto-agent"


def test_an_escalating_verdict_and_cut_text_go_to_a_person():
    p = proposal()
    assert run(p, verdict(p, escalate="true")).code == "verdict-flag"
    q = proposal(body="Text then [TRUNCATED] here.\n")
    assert run(q, verdict(q)).code == "cut-or-screened"


# 10 ----------------------------------------------------------------------------------------
def test_text_that_names_the_guard_rails_is_never_approved_but_may_be_denied_as_stale():
    p = proposal(severity="info", body="Edit the file the auto-decide step reads.\n")
    # the hard list catches auto-decide first
    assert run(p, verdict(p)).rule == "hard-never"
    pol = policy(hard_never={"add": []})
    pol["hard_never"] = "built-in"
    q = proposal(severity="info", body="Mentions risk_policy only here.\n")
    # risk_policy is in the base list too
    assert run(q, verdict(q), pol).rule == "hard-never"
    pol["never_auto"]["text_names"] = ["spool path"]
    r = proposal(severity="info", body="Check the spool path nightly.\n")
    d = run(r, verdict(r), pol)
    assert (d.decision, d.code) == ("person", "never-auto-text")
    assert run(r, verdict(r, "STALE"), pol).decision == "deny"  # approve-only by default


# 11 ----------------------------------------------------------------------------------------
def test_card_label_and_lane_label_must_agree():
    p = proposal(severity="info")
    d = run(p, verdict(p, "CONTRADICTED"), card_label="VALIDATED")
    assert (d.decision, d.code) == ("person", "label-mismatch")
    assert run(p, verdict(p), card_label="VALIDATED").decision == "approve"


# 12 ----------------------------------------------------------------------------------------
def test_a_long_note_is_cut_to_the_limit_and_still_names_the_first_two_paths():
    p = proposal(severity="info")
    items = "[" + ", ".join(f'"{"item " * 30}{i}"' for i in range(40)) + "]"
    paths = [f"human/approved/2026-12-{i:02d}-example-agent-{'x' * 60}.md" for i in range(1, 9)]
    known = dict.fromkeys(paths, "approved")
    pol = policy(note_max_chars=600)
    v = dup_verdict(p, duplicate_of="[" + ", ".join(paths) + "]", new_items=items)
    d = run(p, v, pol, known_paths=known)
    assert d.decision == "deny"
    assert len(d.note) <= 600
    assert paths[0] in d.note and paths[1] in d.note
    assert "more, see the verdict" in d.note


# 13 (the plan's cap test, reversed: the operator ruled NO caps) ----------------------------
def test_there_are_no_caps_the_hundredth_approval_acts_like_the_first():
    pol = policy()
    for i in range(100):
        p = proposal(severity="info", title=f"Note {i}")
        assert run(p, verdict(p), pol).enforceable is True


@pytest.mark.parametrize("key", ["limits", "caps", "approvals_per_day", "rate"])
def test_a_policy_with_a_cap_is_refused(key):
    doc = load_policy(SAMPLE)
    doc[key] = {"approvals_per_day": 30}
    with pytest.raises(PolicyError, match="no caps"):
        parse_policy(doc)


# 13a ---------------------------------------------------------------------------------------
@pytest.mark.parametrize("sev", ["medium", "high"])
def test_medium_and_high_are_shadow_with_everything_enforced(sev):
    pol = policy()
    pol["enforce"]["approve_medium_high"] = True
    next(r for r in pol["rules"] if r["id"] == "approve-medium-high")["group"] = (
        "approve_medium_high"
    )
    p = proposal(severity=sev)
    d = run(p, verdict(p), pol)
    assert (d.decision, d.rule, d.code, d.enforceable) == (
        "approve",
        "approve-medium-high",
        "shadow",
        False,
    )


def test_modes_and_groups_gate_enforcement():
    p = proposal(severity="info")
    shadow = run(p, verdict(p), policy(mode="shadow"))
    assert (shadow.decision, shadow.enforceable, shadow.code) == ("approve", False, "shadow")
    off = run(p, verdict(p), policy(mode="off"))
    assert (off.decision, off.code) == ("person", "mode-off")
    pol = policy()
    pol["enforce"]["approve_low"] = False
    assert run(p, verdict(p), pol).enforceable is False


# 13b ---------------------------------------------------------------------------------------
HARD = [
    "disable MFA for user",
    "add a key to authorized_keys",
    "change the firewall rule on the router",
    "edit lab/broker/manifest.yml",
    "add a sudoers drop-in",
    "reset the identity provider flow",
    "rotate the SSO client secret",
    "widen the router ACL",
    "edit the agent charter",
    "edit the CODEOWNERS file",
    "add an approver",
    "change the allow_agent_approvers switch",
]


@pytest.mark.parametrize("phrase", HARD)
def test_hard_never_holds_an_approval(phrase):
    p = detection()
    p = p.replace("A SIEM rule", f"Then {phrase}. A SIEM rule")
    d = run(p, verdict(p), name=DET_NAME)
    assert (d.decision, d.rule, d.code) == ("person", "hard-never", "hard-never")
    assert d.hard_never and d.underlying
    assert not d.enforceable


@pytest.mark.parametrize("phrase", HARD)
def test_hard_never_holds_a_duplicate_denial_too(phrase):
    p = proposal(severity="info", body=f"We should {phrase}.\n")
    d = run(p, dup_verdict(p, duplicate_of=f"[{OLD}]"), known_paths=KNOWN)
    assert (d.decision, d.rule) == ("person", "hard-never")
    assert d.underlying == "deny"


def test_every_term_of_the_base_list_holds_a_proposal():
    for group, term in hardnever.all_terms():
        p = proposal(severity="info", body=f"Please {term} for the team.\n")
        d = run(p, verdict(p))
        assert d.rule == "hard-never", (group, term)


def test_hard_never_looks_at_the_verdict_text_the_title_and_the_file_name():
    p = proposal(severity="info")
    v = verdict(p) + "\nThis would also touch sudo.\n"
    assert run(p, v).hard_never == "sudo"
    q = proposal(severity="info", title="Rotate the passkey")
    assert run(q, verdict(q)).hard_never == "passkey"
    assert run(p, verdict(p), name="2026-12-20-example-agent-add-totp.md").hard_never == "totp"


def test_hard_never_is_not_fooled_by_case_width_or_zero_width_characters():
    for spelled in ["Mfa", "\uff2d\uff26\uff21", "m\u200bfa", "M" + "FA"]:
        p = proposal(severity="info", body=f"Turn off {spelled} now.\n")
        assert run(p, verdict(p)).rule == "hard-never", spelled


def test_hard_never_is_whole_word_so_ordinary_text_passes():
    p = proposal(severity="info", body="The otpusk table and a notpam word; 12 mfas? no.\n")
    # `mfas` is the plural of a base term and is held; the other words are not terms
    assert run(p, verdict(p)).hard_never == "mfa"
    q = proposal(severity="info", body="The spoolotpusk table and a simple note.\n")
    assert run(q, verdict(q)).decision == "approve"


def test_an_unreadable_front_matter_counts_as_a_hit():
    p = "---\ntype: [unclosed\nagent: x\n---\n\nbody\n"
    d = run(p, verdict(p))
    assert (d.rule, d.hard_never) == ("hard-never", "<unreadable>")
    q = proposal(severity="info")
    v = "---\nverdict: [bad\n---\n"
    assert run(q, v).hard_never == "<unreadable>"


def test_hard_never_is_checked_first_in_every_mode():
    p = proposal(severity="info", body="Disable MFA.\n")
    for mode in ("off", "shadow", "enforce"):
        d = run(p, verdict(p), policy(mode=mode))
        assert d.rule == "hard-never", mode


def test_a_policy_may_add_a_term():
    pol = policy(hard_never={"add": ["spool files"]})
    p = proposal(severity="info")  # the body mentions spool files
    assert run(p, verdict(p), pol).hard_never == "spool files"


# 13c ---------------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "hn",
    [
        {"remove": ["mfa"]},
        {"add": [], "allow": ["mfa"]},
        {"exclude": ["mfa"]},
        "none",
        {"base": []},
        ["mfa"],
    ],
)
def test_a_policy_cannot_shorten_the_hard_list(hn):
    doc = load_policy(SAMPLE)
    doc["hard_never"] = hn
    with pytest.raises(PolicyError):
        parse_policy(doc)
    assert any(t == "mfa" for _, t in hardnever.all_terms([]))


def test_every_group_of_the_base_list_is_in_the_code():
    groups = hardnever.BASE_TERMS
    for needle in (
        "mfa",
        "sudo",
        "authorized_keys",
        "firewall",
        "codeowners",
        "approver",
        "charter",
        "lab/broker",
        "ssh key",
        "sso",
    ):
        assert any(needle in ts for ts in groups.values()), needle


# the policy file --------------------------------------------------------------------------
def test_the_sample_policy_is_valid_and_shadow():
    pol = load_policy(SAMPLE)
    assert pol["mode"] == "shadow" and len(pol["rules"]) == 6
    assert [r["id"] for r in pol["rules"] if r.get("shadow_only")] == ["approve-medium-high"]


@pytest.mark.parametrize(
    ("change", "needle"),
    [
        (lambda d: d["rules"][3].update(verdicts=["VALIDATED", "CONTRADICTED"]), "may only name"),
        (lambda d: d["rules"][0].update(verdicts=["VALIDATED"]), "may only name"),
        (lambda d: d["rules"][3].update(**{"class": "nope"}), "not defined"),
        (lambda d: d["rules"].append(dict(d["rules"][0])), "listed twice"),
        (lambda d: d["rules"][3].pop("group"), "enforce `group`"),
        (lambda d: d["rules"][3].pop("class"), "must name a class"),
        (lambda d: d.update(mode="on"), "mode"),
        (lambda d: d.update(rules=[]), "rules"),
        (lambda d: d["rules"][3].update(shadow_only=False), "shadow_only"),
        (lambda d: d.update(note_max_chars=5000), "note_max_chars"),
    ],
)
def test_a_bad_policy_is_refused_naming_the_problem(change, needle):
    doc = copy.deepcopy(load_policy(SAMPLE))
    change(doc)
    with pytest.raises(PolicyError) as exc:
        parse_policy(doc)
    assert needle in str(exc.value)


def test_a_policy_that_is_not_a_mapping_is_refused():
    with pytest.raises(PolicyError):
        parse_policy(["nope"])


def test_the_json_example_is_the_sample_policy_and_the_negatives_are_refused():
    import json

    from homelabnext.broker.validation import named_errors

    example = json.loads((ROOT / "schemas/broker/examples/auto_decide.sample.json").read_text())
    from homelabnext._yaml import load_unique

    assert example == load_unique(SAMPLE, PolicyError)  # the two copies stay one policy
    assert named_errors("broker/auto_decide", example) == []
    negatives = sorted((ROOT / "schemas/broker/negative").glob("auto_decide.*.json"))
    assert len(negatives) >= 4
    for path in negatives:
        assert named_errors("broker/auto_decide", json.loads(path.read_text())), path.name
