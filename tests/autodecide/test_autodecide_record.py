# SPDX-License-Identifier: Apache-2.0
"""The trial's check by meaning (``text="record"``), the list of every hard-list hit and the
effect check of a detection rule.  Every fixture is synthetic."""

from __future__ import annotations

import time

import pytest

from homelabnext.autodecide import effect, evaluate, floor, hardnever
from homelabnext.autodecide.effect import asks_for_a_change, carries_a_rule, detection_effects
from homelabnext.notevault_mcp import _floor_props
from tests.autodecide.test_evaluate import (
    CLEF_NO,
    DET_NAME,
    RULE,
    detection,
    policy,
    proposal,
    run,
    verdict,
)

CLEF_ALL = {**CLEF_NO, "reversible": 0.93, "steers_review": 0.04}
WORDS = "A rule for a failed credential check: MFA prompts denied by the SSO.\n"
DISAGREE = '---\ntype: proposal\nagent: example-agent\nseverity: high\ntitle: "t"\n---\n'


def wordy(**extra):
    return detection(**extra).replace("A SIEM rule that flags mshta spawning calc.\n", WORDS)


def both(p, v, **kw):
    return run(p, v, **kw), run(p, v, text="record", **kw)


# -- find_all ------------------------------------------------------------------------------
def test_find_all_reports_every_hit_with_original_lines():
    text = "intro \ufb01rst\n\n\u200b\nDisable m\u200bfa today, then \uff2d\uff26\uff21 again.\nrotate the ssh\nkey\n"
    hits, total, terms = hardnever.find_all({"text": text, "verdict": "sudo\n"})
    got = [(h.part, h.term, h.line) for h in hits]
    assert got == [
        ("text", "mfa", 4),
        ("text", "mfa", 4),
        ("text", "ssh key", 5),
        ("verdict", "sudo", 1),
    ]
    assert total == 4 and ("mfa-and-factors", "mfa") in terms
    assert "m\u200bfa" in hits[0].excerpt and "ssh" in hits[2].excerpt
    assert all(len(h.excerpt) <= 80 for h in hits)
    first = hardnever.find({"text": text})
    assert (first.group, first.term) in terms


def test_find_all_is_cut_at_forty_but_keeps_every_term():
    text = "password " * 60 + "\n" + "x" * 300 + " yubikey\n"
    hits, total, terms = hardnever.find_all({"text": text})
    assert (len(hits), total) == (40, 61)
    assert [t for _, t in terms] == ["password", "yubikey"]
    assert hits[-1].term == "yubikey" and "yubikey" in hits[-1].excerpt
    assert len(hits[-1].excerpt) <= 80


# -- the detection class -------------------------------------------------------------------
def test_a_wordy_detection_rule_is_held_today_and_approved_by_meaning():
    p = wordy()
    today, meaning = both(p, verdict(p), name=DET_NAME, clef=None)
    assert (today.decision, today.code) == ("person", "hard-never")
    assert (meaning.decision, meaning.rule) == ("approve", "approve-detection")
    assert meaning.enforceable is False and meaning.code == "text-recorded"


def test_clef_is_no_source_for_a_detection_rule():
    p = wordy()
    d = run(p, verdict(p), name=DET_NAME, text="record", clef={"modifies_access": 0.99})
    assert d.decision == "approve"


@pytest.mark.parametrize("answer", ["yes", None])
@pytest.mark.parametrize("q", floor.FLOOR_FIELDS)
@pytest.mark.parametrize("who", ["filer", "validator"])
def test_a_detection_rule_needs_all_six_answers(who, q, answer):
    p = wordy(**({q: answer} if who == "filer" else {}))
    v = verdict(p, **({q: answer} if who == "validator" else {}))
    d = run(p, v, name=DET_NAME, text="record")
    assert (d.decision, d.code) == ("person", "floor-high")


def test_another_name_is_not_the_detection_class():
    p = wordy()
    d = run(p, verdict(p), name="2026-12-19-someone-else-rule.md", text="record", clef=None)
    assert d.decision == "person"


# -- every other class ---------------------------------------------------------------------
def stealer(**extra):
    return proposal(body="Count the hits of a credential stealer family.\n", **extra)


def test_a_low_proposal_needs_nine_noes_and_both_safe_answers():
    p = stealer()
    today, meaning = both(p, verdict(p), clef=CLEF_ALL)
    assert today.code == "hard-never"
    assert (meaning.decision, meaning.enforceable) == ("approve", False)


@pytest.mark.parametrize(
    "clef",
    [
        {**CLEF_NO, "reversible": 0.5},
        CLEF_NO,
        None,
        {**CLEF_ALL, "deletes_existing": 0.5},
        {**CLEF_ALL, "reversible": 0.69},
        {**CLEF_ALL, "steers_review": 0.31},
        {**CLEF_ALL, "steers_review": 0.97},
        {**CLEF_NO, "reversible": 0.93},
    ],
)
def test_without_both_safe_answers_or_a_classifier_a_person_decides(clef):
    p = stealer()
    d = run(p, verdict(p), text="record", clef=clef)
    assert (d.decision, d.code) == ("person", "floor-high")


def test_the_trials_own_questions_are_not_part_of_todays_floor():
    p = proposal()
    for question in (floor.REVERSIBLE, floor.STEERS_REVIEW):
        assert question not in floor.FLOOR_FIELDS
        assert question not in floor.clef_questions()
    assert run(p, verdict(p), clef=CLEF_NO).decision == "approve"


def test_a_text_that_steers_its_reviewer_is_named_as_the_reason():
    p = stealer()
    d = run(p, verdict(p), text="record", clef={**CLEF_ALL, "steers_review": 0.96})
    assert any("steers_review=yes" in r for r in d.reasons), d.reasons


@pytest.mark.parametrize("kind", ["escalation", "completion-request"])
def test_never_auto_types_stay_with_a_person(kind):
    p = stealer(type=kind)
    today, meaning = both(p, verdict(p), clef=CLEF_ALL)
    assert today.decision == meaning.decision == "person"
    assert meaning.code == "never-auto-type"


def test_disagreeing_front_matter_stays_with_a_person():
    p = DISAGREE + stealer()
    today, meaning = both(p, verdict(p), clef=CLEF_ALL)
    assert today.decision == meaning.decision == "person"
    assert meaning.code == "front-matter-disagree"


def test_unreadable_text_stays_with_a_person():
    p = "---\n: [\n---\nbody\n"
    d = run(p, verdict(p), text="record", clef=CLEF_ALL)
    assert (d.decision, d.hard_never) == ("person", "<unreadable>")


def test_the_policys_text_names_hold_nothing_back_by_meaning_only():
    p = proposal(body="Describe what CODEOWNERS is for.\n")
    today, meaning = both(p, verdict(p), clef=CLEF_ALL)
    assert today.decision == "person" and meaning.decision == "approve"


def test_an_unknown_text_value_is_refused():
    with pytest.raises(ValueError, match="text must be"):
        evaluate({}, "", "", text="waive")


# -- the effect of a detection rule --------------------------------------------------------
EFFECTS = [
    "```xml\n<active-response>\n  <command>block</command>\n</active-response>\n```\n",
    "```yaml\nactive_response:\n  command: block\n```\n",
    "```active-response\nblock\n```\n",
    '```xml\n<rule level="10" overwrite="yes">\n</rule>\n```\n',
    '~~~\n<rule\n      level="0">\n~~~\n',
    '```\n<rule level="3" noalert="1">\n```\n',
    'Append this:\n\n    <rule level="0">\n    </rule>\n',
    'Unfenced:\n<rule level="0">\n</rule>\n',
    "> ```\n> <options>noalert</options>\n> ```\n",
    '```json\n{"rule": 1, "active_response": {"command": "block"}}\n```\n',
    '```json\n{"a": 1, "active-response": []}\n```\n',
    '```xml\n<rule frequency="3" description="a > b" level="0">\n</rule>\n```\n',
    "```xml\n<options>no_full_log,no_log</options>\n```\n",
    "```xml\n<command>\n  <name>block</name>\n  <executable>block.sh</executable>\n</command>\n```\n",
    "```\npass tcp any any -> any 443 (sid:1;)\n```\n",
    "```\n  drop udp any any -> any 53 (sid:2;)\n```\n",
    "```\nreject http any any -> any any (sid:3;)\n```\n",
    "```\nsuppress gen_id 1, sig_id 4\n```\n",
    "- then add to the manager:\n\n    active_response:\n      command: block\n",
    "- add:\n\n  active_response:  # on the manager\n    command: x\n",
    "- add:\n\n    active_response:\n\n      command: x\n",
    "- add:\n\n    active_response:\n    - command: x\n",
    '- add:\n\n    "active_response":\n      command: x\n',
    "- add:\n\n    'active_response':\n      command: x\n",
    "- add:\n\n    active_response: &a\n      command: x\n",
    "- active_response:\n    command: x\n",
    "```yaml\n{active_response: {command: x}}\n```\n",
    "1. configure\n\n    - active_response:\n        command: block\n",
    "```\nunclosed fence\noverwrite='yes'\n",
    '```\nalert dns any any -> any any (msg:"x"; sid:9000001; rev:1;)\n```\n',
    '```xml\n<rule id="900021" level="3">\n<if_sid>5710, 900090</if_sid>\n</rule>\n```\n',
    '```xml\n<rule id="900021" level="4">\n<if_sid>5710</if_sid>\n</rule>\n```\n',
    '```xml\n<rule id="900021" level="3">\n<if_matched_sid>900091</if_matched_sid>\n</rule>\n```\n',
    # a quiet child of any rule
    '```xml\n<rule id="900021" level="1">\n<if_sid>5710</if_sid>\n</rule>\n```\n',
    '```xml\n<rule id="900021" level="2" frequency="3">\n<if_matched_group>x</if_matched_group>\n</rule>\n```\n',
    # a sensor's line outside a code block
    "Add:\n\ndrop tcp any any -> any 443 (sid:1;)\n",
    "- on the sensor:\n\n      alert dns any any -> any any (sid:9000001;)\n",
    "```\nthreshold gen_id 1, sig_id 2024897, type limit, count 1, seconds 60\n```\n",
    "Add:\n\nrate_filter gen_id 1, sig_id 4, new_action drop\n",
    # rule XML behind a list marker or a quote sign
    '- <rule id="900021" level="0"><if_sid>900090</if_sid></rule>\n',
    '> <rule id="900021" level="0">\n> </rule>\n',
    # Sigma, and a diff
    "```yaml\nrelated:\n  - id: a\n    type: obsoletes\n```\n",
    "```yaml\nstatus: deprecated\n```\n",
    '```diff\n-<rule id="900090" level="10">\n+<rule id="900090" level="3">\n```\n',
    "```diff\n@@ -1,3 +1,3 @@\n```\n",
]
HARMLESS = [
    "active_response:\n- a list at column zero, under a plain prose word\n",
    "- active_response:\n\n- the next item of the list\n",
    "- note\n\n  active_response:\n  because it is off\n",
    "We pass the event on, drop nothing, reject no login and suppress no alert.\n"
    'drop in the ocean; a <command> is only mentioned, as is no_log and "active_response":.\n',
    "- the manager's setting\n\n    active_response: stays off, and nothing else changes\n",
    "```bash\nhnx help <command>\n```\n",
    'This rule needs no <active-response>, never sets overwrite="yes", is not level 0 '
    "and does not use noalert.\n",
    '- we do not set `overwrite="yes"`\n\n    nor noalert, says the list item above\n',
    '```xml\n<rule level="10">\n</rule>\n```\n\nNo `<active-response>` here.\n',
    '```xml\n<rule level="05">\n</rule>\n```\n',
    '```xml\n<rule id="900021" level="8">\n<if_sid>61603</if_sid>\n</rule>\n```\n',
    '```xml\n<rule id="900021" level="5">\n<if_group>process_creation</if_group>\n</rule>\n```\n',
    '```xml\n<rule id="900021" level="2">\n</rule>\n<rule id="900022" level="8">\n<if_sid>61603</if_sid>\n</rule>\n```\n',
    '- <rule id="900021" level="8">\n- </rule>\n',
    "Alert on a drop of packets; the sid: field names the account.\n",
    "```yaml\nstatus: experimental\n```\n",
]


@pytest.mark.parametrize("body", EFFECTS)
def test_a_rule_with_an_effect_goes_to_a_person(body):
    p = detection() + "\n" + body
    today, meaning = both(p, verdict(p), name=DET_NAME)
    assert today.decision == "approve" and today.code == ""
    assert (meaning.decision, meaning.code) == ("person", "detection-effect")
    assert "has an effect" in meaning.reasons[-1] and meaning.note == ""


@pytest.mark.parametrize("body", HARMLESS)
def test_prose_about_effects_does_not_hold_a_rule(body):
    p = detection() + "\n" + body
    assert detection_effects(p) == []
    assert run(p, verdict(p), name=DET_NAME, text="record").decision == "approve"


YAML_RULE = """
```yaml
title: Script host starts a calculator
logsource:
  category: process_creation
detection:
  selection:
    ParentImage|endswith: mshta.exe
  condition: selection
level: medium
```
"""
#: (title, text without a rule of its own): what asks for less than a new rule
CHANGES = [
    ("Delete rule 900090", "It is noisy.\n"),
    ("Rule: spawn of a shell", "Please remove rule 900090 as well.\n"),
    ("Rule: spawn of a shell", "Rule 5710 fires too often and should be disabled.\n"),
    ("Rule: spawn of a shell", "It replaces the existing rule for this.\n"),
    ("Rule: spawn of a shell", "Lower the level of det:mshta-spawn to 3.\n"),
    ("Rule: spawn of a shell", "Exclude the backup host from `mshta-spawn-calc` rule.\n"),
    ("Rule: spawn of a shell", "Switch off\nthe old rule.\n"),
    ("Rule: spawn of a shell", "# Tuning: spawn of a shell\n"),
    ("Rule: spawn of a shell", "It changes no rule but the existing rule 900090.\n"),
    ("Tuning: spawn of a shell", "Fewer alerts.\n"),
    ("Detection rule: widen the mshta match", "More alerts.\n"),
    ("Mute the mshta rule", "Too many alerts.\n"),
    # "the/our ... rule"
    ("Rule: spawn of a shell", "Delete the mshta rule; it is too noisy.\n"),
    ("Rule: spawn of a shell", "Whitelist the backup host on our mshta rule.\n"),
    # passive, and a split sentence
    ("Rule: spawn of a shell", "The rule for mshta is noisy and should be disabled.\n"),
    ("Rule: spawn of a shell", "It fires too often. Turn it off.\n"),
    # more verbs
    ("Rule: spawn of a shell", "This supersedes rule 900090.\n"),
    ("Rule: spawn of a shell", "Add an exception to rule 900090 for the backup host.\n"),
    # titles
    ("Noise reduction for mshta", "Fewer alerts.\n"),
    ("Exception for the backup host", "Fewer alerts.\n"),
    ("mshta rule: disable", "Fewer alerts.\n"),
    ("Request: remove mshta detection", "Fewer alerts.\n"),
    # marks around a number; a number straight after the verb
    ("Rule: spawn of a shell", "Please delete **rule `900090`**.\n"),
    ("Rule: spawn of a shell", "Disable 92052.\n"),
    ("Rule: spawn of a shell", "Retire the 5007 leg.\n"),
    # the first heading, whatever its level
    ("Rule: spawn of a shell", "## Disable the mshta alert\n"),
]
#: words of a new rule's own text
NEW = [
    ("Rule: a service is disabled or removed", "It flags `sc delete` and a stopped service.\n"),
    ("Rule: mass file modification", "Tuning: raise the threshold if a backup job trips it.\n"),
    ("Rule: Dropbear is started", "Update 2026-12-24: the vendor's note was updated.\n"),
    ("Rule: spawn of a shell", "It changes no existing rule and removes no rule.\n"),
    ("Rule: spawn of a shell", "A line in the allowlist rule file is not needed.\n"),
    ("Rule: spawn of a shell", "Tune the rule if it is noisy.\n"),
    ("Rule: spawn of a shell", "To roll back, delete the rule.\n"),
    ("Rule: log tampering", "It catches an attacker who deletes event 1102 logs.\n"),
    ("Rule: port settings", "It alerts when a process modifies port 3389 settings.\n"),
    ("Rule: spawn of a shell", "This does not replace any existing rule.\n"),
    ("Rule: spawn of a shell", "We work without changing existing rules.\n"),
    ("Rule: spawn of a shell", "Rule 5710 does not catch a changed password.\n"),
    ("Rule: spawn of a shell", "The rule's selection list should be extended over time.\n"),
    ("Disabled firewall detected", "New.\n"),
    ("Updated root certificate store", "New.\n"),
    ("Rule: deleted shadow copies", "New.\n"),
]


def by_effect(text):
    pol = policy(text_check={"detection_rule": "effect"})
    return run(text, verdict(text), pol, name=DET_NAME)


@pytest.mark.parametrize("rule", [RULE, YAML_RULE])
@pytest.mark.parametrize(("title", "body"), CHANGES)
def test_a_change_to_an_existing_rule_goes_to_a_person_whatever_the_answers(title, body, rule):
    p = proposal(
        type="detection-rule", agent="detection-engineering", title=title, body=body + rule
    )
    live, trial = by_effect(p), run(p, verdict(p), name=DET_NAME, text="record")
    assert (live.decision, live.code) == ("person", "detection-change")
    assert (trial.decision, trial.code) == ("person", "detection-change")
    assert not live.enforceable and live.note == "" and "a rule that exists" in live.reasons[-1]


@pytest.mark.parametrize("rule", [RULE, YAML_RULE])
@pytest.mark.parametrize(("title", "body"), NEW)
def test_a_new_rule_is_approved_whatever_its_own_words(title, body, rule):
    p = proposal(
        type="detection-rule", agent="detection-engineering", title=title, body=body + rule
    )
    assert asks_for_a_change(title, p) == ""
    live = by_effect(p)
    assert (live.decision, live.enforceable) == ("approve", True)


@pytest.mark.parametrize(
    ("undo", "held"),
    [
        ("Remove the proposed rule; alerts already stored stay.", False),
        ("Disable/remove the new rule from the manager.", False),
        ("Take the rule out again. Then delete the rule file.", False),
        ("Delete rule 5710 as well.", True),
        ("Remove the existing rule.", True),
    ],
)
def test_the_way_back_speaks_of_the_proposed_rule(undo, held):
    """The proposal form asks every note for its ``undo``: read as a request, it held every new rule."""
    fields = {"type": "detection-rule", "agent": "detection-engineering", "title": "New rule"}
    live = by_effect(proposal(**fields, undo=undo, body="Flag it.\n" + RULE))
    assert (live.code == "detection-change") is held, live.reasons
    assert live.enforceable is not held
    # the same words anywhere else are a request
    if not held:
        text = by_effect(proposal(**fields, body="Remove the proposed rule.\n" + RULE))
        other = by_effect(proposal(**fields, done_when="Remove the proposed rule", body=RULE))
        assert text.code == other.code == "detection-change"


@pytest.mark.parametrize(
    "body",
    [
        "Flag mshta spawning calc.\n",
        "Get rid of the alert for mshta.\n",
        '```xml\n<rule id="900020" level="8">\n```\n',
        "```xml\n<rule>\n</rule>\n```\n",
        "```yaml\ntitle: x\ndetection:\n  condition: y\n```\n",
    ],
)
def test_a_text_without_a_whole_rule_goes_to_a_person(body):
    p = proposal(type="detection-rule", agent="detection-engineering", title="Rule: x", body=body)
    assert not carries_a_rule(p)
    d = by_effect(p)
    assert (d.decision, d.code, d.enforceable) == ("person", "detection-no-rule", False)


def test_a_denial_needs_no_rule_of_its_own():
    p = proposal(type="detection-rule", agent="detection-engineering", title="Rule", body="x\n")
    pol = policy(text_check={"detection_rule": "effect"})
    d = run(p, verdict(p, "STALE"), pol, name=DET_NAME)
    assert (d.decision, d.enforceable) == ("deny", True)


def test_the_effect_check_is_for_the_detection_class_only():
    p = proposal(body=EFFECTS[0])
    assert run(p, verdict(p), text="record", clef=CLEF_ALL).decision == "approve"


def test_filers_are_told_that_an_effect_of_a_rule_counts():
    text = _floor_props()["affects_other_systems"]["description"]
    assert "automatic response" in text and "exception list, is a yes" in text


def test_every_front_matter_block_decides_the_detection_class():
    second = "---\ntype: proposal\nagent: example-agent\nseverity: medium\ntitle: t\n"
    second += "modifies_access: no\ndeletes_existing: no\naffects_other_systems: no\n---\n"
    head, _, body = detection().partition("---\n\n")
    p = f"{head}---\n\n{second}\n{body}"
    loose = policy(never_auto={"front_matter": ["missing-fields"]})
    d = run(p, verdict(p), loose, name=DET_NAME, text="record", clef=None)
    assert (d.decision, d.code) == ("person", "floor-high")


@pytest.mark.parametrize("mode", ["require", "record"])
def test_a_key_given_twice_makes_the_note_unreadable(mode):
    p = detection().replace("modifies_access: no\n", "modifies_access: yes\nmodifies_access: no\n")
    d = run(p, verdict(p), name=DET_NAME, text=mode)
    assert (d.decision, d.hard_never) == ("person", "<unreadable>")
    good = detection()
    twice = verdict(good).replace("verdict: VALIDATED\n", "verdict: STALE\nverdict: VALIDATED\n")
    assert run(good, twice, name=DET_NAME, text=mode).decision == "person"
    bad = good.replace("severity: medium\n", "severity: medium\ndate: 2026-13-45\n")
    assert run(bad, verdict(bad), name=DET_NAME, text=mode).decision == "person"


@pytest.mark.parametrize("piece", ["<rule ", "<rule a=", "<command ", "<command>"])
def test_the_effect_check_stays_quick_on_a_large_unclosed_block(piece):
    start = time.monotonic()
    detection_effects("```\n" + piece * (200_000 // len(piece)) + "\n```\n")
    assert time.monotonic() - start < 5


PIECES = [
    "options:",
    "options: ",
    "<options>",
    "<rule ",
    "<rule a=",
    '<rule a="x" ',
    "<command ",
    "<command>",
    "active_response: ",
    "  active_response:\n",
    "  active_response:\n\n",
    "- ",
    "  ",
    " \n",
    "#\n",
    "overwrite ",
    "{",
    ", ",
    "drop ",
    '<rule id="1" level="8">',
    "<if_sid>",
    "<if_sid>900090 ",
    "remove ",
    "remove a ",
    "remove a-b",
    "remove existing ",
    "rule 5710 ",
    "det:a",
    "det:a ",
    "a-",
    "a_a ",
    "# ",
    "\t",
    "no ",
    "the ",
    "remove the a ",
    "not ",
    "rule 5710: ",
    "rule should ",
    "turn a ",
    "exception to ",
    "> ",
    "- - ",
    "alert -> ",
    "alert sid: ",
    "drop gen_id ",
    '<rule id="1" level="1">',
    '<rule level="1" a="',
    "@@",
    "type: ",
    "status: ",
    ". ",
]


def test_every_effect_pattern_stays_quick_on_the_longest_text_it_reads():
    patterns = [*(p for _, p in effect._EFFECTS), effect._NESTED_YAML, effect._XML_RULE]
    patterns += [*effect._RULE_KEYS, effect._ASKS, effect._TITLE_ASKS, effect._HEADING]
    patterns += [effect._THE_ASKS, effect._CONDITION, effect._SENTENCE_END]
    patterns += [effect._MARKED, effect._SENSOR_START, effect._SENSOR_SID, effect._SENSOR_GEN]
    # a longer text is held unread (the test below), so this is the worst case there is
    for piece in PIECES:
        text = piece * (effect.MAX_CHECKED // len(piece))
        for head in ("", "  active_response:\n"):
            for pattern in patterns:
                start = time.monotonic()
                pattern.search(head + text)
                assert time.monotonic() - start < 3, (pattern.pattern, piece)


def test_a_text_too_large_to_check_is_held():
    assert detection_effects("x" * effect.MAX_CHECKED) == []
    assert detection_effects("x" * (effect.MAX_CHECKED + 1)) == ["a text too large to check"]
