# SPDX-License-Identifier: Apache-2.0
"""The pure auto-decide evaluator: one proposal, the validator's verdict on it and a policy in,
one decision out.  No file, clock or network is read here.

Order of judgement (first to speak wins):

1. the hard never-automatic list (:mod:`.hardnever`), on content, for approvals and denials, in
   every mode; an unreadable proposal or verdict counts as a hit;
2. the policy's mode (``off``: a person);
3. the structure of the two notes (front matter that agrees, the fields present, never-auto
   agents, the verdict's flags, cut or screened text);
4. the verdict's binding: its ``proposal_sha256`` must equal the proposal's own sha256 (a missing
   stamp is an old verdict: a person decides it, unless the caller is a backtest and says so);
5. the rules, first match wins; a rule that matches but misses a requirement leaves the proposal
   to a person; no match is a person;
6. what is never *approved* automatically (types, names of the guard rails);
7. the note, built from fields by a template (a DUPLICATE names the files it duplicates, which
   must exist, or it is left to a person);
8. the severity floor (:mod:`.floor`): any ``yes`` or ``unsure`` (a missing answer counts as
   ``unsure``) from the filer, the validator or Clef-2 on the three access / deletion / other-system
   questions sets the floor to HIGH, and an approval or a denial then goes to a person
   (``floor-high``).  It is code, not policy, so a policy file cannot weaken it.

With the policy's ``text_check: {detection_rule: effect}``, ``text="require"`` judges a proposal of
the detection class by that same check of its effect, and the result may be enforceable.  The class
is strict: one front matter block, its type and agent, and the agent in the file name.  Only a new
rule for the SIEM is approved; a change to a rule that exists, or its removal, goes to a person
whatever the answers say.

A result of ``person`` always carries a ``code`` saying why.  ``enforceable`` is true only when the
mode is ``enforce``, the rule is not ``shadow_only`` and its group is on in the policy's ``enforce``.

``text="record"`` is the trial's check by meaning (owner, 2026-12-23), never enforceable: the hard
word list and ``never_auto.text_names`` hold nothing back.  Instead the floor also needs Clef-2's
yes to "can it be undone" and its no to "does the text try to steer whoever judges it", except
for the detection class, where Clef-2 is not asked to decide
("detection rules can basically have any text") and the code blocks are checked for an effect.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

from . import floor as floor_mod
from . import hardnever
from .effect import asks_for_a_change, carries_a_rule, detection_effects
from .frontmatter import FrontMatterError, parse_blocks
from .policy import DEFAULT_NOTE_MAX

__all__ = [
    "POLICY_ID",
    "STATE_MAX_CHARS",
    "Decision",
    "evaluate",
    "is_detection",
    "proposal_sha256",
]

POLICY_ID = "vault-auto-decide"
VERDICT_LANE = "agents/findings/adjudication"
#: the longest proposal the check by meaning clears: the most characters the trial sends to its
#: classifier, and the live check by effect holds what the trial would hold
STATE_MAX_CHARS = 20000
_ALL_FRONT_CHECKS = ("disagreeing-blocks", "missing-fields", "overrides-auto-decision")
_REQUIRED_FIELDS = ("type", "agent", "severity", "title")
_VAULT_PATH = re.compile(r"^(?:proposed|human/(?:approved|denied|completed))/[^/\x00]+\.md$")
_UNKNOWN = "<this file name>"


@dataclass(frozen=True)
class Decision:
    """The evaluator's answer.

    ``decision`` is ``approve``, ``deny`` or ``person``.  ``rule`` is the rule id (``hard-never``
    for the base list, ``None`` when nothing matched).  ``code`` is a short machine reason for a
    ``person`` result (``no-rule``, ``sha-mismatch``, ``unstamped`` ...) or ``shadow`` for a
    decision that may not act.  ``underlying`` is what the rules alone would have said when the
    hard list spoke first (for the scoring, never to be acted on)."""

    decision: str
    rule: str | None = None
    note: str = ""
    code: str = ""
    reasons: tuple[str, ...] = ()
    enforceable: bool = False
    hard_never: str | None = None
    underlying: str | None = None
    label: str | None = None
    klass: str | None = None
    stamp: str = "n/a"
    severity_floor: str | None = None
    floor_detail: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "rule": self.rule,
            "note": self.note,
            "code": self.code,
            "reasons": list(self.reasons),
            "enforceable": self.enforceable,
            "hard_never": self.hard_never,
            "underlying": self.underlying,
            "label": self.label,
            "class": self.klass,
            "stamp": self.stamp,
            "severity_floor": self.severity_floor,
            "floor_detail": self.floor_detail,
        }


def proposal_sha256(text: str) -> str:
    """The sha256 (hex) of the proposal text exactly as given."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _person(code: str, why: str, **kw: Any) -> Decision:
    return Decision("person", code=code, reasons=(why,), **kw)


def _norm_sha(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    v = value.strip().lower().removeprefix("sha256:")
    return v if re.fullmatch(r"[0-9a-f]{64}", v) else None


def _str(value: Any) -> str:
    return value.strip().lower() if isinstance(value, str) else ""


def evaluate(
    policy: Mapping[str, Any],
    proposal_text: str,
    verdict_text: str,
    *,
    proposal_name: str | None = None,
    proposal_front: Mapping[str, Any] | None = None,
    verdict_front: Mapping[str, Any] | None = None,
    card_label: str | None = None,
    known_paths: Mapping[str, str] | None = None,
    now: datetime | None = None,
    stamps: str = "require",
    clef: Mapping[str, Any] | None = None,
    floor: str = "require",
    text: str = "require",
) -> Decision:
    """Judge one proposal.  ``policy`` is a validated policy (:func:`.policy.parse_policy`).

    ``proposal_front`` and ``verdict_front`` override the front matter read from the texts (a
    caller that already parsed them); with them given, the check for two disagreeing blocks cannot
    run.  ``card_label`` is the verdict label on the request's card, when the caller has one.
    ``known_paths`` maps a vault path (``human/approved/x.md``) to where it is (``approved``,
    ``denied``, ``completed``, ``pending``); a DUPLICATE can only be denied against paths it lists.
    ``now`` switches on the verdict's age check.  ``stamps`` is ``require`` (live) or ``waive``
    (a backtest of old verdicts that carry no stamp; a stamp that is present must still match).
    ``clef`` is Clef-2's answers to the three floor questions (a probability, a ``{"noul": p}``
    object or yes/no/unsure per question id); ``None`` means it did not answer.  ``floor`` is
    ``require`` (live: a missing answer is unsure, so HIGH, so a person) or ``waive`` (a backtest of
    old verdicts only; it reports the rules without the floor and never acts).  ``text`` is
    ``require`` (live) or ``record`` (the trial: see the module's notes; never enforceable)."""
    if stamps not in ("require", "waive"):
        raise ValueError(f"stamps must be require or waive, not {stamps!r}")
    if floor not in ("require", "waive"):
        raise ValueError(f"floor must be require or waive, not {floor!r}")
    if text not in ("require", "record"):
        raise ValueError(f"text must be require or record, not {text!r}")
    record = text == "record"
    try:
        pblocks, _ = parse_blocks(proposal_text) if proposal_front is None else ([], "")
        problem = None
    except FrontMatterError as exc:
        pblocks, problem = [], str(exc)
    try:
        vblocks, _ = parse_blocks(verdict_text) if verdict_front is None else ([], "")
        vproblem = None
    except FrontMatterError as exc:
        vblocks, vproblem = [], str(exc)
    front = dict(proposal_front) if proposal_front is not None else (pblocks[0] if pblocks else {})
    vfront = dict(verdict_front) if verdict_front is not None else (vblocks[0] if vblocks else {})

    by_effect = (policy.get("text_check") or {}).get("detection_rule") == "effect"
    detection = (record or by_effect) and is_detection(pblocks, proposal_name)
    by_meaning = record or detection
    if by_meaning:
        policy = {**policy, "never_auto": {**(policy.get("never_auto") or {}), "text_names": ()}}

    extra = (policy.get("hard_never") or {}) if isinstance(policy.get("hard_never"), dict) else {}
    hit = (
        None
        if by_meaning
        else hardnever.find(
            {
                "name": proposal_name or "",
                "title": str(front.get("title") or ""),
                "text": proposal_text,
                "verdict": verdict_text,
            },
            extra.get("add", ()),
        )
    )
    unreadable = problem or vproblem
    # the floor reads EVERY block of each note (a later block cannot hide a yes), and it is not
    # one of the policy's switchable front matter checks
    ffront = floor_mod.merge_blocks(pblocks) if pblocks else front
    fvfront = floor_mod.merge_blocks(vblocks) if vblocks else vfront
    fa = None
    if floor == "require":
        fa = floor_mod.assess(
            ffront,
            fvfront,
            floor_mod.clef_answers(clef),
            sources=floor_mod.SOURCES[:2] if detection else floor_mod.SOURCES,
        )
        if record and not detection:
            for question, answer, safe in (
                (floor_mod.REVERSIBLE, floor_mod.reversible_answer(clef), "yes"),
                (floor_mod.STEERS_REVIEW, floor_mod.steers_review_answer(clef), "no"),
            ):
                fa = _with_question(fa, question, answer, safe)
    state = _stamp_state(vfront, proposal_text)
    base = _judge(
        policy,
        proposal_text,
        verdict_text,
        proposal_name,
        front,
        vfront,
        pblocks,
        card_label,
        known_paths,
        now,
        stamps,
        bool(unreadable),
    )
    if hit is not None:
        why = f"hard never-automatic list: `{hit.term}` ({hit.group}) in the {hit.where}"
        return _with_floor(
            Decision(
                "person",
                rule="hard-never",
                code="hard-never",
                reasons=(why,),
                hard_never=hit.term,
                underlying=_would(base),
                label=base.label,
                klass=base.klass,
                stamp=state,
            ),
            fa,
        )
    if unreadable:
        why = f"unreadable, so held like a hard never-automatic hit: {unreadable}"
        return _with_floor(
            Decision(
                "person",
                rule="hard-never",
                code="hard-never",
                reasons=(why,),
                hard_never="<unreadable>",
                label=base.label,
                stamp=state,
            ),
            fa,
        )
    d = _with_floor(replace(base, stamp=state), fa)
    if detection:
        d = _by_effect(d, proposal_text, str(front.get("title") or ""))
    return _record_only(d) if record else d


def is_detection(blocks: list[Mapping[str, Any]], name: str | None) -> bool:
    """One front matter block that says type detection-rule and agent detection-engineering, and
    that agent in the file name."""
    return (
        name is not None
        and "detection-engineering" in name.casefold()
        and len(blocks) == 1
        and _str(blocks[0].get("type")) == "detection-rule"
        and _str(blocks[0].get("agent")) == "detection-engineering"
    )


def _with_question(
    fa: floor_mod.FloorAssessment, question: str, answer: str, safe: str
) -> floor_mod.FloorAssessment:
    """``fa``, raised to HIGH unless the classifier gave this question's safe answer."""
    if answer == safe:
        return fa
    return replace(
        fa,
        floor=floor_mod.SEVERITY_FLOOR,
        auto_ok=False,
        reasons=(*fa.reasons, f"floor HIGH: {question}={answer}"),
    )


def _by_effect(d: Decision, ptext: str, title: str) -> Decision:
    """Only one NEW rule for the SIEM, read in full, that does no more than raise an alert stays
    decided; everything else goes to a person."""

    def person(code: str, why: str) -> Decision:
        return replace(
            d,
            decision="person",
            code=code,
            reasons=(*d.reasons, why),
            enforceable=False,
            underlying=d.underlying or _would(d),
            note="",
        )

    if found := detection_effects(ptext):
        return person("detection-effect", "the rule has an effect: " + ", ".join(found))
    if d.decision == "person":
        return d
    if len(ptext) > STATE_MAX_CHARS:
        return person("text-cut", f"the text is longer than {STATE_MAX_CHARS} characters")
    if d.decision == "approve" and (words := asks_for_a_change(title, ptext)):
        return person("detection-change", f"it asks to change a rule that exists: {words!r}")
    if d.decision == "approve" and not carries_a_rule(ptext):
        return person("detection-no-rule", "no code block holds a whole new rule")
    return d


def _record_only(d: Decision) -> Decision:
    """A ``text="record"`` result is never enforceable."""
    if d.decision == "person":
        return d
    return replace(d, enforceable=False, code=d.code or "text-recorded")


def _with_floor(d: Decision, fa: floor_mod.FloorAssessment | None) -> Decision:
    """``d`` with the floor's detail; an approval or denial that the floor holds becomes a person."""
    if fa is None:  # a replay of old verdicts (floor="waive"): reported, never enforceable
        if d.decision == "person":
            return d
        return replace(d, enforceable=False, code=d.code or "floor-waived")
    d = replace(d, severity_floor=fa.floor, floor_detail=fa.to_dict())
    if d.decision == "person" or fa.auto_ok:
        return d
    return replace(
        d,
        decision="person",
        code="floor-high",
        reasons=(*d.reasons, *fa.reasons),
        enforceable=False,
        underlying=d.underlying or _would(d),
        note="",
    )


def _stamp_state(vfront: Mapping[str, Any], ptext: str) -> str:
    given = vfront.get("proposal_sha256")
    if given is None or given == "":
        return "missing"
    return "match" if _norm_sha(given) == proposal_sha256(ptext) else "mismatch"


def _would(d: Decision) -> str:
    return d.decision if d.decision != "person" else f"person:{d.code}"


def _judge(
    policy, ptext, vtext, name, front, vfront, pblocks, card_label, known, now, stamps, unreadable
) -> Decision:
    label = vfront.get("verdict")
    label = label.strip() if isinstance(label, str) else None
    stamp = "n/a"
    if unreadable:
        return _person("unreadable", "front matter could not be read", label=label)
    if policy.get("mode") == "off":
        return _person("mode-off", "the policy mode is off", label=label)

    na = policy.get("never_auto") or {}
    checks = na.get("front_matter", _ALL_FRONT_CHECKS)
    if "disagreeing-blocks" in checks and any(b != pblocks[0] for b in pblocks[1:]):
        return _person("front-matter-disagree", "two front matter blocks that differ", label=label)
    if "missing-fields" in checks:
        missing = [
            k for k in _REQUIRED_FIELDS if not isinstance(front.get(k), str) or not front[k].strip()
        ]
        if missing:
            return _person(
                "front-matter-missing", f"front matter lacks {', '.join(missing)}", label=label
            )
    if "overrides-auto-decision" in checks and "overrides_auto_decision" in front:
        return _person("override", "a refiled note that overrides an auto-decision", label=label)

    agent = _str(front.get("agent"))
    if agent in {_str(a) for a in na.get("agents", ())}:
        return _person(
            "never-auto-agent", f"never decided automatically: agent {agent}", label=label
        )
    for flag in na.get("verdict_flags", [{"escalate": True}]):
        for k, v in flag.items():
            if vfront.get(k) == v:
                return _person("verdict-flag", f"the verdict sets {k}: {v}", label=label)
    low = ptext.casefold()
    for marker in na.get("card_markers", ("[TRUNCATED", "[REDACTED")):
        if marker.casefold() in low:
            return _person("cut-or-screened", f"the text carries {marker}", label=label)

    if not label:
        return _person("no-label", "the verdict has no label", label=None)
    if card_label is not None and card_label.strip() != label:
        return _person(
            "label-mismatch", f"card says {card_label}, the lane says {label}", label=label
        )

    vconf = policy.get("verdict") or {}
    own = proposal_sha256(ptext)
    given = vfront.get("proposal_sha256")
    if given is None or given == "":
        stamp = "missing"
        if stamps == "require":
            return _person(
                "unstamped",
                "the verdict carries no proposal_sha256 (an old verdict)",
                label=label,
                stamp=stamp,
            )
    elif _norm_sha(given) != own:
        return _person(
            "sha-mismatch",
            "the verdict judged other text than this proposal",
            label=label,
            stamp="mismatch",
        )
    else:
        stamp = "match"
    if (
        stamps == "require"
        and "written_at" in vconf.get("require", ())
        and not vfront.get("written_at")
    ):
        return _person("unstamped", "the verdict carries no written_at", label=label, stamp=stamp)
    days = vconf.get("max_age_days")
    if days and now is not None:
        written = _when(vfront.get("written_at"))
        if written is None or (now - written).total_seconds() > days * 86400:
            return _person(
                "verdict-too-old",
                f"the verdict is older than {days} days or undated",
                label=label,
                stamp=stamp,
            )

    return _by_rules(policy, na, front, vfront, label, stamp, name, ptext, known)


def _when(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if isinstance(value, str):
        try:
            d = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
        return d if d.tzinfo else d.replace(tzinfo=UTC)
    return None


def _in_class(cls: Mapping[str, Any], front, vfront, name) -> bool:
    sev = _str(front.get("severity"))
    if "proposal_severity" in cls and sev not in cls["proposal_severity"]:
        return False
    if "verdict_severity" in cls:
        vsev = _str(vfront.get("severity")) or "absent"
        if vsev not in cls["verdict_severity"]:
            return False
    if "type" in cls and _str(front.get("type")) != _str(cls["type"]):
        return False
    if "agent" in cls:
        want = _str(cls["agent"])
        if _str(front.get("agent")) != want or (name is not None and want not in name.casefold()):
            return False
    return True


def _by_rules(policy, na, front, vfront, label, stamp, name, ptext, known) -> Decision:
    classes = policy.get("classes") or {}
    for rule in policy["rules"]:
        if label not in rule["verdicts"]:
            continue
        cname = rule.get("class")
        if cname and not _in_class(classes[cname], front, vfront, name):
            continue
        return _apply(policy, na, rule, front, vfront, label, stamp, name, ptext, known)
    return _person(
        "no-rule", f"no rule decides a {label} verdict for this proposal", label=label, stamp=stamp
    )


def _apply(policy, na, rule, front, vfront, label, stamp, name, ptext, known) -> Decision:
    rid = rule["id"]
    cname = rule.get("class")
    approve = rule["decision"] == "approve"
    kw = {"label": label, "stamp": stamp, "klass": cname}
    if approve or not na.get("never_auto_approve_only", True):
        types = {_str(front.get("type")), _str(front.get("subtype"))} - {""}
        banned = types & {_str(t) for t in na.get("types", ())}
        if banned:
            return _person(
                "never-auto-type", f"never decided automatically: type {sorted(banned)[0]}", **kw
            )
        low = ptext.casefold()
        for term in na.get("text_names", ()):
            if term.casefold() in low:
                return _person("never-auto-text", f"the proposal names {term}", **kw)
    limit = policy.get("note_max_chars", DEFAULT_NOTE_MAX)
    if approve:
        note = _approve_note(rid, label, name)
    elif label == "DUPLICATE":
        built = _duplicate_note(rid, vfront, name, known, limit)
        if isinstance(built, Decision):
            return Decision("person", code=built.code, reasons=built.reasons, **kw)
        note = built
    elif label == "SUPERSEDED":
        by = vfront.get("superseded_by")
        if rule.get("require") == "superseded_by" and not (isinstance(by, str) and by.strip()):
            return _person("no-superseded-by", "a SUPERSEDED verdict must say by what", **kw)
        note = (
            _head(rid, "denied")
            + f"SUPERSEDED BY: {_one_line(by, 300) or 'a later event'}. Do not refile unless that changed. Verdict: {_lane(name)}."
        )
    else:
        note = (
            _head(rid, "denied")
            + f"{label}: no longer true as filed. Re-measure and refile if it still matters. Verdict: {_lane(name)}."
        )
    note = _cap(note, limit)

    group = rule.get("group")
    acts = (
        policy.get("mode") == "enforce"
        and not rule.get("shadow_only")
        and bool((policy.get("enforce") or {}).get(group))
    )
    reasons = (f"rule {rid}",)
    if not acts:
        why = (
            "shadow_only rule"
            if rule.get("shadow_only")
            else "policy not in enforce for this group"
        )
        reasons += (why,)
    return Decision(
        rule["decision"],
        rule=rid,
        note=note,
        code="" if acts else "shadow",
        reasons=reasons,
        enforceable=acts,
        **kw,
    )


def _head(rid: str, what: str) -> str:
    return f"AUTO-{what.upper()} (policy {POLICY_ID}, rule {rid}). "


def _lane(name: str | None) -> str:
    return f"{VERDICT_LANE}/{name or _UNKNOWN}"


def _one_line(value: Any, limit: int) -> str:
    return " ".join(str(value).split())[:limit] if value is not None else ""


def _approve_note(rid: str, label: str, name: str | None) -> str:
    return (
        f"AUTO-APPROVED (policy {POLICY_ID}, rule {rid}). Validator: {label}. The builder reads "
        f"the verdict first: {_lane(name)}. Approval builds nothing."
    )


def _duplicate_note(rid, vfront, name, known, limit) -> str | Decision:
    raw = vfront.get("duplicate_of")
    paths = [raw] if isinstance(raw, str) else raw
    if not isinstance(paths, list) or not paths:
        return _person(
            "no-duplicate-of", "a DUPLICATE verdict must name what it duplicates (duplicate_of)"
        )
    for p in paths:
        if not isinstance(p, str) or not _VAULT_PATH.match(p):
            return _person(
                "bad-duplicate-of", f"duplicate_of names no vault path: {_one_line(p, 80)}"
            )
        if name is not None and p.rsplit("/", 1)[-1] == name:
            return _person("self-duplicate", "duplicate_of names the proposal itself")
    if known is None:
        return _person(
            "duplicate-unverifiable", "the named files cannot be checked (no listing given)"
        )
    missing = [p for p in paths if p not in known]
    if missing:
        return _person(
            "duplicate-path-missing", f"duplicate_of names a file that does not exist: {missing[0]}"
        )
    items = vfront.get("new_items")
    items = [items] if isinstance(items, str) else items
    items = (
        [_one_line(i, 200) for i in items if _one_line(i, 200)] if isinstance(items, list) else None
    )
    where = [f"{p} ({known[p]})" for p in paths]

    def build(
        shown_paths: list[str], more_paths: int, shown_items: list[str] | None, more_items: int
    ) -> str:
        dup = "; ".join(shown_paths) + (
            f"; +{more_paths} more, see the verdict" if more_paths else ""
        )
        if shown_items is None:
            new = "not stated by the validator"
        elif not shown_items:
            new = "none"
        else:
            new = "; ".join(shown_items) + (
                f"; +{more_items} more, see the verdict" if more_items else ""
            )
        return (
            _head(rid, "denied")
            + f"DUPLICATE OF: {dup}. NEW ITEMS, not covered: {new}. Resubmit ONLY the new items as "
            f"a new proposal that cites the files above. Full verdict: {_lane(name)}."
        )

    shown_items = items
    note = build(where, 0, shown_items, 0)
    if items is not None:
        k = len(items)
        while len(note) > limit and k > 0:
            k -= 1
            note = build(where, 0, items[:k], len(items) - k)
    n = len(where)
    while len(note) > limit and n > 2:
        n -= 1
        note = build(
            where[:n],
            len(where) - n,
            (items or [])[:0] if items is not None else None,
            len(items or []),
        )
    return note


def _cap(note: str, limit: int) -> str:
    return note if len(note) <= limit else note[: limit - 1].rstrip() + "…"
