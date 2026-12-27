# SPDX-License-Identifier: Apache-2.0
"""Reader -> actor handoff (checklist G-04): actors act only on validated structured input.

G-03 splits work that both reads untrusted content and acts into a **reader** that reports and an
**actor** that acts.  This module is the seam between them.  A handoff (``schemas/agent/handoff``)
declares the reader, the actor, the schema the reader's structured ``output`` must satisfy and
the broker actions the actor may take, each with its parameters bound to literals or to
``$output.<path>`` references.  Three rules make it hold:

1. **Structured input only.**  :func:`accept` takes the reader's ``report_result`` as a mapping;
   raw text (``str``/``bytes``) is refused without being parsed.  The report must validate
   (:func:`~homelabnext.agent.report.validate_report` against the pack it ran on), come from the
   declared reader, not be deferred, and carry an ``output`` that validates against the
   handoff's ``output_schema``.  Only then does the actor get an :class:`Accepted`, and an
   :class:`Accepted` cannot be built any other way.
2. **Free text never becomes a parameter.**  The actor does not choose parameters: a request's
   params are computed from the declaration, and a reference may name only a *constrained*
   field of the output - an ``enum``/``const``, a number or boolean, or a string with a checked
   ``format`` (:data:`CHECKED_FORMATS`) or a closed, length-bounded ``pattern``
   (:func:`is_closed_pattern`), and arrays (``items`` only, no ``prefixItems``) and closed objects
   (no ``patternProperties``) made only of those.  The report's ``summary``, ``unknowns``, cites and memory updates, and any
   unconstrained string of the output, are free text: a model can be talked into writing
   anything there.  This is the same rule as the workflows validator's ``risky-params`` (a risky
   action takes no parameter from a prompt step's free text), applied to every action because
   everything an actor receives here came from a reader of untrusted content.
   Where a request needs a text (ADR-0035 decisions 9 and 11), a param is ``$built.<name>``:
   code writes it (:mod:`~homelabnext.agent.coordinator_notes`), only for the coordinator, whose
   whole ``output_schema`` is constrained.
3. **Actions pass the allowlist.**  :func:`act` refuses an action the handoff does not declare,
   and sends every declared one through :func:`homelabnext.broker.decide`, so the broker
   manifest's grants, tiers and bound approvals still apply (default deny).
   :func:`requests_of` gives one accepted report the same requests every time, and files nothing:
   none, one or (a proposal for each named pattern) several of each declared action.
4. **The output keeps its label** (ADR-0033 decisions 4 and 6).  The reader's output is derived
   from everything the reader could hold, so it carries the strictest of the reader's
   :func:`~homelabnext.agent.readers.held_label` (its receive ceiling: its context may hold
   anything up to it, MCP tool output included), the pack's label and every TLP marker in the
   output itself.  :func:`accept` refuses an output labelled above the actor's receive ceiling
   (:func:`~homelabnext.agent.readers.actor_ceiling`, read so that a bad value grants the least)
   and a handoff whose reader or actor declares a ``tlp_ceiling`` that is not a canonical label
   agreeing with its ``data_tier``; the :class:`Accepted` carries the label,
   and :func:`build_request` puts it on the broker request (``tlp``, bound by the request digest)
   so the request's egress points can apply :func:`homelabnext.tlp_egress.egress_check`.  There
   is no release transform here (decision 7): a handoff that lowers a label is refused, never
   relabelled.

:func:`declaration_problems` checks a handoff offline: schema; the reader cannot act and the
actor does not read untrusted content (G-03); both profiles' ``tlp_ceiling`` declarations are
sound; the actor's receive ceiling is at or above what the reader holds; the output schema is a
closed object; every reference names a constrained field; every action is in the broker manifest
and granted to the actor at its tier.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from homelabnext import tlp
from homelabnext.grants import grant_for, tier_exceeds

from .coordinator import citation_problems, named_patterns, owns_ledger, split_problems
from .coordinator_notes import BUILT, journal, lessons
from .digest import digest_of
from .errors import AgentError
from .pack import pack_label
from .readers import (
    actor_ceiling,
    held_label,
    is_reader,
    profile_problems,
    tlp_ceiling_problems,
)
from .report import validate_report
from .schemas import schema_errors

OUTPUT_REF = "$output."
#: the one reference that is not to the output: the request's own id, which code derives
REQUEST_ID_REF = "$request_id"
#: a param code writes from the accepted output, as ``coordinator_notes.BUILT`` names them
BUILT_REF = "$built."
_SEAL = object()  # only accept() can build an Accepted
# formats the stock jsonschema FormatChecker always checks, with no optional package, and that
# admit no free text ("email" only checks for an "@"; "hostname" needs an optional package)
CHECKED_FORMATS = frozenset({"date", "ipv4", "ipv6", "uuid"})


class HandoffError(AgentError):
    """The handoff declaration is malformed or unsafe."""


class HandoffRefused(AgentError):
    """The actor refused the reader's output or an action (``problems`` says why)."""

    def __init__(self, problems: list[str]) -> None:
        self.problems = list(problems)
        super().__init__("handoff refused: " + "; ".join(self.problems))


# ---------------------------------------------------------------- free text vs constrained
# characters a pattern may match besides ASCII letters and digits, as a literal or a class
# member: enough for names, hosts, paths and versions, never whitespace or shell/markup
# punctuation
_CLASS_PUNCT = frozenset("-_.:/@+=,~%")
# ranges a class may span: within one of these
_CLASS_RANGES = (("0", "9"), ("a", "z"), ("A", "Z"))
#: the largest repeat count a closed pattern may give without a ``maxLength``
MAX_REPEAT = 4096


def _narrow_char(c: str) -> bool:
    return (c.isascii() and c.isalnum()) or c in _CLASS_PUNCT


def _parse(pattern: str) -> tuple[Any, Any] | None:
    """The pattern as Python's ``re`` reads it (the validator's own engine) and the parser's
    constants, or None when it cannot be read: the private modules missing (a future Python),
    or a pattern ``re`` refuses.  Either way the pattern is not closed."""
    try:
        from re import _constants, _parser  # type: ignore[attr-defined]  # Python 3.11+

        return _parser.parse(pattern), _constants
    except Exception:  # an unreadable pattern is not closed
        return None


def _narrow_tree(sub: Any, c: Any) -> bool:
    """Every character the parsed pattern can match is narrow (:func:`_narrow_char`), and no
    piece of it changes how it is read: literals outside a class are checked like class members
    (``(?:a|;|\\$)`` spells the class ``[a;$]``), ``\\w``/``\\d``/``\\s`` are wide (Python
    matches them against Unicode), and an inline flag (``(?i:[a-z])`` matches the Kelvin sign)
    is refused."""
    for op, av in sub:
        if op is c.LITERAL:
            if not _narrow_char(chr(av)):
                return False
        elif op is c.IN:
            for iop, iav in av:
                if iop is c.LITERAL:
                    if not _narrow_char(chr(iav)):
                        return False
                elif iop is c.RANGE:
                    lo, hi = chr(iav[0]), chr(iav[1])
                    if not any(a <= lo and hi <= b for a, b in _CLASS_RANGES):
                        return False
                else:  # NEGATE, CATEGORY (\w, \d, \s inside a class)
                    return False
        elif op is c.AT:
            continue
        elif op is c.BRANCH:
            if not all(_narrow_tree(alt, c) for alt in av[1]):
                return False
        elif op is c.SUBPATTERN:
            _gid, add_flags, del_flags, p = av
            if add_flags or del_flags or not _narrow_tree(p, c):
                return False
        elif op in (c.MAX_REPEAT, c.MIN_REPEAT, getattr(c, "POSSESSIVE_REPEAT", None)):
            if not _narrow_tree(av[2], c):
                return False
        elif op in (c.ASSERT, c.ASSERT_NOT):
            if not _narrow_tree(av[1], c):
                return False
        elif op is getattr(c, "ATOMIC_GROUP", None):
            if not _narrow_tree(av, c):
                return False
        elif op is c.GROUPREF:
            continue  # repeats what a checked group matched
        else:  # ANY, NOT_LITERAL, CATEGORY, GROUPREF_EXISTS and anything this does not read
            return False
    return True


def _can_lead_with(sub: Any, ch: str, c: Any) -> tuple[bool, bool]:
    """(whether a match of ``sub`` can begin with ``ch``, whether ``sub`` can match empty)."""
    o = ord(ch)
    for op, av in sub:
        if op is c.LITERAL:
            return av == o, False
        if op is c.IN:
            return any(
                (iop is c.LITERAL and iav == o) or (iop is c.RANGE and iav[0] <= o <= iav[1])
                for iop, iav in av
            ), False
        if op in (c.AT, c.ASSERT, c.ASSERT_NOT):
            continue  # zero width
        if op is c.BRANCH:
            results = [_can_lead_with(alt, ch, c) for alt in av[1]]
            if any(lead for lead, _ in results):
                return True, False
            if not any(empty for _, empty in results):
                return False, False
            continue
        if op is c.SUBPATTERN or op is getattr(c, "ATOMIC_GROUP", None):
            lead, empty = _can_lead_with(av[-1] if op is c.SUBPATTERN else av, ch, c)
        elif op in (c.MAX_REPEAT, c.MIN_REPEAT, getattr(c, "POSSESSIVE_REPEAT", None)):
            lead, empty = _can_lead_with(av[2], ch, c)
            lead, empty = lead and av[1] > 0, empty or av[0] == 0
        else:  # a back-reference, or anything else: assume the worst
            return True, True
        if lead:
            return True, False
        if not empty:
            return False, False
    return False, True


def is_closed_pattern(pattern: str) -> bool:
    """A pattern that cannot match free text, judged on the tree Python's ``re`` parses it to
    (never on the text: ``(?#()`` is a comment whose ``(`` does not nest, so a text scan reads
    the ``|`` after it as nested).  The top level starts with ``^`` and ends with ``$`` and is
    not an alternation (``^a$|.*`` is unanchored); every character it can match, as a literal,
    an alternative or a class member, is an ASCII letter, digit or one of ``-_.:/@+=,~%`` (so
    no ``.``, negated class, ``\\w``, ``\\d`` or ``\\s``, which Python matches against
    Unicode, nothing that matches whitespace, and no class such as ``[ -~]`` that lists
    everything); no inline flag or comment; and no match can start with ``-`` (a value an
    argv-fed handler would read as an option).  A pattern ``re`` cannot read is not closed."""
    if "(?#" in pattern:
        return False  # a comment: nothing a value needs, and it hides structure from a reader
    parsed = _parse(pattern)
    if parsed is None:
        return False
    tree, c = parsed
    if tree.state.flags & ~c.SRE_FLAG_UNICODE:
        return False  # a global inline flag: (?i), (?x), (?s), (?a), ...
    top = list(tree)
    if (
        len(top) < 2
        or top[0] != (c.AT, c.AT_BEGINNING)
        or top[-1] != (c.AT, c.AT_END)
        or any(op is c.BRANCH for op, _ in top)
    ):
        return False
    return _narrow_tree(tree, c) and not _can_lead_with(tree, "-", c)[0]


def _repeats_bounded(sub: Any, c: Any) -> bool:
    """Every repeat in the parsed pattern has an upper bound of at most :data:`MAX_REPEAT`."""
    for op, av in sub:
        if op in (c.MAX_REPEAT, c.MIN_REPEAT, getattr(c, "POSSESSIVE_REPEAT", None)):
            if av[1] == c.MAXREPEAT or av[1] > MAX_REPEAT:
                return False
            children = [av[2]]
        elif op is c.SUBPATTERN:
            children = [av[-1]]
        elif op is getattr(c, "ATOMIC_GROUP", None):
            children = [av]
        elif op is c.BRANCH:
            children = list(av[1])
        elif op in (c.ASSERT, c.ASSERT_NOT):
            children = [av[1]]
        else:
            continue
        if not all(_repeats_bounded(child, c) for child in children):
            return False
    return True


def _length_bounded(schema: Mapping[str, Any]) -> bool:
    """A string schema whose values have a bounded length: a ``maxLength``, or a pattern whose
    parsed repeats each have an upper bound of at most :data:`MAX_REPEAT` (read on the tree,
    like the rest of the check: ``{0,4294967294}`` is not a bound)."""
    if isinstance(schema.get("maxLength"), int) and not isinstance(schema["maxLength"], bool):
        return True
    parsed = _parse(str(schema.get("pattern")))
    return parsed is not None and _repeats_bounded(*parsed)


# keywords that apply a schema to child values the checked keywords do not cover (prefixItems
# positions are outside ``items``; patternProperties keys bypass additionalProperties), or that
# compose schemas this check does not follow: what cannot be shown to be constrained is not
_UNFOLLOWED = frozenset(
    {
        "prefixItems", "additionalItems", "unevaluatedItems", "contains", "patternProperties",
        "unevaluatedProperties", "dependentSchemas", "dependencies", "if", "then", "else",
        "allOf", "anyOf", "oneOf", "not", "$ref", "$dynamicRef", "$recursiveRef",
    }
)  # fmt: skip


def is_constrained(schema: Any) -> bool:
    """True when every value ``schema`` admits is constrained enough to be an action parameter.

    Unknown or unsupported keywords (``$ref``, ``anyOf``, ``prefixItems``, ``patternProperties``,
    a missing ``type``) count as free text: what cannot be shown to be constrained is not.  A
    string bound by a pattern must also be bounded in length (``maxLength`` or a pattern with no
    unbounded quantifier).
    """
    if not isinstance(schema, Mapping):
        return False
    if "enum" in schema or "const" in schema:
        return True
    if _UNFOLLOWED & set(schema):
        return False
    kind = schema.get("type")
    if kind in ("integer", "number", "boolean"):
        return True
    if kind == "string":
        if schema.get("format") in CHECKED_FORMATS:
            return True
        pattern = schema.get("pattern")
        return isinstance(pattern, str) and is_closed_pattern(pattern) and _length_bounded(schema)
    if kind == "array":
        return is_constrained(schema.get("items"))
    if kind == "object":
        props = schema.get("properties")
        return (
            schema.get("additionalProperties") is False
            and isinstance(props, Mapping)
            and all(is_constrained(p) for p in props.values())
        )
    return False


def _subschema(schema: Any, path: list[str]) -> Any:
    """The schema of ``path`` inside an object schema (None if the path does not exist)."""
    for part in path:
        if not isinstance(schema, Mapping):
            return None
        if schema.get("type") == "array" and part.isdigit():
            schema = schema.get("items")
        else:
            props = schema.get("properties")
            schema = props.get(part) if isinstance(props, Mapping) else None
    return schema


def _is_ref(value: Any) -> bool:
    return isinstance(value, str) and value.startswith("$") and not value.startswith("$$")


def _refs(value: Any) -> list[str]:
    if _is_ref(value):
        return [value]
    if isinstance(value, Mapping):
        return [r for v in value.values() for r in _refs(v)]
    if isinstance(value, list):
        return [r for v in value for r in _refs(v)]
    return []


def _output_refs(value: Any) -> list[str]:
    return [r for r in _refs(value) if r != REQUEST_ID_REF and not r.startswith(BUILT_REF)]


def _built_refs(value: Any) -> list[str]:
    return [r for r in _refs(value) if r.startswith(BUILT_REF)]


def _path(ref: str) -> list[str] | None:
    if not ref.startswith(OUTPUT_REF) or len(ref) == len(OUTPUT_REF):
        return None
    return ref[len(OUTPUT_REF) :].split(".")


# ---------------------------------------------------------------- the declaration
@dataclass(frozen=True)
class Handoff:
    """A validated handoff declaration (build it with :meth:`from_mapping`)."""

    id: str
    reader: str
    actor: str
    output_schema: Mapping[str, Any]
    actions: tuple[Mapping[str, Any], ...]
    digest: str

    @classmethod
    def from_mapping(cls, doc: Mapping[str, Any]) -> Handoff:
        errs = schema_errors("agent", "handoff", doc)
        if errs:
            raise HandoffError("handoff is not a valid agent/handoff document: " + "; ".join(errs))
        problems = _shape_problems(doc)
        if problems:
            raise HandoffError("; ".join(problems))
        doc = copy.deepcopy(dict(doc))
        return cls(
            id=doc["handoff"],
            reader=doc["reader"],
            actor=doc["actor"],
            output_schema=doc["output_schema"],
            actions=tuple(doc["actions"]),
            digest=digest_of(doc),
        )

    def action(self, name: str) -> Mapping[str, Any] | None:
        return next((a for a in self.actions if a["action"] == name), None)


def _shape_problems(doc: Mapping[str, Any]) -> list[str]:
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError

    out: list[str] = []
    schema = doc["output_schema"]
    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        out.append(f"output_schema is not a valid JSON Schema: {exc.message}")
        return out
    if schema.get("type") != "object" or schema.get("additionalProperties") is not False:
        out.append(
            "output_schema must be a closed object (type: object, additionalProperties: false)"
        )
    if doc["reader"] == doc["actor"]:
        out.append("reader and actor are the same profile; a handoff joins two")
    seen: set[str] = set()
    for act in doc["actions"]:
        name = act["action"]
        if name in seen:
            out.append(f"action {name!r} is declared twice")
        seen.add(name)
        for ref in _built_refs(act["params"]):
            if ref[len(BUILT_REF) :] not in BUILT.get(name, ()):
                out.append(f"{name}: {ref!r} names no text that code builds for this action")
        for ref in _output_refs(act["params"]):
            path = _path(ref)
            if path is None:
                out.append(
                    f"{name}: {ref!r} is not an $output.<path> reference; an action parameter "
                    "comes from the validated output or is a literal (summary, unknowns and "
                    "cites are free text)"
                )
                continue
            sub = _subschema(schema, path)
            if sub is None:
                out.append(f"{name}: {ref!r} names no field of output_schema")
            elif not is_constrained(sub):
                out.append(
                    f"{name}: {ref!r} is a free-text field; constrain it (enum, a checked "
                    "format, a closed pattern with a length bound) or do not pass it to an action"
                )
    return out


def declaration_problems(
    doc: Mapping[str, Any],
    *,
    reader_profile: Mapping[str, Any],
    actor_profile: Mapping[str, Any],
    broker_manifest: Mapping[str, Any],
) -> list[str]:
    """Every problem with a handoff declaration against the profiles and broker it joins."""
    try:
        handoff = Handoff.from_mapping(doc)
    except HandoffError as exc:
        return [str(exc)]
    coordinator = owns_ledger(reader_profile)
    return _join_problems(handoff, reader_profile, actor_profile, broker_manifest, coordinator)


def _join_problems(
    handoff: Handoff,
    reader_profile: Mapping[str, Any],
    actor_profile: Mapping[str, Any],
    broker_manifest: Mapping[str, Any],
    coordinator: bool,
) -> list[str]:
    out: list[str] = []
    if reader_profile.get("id") != handoff.reader:
        out.append(f"reader profile is {reader_profile.get('id')!r}, not {handoff.reader!r}")
    if actor_profile.get("id") != handoff.actor:
        out.append(f"actor profile is {actor_profile.get('id')!r}, not {handoff.actor!r}")
    out += profile_problems(reader_profile)  # a reader cannot act (G-03)
    if is_reader(actor_profile):
        out.append(
            f"actor {handoff.actor} reads untrusted content (reads_untrusted is not false); "
            "an actor receives only the reader's validated output"
        )
    out += tlp_ceiling_problems(actor_profile, str(actor_profile.get("id", "profile")))
    out += _ceiling_problems(handoff, reader_profile, actor_profile)
    if coordinator:  # the coordinator's split (ADR-0035 decision 1)
        declared = [a["action"] for a in handoff.actions]
        out += split_problems(actor_profile, broker_manifest, handoff.reader, declared)
        if not is_constrained(handoff.output_schema):
            out.append(_FREE_TEXT)
    for act in handoff.actions:
        out += _grant_problems(broker_manifest, handoff.actor, act["action"])
    return out


def _ceiling_problems(
    handoff: Handoff, reader_profile: Mapping[str, Any], actor_profile: Mapping[str, Any]
) -> list[str]:
    """The actor must receive at least what the reader may hold (ADR-0033 decisions 4 and 6)."""
    held, ceiling = held_label(reader_profile), actor_ceiling(actor_profile)
    if held <= ceiling:
        return []
    return [
        f"actor {handoff.actor} receives at most {ceiling}, below what reader {handoff.reader} "
        f"may hold ({held}): the reader's output carries that label (ADR-0033 decisions 4 and "
        "6); hand off to an actor whose ceiling is at or above it"
    ]


def _grant_problems(manifest: Mapping[str, Any], actor: str, action: str) -> list[str]:
    entry = next((a for a in manifest.get("actions", []) if a["action"] == action), None)
    if entry is None:
        return [f"{action}: not in broker manifest {manifest.get('manifest_id')!r}"]
    grant = grant_for(manifest, actor, action)
    if grant is None:
        return [f"{action}: {actor} holds no broker grant for it"]
    if tier_exceeds(entry["tier"], grant["max_tier"]):
        return [f"{action}: tier {entry['tier']} is above {actor}'s max_tier {grant['max_tier']}"]
    return []


# ---------------------------------------------------------------- accept, then act
@dataclass(frozen=True)
class Accepted:
    """A reader's output the actor has accepted.  Only :func:`accept` builds one."""

    handoff: Handoff
    output: Mapping[str, Any]
    report_digest: str
    #: the output's TLP label (see the module doc, rule 4); never below the reader's ceiling
    label: tlp.Label = tlp.Label.RED
    _seal: object = field(default=None, repr=False, compare=False)
    #: for the coordinator, what the texts code builds are made from: the cycle's time, the
    #: cited keys and digests and the pack's named patterns. No param binds them directly
    cited: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self._seal is not _SEAL:
            raise HandoffRefused(["an Accepted output is only built by accept()"])


def accept(
    handoff: Handoff,
    message: Any,
    *,
    pack: Mapping[str, Any],
    pack_hash: str,
    reader_profile: Mapping[str, Any],
    actor_profile: Mapping[str, Any],
    manifest: Mapping[str, Any] | None = None,
    broker_manifest: Mapping[str, Any] | None = None,
) -> Accepted:
    """The reader's ``report_result`` as an :class:`Accepted`, or :class:`HandoffRefused`.

    ``reader_profile`` and ``actor_profile`` are the handoff's two profiles (their ids must be
    the handoff's): the output is labelled from the reader's and refused above the actor's
    receive ceiling (rule 4).

    For the coordinator (the reader holds the fleet ledger, or ``pack`` has a ``ledger`` block),
    ``broker_manifest`` is required and every problem of :func:`declaration_problems` refuses;
    every ledger key and report digest in the output must be one the pack rendered
    (:func:`~homelabnext.agent.coordinator.citation_problems`); and the :class:`Accepted` holds
    only the output fields an action uses.  The message keeps the rest, for the record.
    """
    if isinstance(message, (str, bytes, bytearray)):
        raise HandoffRefused(
            ["raw text is not a report: the actor accepts only a structured report_result"]
        )
    if not isinstance(message, Mapping):
        raise HandoffRefused([f"expected a report_result object, got {type(message).__name__}"])
    coordinator = owns_ledger(reader_profile) or "ledger" in pack
    problems = validate_report(message, pack, pack_hash, manifest)
    if problems:
        raise HandoffRefused([f"report: {p}" for p in problems])
    if message["profile"] != handoff.reader:
        problems.append(f"report is from {message['profile']}, not the reader {handoff.reader}")
    if message["status"] == "deferred":
        problems.append("report is deferred: there is nothing to act on")
    if "output" not in message:
        problems.append("report carries no structured output")
    else:
        problems += _output_problems(handoff.output_schema, message["output"])
        if not problems:
            problems += _control_chars(handoff, message["output"])
        if not problems and coordinator:
            problems += citation_problems(message["output"], pack, pack_hash, handoff.reader)
    for role, want, prof in (
        ("reader", handoff.reader, reader_profile),
        ("actor", handoff.actor, actor_profile),
    ):
        if not isinstance(prof, Mapping) or prof.get("id") != want:
            got = prof.get("id") if isinstance(prof, Mapping) else type(prof).__name__
            problems.append(f"{role} profile is {got!r}, not {want!r}")
        else:  # a ceiling that is not a canonical label agreeing with its tier is refused
            problems += tlp_ceiling_problems(prof, f"{role} {want}")
    if coordinator and not problems:
        if broker_manifest is None:
            problems.append("the coordinator's handoff is accepted only with the broker manifest")
        else:
            problems += _join_problems(
                handoff, reader_profile, actor_profile, broker_manifest, True
            )
    if problems:
        raise HandoffRefused(problems)
    output = copy.deepcopy(message["output"])
    label = max(
        [held_label(reader_profile), tlp.read_stored(pack_label(pack)), *tlp.markers(output)]
    )
    ceiling = actor_ceiling(actor_profile)
    if label > ceiling:
        raise HandoffRefused(
            [
                f"output is labelled {label}, above actor {handoff.actor}'s ceiling {ceiling} "
                "(ADR-0033 decision 6)"
            ]
        )
    cited: dict[str, Any] = {}
    if coordinator:  # the actor has no use for what the reader cites
        block = pack["ledger"]
        cited = {
            "at": block["at"],
            "ledger_keys": sorted(set(output.get("ledger_keys") or ())),
            "report_digests": sorted(set(output.get("report_digests") or ())),
            "patterns": named_patterns(output, block),
            "due": [dict(p) for p in block["patterns"]],
            "unshown": block["patterns_unshown"],
        }
        output = _used(handoff, output)
    return Accepted(handoff, output, digest_of(message), label, _SEAL, cited)


def _used(handoff: Handoff, output: Mapping[str, Any]) -> dict[str, Any]:
    """``output`` cut to the fields an action's params name (an array is taken whole)."""
    kept: dict[str, Any] = {}
    for decl in handoff.actions:
        for ref in _output_refs(decl["params"]):
            path = _path(ref) or []
            src: Any = output
            dst = kept
            for n, part in enumerate(path):
                if not isinstance(src, Mapping) or part not in src:
                    break
                src = src[part]
                if n == len(path) - 1 or not isinstance(src, Mapping):
                    dst[part] = copy.deepcopy(src)
                    break
                dst = dst.setdefault(part, {})
    return kept


_FREE_TEXT = (
    "output_schema has a free-text field: the coordinator's actor is handed constrained fields "
    "only (ADR-0035 decision 1)"
)


def _output_problems(schema: Mapping[str, Any], output: Any) -> list[str]:
    from jsonschema import Draft202012Validator, FormatChecker

    v = Draft202012Validator(schema, format_checker=FormatChecker())
    return [
        f"output/{'/'.join(map(str, e.absolute_path)) or '$'}: {e.message}"
        for e in sorted(v.iter_errors(output), key=lambda e: list(map(str, e.absolute_path)))
    ]


def _control_chars(handoff: Handoff, output: Mapping[str, Any]) -> list[str]:
    """A ``$`` anchor also matches before a final newline, so a bound string is re-checked."""
    out = []
    for act in handoff.actions:
        for ref in _output_refs(act["params"]):
            for text in _strings(_resolve(ref, output)):
                if any(ord(c) < 32 or ord(c) == 127 for c in text):
                    out.append(f"output field {ref[1:]} holds a control character")
    return sorted(set(out))


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def _resolve(
    value: Any,
    output: Mapping[str, Any],
    request_id: str | None = None,
    built: Mapping[str, Any] | None = None,
) -> Any:
    if value == REQUEST_ID_REF:
        return request_id
    if isinstance(value, str) and value.startswith(BUILT_REF):
        return copy.deepcopy((built or {}).get(value[len(BUILT_REF) :]))
    if _is_ref(value):
        cur: Any = output
        for part in _path(value) or []:
            if isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
                cur = cur[int(part)]
            elif isinstance(cur, Mapping):
                cur = cur.get(part)
            else:
                cur = None
        return copy.deepcopy(cur)
    if isinstance(value, str) and value.startswith("$$"):
        return value[1:]
    if isinstance(value, Mapping):
        return {k: _resolve(v, output, request_id, built) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve(v, output, request_id, built) for v in value]
    return value


def _variants(accepted: Accepted, decl: Mapping[str, Any]) -> list[tuple[str, Mapping[str, Any]]]:
    """The requests one declared action makes: ``(what tells them apart, the built texts)``."""
    if not _built_refs(decl["params"]):
        return [("", {})]
    if not accepted.cited:
        raise HandoffRefused(["code builds a text only for a handoff with the fleet ledger"])
    if decl["action"] == "proposal.file":
        return lessons(accepted.cited, accepted.report_digest, accepted.handoff.actor)
    others = [
        r
        for other in accepted.handoff.actions
        if other["action"] != decl["action"]
        for r in _requests(accepted, other)
    ]
    return [("", journal(accepted.cited, accepted.report_digest, str(accepted.label), others))]


def build_request(
    accepted: Accepted, action: str, *, request_id: str, index: int = 0
) -> dict[str, Any]:
    """The broker request for one declared ``action``; its params come only from the output
    (``$request_id``, the ``request_id`` passed here, and what code builds; ``index`` says which,
    where an action makes several),
    and its ``tlp`` is the accepted output's label (the request digest binds it)."""
    if not isinstance(accepted, Accepted):
        raise HandoffRefused(["the actor acts only on an Accepted output"])
    decl = accepted.handoff.action(action)
    if decl is None:
        raise HandoffRefused(
            [f"action {action!r} is not declared by handoff {accepted.handoff.id!r}"]
        )
    variants = _variants(accepted, decl)
    if not 0 <= index < len(variants):
        raise HandoffRefused([f"the accepted output asks for no such {action!r}"])
    request: dict[str, Any] = {
        "request_id": request_id,
        "action": action,
        "actor": accepted.handoff.actor,
        "params": _resolve(decl["params"], accepted.output, request_id, variants[index][1]),
        "tlp": str(accepted.label),
    }
    if "target" in decl:
        request["target"] = decl["target"]
    return request


def act(
    accepted: Accepted,
    action: str,
    broker_manifest: Mapping[str, Any],
    *,
    request_id: str,
    approval: Mapping[str, Any] | None = None,
    now: str,
    store: Any = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """``(request, decision)``: build the declared request and let the broker decide it.

    The caller runs the handler only for an enforced ``allow``; everything else is the broker's
    deny or hold, exactly as for any other request.
    """
    from homelabnext import broker  # broker imports agent.digest: import it late

    request = build_request(accepted, action, request_id=request_id)
    return request, broker.decide(broker_manifest, request, approval, now=now, store=store)


def request_id_of(accepted: Accepted, action: str, of: str = "") -> str:
    """The request id of ``action`` for this accepted report: the same report and action always
    give the same id, never a clock or a counter (ADR-0035 decision 1)."""
    seed = {"report": accepted.report_digest, "action": action}
    if of:
        seed["of"] = of
    return "ho-" + digest_of(seed).split(":", 1)[1][:40]


def requests_of(accepted: Accepted) -> list[dict[str, Any]]:
    """The requests of every declared action whose output fields are present, each under
    :func:`request_id_of`: the same accepted report gives the same requests (ADR-0035 decision
    1), so ``$request_id`` as an idempotency key makes a replay one job.  Nothing is written:
    filing a request is the broker front's work."""
    return [r for decl in accepted.handoff.actions for r in _requests(accepted, decl)]


def _requests(accepted: Accepted, decl: Mapping[str, Any]) -> list[dict[str, Any]]:
    if any(_resolve(r, accepted.output) is None for r in _output_refs(decl["params"])):
        return []  # the reader asked for nothing here
    action = decl["action"]
    return [
        build_request(accepted, action, request_id=request_id_of(accepted, action, of), index=index)
        for index, (of, _) in enumerate(_variants(accepted, decl))
    ]
