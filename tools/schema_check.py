#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: schema-check
#   kind: check
#   purpose: Fail when a schema is invalid, lacks an example or a negative, or breaks its frozen baseline.
#   owner: maintainers
#   trigger: [code:homelabnext/cli.py, make:schemas, script:product-name-lint]
#   invariant: [Q-10, X-03]
#   inputs: schemas/ (with examples/, negative/ and _frozen/)
#   outputs: one line per problem and a summary; --freeze writes missing baselines
#   input_args: [--root]
#   exit:
#     "0": no errors
#     "1": errors
"""Schema contract checker.

For every schema under ``schemas/<dir>/`` (top level only):

1. it is valid JSON Schema 2020-12 and carries an ``$id`` of the form
   ``https://schemas.example.internal/homelabnext/<name>/<major>.<minor>``;
2. it has >= 1 example (``examples/<stem>.<label>.<ext>``) that validates;
3. it has >= 1 negative (``negative/<stem>.<label>.<ext>``) that is *rejected*
   (schemas marked ``"x-defs-only": true`` hold only ``$defs`` and are exempt from 2 and 3);
4. every example is free of non-documentation IP literals and
   ``viking://`` URIs;
5. a version names one contract: the schema equals its frozen copy of the *same* version except
   in documentation (``description``, ``title``, ``$comment``, ``examples``) and a newline guard,
   so any other change, an additive one included, is the next minor; a non-draft schema has a
   frozen copy at its own minor (a warning, an error under ``--strict``); and the schema is an
   *additive* evolution of its frozen baseline
   (``schemas/_frozen/<major>.<minor-at-freeze>/...``) unless the major version
   was bumped.  A **draft** schema (``"x-draft": "<why, naming its ADR>"``: its ADR is still
   proposed; runtime code may already read it, and then its ``x-draft`` says so and an overlay
   pins the core commit) has no baseline and may change freely; ``--freeze`` skips it, and
   freezing it means removing ``x-draft``.  A draft is refused when **any** frozen baseline of
   its major exists: only a schema never frozen, or a new major, can be a draft.  Baselines are
   found by the ``$id`` name (``platform/guest``), never by file name, so renaming a file does not
   shed them; and ``x-draft`` cannot lift the additivity gate off a released schema **while its
   frozen baselines are kept**, which ``--base REF`` checks: every file under ``_frozen/`` at REF
   still exists, byte-identical and not a symlink (append-only).  ``--ci-base`` picks REF in CI
   (:func:`ci_base`): a pull request's base, which must be readable, else a push's previous tip,
   else ``HEAD^``.  Without a base a deleted baseline is not detected, and a symlink under
   ``_frozen/`` is always refused.
6. no two schema files carry one ``$id``, and every frozen ``$id`` name is still carried by a
   live schema (an orphaned baseline is a schema that was renamed or removed);
7. every file under ``examples/`` or ``negative/`` belongs to exactly one schema of its
   directory: the longest sibling stem its name starts with (a label may hold dots), so none is
   silently left unvalidated (:func:`instance_owner`, :func:`orphan_instances`).

Instances may be ``.json``, ``.yaml``/``.yml`` or ``.md`` (YAML frontmatter).

Semantic helpers that JSON Schema cannot express live here too:
:func:`check_note_filename`, :func:`check_kanban_board`, :func:`check_profile_ceiling`; a records
note's examples and negatives are also held to ``records.state.note_problems``.

Usage: ``python tools/schema_check.py [--root DIR] [--freeze] [--strict] [--base REF]``
"""

from __future__ import annotations

import argparse
import contextlib
import contextvars
import copy
import functools
import json
import re
import shutil
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from homelabnext._yaml import UniqueKeyStrDateLoader  # noqa: E402
from homelabnext.gitbase import ZERO_SHA, ci_base  # noqa: E402, F401 (the --ci-base rule)
from homelabnext.ids.lint import scan_document  # noqa: E402
from homelabnext.schema_registry import registry_of  # noqa: E402

ID_RE = re.compile(r"^https://schemas\.example\.internal/homelabnext/([a-z0-9_./-]+)/(\d+)\.(\d+)$")
INSTANCE_EXTS = {".json", ".yaml", ".yml", ".md"}
SKIP_DIRS = {"examples", "negative", "_frozen"}


@dataclass(frozen=True)
class Problem:
    where: str
    message: str
    severity: str = "error"  # error | warning

    def __str__(self) -> str:
        return f"{self.severity.upper()} {self.where}: {self.message}"


# ---------------------------------------------------------------- loading
@functools.lru_cache(maxsize=4096)
def _parse_yaml(text: str) -> Any:
    """The parsed document of ``text``, memoised on the exact text: a check of a copied tree (the
    schema tests copy ``schemas/`` once per case) re-reads hundreds of byte-identical files, and
    the pure-Python parser is most of a repository check's time.  A parse error is not cached.
    A repeated mapping key is an error; timestamps stay strings (JSON has no timestamp type)."""
    return yaml.load(text, Loader=UniqueKeyStrDateLoader)


def _load_yaml(text: str) -> Any:
    # a private copy: the caller may edit the document it gets back
    return copy.deepcopy(_parse_yaml(text))


def load_instance(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        return json.loads(text)
    if path.suffix == ".md":
        m = re.match(r"\A---\n(.*?)\n---\s*(?:\n|\Z)", text, re.S)
        if not m:
            raise ValueError(f"{path}: no YAML frontmatter")
        return _load_yaml(m.group(1))
    return _load_yaml(text)


def split_markdown(text: str) -> tuple[dict, str]:
    m = re.match(r"\A---\n(.*?)\n---\s*(?:\n|\Z)", text, re.S)
    if not m:
        raise ValueError("no YAML frontmatter")
    return _load_yaml(m.group(1)), text[m.end() :]


def schema_files(root: Path, dirs: Iterable[str] | None = None) -> list[Path]:
    base = root / "schemas"
    out: list[Path] = []
    for d in sorted(p for p in base.iterdir() if p.is_dir() and p.name not in SKIP_DIRS):
        if dirs is not None and d.name not in dirs:
            continue
        out += sorted(f for f in d.glob("*.json"))
    return out


def stem_of(schema_path: Path) -> str:
    n = schema_path.name
    return n[: -len(".schema.json")] if n.endswith(".schema.json") else n[: -len(".json")]


def build_registry(root: Path) -> Registry:
    """Every live schema by ``$id``, then every frozen copy whose ``$id`` no live schema carries:
    a frozen schema refers to the version it was published against (events/alert.created 1.0 to
    events/envelope 1.0), which is only a baseline once the live one moves on."""
    docs = [json.loads(p.read_text(encoding="utf-8")) for p in schema_files(root)]
    live = {d["$id"] for d in docs if isinstance(d, dict) and isinstance(d.get("$id"), str)}
    frozen = (
        json.loads(f.read_text(encoding="utf-8"))
        for copies in frozen_index(root).values()
        for _, _, f in copies
    )
    return registry_of(
        (d for d in frozen if isinstance(d, dict) and d.get("$id") not in live),
        registry_of(docs),
    )


def known_ids(root: Path) -> frozenset[str]:
    """Every ``$id`` a ``$ref`` can resolve to: each live schema's and each frozen copy's."""
    ids: set[str] = set()
    paths = list(schema_files(root)) + [f for c in frozen_index(root).values() for _, _, f in c]
    for p in paths:
        doc = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and isinstance(doc.get("$id"), str):
            ids.add(doc["$id"])
    return frozenset(ids)


def validator_for(schema: dict, registry: Registry) -> Draft202012Validator:
    return Draft202012Validator(schema, registry=registry)


def errors_for(schema: dict, instance: Any, registry: Registry) -> list[str]:
    v = validator_for(schema, registry)
    return [
        f"{'/'.join(map(str, e.absolute_path)) or '$'}: {e.message}"
        for e in sorted(v.iter_errors(instance), key=lambda e: list(map(str, e.absolute_path)))
    ]


def instance_owner(name: str, stems: Iterable[str]) -> str | None:
    """The schema stem an instance file ``<stem>.<label>.<ext>`` belongs to: the longest of
    ``stems`` that ``name`` starts with, followed by a dot and a non-empty label (a label may
    hold dots: ``customization.full.maintained.json`` is ``customization``'s).  ``None`` when no
    schema owns it (:func:`orphan_instances`)."""
    best = None
    for stem in stems:
        prefix = stem + "."
        if name.startswith(prefix) and "." in name[len(prefix) :]:
            label = name[len(prefix) :].rsplit(".", 1)[0]
            if label and (best is None or len(stem) > len(best)):
                best = stem
    return best


def _sibling_stems(schema_dir: Path) -> list[str]:
    return [stem_of(p) for p in sorted(schema_dir.glob("*.json"))]


def instances_for(schema_path: Path, kind: str) -> list[Path]:
    """Files ``<kind>/<stem>.<label>.<ext>`` belonging to exactly this schema (the longest
    sibling stem a file name starts with owns it: :func:`instance_owner`)."""
    d = schema_path.parent / kind
    stem = stem_of(schema_path)
    if not d.is_dir():
        return []
    stems = _sibling_stems(schema_path.parent)
    return sorted(
        f
        for f in d.iterdir()
        if f.suffix in INSTANCE_EXTS and instance_owner(f.name, stems) == stem
    )


def orphan_instances(root: Path) -> list[Problem]:
    """Every file under a schema directory's ``examples/`` or ``negative/`` belongs to exactly
    one schema there: a file none owns is never validated, so the proof it was meant to be is
    silently gone."""
    probs: list[Problem] = []
    base = root / "schemas"
    for d in sorted(p for p in base.iterdir() if p.is_dir() and p.name not in SKIP_DIRS):
        stems = _sibling_stems(d)
        for kind in ("examples", "negative"):
            for f in sorted((d / kind).glob("*")) if (d / kind).is_dir() else ():
                if f.is_file() and (
                    f.suffix not in INSTANCE_EXTS or not instance_owner(f.name, stems)
                ):
                    probs.append(
                        Problem(
                            f.relative_to(root).as_posix(),
                            f"a file under {kind}/ that no schema in {d.name}/ owns (name it "
                            f"<stem>.<label>.<ext>, ext one of {sorted(INSTANCE_EXTS)})",
                        )
                    )
    return probs


# ---------------------------------------------------------------- additive evolution
_ANNOTATIONS = {
    "$schema",
    "$id",
    "$comment",
    "title",
    "description",
    "examples",
    "default",
    "deprecated",
    "readOnly",
    "writeOnly",
    "x-defs-only",
    "x-draft",
    "$anchor",
}
_NUM_LOWER = {
    "minimum",
    "exclusiveMinimum",
    "minLength",
    "minItems",
    "minProperties",
}  # new must be <= old
_NUM_UPPER = {
    "maximum",
    "exclusiveMaximum",
    "maxLength",
    "maxItems",
    "maxProperties",
}  # new must be >= old
_TIGHTENING_IF_NEW = (
    _NUM_LOWER
    | _NUM_UPPER
    | {
        "pattern",
        "enum",
        "const",
        "required",
        "format",
        "uniqueItems",
        "propertyNames",
        "not",
        "patternProperties",
        "minContains",
        "maxContains",
        "unevaluatedProperties",
        "multipleOf",
        "contentSchema",
    }
)


#: additive evolutions the structural check cannot prove (a pattern widened by moving it into a
#: new ``anyOf``), each argued by hand: {(schema name, frozen version): {path: why}}. Nothing may
#: join for a change the check can judge.
PROVEN_BY_HAND = {
    ("registers/register_event", "1.0"): {
        "$.allOf[3].then.properties.from.anyOf": "1.1 widens ^[a-z]+$ to ^[a-z]+(?:-[a-z]+)*$",
        "$.allOf[3].then.properties.to.anyOf": "1.1 widens ^[a-z]+$ to ^[a-z]+(?:-[a-z]+)*$",
    },
    ("platform/model_store", "1.0"): {
        "$.$defs.entry.allOf": (
            "1.3 adds a new allOf clause forbidding converted_from unless format is gguf; the new "
            "property would have been rejected in 1.0 by the entry's additionalProperties: false, "
            "so 1.3 accepts strictly more"
        ),
    },
    ("platform/model_store", "1.1"): {
        "$.$defs.entry.allOf": (
            "1.3 adds a new allOf clause forbidding converted_from unless format is gguf; the new "
            "property would have been rejected in 1.1 by the entry's additionalProperties: false, "
            "so 1.3 accepts strictly more"
        ),
    },
    ("platform/model_store", "1.2"): {
        "$.$defs.entry.allOf": (
            "1.3 adds a new allOf clause forbidding converted_from unless format is gguf; the new "
            "property would have been rejected in 1.2 by the entry's additionalProperties: false, "
            "so 1.3 accepts strictly more"
        ),
    },
}


def additive_problems(
    old: dict, new: dict, name: str, frozen: str, known: Iterable[str] | None = None
) -> list[str]:
    """:func:`is_additive` less the evolutions :data:`PROVEN_BY_HAND` for ``name`` against its
    frozen version ``frozen``; ``known`` is every ``$id`` a ``$ref`` may resolve to
    (:func:`known_ids`)."""
    proven = PROVEN_BY_HAND.get((name, frozen), {})
    return [r for r in is_additive(old, new, known=known or ()) if r.split(":", 1)[0] not in proven]


def _newline_guard_only(old: str, new: str) -> bool:
    """``new`` is ``old`` with ``(?!\\n)`` appended to its closing ``$``: the same language.

    JSON Schema patterns are ECMA-262 regular expressions, where ``$`` (no multiline flag)
    matches only at the end of the input, so the lookahead after it is always true.  Python's
    ``re``, which the repository's validators use, also lets ``$`` match before a trailing
    newline; the guard makes Python agree with the contract, it does not change the contract.
    """
    if not (isinstance(old, str) and isinstance(new, str) and new == old + "(?!\\n)"):
        return False
    body = old[:-1]
    return old.endswith("$") and (len(body) - len(body.rstrip("\\"))) % 2 == 0


#: the ``$id`` of every schema a ``$ref`` may resolve to (live, or frozen): a later-minor ``$ref``
#: bump is additive only when its target is one of them.  Set per call by :func:`is_additive`
#: (``known=``) and :func:`additive_problems`; empty by default, so nothing resolves unless said.
_KNOWN_IDS: contextvars.ContextVar[frozenset[str]] = contextvars.ContextVar(
    "known_ids", default=frozenset()
)
#: the keyword that made the schema being compared a position where a wider subschema does not
#: only widen this one (``None`` = every position above is monotone)
_NON_MONOTONE: contextvars.ContextVar[str | None] = contextvars.ContextVar(
    "non_monotone", default=None
)

#: the local ``$defs``/``definitions`` names some non-monotone position refers to (``#/$defs/x``
#: under ``not``, say): an entry there is held as strictly as the position that uses it.  Set once
#: per top-level :func:`is_additive` call (``None`` until then).
_STRICT_DEFS: contextvars.ContextVar[frozenset[str] | None] = contextvars.ContextVar(
    "strict_defs", default=None
)

#: keywords whose subschema, once WIDENED, can make the schema holding it accept LESS, so that
#: any change there (a wider ``$ref`` target included) is not "additive".  Everything below one of these is non-monotone
#: too (the walk is sticky: a nested position never restores monotonicity).
#:
#: * ``not``: accepts exactly what the subschema rejects, so a wider subschema narrows it.
#: * ``if``: the condition picks ``then`` or ``else``; a wider condition moves documents from
#:   ``else`` to ``then`` (``then`` may refuse what ``else`` allowed).
#: * ``oneOf``: exactly one branch may match; a wider branch can make a second one match.
#:
#: ``contains`` is non-monotone only beside ``maxContains`` (a wider ``contains`` matches more
#: items, which can exceed the cap): see :func:`_non_monotone_keyword`.  Monotone, so allowed:
#: ``allOf``, ``anyOf``, ``then``, ``else``, ``properties``, ``patternProperties``,
#: ``additionalProperties``, ``items``, ``prefixItems``, ``propertyNames`` (a wider names schema
#: admits more names, never fewer), ``dependentSchemas``, ``unevaluated*`` and bare ``contains`` or
#: ``minContains`` (more matches only helps).  Below a non-monotone keyword only an unchanged
#: subschema is additive (the check cannot tell widening from narrowing there, so it fails
#: closed), and a ``$defs`` entry a local ``$ref`` uses from such a position is held the same way
#: (:data:`_STRICT_DEFS`; one level of local reference is followed).
NON_MONOTONE_KEYWORDS = frozenset({"not", "if", "oneOf"})


#: the two top-level schemas being compared, for resolving a local ``$ref`` (``#/$defs/x``) while
#: deciding whether a ``oneOf`` is discriminated
_ROOTS: contextvars.ContextVar[tuple[Any, ...]] = contextvars.ContextVar("roots", default=())


def _local(node: Any, root: Any) -> Any:
    """``node``, or the local definition its ``$ref`` names (one level)."""
    ref = node.get("$ref") if isinstance(node, dict) else None
    if isinstance(ref, str) and isinstance(root, dict):
        for prefix, defs in (("#/$defs/", "$defs"), ("#/definitions/", "definitions")):
            if ref.startswith(prefix) and "/" not in ref[len(prefix) :]:
                return (root.get(defs) or {}).get(ref[len(prefix) :], node)
    return node


def _numbers_as_floats(value: Any) -> Any:
    """``value`` with every number a float: JSON Schema compares 1 and 1.0 as equal."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, list):
        return [_numbers_as_floats(x) for x in value]
    if isinstance(value, dict):
        return {k: _numbers_as_floats(v) for k, v in value.items()}
    return value


def _discriminated(branches: Any, root: Any) -> bool:
    """Every branch of a ``oneOf`` requires one property and pins it to a ``const`` no other branch
    pins it to: no document can match two branches however each one widens (the ``kind: header``
    / ``kind: job`` / ``kind: turn`` shape)."""
    if not isinstance(branches, list) or len(branches) < 2:
        return False
    resolved = [_local(b, root) for b in branches]
    if not all(isinstance(b, dict) for b in resolved):
        return False
    shared = set.intersection(*(set(b.get("required") or []) for b in resolved))
    for k in sorted(shared):
        consts = []
        for b in resolved:
            prop = (b.get("properties") or {}).get(k)
            if not isinstance(prop, dict) or "const" not in prop:
                break
            consts.append(json.dumps(_numbers_as_floats(prop["const"]), sort_keys=True))
        else:
            if len(set(consts)) == len(consts):
                return True
    return False


def _non_monotone_keyword(key: str, old: dict, new: dict) -> str | None:
    """``key`` when widening the subschema under ``key`` of ``old``/``new`` can narrow the whole.
    A ``oneOf`` whose branches are discriminated by a required ``const`` at both ends is
    monotone: a wider branch can never make a document match a second one."""
    if key == "oneOf":
        roots = _ROOTS.get() or (None, None)
        if _discriminated(old.get(key), roots[0]) and _discriminated(new.get(key), roots[-1]):
            return None
        return key
    if key in NON_MONOTONE_KEYWORDS:
        return key
    if key == "contains" and ("maxContains" in old or "maxContains" in new):
        return "contains beside maxContains"
    return None


@contextlib.contextmanager
def _within(keyword: str | None):
    """Compare the subschemas below ``keyword`` (``None``: a monotone keyword, nothing changes)."""
    if keyword is None or _NON_MONOTONE.get() is not None:
        yield
        return
    token = _NON_MONOTONE.set(keyword)
    try:
        yield
    finally:
        _NON_MONOTONE.reset(token)


#: the name :func:`_strict_defs` returns for a local ``$ref`` that is no definition (``#``,
#: ``#/properties/p``): such a pointer below a non-monotone keyword cannot be followed, so the
#: whole schema is held unchanged (``/`` never occurs in a definition's name, so it cannot clash)
OPAQUE_LOCAL = "#/"


def _strict_defs(*docs: Any) -> frozenset[str]:
    """The local def names (``#/$defs/<name>``, ``#/definitions/<name>``) a ``$ref`` below a
    non-monotone keyword of any of ``docs`` names, followed through the definitions they name
    in turn until nothing new is found, plus :data:`OPAQUE_LOCAL` when such a ``$ref`` is a local
    pointer that is no definition."""
    found: set[str] = set()

    def names(node: Any, strict: bool, out: set[str]) -> None:
        if isinstance(node, list):
            for x in node:
                names(x, strict, out)
            return
        if not isinstance(node, dict):
            return
        ref = node.get("$ref")
        if strict and isinstance(ref, str) and ref.startswith("#"):
            for prefix in ("#/$defs/", "#/definitions/"):
                if ref.startswith(prefix):
                    out.add(ref[len(prefix) :].split("/", 1)[0])
                    break
            else:
                out.add(OPAQUE_LOCAL)
        for key, sub in node.items():
            names(sub, strict or _non_monotone_keyword(key, node, node) is not None, out)

    for d in docs:
        token = _ROOTS.set((d, d))
        try:
            names(d, False, found)
            todo = set(found)
            while todo:  # a used definition is strict throughout, its own references too
                more: set[str] = set()
                for name in todo - {OPAQUE_LOCAL}:
                    for defs in ("$defs", "definitions"):
                        sub = (d.get(defs) or {}).get(name) if isinstance(d, dict) else None
                        if sub is not None:
                            names(sub, True, more)
                todo = more - found
                found |= more
        finally:
            _ROOTS.reset(token)
    return frozenset(found)


def _later_minor_ref(old: Any, new: Any) -> bool:
    """``new`` refers to a later minor of the schema ``old`` refers to (same name, same major,
    same fragment), that minor exists (:data:`_KNOWN_IDS`), and the reference sits where widening
    only widens (:data:`NON_MONOTONE_KEYWORDS`).  Each minor is itself additive over the last
    (:func:`check_schema` holds every schema to that), so whatever validated against the earlier
    one still does, except where a wider target makes the referencing schema accept less."""
    if not (isinstance(old, str) and isinstance(new, str)) or _NON_MONOTONE.get() is not None:
        return False
    (o, _, of), (n, _, nf) = old.partition("#"), new.partition("#")
    mo, mn = ID_RE.match(o), ID_RE.match(n)
    return bool(
        mo
        and mn
        and of == nf
        and mo[1] == mn[1]
        and mo[2] == mn[2]
        and int(mn[3]) > int(mo[3])
        and n in _KNOWN_IDS.get()
    )


def _as_types(t: Any) -> set[str]:
    return set(t) if isinstance(t, list) else {t}


def _widened_to_any_of(old: Any, new: Any) -> bool:
    """``new`` is ``{"anyOf": [..., B, ...]}`` (plus annotations only) where ``old`` is not an
    ``anyOf`` and evolves additively into the branch ``B``: whatever ``old`` accepted, ``B``
    accepts, so the alternatives only widen it (for example a name that may now also be an
    object)."""
    if not isinstance(new, dict) or "anyOf" in old or not isinstance(new.get("anyOf"), list):
        return False
    if any(k not in _ANNOTATIONS for k in new if k != "anyOf"):
        return False
    return any(is_additive(old, branch) == [] for branch in new["anyOf"])


def is_additive(
    old: Any, new: Any, path: str = "$", *, known: Iterable[str] | None = None
) -> list[str]:
    """Return reasons ``new`` is NOT an additive evolution of ``old`` (empty = compatible).

    Additive means every document valid under ``old`` stays valid under ``new``
    (checked structurally and conservatively): properties/enum members/types may
    be added; nothing may be removed, required, or tightened.  One exception is policy, not
    proof (``docs/interfaces.md`` section 6): a new property of an open object is not compared
    with what the old schema applied to that undeclared key, since an undeclared key carries no
    contract.  A new pattern property is compared (it can constrain a declared key), and so is
    a new ``then``/``else`` beside an ``if`` unless no old document can meet its condition
    (:func:`_admits_old`).  ``known`` is the set of ``$id``
    values a later-minor ``$ref`` may resolve to (:data:`_KNOWN_IDS`); a call without it keeps the
    enclosing call's (:func:`additive_problems` always sets it, empty when not given).
    """
    if known is not None:
        token = _KNOWN_IDS.set(frozenset(known))
        try:
            return is_additive(old, new, path)
        finally:
            _KNOWN_IDS.reset(token)
    if _STRICT_DEFS.get() is None:
        roots = _ROOTS.set((old, new))
        try:
            strict = _strict_defs(old, new)
            if OPAQUE_LOCAL in strict and json.dumps(old, sort_keys=True) != json.dumps(
                new, sort_keys=True
            ):
                return [
                    f"{path}: a local $ref that is no definition sits under a non-monotone "
                    "keyword; only an unchanged schema is provably additive"
                ]
            token = _STRICT_DEFS.set(strict)
            try:
                return is_additive(old, new, path)
            finally:
                _STRICT_DEFS.reset(token)
        finally:
            _ROOTS.reset(roots)
    keyword = _NON_MONOTONE.get()
    if keyword is not None:
        # a wider subschema here can narrow the schema that holds it: only an unchanged one is
        # provably additive (descriptions included: the comparison does not try to be clever)
        if json.dumps(old, sort_keys=True) == json.dumps(new, sort_keys=True):
            return []
        return [f"{path}: changed under '{keyword}', where a wider subschema can accept less"]
    if isinstance(old, bool) or isinstance(new, bool):
        return [] if (new is True or old == new) else [f"{path}: schema became {new}"]
    if _widened_to_any_of(old, new):
        return []
    out: list[str] = []
    for key, ov in old.items():
        if key in _ANNOTATIONS:
            continue
        if key not in new:
            if key in {"properties", "$defs", "definitions"}:
                out.append(f"{path}: '{key}' removed")
            elif (  # noqa: SIM102
                key
                in {
                    "required",
                    "enum",
                    "const",
                    "type",
                    "pattern",
                    "additionalProperties",
                    "items",
                    "allOf",
                    "anyOf",
                    "oneOf",
                    "$ref",
                    "if",
                    "then",
                    "else",
                    "propertyNames",
                }
                | _NUM_LOWER
                | _NUM_UPPER
            ):
                # removing a constraint loosens (fine) except these structural ones where removal drops information we compare on
                if key in {"$ref", "allOf", "anyOf", "oneOf", "if", "then", "else"}:
                    out.append(f"{path}: '{key}' removed")
            continue
        nv = new[key]
        p = f"{path}.{key}"
        if key == "type":
            if not _as_types(ov) <= _as_types(nv):
                out.append(f"{p}: type narrowed {ov} -> {nv}")
        elif key == "required":
            added = set(nv) - set(ov)
            if added:
                out.append(f"{p}: newly required {sorted(added)}")
        elif key == "enum":
            lost = [x for x in ov if x not in nv]
            if lost:
                out.append(f"{p}: enum values removed {lost}")
        elif key == "const":
            if ov != nv:
                out.append(f"{p}: const changed {ov!r} -> {nv!r}")
        elif key == "pattern":
            if ov != nv and not _newline_guard_only(ov, nv):
                out.append(f"{p}: pattern changed (cannot prove compatible)")
        elif key in _NUM_LOWER:
            if nv > ov:
                out.append(f"{p}: raised {ov} -> {nv}")
        elif key in _NUM_UPPER:
            if nv < ov:
                out.append(f"{p}: lowered {ov} -> {nv}")
        elif key == "multipleOf":
            if ov != nv and not _divides(nv, ov):
                out.append(f"{p}: changed {ov!r} -> {nv!r} (only a divisor of the old is additive)")
        elif key == "additionalProperties":
            if ov is not False and nv is False:
                out.append(f"{p}: additionalProperties tightened to false")
            elif isinstance(nv, dict) and ov is not False:
                # ``true`` admits every value: compare as the empty schema, so a schema that now
                # constrains the additional properties is a new constraint (it tightens)
                out += is_additive({} if ov is True else ov, nv, p)
        elif key in {"properties", "$defs", "definitions", "patternProperties"}:
            strict = _STRICT_DEFS.get() or frozenset()
            for name, osub in ov.items():
                if name not in nv:
                    out.append(f"{p}.{name}: removed")
                    continue
                used = key in {"$defs", "definitions"} and name in strict
                with _within(f"a {key} entry used from a non-monotone position" if used else None):
                    out += is_additive(osub, nv[name], f"{p}.{name}")
            if key == "patternProperties" and isinstance(nv, dict) and isinstance(ov, dict):
                for name, nsub in nv.items():
                    if name in ov:
                        continue
                    if key == "patternProperties" and _constrains(nsub):
                        # keys an old document carried may match the new pattern (beside a
                        # declared property, an old pattern or additionalProperties): which
                        # ones is a regex intersection the check does not decide, so it fails
                        # closed
                        out.append(f"{p}.{name}: new pattern property constrains existing keys")
        elif key in {"items", "contains", "not", "if", "then", "else", "propertyNames"}:
            if isinstance(ov, (dict, bool)):
                with _within(_non_monotone_keyword(key, old, new)):
                    out += is_additive(ov, nv, p)
        elif key in {"allOf", "anyOf", "oneOf"}:
            if len(ov) != len(nv):
                out.append(f"{p}: {key} length changed {len(ov)} -> {len(nv)}")
            else:
                with _within(_non_monotone_keyword(key, old, new)):
                    for i, (a, b) in enumerate(zip(ov, nv, strict=False)):
                        out += is_additive(a, b, f"{p}[{i}]")
        elif key == "$ref":
            if ov != nv and not _later_minor_ref(ov, nv):
                out.append(f"{p}: $ref changed {ov} -> {nv}")
        elif key in {"dependentSchemas", "dependentRequired"}:
            out += _dependent_problems(old, ov, nv, key, p)
        elif ov != nv and key not in _ANNOTATIONS:
            out.append(f"{p}: changed {ov!r} -> {nv!r}")
    for key in new:
        if key in old or key in _ANNOTATIONS:
            continue
        if key in _TIGHTENING_IF_NEW:
            out.append(f"{path}.{key}: new constraint '{key}' added (tightens)")
        elif key == "additionalProperties" and new[key] is False:
            out.append(f"{path}.additionalProperties: tightened to false")
        elif key in {"anyOf", "oneOf"} and _implied_branch(old, new[key], key):
            continue  # every old document already meets a branch (the old schema implies it)
        elif key in {"allOf", "anyOf", "oneOf", "if", "unevaluatedItems"} | _NEW_SUBSCHEMA:
            out.append(f"{path}.{key}: new constraint '{key}' added (tightens)")
        elif key in {"then", "else"} and "if" in new and not _admits_old(path, new[key], old):
            # beside an ``if`` the branch applies to the documents it picks, old ones included
            out.append(f"{path}.{key}: new constraint '{key}' added (tightens)")
        elif key == "additionalProperties" and isinstance(new[key], dict):
            out.append(f"{path}.additionalProperties: new constraint (a schema) added (tightens)")
        elif key in {"dependentSchemas", "dependentRequired"}:
            out += _dependent_problems(old, {}, new[key], key, f"{path}.{key}")
        elif key == "type":
            out.append(f"{path}.type: type constraint added")
    return out


def _divides(new: Any, old: Any) -> bool:
    """``old`` is a whole multiple of ``new``: every multiple of ``old`` is one of ``new``."""
    from fractions import Fraction

    if isinstance(new, bool) or isinstance(old, bool):
        return False
    try:
        q = Fraction(str(old)) / Fraction(str(new))
    except (ValueError, ZeroDivisionError, TypeError):
        return False
    return q.denominator == 1


def _constrains(sub: Any) -> bool:
    """``sub`` can refuse a value (anything but ``true`` or a schema of annotations only)."""
    if sub is True:
        return False
    return not (isinstance(sub, dict) and all(k in _ANNOTATIONS for k in sub))


#: one step of a path that keeps the instance the same: a subschema there applies to the very
#: document its parent does (``allOf[2]``, ``then``), never to a property or an item of it
_IN_PLACE_STEP = re.compile(r"\.(?:allOf|anyOf|oneOf)\[\d+\]|\.then|\.else")


def _admits_old(path: str, sub: Any, parent: dict) -> bool:
    """``sub``, a new ``then``/``else`` at ``path``, accepts every document the old schema
    accepted: it constrains nothing, or it is ``if``/``then`` (``else`` admitting old documents
    in turn) whose ``if`` no old document can meet (:func:`_old_cannot_meet`); ``parent`` is
    the old schema the branch is added beside.  This is how a
    new value of a closed discriminator (records/note's ``type``) gets its own rules: its branch
    sits in a new ``else``, where only a document carrying the new value is affected."""
    if not _constrains(sub):
        return True
    if not isinstance(sub, dict) or "if" not in sub:
        return False
    if any(k not in _ANNOTATIONS and k not in {"if", "then", "else"} for k in sub):
        return False
    if "else" in sub and not _admits_old(path, sub["else"], parent):
        return False
    return _old_cannot_meet(path, sub["if"], parent)


def _old_cannot_meet(path: str, cond: Any, parent: dict) -> bool:
    """No document the old schema accepted meets ``cond``: ``cond`` requires a property to hold
    a value (``const``, or ``enum``) the old top-level schema's enumeration of that property
    excludes.  Only proven where ``path`` applies to the top-level document (in-place steps
    only) and ``parent``, the old schema holding the new branch, really is reached from the
    top-level one along it, so the old top-level ``properties`` speak for the same instance."""
    roots = _ROOTS.get()
    root = roots[0] if roots else None
    if not path.startswith("$") or _IN_PLACE_STEP.sub("", path[1:]) != "":
        return False
    node: Any = root
    for step in _IN_PLACE_STEP.findall(path[1:]):
        m = re.fullmatch(r"\.(\w+)(?:\[(\d+)\])?", step)
        if not m or not isinstance(node, dict):
            return False
        node = node.get(m.group(1))
        if m.group(2) is not None:
            i = int(m.group(2))
            node = node[i] if isinstance(node, list) and i < len(node) else None
    if node is not parent or not isinstance(root, dict) or not isinstance(cond, dict):
        return False
    old_props = root.get("properties") if isinstance(root.get("properties"), dict) else {}
    props = cond.get("properties") if isinstance(cond.get("properties"), dict) else {}
    for name in cond.get("required") or ():
        want, have = props.get(name), old_props.get(name)
        if not isinstance(want, dict) or not isinstance(have, dict):
            continue
        wanted = [want["const"]] if "const" in want else want.get("enum")
        allowed = [have["const"]] if "const" in have else have.get("enum")
        if (
            isinstance(wanted, list)
            and isinstance(allowed, list)
            and wanted
            and all(w not in allowed for w in wanted)
        ):
            return True
    return False


#: keywords that constrain through a subschema or a reference: new where the old schema had none,
#: each one can refuse a document the old schema accepted (``$ref`` to any definition, ``items``
#: or ``contains`` on an array), so a new one tightens
_NEW_SUBSCHEMA = {"$ref", "$dynamicRef", "items", "prefixItems", "contains", "additionalItems"}


def _open_keys(old: dict, branch: Any) -> bool:
    """``branch`` constrains, under ``properties``, a key that ``old`` does not declare but an old
    document may still carry (``old`` allows additional or pattern properties), at any depth:
    :func:`is_additive` does not compare a property the old schema did not declare."""
    if not isinstance(branch, dict) or not isinstance(branch.get("properties"), dict):
        return False
    props = old.get("properties") if isinstance(old.get("properties"), dict) else {}
    closed = old.get("additionalProperties", True) is False and not old.get("patternProperties")
    for name, sub in branch["properties"].items():
        if name not in props:
            if not closed:
                return True
        elif isinstance(props[name], dict) and _open_keys(props[name], sub):
            return True
    return False


def _merged(old: dict, branch: Any) -> Any:
    """``old`` with a new alternative's constraints added (``required`` united, ``properties``
    merged one level, anything else the branch's)."""
    if not isinstance(branch, dict):
        return branch
    out = dict(old)
    for k, v in branch.items():
        if k == "required" and isinstance(v, list):
            out[k] = sorted(set(old.get(k) or ()) | set(v))
        elif k == "properties" and isinstance(v, dict):
            out[k] = {**(old.get(k) or {}), **{n: _merged((old.get(k) or {}).get(n) or {}, sub)
                                                for n, sub in v.items()}}  # fmt: skip
        else:
            out[k] = v
    return out


def _implied_branch(old: dict, branches: Any, key: str = "anyOf") -> bool:
    """A new ``anyOf``/``oneOf`` is additive only when the old schema already implies one of its
    branches: ``old`` and ``old`` with that branch's constraints added accept the same documents
    (for example a required field moved into an alternative it already satisfies), and the branch
    constrains no property the old schema left open (:func:`_open_keys`). A ``oneOf`` with more
    than one branch is never proven: an old document may meet two branches, and then it fails."""
    if not isinstance(branches, list) or (key == "oneOf" and len(branches) != 1):
        return False
    return any(not _open_keys(old, b) and is_additive(old, _merged(old, b)) == [] for b in branches)


def _dependent_problems(old: dict, ov: Any, nv: Any, key: str, p: str) -> list[str]:
    """``dependentSchemas``/``dependentRequired`` entries: an existing one evolves additively
    (a schema: :func:`is_additive`; a list of names: nothing newly required), and a new one is
    additive only when it is keyed by a property the old schema did not have, so no document the
    old schema accepted can trigger it."""
    out: list[str] = []
    if not isinstance(ov, dict) or not isinstance(nv, dict):
        return [f"{p}: changed (cannot prove compatible)"]
    old_props = old.get("properties") if isinstance(old.get("properties"), dict) else {}
    for name, sub in nv.items():
        if name in ov:
            if key == "dependentSchemas":
                out += is_additive(ov[name], sub, f"{p}.{name}")
            elif set(sub) - set(ov[name]):
                out.append(f"{p}.{name}: newly required {sorted(set(sub) - set(ov[name]))}")
        elif (
            name in old_props
            or old.get("additionalProperties", True) is not False
            or old.get("patternProperties")
        ):
            # an old document could already carry the key (a declared property, any key when
            # additional properties were allowed, or one a pattern property admits), so the new
            # entry tightens
            out.append(f"{p}.{name}: new constraint on an existing key (tightens)")
    # an entry removed is a constraint removed: that only loosens
    return out


#: keywords that are documentation only: rewording them changes no document's validity
_DOC_KEYS = frozenset({"description", "title", "$comment", "examples"})
#: keywords whose value maps a name to a subschema (the names are content, never keywords)
_SCHEMA_MAPS = frozenset(
    {"properties", "$defs", "definitions", "patternProperties", "dependentSchemas"}
)
#: keywords whose value is one subschema, or a list of them
_SCHEMA_ONE = frozenset(
    {
        "items",
        "contains",
        "not",
        "if",
        "then",
        "else",
        "additionalProperties",
        "propertyNames",
        "unevaluatedProperties",
        "unevaluatedItems",
        "contentSchema",
    }
)
_SCHEMA_LISTS = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})
_GUARD = "(?!\\n)"


def _unguarded(pattern: Any) -> Any:
    """``pattern`` without a trailing newline guard that :func:`_newline_guard_only` proves
    changes no language (anything else is returned as it is)."""
    if isinstance(pattern, str) and pattern.endswith(_GUARD):
        base = pattern[: -len(_GUARD)]
        if _newline_guard_only(base, pattern):
            return base
    return pattern


def _contract(node: Any) -> Any:
    """A schema as its validation contract: without documentation keywords (``description``,
    ``title``, ``$comment``, ``examples``, wherever a keyword can stand, never a property that
    happens to be called that) and with the newline guard on a pattern taken off.  Values that
    are data (``enum``, ``const``, ``default``, ``required``) are kept exactly."""
    if isinstance(node, bool) or not isinstance(node, dict):
        return node
    out: dict[str, Any] = {}
    for k, v in node.items():
        if k in _DOC_KEYS:
            continue
        if k == "pattern":
            out[k] = _unguarded(v)
        elif k in _SCHEMA_MAPS and isinstance(v, dict):
            out[k] = {
                (_unguarded(n) if k == "patternProperties" else n): _contract(sub)
                for n, sub in v.items()
            }
        elif k in _SCHEMA_ONE:
            out[k] = [_contract(x) for x in v] if isinstance(v, list) else _contract(v)
        elif k in _SCHEMA_LISTS and isinstance(v, list):
            out[k] = [_contract(x) for x in v]
        else:
            out[k] = v
    return out


def _differences(a: Any, b: Any, path: str = "$") -> list[str]:
    if isinstance(a, dict) and isinstance(b, dict):
        out = [f"{path}.{k}: added" for k in sorted(set(b) - set(a))]
        out += [f"{path}.{k}: removed" for k in sorted(set(a) - set(b))]
        for k in sorted(set(a) & set(b)):
            out += _differences(a[k], b[k], f"{path}.{k}")
        return out
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return [
            d
            for i, (x, y) in enumerate(zip(a, b, strict=True))
            for d in _differences(x, y, f"{path}[{i}]")
        ]
    return [] if a == b else [f"{path}: changed"]


def same_version_problems(frozen: dict, current: dict) -> list[str]:
    """Where ``current`` differs from the frozen copy of its own version other than in
    documentation or a newline guard (empty = the same contract).  A schema whose ``$id`` names a
    frozen version validates exactly what that copy does; any other change, an additive one
    included, is the next minor with its own frozen copy."""
    return _differences(_contract(frozen), _contract(current))


def parse_id(schema: dict) -> tuple[str, int, int] | None:
    m = ID_RE.match(schema.get("$id", ""))
    return (m.group(1), int(m.group(2)), int(m.group(3))) if m else None


def frozen_path(root: Path, schema_path: Path, major: int, minor: int) -> Path:
    return (
        root
        / "schemas"
        / "_frozen"
        / f"{major}.{minor}"
        / schema_path.parent.name
        / schema_path.name
    )


def freeze(root: Path) -> list[Path]:
    """Copy every schema without a baseline for its (major, minor) into ``_frozen``."""
    written = []
    for p in schema_files(root):
        s = json.loads(p.read_text(encoding="utf-8"))
        pid = parse_id(s)
        if not pid or is_draft(s):
            continue
        dest = frozen_path(root, p, pid[1], pid[2])
        if not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(p, dest)
            written.append(dest)
    return written


def is_draft(schema: dict) -> bool:
    """True for a schema marked ``x-draft``: proposed, not frozen, free to change."""
    return isinstance(schema.get("x-draft"), str) and bool(schema["x-draft"].strip())


def frozen_symlinks(root: Path) -> list[Problem]:
    """A frozen baseline is a regular file: a symlink would follow whatever it points at."""
    base = root / "schemas" / "_frozen"
    if base.is_symlink():
        return [Problem("schemas/_frozen", "schemas/_frozen is a symlink (it is a directory)")]
    if not base.is_dir():
        return []
    return [
        Problem(p.relative_to(root).as_posix(), "a frozen baseline is a symlink (copy the file)")
        for p in sorted(base.rglob("*"))
        if p.is_symlink()
    ]


def frozen_index(root: Path) -> dict[str, list[tuple[int, int, Path]]]:
    """Every frozen copy, keyed by its ``$id`` name (``platform/guest``): (major, minor, path)."""
    out: dict[str, list[tuple[int, int, Path]]] = {}
    base = root / "schemas" / "_frozen"
    if base.is_symlink() or not base.is_dir():
        return out  # a symlinked root is refused by frozen_symlinks
    for vd in sorted(base.iterdir()):
        if not re.fullmatch(r"\d+\.\d+", vd.name):
            continue
        a, b = (int(x) for x in vd.name.split("."))
        for f in sorted(vd.rglob("*.json")):
            if f.is_symlink():
                continue  # refused by frozen_symlinks, never a baseline
            try:
                pid = parse_id(json.loads(f.read_text(encoding="utf-8")))
            except ValueError:
                pid = None
            key = pid[0] if pid else "<no $id> " + f.relative_to(base).as_posix()
            out.setdefault(key, []).append((a, b, f))
    return {k: sorted(v) for k, v in out.items()}


def baselines(
    root: Path, schema_path: Path, index: dict[str, list[tuple[int, int, Path]]] | None = None
) -> list[tuple[int, int, Path]]:
    """The frozen copies of this schema, found by its ``$id`` name, not its file name."""
    pid = parse_id(json.loads(schema_path.read_text(encoding="utf-8")))
    if not pid:
        return []
    return list((frozen_index(root) if index is None else index).get(pid[0], []))


#: an ``x-draft`` claim that no code reads the schema yet
_NOT_READ_CLAIM = re.compile(r"\bno (?:loader|reader|runtime)\b|\bnot (?:read|loaded)\b", re.I)


def draft_claims(root: Path) -> list[Problem]:
    """A draft whose ``x-draft`` says nothing reads it ("no loader yet") while runtime code under
    ``homelabnext/`` names its file (the schema generator ``homelabnext/schemas/`` aside): the
    precondition the reason states is false, so the reason must say who reads the draft."""
    code = root / "homelabnext"
    if not code.is_dir():
        return []
    texts = [
        f.read_text(encoding="utf-8", errors="replace")
        for f in sorted(code.rglob("*.py"))
        if "schemas" not in f.relative_to(code).parts[:1]
    ]
    probs: list[Problem] = []
    for p in schema_files(root):
        doc = json.loads(p.read_text(encoding="utf-8"))
        if not is_draft(doc) or not _NOT_READ_CLAIM.search(doc["x-draft"]):
            continue
        if any(f'"{p.name}"' in t for t in texts):
            probs.append(
                Problem(
                    p.relative_to(root).as_posix(),
                    "x-draft says no code reads this schema, but homelabnext/ names "
                    f"{p.name}: say who reads it (and that an overlay pins the core commit)",
                )
            )
    return probs


def repo_problems(root: Path) -> list[Problem]:
    """Across files: one ``$id`` per schema file, and no frozen name that no live schema carries."""
    probs: list[Problem] = []
    owners: dict[str, list[str]] = {}
    names = set()
    for p in schema_files(root):
        doc = json.loads(p.read_text(encoding="utf-8"))
        rel = p.relative_to(root).as_posix()
        if "$id" in doc:
            owners.setdefault(doc["$id"], []).append(rel)
        pid = parse_id(doc)
        if pid:
            names.add(pid[0])
    for i, files in sorted(owners.items()):
        if len(files) > 1:
            probs += [
                Problem(f, f"$id {i} is also carried by {sorted(set(files) - {f})}") for f in files
            ]
    for name, copies in sorted(frozen_index(root).items()):
        if name not in names:
            for _, _, f in copies:
                probs.append(
                    Problem(
                        f.relative_to(root).as_posix(),
                        f"frozen {name} is carried by no live schema (renamed or removed)",
                    )
                )
    return probs


def frozen_lost(root: Path, base: str) -> list[Problem]:
    """Append-only ``_frozen/``: every file under it at ``base`` still exists, byte-identical."""

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-C", str(root), *args], check=True, capture_output=True, text=True
        ).stdout

    try:
        listing = git("ls-tree", "-r", "-z", base, "--", "schemas/_frozen")
    except subprocess.CalledProcessError as exc:
        return [Problem("schemas/_frozen", f"cannot read base {base}: {exc.stderr.strip()}")]
    probs = []
    for entry in filter(None, listing.split("\0")):
        meta, path = entry.split("\t", 1)
        blob = meta.split()[2]
        f = root / path
        if f.is_symlink():
            probs.append(
                Problem(path, f"frozen at {base} and now a symlink (_frozen/ is append-only)")
            )
        elif not f.is_file():
            probs.append(Problem(path, f"frozen at {base} and removed (_frozen/ is append-only)"))
        elif git("hash-object", "--no-filters", "--", path).strip() != blob:
            probs.append(Problem(path, f"frozen at {base} and changed (_frozen/ is append-only)"))
    return probs


def frozen_added(root: Path, base: str) -> list[Problem]:
    """A file new under ``_frozen/`` since ``base`` is what ``--freeze`` writes, or a problem: a
    ``.json`` schema at ``_frozen/<major>.<minor>/<rel>`` whose ``$id`` carries that version and
    whose bytes equal the live ``schemas/<rel>``.  Without this, anything added there (any
    content, any file type) would be a baseline for the additive check and outside every lint
    that skips the frozen tree."""
    try:
        old = subprocess.run(
            [
                "git",
                "-C",
                str(root),
                "ls-tree",
                "-r",
                "--name-only",
                "-z",
                base,
                "--",
                "schemas/_frozen",
            ],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    except subprocess.CalledProcessError as exc:
        return [Problem("schemas/_frozen", f"cannot read base {base}: {exc.stderr.strip()}")]
    before = set(filter(None, old.split("\0")))
    frozen = root / "schemas" / "_frozen"
    probs = []
    for f in sorted(frozen.rglob("*")) if frozen.is_dir() else ():
        if f.is_dir():
            continue
        rel = f.relative_to(root).as_posix()
        if rel in before:
            continue
        parts = f.relative_to(frozen).parts
        live = root / "schemas" / Path(*parts[1:]) if len(parts) > 1 else None
        if f.suffix != ".json" or live is None:
            probs.append(Problem(rel, "only a frozen copy of a live .json schema belongs here"))
            continue
        try:
            doc = json.loads(f.read_text())
        except (OSError, ValueError) as exc:
            probs.append(Problem(rel, f"a new frozen file that does not parse: {exc}"))
            continue
        ident = parse_id(doc) if isinstance(doc, dict) else None
        if ident is None or f"{ident[1]}.{ident[2]}" != parts[0]:
            probs.append(Problem(rel, f"a new frozen file whose $id is not version {parts[0]}"))
        elif not live.is_file() or live.read_bytes() != f.read_bytes():
            probs.append(
                Problem(
                    rel,
                    f"a new frozen file that is not a copy of the live schemas/{Path(*parts[1:]).as_posix()}",
                )
            )
    return probs


# ---------------------------------------------------------------- repo check
@functools.lru_cache(maxsize=1024)
def _metaschema_error(text: str) -> str | None:
    """Why the schema in ``text`` is not a valid 2020-12 schema, or None; memoised on the exact
    text, since checking against the metaschema is a third of a repository check and a copied
    tree (one per schema test case) repeats it for byte-identical files."""
    try:
        Draft202012Validator.check_schema(json.loads(text))
    except Exception as exc:
        return str(exc)
    return None


def _semantic_check(schema_path: Path):
    """What an instance that passes its schema must also satisfy: a records note's rules that
    JSON Schema cannot express (:func:`homelabnext.records.state.note_problems`)."""
    if (schema_path.parent.name, schema_path.name) != ("records", "note.schema.json"):
        return lambda instance: []
    from homelabnext.records.state import note_problems

    return note_problems


def check_schema(
    root: Path,
    schema_path: Path,
    registry: Registry,
    strict: bool = False,
    index: dict[str, list[tuple[int, int, Path]]] | None = None,
    known: frozenset[str] | None = None,
) -> list[Problem]:
    rel = schema_path.relative_to(root).as_posix()
    probs: list[Problem] = []
    text = schema_path.read_text(encoding="utf-8")
    schema = json.loads(text)
    if (bad := _metaschema_error(text)) is not None:
        return [Problem(rel, f"invalid JSON Schema: {bad}")]
    if schema.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        probs.append(Problem(rel, "$schema must be the 2020-12 dialect"))
    pid = parse_id(schema)
    if not pid:
        probs.append(Problem(rel, f"$id {schema.get('$id')!r} does not match {ID_RE.pattern}"))
    exs = instances_for(schema_path, "examples")
    negs = instances_for(schema_path, "negative")
    if not exs and not schema.get("x-defs-only"):
        probs.append(Problem(rel, "no example (examples/<stem>.<label>.<ext>)"))
    if not negs and not schema.get("x-defs-only"):
        probs.append(Problem(rel, "no negative (negative/<stem>.<label>.<ext>)"))
    loaded: dict[Path, Any] = {}  # each example is read once, for its validation and its lint
    semantic = _semantic_check(schema_path)
    for f in exs:
        try:
            loaded[f] = load_instance(f)
            errs = errors_for(schema, loaded[f], registry) or semantic(loaded[f])
        except Exception as exc:
            errs = [f"unreadable: {exc}"]
        for e in errs:
            probs.append(Problem(f.relative_to(root).as_posix(), f"example rejected: {e}"))
    for f in negs:
        try:
            instance = load_instance(f)
            errs = errors_for(schema, instance, registry) or semantic(instance)
        except Exception as exc:
            probs.append(Problem(f.relative_to(root).as_posix(), f"negative unreadable: {exc}"))
            continue
        if not errs:
            probs.append(
                Problem(f.relative_to(root).as_posix(), "negative was ACCEPTED by the schema")
            )
    for f in exs:
        if f not in loaded:  # unreadable: already reported above
            continue
        for v in scan_document(loaded[f]):
            probs.append(Problem(f.relative_to(root).as_posix(), f"lint {v}"))
    if "x-draft" in schema and not is_draft(schema):
        probs.append(
            Problem(rel, "x-draft must say why the schema is a draft (a non-empty string)")
        )
    bl = baselines(root, schema_path, index)
    if pid and is_draft(schema):
        if any(b[:2] == (pid[1], pid[2]) for b in bl):
            probs.append(
                Problem(
                    rel,
                    "a draft schema has a frozen copy of its own version (drop x-draft to freeze it)",
                )
            )
        released = [b for b in bl if b[0] == pid[1]]
        if released:
            probs.append(
                Problem(
                    rel,
                    f"x-draft on a released major: {pid[1]}.{released[-1][1]} is frozen, so this "
                    "version is additive to it (a draft is only a new major or a schema never frozen)",
                )
            )
    elif pid:
        same_major = [b for b in bl if b[0] == pid[1]]
        severity = "error" if strict else "warning"
        if not same_major:
            probs.append(Problem(rel, "no frozen baseline (run --freeze)", severity))
        elif not any(b[:2] == (pid[1], pid[2]) for b in same_major):
            # the repository's policy for a missing baseline, whatever the minor: a warning, an
            # error under --strict (CI).  An older minor's copy does not stand for this one
            probs.append(
                Problem(
                    rel,
                    f"no frozen baseline at {pid[1]}.{pid[2]} (newest is "
                    f"{same_major[-1][0]}.{same_major[-1][1]}; run --freeze)",
                    severity,
                )
            )
        for _, bm, bf in same_major:
            if bm == pid[2]:
                diffs = same_version_problems(json.loads(bf.read_text(encoding="utf-8")), schema)
                if diffs:
                    shown = "; ".join(diffs[:4]) + (
                        f"; and {len(diffs) - 4} more" if len(diffs) > 4 else ""
                    )
                    probs.append(
                        Problem(
                            rel,
                            f"differs from its frozen {pid[1]}.{bm} copy beyond descriptions "
                            f"(bump the minor and freeze it): {shown}",
                        )
                    )
        for _, _, bf in same_major:
            old = json.loads(bf.read_text(encoding="utf-8"))
            if known is None:
                known = known_ids(root)
            for reason in additive_problems(old, schema, pid[0], bf.parent.parent.name, known):
                probs.append(Problem(rel, f"not additive vs {bf.parent.parent.name}: {reason}"))
    return probs


def check_repo(
    root: Path = REPO_ROOT,
    dirs: Iterable[str] | None = None,
    strict: bool = False,
    only: Iterable[str] | None = None,
    base: str | None = None,
) -> list[Problem]:
    """Every schema's checks, plus the cross-file ones (one file per ``$id``, no orphaned frozen
    name) and, with ``base``, append-only ``_frozen/`` against that commit."""
    registry = build_registry(root)
    probs: list[Problem] = (
        repo_problems(root) + frozen_symlinks(root) + orphan_instances(root) + draft_claims(root)
    )
    index = frozen_index(root)
    known = known_ids(root)
    for p in schema_files(root, dirs):
        if only is not None and p.relative_to(root / "schemas").as_posix() not in set(only):
            continue
        probs += check_schema(root, p, registry, strict, index, known)
    if base:
        probs += frozen_lost(root, base) + frozen_added(root, base)
    return probs


# ---------------------------------------------------------------- semantic checks
def check_note_filename(filename: str, frontmatter: dict) -> list[str]:
    """Filename must be ``<date>-<requesting-agent>-<slug>.md`` and agree with the frontmatter:
    the records lane's own rule (:func:`homelabnext.records.notes.check_filename`, which
    ``hnx records`` applies), never a second copy of it here."""
    from homelabnext.records.notes import check_filename

    return check_filename(filename, frontmatter)


def check_kanban_board(items: list[dict]) -> list[str]:
    """The ``registers/kanban_item`` cross-card rules JSON Schema cannot express (unique ids,
    a step card names an open step of an existing project, a project with every step done is
    not in ``partial``), in executable form: this repository ships no board generator, so a
    board's own generator is held to these (schemas/registers/README.md)."""
    out: list[str] = []
    ids = [i["id"] for i in items if "id" in i and not i["id"].endswith("NEW")]
    for dup in sorted({x for x in ids if ids.count(x) > 1}):
        out.append(f"duplicate id {dup}")
    projects = {i["id"]: i for i in items if re.fullmatch(r"PRJ-\d{3}", i.get("id", ""))}
    for i in items:
        iid = i.get("id", "")
        m = re.fullmatch(r"(PRJ-\d{3})\.(\d+)", iid)
        if m:
            proj = projects.get(m.group(1))
            if not proj:
                out.append(f"step card {iid} references missing project {m.group(1)}")
                continue
            step = next((s for s in proj.get("steps", []) if s["n"] == int(m.group(2))), None)
            if step is None:
                out.append(f"step card {iid} references missing step {m.group(2)}")
            elif step["status"] != "open" and i.get("column") != "done":
                out.append(f"step card {iid} references a step that is already done")
    for pid, p in projects.items():
        steps = p.get("steps", [])
        if p.get("column") == "partial" and steps and all(s["status"] == "done" for s in steps):
            out.append(f"project {pid} has all steps done but sits in partial")
    return out


def check_profile_ceiling(profile: dict) -> list[str]:
    extra = sorted(set(profile.get("mcp", [])) - set(profile.get("mcp_ceiling", [])))
    return [f"mcp servers outside ceiling: {extra}"] if extra else []


# ---------------------------------------------------------------- CLI
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", type=Path, default=REPO_ROOT)
    ap.add_argument(
        "--freeze", action="store_true", help="write missing frozen baselines, then check"
    )
    ap.add_argument("--strict", action="store_true", help="missing baseline is an error")
    ap.add_argument("--dir", action="append", help="limit to schemas/<dir> (repeatable)")
    group = ap.add_mutually_exclusive_group()
    group.add_argument(
        "--base",
        help="a commit: every file under schemas/_frozen there must still exist, unchanged",
    )
    group.add_argument(
        "--ci-base",
        action="store_true",
        help="pick --base from GITHUB_EVENT_NAME, HNX_PR_BASE and HNX_PUSH_BEFORE (see ci_base)",
    )
    args = ap.parse_args(argv)
    if args.ci_base:
        import os

        try:
            args.base, why = ci_base(
                args.root,
                os.environ.get("GITHUB_EVENT_NAME", ""),
                os.environ.get("HNX_PR_BASE", ""),
                os.environ.get("HNX_PUSH_BEFORE", ""),
            )
        except ValueError as exc:
            print(f"schema_check: {exc}", file=sys.stderr)
            return 1
        print(f"schema_check: append-only _frozen/ base: {args.base or '-'} ({why})")
    if args.freeze:
        for f in freeze(args.root):
            print(f"froze {f.relative_to(args.root)}")
    probs = check_repo(args.root, args.dir, args.strict, base=args.base)
    for p in probs:
        print(p)
    errors = [p for p in probs if p.severity == "error"]
    n = len(schema_files(args.root, args.dir))
    print(f"schema_check: {n} schemas, {len(errors)} errors, {len(probs) - len(errors)} warnings")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
