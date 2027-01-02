# SPDX-License-Identifier: Apache-2.0
"""The form ``hnx vault mcp`` can hold a new proposal to (docs/mcp.md, "A form for proposals"):
named fields, most of them with a closed list of words, so that two proposals can be compared field
by field. The lists are the site's own file; nothing is listed here.

A list always has ``unknown``, and ``unknown`` asks for ``gap_<field>``: what the list is missing.

``alike`` says when an older note is about the same thing; the server does the looking.
``not_for`` names the note types the form is not asked of; :meth:`Form.applies` says when.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MODES = ("report", "require")
UNKNOWN = "unknown"
GAP = "gap_"
#: what ``write_proposal`` takes or writes itself; a test keeps it equal to the tool's arguments
TOOL_NAMES = (
    "type", "status", "title", "body", "severity", "related",
    "modifies_access", "deletes_existing", "affects_other_systems",
)  # fmt: skip
_FRONT_KEYS = ("producer_tier", "agent", "date", "time", "form_problems")
#: a key that YAML does not read as this word
_YAML_WORDS = ("true", "false", "null", "yes", "no", "on", "off")
_RESERVED = frozenset((*TOOL_NAMES, *_FRONT_KEYS, *_YAML_WORDS))
TEXT_MAX = 200  # a field's max_chars when it names none, and a gap's
_WORD_MAX = 80
_SHOWN = 80  # characters of a given value in a problem
_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
_NOT_ONE_LINE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\ud800-\udfff]")
_TOP_KEYS = {"schema_version", "mode", "fields"}
_ALIKE_KEYS = {"same", "text", "answer", "days", "max"}
_WORDS = re.compile(r"[^\W_]+")  # runs of letters and digits
_RUNS = re.compile(r"[\w./-]+")
#: words that say nothing about the thing
_LITTLE = frozenset((
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "into", "is", "it", "its",
    "new", "no", "not", "of", "on", "or", "per", "that", "the", "this", "to", "with",
))  # fmt: skip
#: a related path names an approved note when it is this folder plus one file name
_APPROVED_DIR = "human/approved/"
_NOT_FOR_MAX = 10
_TEXT_KEYS = {"max_chars", "max_words", "pattern"}
_CONDITIONS = ("needed_when", "needed_unless")
_FIELD_KEYS = {"name", "label", "help", "options", *_TEXT_KEYS, *_CONDITIONS}


class FormError(ValueError):
    """The form file is missing, broken or asks for something the tool cannot do."""


@dataclass(frozen=True)
class Field:
    name: str
    label: str = ""
    help: str = ""
    options: Mapping[str, str] | None = None  # word -> what it means
    max_chars: int = TEXT_MAX
    max_words: int | None = None
    pattern: re.Pattern[str] | None = None
    needed_when: Mapping[str, tuple[str, ...]] | None = None
    needed_unless: Mapping[str, tuple[str, ...]] | None = None

    @property
    def always_needed(self) -> bool:
        return self.needed_when is None and self.needed_unless is None

    def needed(self, args: Mapping[str, Any]) -> bool:
        """``needed_when``: ANY of its fields has one of its values; ``needed_unless``: none has.
        Values are compared as text without case."""
        cond = self.needed_when or self.needed_unless
        if cond is None:
            return True
        holds = any(
            isinstance(sent := args.get(name), str) and sent.casefold() in _folded(values)
            for name, values in cond.items()
        )
        return holds if self.needed_when else not holds

    def condition(self) -> str:
        """When the field is needed, in words; '' when it always is."""
        cond = self.needed_when or self.needed_unless
        if cond is None:
            return ""
        parts = " or ".join(f"{n} is {' or '.join(v)}" for n, v in cond.items())
        return f"needed {'when' if self.needed_when else 'unless'} {parts}"

    def wanted(self) -> str:
        """Why the field is asked for and what belongs in it: a caller that only reads that it is
        missing leaves it out again."""
        when, what = self.condition(), self.help or self.label
        if self.options:
            what = f"one of: {', '.join(self.options)}"
        return (f" ({when})" if when else "") + (f"; write {what}" if what else "")


def _folded(values: Iterable[str]) -> set[str]:
    return {v.casefold() for v in values}


def given(value: Any) -> bool:
    """Whether a call gave this argument: absent, null and blank text are not."""
    return value is not None and not (isinstance(value, str) and not value.strip())


def _shown(value: str) -> str:
    return repr(value[:_SHOWN])


def _text_problem(name: str, value: Any, field: Field | None = None) -> str | None:
    """What is wrong with a free text; ``field`` None: a gap."""
    limit = field.max_chars if field else TEXT_MAX
    if not isinstance(value, str):
        return f"{name} is text"
    if len(value) > limit:
        return f"{name} is at most {limit} characters (length sent: {len(value)})"
    if _NOT_ONE_LINE.search(value):
        return f"{name} is one line without control characters"
    if field and field.max_words is not None and len(value.split()) > field.max_words:
        return f"{name} is at most {field.max_words} words (words sent: {len(value.split())})"
    if field and field.pattern and not field.pattern.fullmatch(value):
        return f"{name} does not match {field.pattern.pattern}: sent {_shown(value)}"
    return None


def _words(value: str) -> set[str]:
    """The words by which two texts are compared. A file (without its folders), an address and a
    hyphenated name with a number in it are one word each: by their parts, two files of one folder,
    two machines of one network or two numbers of one year would be alike."""
    out: set[str] = set()
    for run in _RUNS.findall(value.lower()):
        *before, last = run.strip("./-").split("/")
        if "." in last:
            out.add(last)
            continue
        for part in (*before, last):
            part = part.strip("-")
            whole = "-" in part and any(c.isdigit() for c in part)
            out.update([part] if whole else _WORDS.findall(part))
    return out - _LITTLE


@dataclass(frozen=True)
class Alike:
    """When an older note is about the same thing as a new one (the form's ``alike``)."""

    same: tuple[str, ...]  # fields with options that must be equal
    text: str  # the free text that must be alike
    answer: tuple[str, ...]  # free texts in which a hit's file name answers it
    days: int
    max: int

    def unsearchable(self, args: Mapping[str, Any]) -> list[str]:
        """The fields of the caller's that leave nothing to compare with."""
        out = [
            name
            for name in self.same
            if not (isinstance(v := args.get(name), str) and given(v) and v.casefold() != UNKNOWN)
        ]
        if not (isinstance(v := args.get(self.text), str) and _words(v)):
            out.append(self.text)
        return out

    def matches(self, mine: Mapping[str, Any], theirs: Mapping[str, str]) -> bool:
        """``mine`` has nothing :meth:`unsearchable`; ``theirs`` is an older note's front matter.
        The texts are alike with equal words, or with at least two words in common that are at
        least half of those of the shorter text."""
        for name in self.same:
            if theirs.get(name, "").casefold() != mine[name].casefold():
                return False
        a, b = _words(mine[self.text]), _words(theirs.get(self.text, ""))
        common = len(a & b)
        return a == b or (common >= 2 and 2 * common >= min(len(a), len(b)))

    def answered(self, name: str, args: Mapping[str, Any]) -> bool:
        """Whether the file name ``name`` stands in an ``answer`` field or in ``related``."""
        related = args.get("related")
        if isinstance(related, list) and any(
            isinstance(r, str) and r.rpartition("/")[2] == name for r in related
        ):
            return True
        whole = re.compile(rf"(?<![A-Za-z0-9._-]){re.escape(name)}(?![A-Za-z0-9_-])")
        return any(isinstance(v := args.get(f), str) and whole.search(v) for f in self.answer)


def _approved(value: Any) -> bool:
    """Whether ``value`` is a path of a note a person approved: ``human/approved/<file name>``,
    nothing else: no other folder, no further folder and no ``.`` or ``..``."""
    if not isinstance(value, str) or not value.startswith(_APPROVED_DIR):
        return False
    name = value[len(_APPROVED_DIR) :]
    return bool(name) and "/" not in name and name not in (".", "..")


@dataclass(frozen=True)
class Form:
    mode: str
    fields: tuple[Field, ...]
    alike: Alike | None = None
    #: the note types the form is not asked of
    not_for: tuple[str, ...] = ()

    def applies(self, args: Mapping[str, Any]) -> bool:
        """Whether the form is asked of this call.

        False only when ``type`` is one of ``not_for`` AND every item of ``related`` names a note in
        ``human/approved/``. A type alone is the writer's own word, and would be a way around the
        form: a note may call itself anything, so what it refers to has to say the same.
        """
        if not isinstance(kind := args.get("type"), str):
            return True
        if kind.strip().casefold() not in {t.casefold() for t in self.not_for}:
            return True
        related = args.get("related")
        if not isinstance(related, list) or not related:
            return True
        return not all(_approved(item) for item in related)

    def names(self) -> list[str]:
        """Every argument the form adds, in the form's order: a field, then its gap."""
        out = []
        for f in self.fields:
            out.append(f.name)
            if f.options is not None:
                out.append(GAP + f.name)
        return out

    def limit(self, name: str) -> int:
        """The most characters the argument ``name`` may have."""
        return next((f.max_chars for f in self.fields if f.name == name), TEXT_MAX)

    def problems(self, args: Mapping[str, Any]) -> list[str]:
        """One sentence for each field that is missing or refused."""
        out = []
        for f in self.fields:
            value = args.get(f.name)
            if not given(value):
                if f.needed(args):
                    out.append(f"{f.name} is missing{f.wanted()}")
            elif f.options is None:
                if problem := _text_problem(f.name, value, f):
                    out.append(problem)
            elif not isinstance(value, str) or value not in f.options:
                sent = f", not {_shown(value)}" if isinstance(value, str) else ""
                out.append(f"{f.name}: only the listed words count{sent}")
            if f.options is None:
                continue
            gap, said = GAP + f.name, args.get(GAP + f.name)
            if given(said):
                if problem := _text_problem(gap, said):
                    out.append(problem)
            elif value == UNKNOWN:
                out.append(f"{gap} is missing: say in a few words which option {f.name} lacks")
        return out


def _one_line(value: Any, limit: int) -> bool:
    return isinstance(value, str) and len(value) <= limit and not _NOT_ONE_LINE.search(value)


def _options(name: str, raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        raise FormError(f"field {name}: options maps each word to what it means")
    for word, meaning in raw.items():
        if not (_one_line(word, _WORD_MAX) and word and word == word.strip()):
            raise FormError(f"field {name}: an option is one word or phrase, trimmed")
        if not _one_line(meaning, 1000):
            raise FormError(f"field {name}: option {word}: its meaning is one line of text")
    if UNKNOWN not in raw:
        raise FormError(f"field {name}: its options have no {UNKNOWN}")
    return dict(raw)


def _condition(name: str, key: str, raw: Any) -> dict[str, tuple[str, ...]]:
    if not (
        isinstance(raw, dict)
        and raw
        and all(
            isinstance(v, list) and v and all(isinstance(w, str) for w in v) for v in raw.values()
        )
    ):
        raise FormError(f"field {name}: {key} maps a field to a list of its values")
    return {other: tuple(values) for other, values in raw.items()}


def _field(raw: Any) -> Field:
    if not isinstance(raw, dict):
        raise FormError("a field is an object")
    name = raw.get("name")
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise FormError(f"a field name is [a-z][a-z0-9_]{{0,31}}, not {_shown(str(name))}")
    if name in _RESERVED or name.startswith(GAP):
        raise FormError(f"field {name}: the name is already used")
    if unknown := sorted(set(raw) - _FIELD_KEYS):
        raise FormError(f"field {name}: unknown key(s) {_shown(', '.join(unknown))}")
    kw: dict[str, Any] = {"name": name}
    for key in ("label", "help"):
        if key in raw:
            if not _one_line(raw[key], TEXT_MAX):
                raise FormError(f"field {name}: {key} is one line of at most {TEXT_MAX} characters")
            kw[key] = raw[key]
    if "options" in raw:
        if _TEXT_KEYS & set(raw):
            raise FormError(f"field {name}: options take no max_chars, max_words or pattern")
        kw["options"] = _options(name, raw["options"])
    for key in ("max_chars", "max_words"):
        if key in raw:
            if type(raw[key]) is not int or raw[key] < 1:
                raise FormError(f"field {name}: {key} is a number above 0")
            kw[key] = raw[key]
    if "pattern" in raw:
        try:
            kw["pattern"] = re.compile(raw["pattern"])
        except (re.error, TypeError):
            raise FormError(f"field {name}: pattern is not a regular expression") from None
    if all(k in raw for k in _CONDITIONS):
        raise FormError(f"field {name}: needed_when or needed_unless, not both")
    for key in _CONDITIONS:
        if key in raw:
            kw[key] = _condition(name, key, raw[key])
    return Field(**kw)


def _alike(raw: Any, fields: Mapping[str, Field]) -> Alike:
    if not isinstance(raw, dict) or set(raw) != _ALIKE_KEYS:
        raise FormError("alike has same, text, answer, days and max, and nothing else")

    def named(key: str, name: Any, options: bool) -> str:
        if not isinstance(name, str) or name not in fields:
            raise FormError(f"alike: {key}: no field {_shown(str(name))}")
        if (fields[name].options is not None) != options:
            raise FormError(f"alike: {key}: field {name} {'has no' if options else 'has'} options")
        return name

    def several(key: str, most: int, options: bool) -> tuple[str, ...]:
        names = raw[key]
        if not isinstance(names, list) or not 1 <= len(names) <= most:
            raise FormError(f"alike: {key} is a list of 1 to {most} fields")
        out = tuple(named(key, n, options) for n in names)
        if len(set(out)) != len(out):
            raise FormError(f"alike: {key}: a field is there twice")
        return out

    def number(key: str, most: int) -> int:
        if type(raw[key]) is not int or not 1 <= raw[key] <= most:
            raise FormError(f"alike: {key} is a number from 1 to {most}")
        return raw[key]

    return Alike(
        several("same", 4, True),
        named("text", raw["text"], False),
        several("answer", 3, False),
        number("days", 3650),
        number("max", 20),
    )


def _not_for(raw: Any) -> tuple[str, ...]:
    """The optional top key ``not_for``: the note types the form is not asked of."""
    if not isinstance(raw, list) or not 1 <= len(raw) <= _NOT_FOR_MAX:
        raise FormError(f"not_for is a list of 1 to {_NOT_FOR_MAX} texts")
    seen: set[str] = set()
    out = []
    for value in raw:
        if not _one_line(value, _WORD_MAX):
            raise FormError(f"not_for: each type is one line of at most {_WORD_MAX} characters")
        if not value or value != value.strip():
            raise FormError("not_for: each type is not empty and is trimmed")
        if value.casefold() in seen:
            raise FormError(f"not_for: {value} is there twice")
        seen.add(value.casefold())
        out.append(value)
    return tuple(out)


def parse(doc: Any) -> Form:
    """The form in ``doc``. A key this server does not know is an error, never silently no rule."""
    if not isinstance(doc, dict) or set(doc) - {"alike", "not_for"} != _TOP_KEYS:
        raise FormError(
            "a form has schema_version, mode, fields, maybe alike and not_for, and nothing else"
        )
    if type(doc["schema_version"]) is not int or doc["schema_version"] != 1:
        raise FormError("schema_version is 1")
    if doc["mode"] not in MODES:
        raise FormError(f"mode is one of {', '.join(MODES)}")
    if not isinstance(doc["fields"], list) or not doc["fields"]:
        raise FormError("fields is a list with at least one field")
    fields: dict[str, Field] = {}
    for raw in doc["fields"]:
        f = _field(raw)
        if f.name in fields:
            raise FormError(f"field {f.name} is there twice")
        fields[f.name] = f
    for f in fields.values():
        for other, values in (f.needed_when or f.needed_unless or {}).items():
            key = "needed_when" if f.needed_when else "needed_unless"
            if other == f.name or other not in fields:
                raise FormError(f"field {f.name}: {key} names no other field: {_shown(other)}")
            options = fields[other].options
            if options is None:
                continue
            if wrong := [v for v in values if v.casefold() not in _folded(options)]:
                raise FormError(f"field {f.name}: {key}: {other} has no option {_shown(wrong[0])}")
    alike = _alike(doc["alike"], fields) if "alike" in doc else None
    not_for = _not_for(doc["not_for"]) if "not_for" in doc else ()
    return Form(doc["mode"], tuple(fields.values()), alike, not_for)


def _no_key_twice(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise FormError("a key is there twice")
    return out


def load(path: str | Path) -> Form:
    """:func:`parse` of the JSON file ``path``; :class:`FormError` names the file and the reason."""
    try:
        text = Path(path).read_text(encoding="utf-8")
        return parse(json.loads(text, object_pairs_hook=_no_key_twice))
    except FormError as exc:
        raise FormError(f"proposal form {path}: {exc}") from None
    except (OSError, ValueError, RecursionError) as exc:
        raise FormError(f"proposal form {path} cannot be read ({type(exc).__name__})") from None
