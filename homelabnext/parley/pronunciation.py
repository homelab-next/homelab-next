# SPDX-License-Identifier: Apache-2.0
"""A site pronunciation list, applied only to the text handed to the voice.

The speech engine has no phoneme or SSML input, so respelling in plain text is the only lever. The
screen keeps the text as written; :class:`RespellingSynthesizer` changes only the string a sentence
is made from, and every spoken sentence (fixed ones included) reaches the engine through it.

The rules come from an optional site YAML file (``pronunciation_file`` in the settings), all keys
optional and checked strictly (no site-supplied pattern exists, only literals)::

    letters: {A: Ay, B: Bee}      # the spoken name of a letter: the LAST letter of a spelled word
    lead: {A: Ay}                 # an override for the leading letters; others stay bare capitals
    spell: [ABC, XYZQ]              # whole-word initialisms: "ABC" -> "Ay B See"
    designators:                    # a prefix immediately followed by digits, e.g. ZZ123
      - {prefix: ZZ, digits: number}    # "ZZ 123" (the digits unchanged)
      - {prefix: QQ, digits: each}      # "QQ one two three"
    words: {Foo&Bar: "Foo and Bar"}     # whole-token respellings; {spell:XY} expands to XY spelled
    replace:                        # a built-in kind (cve, ipv4) said as a fixed phrase
      - {kind: cve, say: digits}    # "C V E 2024 one two three four" (or any plain phrase)
      - {kind: ipv4, say: "a remote server"}

Rules apply in the order designators, replace, spell, words, each to the whole sentence, so a later
rule sees the earlier one's output. Matching is whole-token and case-sensitive: a token is not
matched next to a letter, digit, ``&`` or an inner hyphen (``\\b`` is wrong for ``Foo&Bar``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from homelabnext.parley.speech import Synthesizer

__all__ = [
    "IDENTITY",
    "Pronunciation",
    "PronunciationError",
    "RespellingSynthesizer",
    "load_pronunciation",
    "parse_pronunciation",
]

MAX_ENTRIES = 500
MAX_TEXT = 80
MAX_TOKEN = 40
_UPPER = re.compile(r"[A-Z]")
_INITIALISM = re.compile(r"[A-Z]{1,8}")
_SPELL_REF = re.compile(r"\{spell:([A-Z]{1,8})\}")
_KEYS = {"letters", "lead", "spell", "designators", "words", "replace"}
_DIGIT_WORDS = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine")
# a token must not touch a letter, a digit, "&" or an inner hyphen ("X-ABC", "ABC-ish")
_BEFORE = r"(?<![\w&])(?<!\w-)"
_AFTER = r"(?![\w&])(?!-\w)"
_CVE = re.compile(_BEFORE + r"CVE-(\d{4})-(\d{4,7})" + _AFTER)
_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4 = re.compile(rf"(?<![\w.])(?:{_OCTET}\.){{3}}{_OCTET}(?!\w|\.\d)")
_KINDS = ("cve", "ipv4")


class PronunciationError(ValueError):
    """The pronunciation file is not the closed shape. A message names the key, never a value."""


def _each(digits: str) -> str:
    return " ".join(_DIGIT_WORDS[int(c)] for c in digits)


def _wrap(alternatives: list[str]) -> re.Pattern[str]:
    alts = "|".join(re.escape(a) for a in sorted(alternatives, key=len, reverse=True))
    return re.compile(f"{_BEFORE}(?:{alts}){_AFTER}")


class Pronunciation:
    """The checked rules; :meth:`apply` respells a sentence. Built by :func:`parse_pronunciation`."""

    def __init__(
        self,
        letters: Mapping[str, str],
        lead: Mapping[str, str],
        spell: tuple[str, ...],
        designators: tuple[tuple[str, str], ...],
        words: Mapping[str, str],
        replace: Mapping[str, str],
    ) -> None:
        self._letters, self._lead = dict(letters), dict(lead)
        self._replace = dict(replace)
        self._designators = [
            (re.compile(f"{_BEFORE}{re.escape(p)}(\\d+){_AFTER}"), self.spelled(p), how)
            for p, how in designators
        ]
        self._spell = _wrap(list(spell)) if spell else None
        self._words = {
            k: _SPELL_REF.sub(lambda m: self.spelled(m.group(1)), v) for k, v in words.items()
        }
        self._words_re = _wrap(list(self._words)) if self._words else None
        self.empty = not (self._designators or self._replace or self._spell or self._words)

    def spelled(self, word: str) -> str:
        """``ABC`` as ``Ay B See``: leading letters by ``lead`` (else bare), the last by ``letters``."""
        last = self._letters.get(word[-1], word[-1])
        return " ".join([*(self._lead.get(c, c) for c in word[:-1]), last])

    def apply(self, text: str) -> str:
        if self.empty:
            return text
        for pattern, prefix, how in self._designators:
            text = pattern.sub(
                lambda m, p=prefix, h=how: (
                    f"{p} {m.group(1) if h == 'number' else _each(m.group(1))}"
                ),
                text,
            )
        if "cve" in self._replace:
            say = self._replace["cve"]
            text = _CVE.sub(
                lambda m: (
                    f"{self.spelled('CVE')} {m.group(1)} {_each(m.group(2))}"
                    if say == "digits"
                    else say
                ),
                text,
            )
        if "ipv4" in self._replace:
            say = self._replace["ipv4"]
            text = _IPV4.sub(lambda _m: say, text)
        if self._spell is not None:
            text = self._spell.sub(lambda m: self.spelled(m.group(0)), text)
        if self._words_re is not None:
            text = self._words_re.sub(lambda m: self._words[m.group(0)], text)
        return text


IDENTITY = Pronunciation({}, {}, (), (), {}, {})


def _fail(what: str, need: str) -> PronunciationError:
    return PronunciationError(f"pronunciation: {what} is {need}")


def _plain(what: str, value: Any) -> str:
    if not (isinstance(value, str) and 0 < len(value) <= MAX_TEXT and value.isprintable()):
        raise _fail(what, f"plain printable text of 1 to {MAX_TEXT} characters")
    return value


def _section(doc: Mapping[str, Any], key: str, kind: type) -> Any:
    value = doc.get(key, kind())
    if not isinstance(value, kind) or len(value) > MAX_ENTRIES:
        raise _fail(key, f"a {kind.__name__} of at most {MAX_ENTRIES} entries")
    return value


def _letters(doc: Mapping[str, Any], key: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for k, v in _section(doc, key, dict).items():
        if not (isinstance(k, str) and _UPPER.fullmatch(k)):
            raise _fail(f"a {key} key", "one capital letter A to Z")
        out[k] = _plain(f"{key}.{k}", v)
    return out


def parse_pronunciation(doc: Any) -> Pronunciation:
    """The rules of a loaded file; ``None`` or an empty mapping changes nothing."""
    if doc is None:
        return IDENTITY
    if not isinstance(doc, Mapping):
        raise _fail("the file", "a mapping")
    if unknown := sorted(str(k)[:40] for k in set(doc) - _KEYS):
        raise PronunciationError(f"pronunciation: unknown key(s): {unknown}")
    letters, lead = _letters(doc, "letters"), _letters(doc, "lead")
    spell = _section(doc, "spell", list)
    for item in spell:
        if not (isinstance(item, str) and _INITIALISM.fullmatch(item)):
            raise _fail("a spell entry", "1 to 8 capital letters")
    designators: list[tuple[str, str]] = []
    for item in _section(doc, "designators", list):
        if not (isinstance(item, Mapping) and set(item) == {"prefix", "digits"}):
            raise _fail("a designators entry", "a mapping of prefix and digits")
        prefix, how = item["prefix"], item["digits"]
        if not (isinstance(prefix, str) and _INITIALISM.fullmatch(prefix)):
            raise _fail("designators.prefix", "1 to 8 capital letters")
        if how not in ("number", "each"):
            raise _fail("designators.digits", "number or each")
        if any(prefix == p for p, _ in designators):
            raise _fail("designators.prefix", "not repeated")
        designators.append((prefix, how))
    words: dict[str, str] = {}
    for k, v in _section(doc, "words", dict).items():
        if not (
            isinstance(k, str)
            and 0 < len(k) <= MAX_TOKEN
            and k.isprintable()
            and k.strip() == k
            and " " not in k
        ):
            raise _fail("a words key", f"one printable token of at most {MAX_TOKEN} characters")
        words[k] = _plain(f"words.{k[:20]}", v)
        if "{" in (rest := _SPELL_REF.sub("", words[k])) or "}" in rest:
            raise _fail(f"words.{k[:20]}", "text with well-formed {spell:XY} references")
    replace: dict[str, str] = {}
    for item in _section(doc, "replace", list):
        if not (isinstance(item, Mapping) and set(item) == {"kind", "say"}):
            raise _fail("a replace entry", "a mapping of kind and say")
        kind = item["kind"]
        if kind not in _KINDS or kind in replace:
            raise _fail("replace.kind", f"one of {', '.join(_KINDS)}, once")
        say = _plain(f"replace.{kind}", item["say"])
        replace[kind] = say
    return Pronunciation(letters, lead, tuple(spell), tuple(designators), words, replace)


def load_pronunciation(path: str | Path) -> Pronunciation:
    """The rules in the YAML file at ``path`` (an empty file changes nothing); the error never
    holds the file's content."""
    import yaml

    from homelabnext._yaml import safe_load

    try:
        doc = safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise PronunciationError(f"{path} cannot be read as YAML ({type(exc).__name__})") from None
    return parse_pronunciation(doc)


class RespellingSynthesizer:
    """A :class:`Synthesizer` that makes each sentence from its respelling. The one place the
    list is applied: whatever the speech gate hands the voice passes through here."""

    def __init__(self, inner: Synthesizer, rules: Pronunciation) -> None:
        self._inner, self._rules = inner, rules

    def __repr__(self) -> str:
        return "RespellingSynthesizer(<speech service>)"

    def synthesize(self, sentence: str) -> bytes:
        return self._inner.synthesize(self._rules.apply(sentence))
