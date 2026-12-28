# SPDX-License-Identifier: Apache-2.0
"""Mask credentials in text before a model sees it (PRJ-083): a pure function over one shared list.

The list is data, ``credential_patterns.json`` beside this module: values of keys named like
``password``, ``token`` or ``authorization`` (JSON, YAML, ``key=value``, HTTP headers), secrets that
are recognisable by shape (JWTs, private key blocks, AWS access key ids, GitHub, Slack and provider
keys, bearer tokens) and the password in ``scheme://user:password@host``. A credential becomes
``[redacted credential]``; keys and structure stay. The list's ``keep_matches`` are the exceptions: a
command path after the sudo tag ``NOPASSWD:`` is not a password. The result is the masked text and a count: the
count is the only thing to log, never a value.

The gateway (``orchestrator/internal/credmask``, the one point every agent model call passes)
applies the same list in Go, from a byte-identical copy of the file. This module is the reference
for Python callers and the other half of the shared test vectors
(``conformance/fixtures/credential_mask_vectors.json``). Unlike the prompt screener
(:mod:`homelabnext.agent.screen`, typed labels, PII) and the prompt check (:mod:`homelabnext.prompt_egress`,
refuses) this one changes nothing but credentials and never refuses.
"""

from __future__ import annotations

import json
import re
from array import array
from collections.abc import Iterator
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

_KEY_PREFIX = r"[A-Za-z0-9_.-]{0,48}"

#: Where Python's reading of the list can differ from the gateway's: a letter, digit or space outside
#: ASCII (``\b``, ``\s``), and the control characters Python alone takes for spaces.
_READ_APART = re.compile(r"[\x0b\x1c-\x1f]|(?![\x00-\x7f])[\w\s]")
#: The list reads as it does in Go when compiled with ``re.ASCII``, after two replacements of one
#: character for one. Those controls are no space in Go: always replaced. The long s and the Kelvin
#: sign fold to ``s`` and ``k`` there but are no letter to ``\b``: read once as they are, once folded.
_NO_SPACE_IN_GO = str.maketrans(dict.fromkeys("\x0b\x1c\x1d\x1e\x1f", "\x01"))
_FOLDED_IN_GO = str.maketrans({"\u017f": "s", "\u212a": "k"})


@dataclass(frozen=True)
class _Pattern:
    id: str
    regex: re.Pattern[str]
    group: str | int
    #: ``(end, regex)``: behind the last match of ``end``, ``regex`` matches what the pattern does
    unclosed: tuple[re.Pattern[str], re.Pattern[str]] | None = None

    def matches(self, s: str) -> Iterator[re.Match[str]]:
        """``regex.finditer(s)``, in time that grows with the text's length for a block too: with no
        end behind it, ``regex`` would search the whole rest of the text from every opening."""
        if self.unclosed is None:
            yield from self.regex.finditer(s)
            return
        end, short = self.unclosed
        last = max((m.start() for m in end.finditer(s)), default=-1)
        pos = 0
        while m := short.search(s, pos):
            if m.start() < last:
                m = self.regex.match(s, m.start()) or m
            yield m
            pos = m.end()


class Masker:
    """The pattern list, compiled. Build one from the file's text, or use :func:`default`."""

    def __init__(self, data: str | bytes) -> None:
        doc = json.loads(data)
        if (
            doc.get("version") != 1
            or not doc.get("replacement")
            or not doc.get("key_names")
            or not doc.get("patterns")
        ):
            raise ValueError(
                "the pattern file is not version 1 with a replacement, key names and patterns"
            )
        self.replacement: str = doc["replacement"]
        names = "(?:" + "|".join(doc["key_names"]) + ")"
        self._key_re = re.compile(rf"(?i)^{_KEY_PREFIX}{names}$")
        self._keep = {v.lower() for v in doc.get("keep_values", [])}
        # whole matches that are no credential (a sudo tag and its command); "next" is what the match
        # holds of a following line written as an escape, and must name no key
        self._keep_matches = tuple(re.compile(r) for r in doc.get("keep_matches", []))
        self._names_re = re.compile("(?i)" + names)

        def compiled(flags: int) -> tuple[_Pattern, ...]:
            return tuple(
                _Pattern(
                    p["id"],
                    re.compile(p["regex"].replace("{key}", _KEY_PREFIX + names), flags),
                    p.get("group", 0),
                    (
                        re.compile(p["unclosed"]["end"], flags),
                        re.compile(p["unclosed"]["regex"], flags),
                    )
                    if "unclosed" in p
                    else None,
                )
                for p in doc["patterns"]
            )

        self._patterns = compiled(0)
        self._as_go = compiled(re.ASCII)

    def _leave_alone(self, value: str) -> bool:
        trimmed = value.strip().strip("\"'")
        return not trimmed or trimmed.lower() in self._keep or self.replacement in value

    def _keep_match(self, matched: str) -> bool:
        for r in self._keep_matches:
            m = r.fullmatch(matched)
            if m and not self._names_re.search(m.groupdict().get("next") or ""):
                return True
        return False

    def text(self, s: str) -> tuple[str, int]:
        """``s`` with every credential replaced, and how many replacements were made (one for
        credentials that lie in one another)."""
        merged: list[tuple[int, int]] = []
        spans = self._find(self._patterns, s)
        # a text that Python and Go could read differently is read more than one way, and what any
        # reading finds is replaced
        if _READ_APART.search(s):
            as_go = s.translate(_NO_SPACE_IN_GO)
            for read in dict.fromkeys((as_go, as_go.translate(_FOLDED_IN_GO))):  # once if one
                spans += self._find(self._as_go, read)
        for lo, hi in sorted(spans):
            if merged and lo < merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
            else:
                merged.append((lo, hi))
        out, last = [], 0
        for lo, hi in merged:
            out += (s[last:lo], self.replacement)
            last = hi
        return "".join(out) + s[last:], len(merged)

    def _hits(self, p: _Pattern, s: str) -> Iterator[tuple[int, int]]:
        for m in p.matches(s):
            lo, hi = m.span(p.group)
            if lo >= 0 and not self._leave_alone(s[lo:hi]) and not self._keep_match(m.group(0)):
                yield lo, hi

    def _find(self, patterns: tuple[_Pattern, ...], given: str) -> list[tuple[int, int]]:
        """The places of ``given`` to mask. Each pattern reads the text twice over: with the finds of
        the patterns before it replaced, and as it was given. The second reading is what keeps a
        credential that lies inside another one's value: the replaced text would end that value, or
        make it look masked already."""
        spans: list[tuple[int, int]] = []
        s = given
        # once something is replaced: each character's place in ``given``, -1 for a replacement's
        at: array[int] | None = None
        for p in patterns:
            if at is not None:
                spans.extend(self._hits(p, given))
            hits = list(self._hits(p, s))
            if not hits:
                continue
            if at is None:
                at = array("i", range(len(s)))
            out: list[str] = []
            moved = array("i")
            last = 0
            for lo, hi in hits:
                if places := [i for i in at[lo:hi] if i >= 0]:
                    spans.append((places[0], places[-1] + 1))
                out += (s[last:lo], self.replacement)
                moved += at[last:lo]
                moved += array("i", [-1]) * len(self.replacement)
                last = hi
            s = "".join(out) + s[last:]
            at = moved + at[last:]
        return spans

    def value(self, v: Any, key: str = "") -> tuple[Any, int]:
        """A decoded JSON value masked: a string under a credential-named key is replaced whole,
        every other string is masked as text; keys, numbers and structure are kept."""
        if isinstance(v, str):
            if key and self._key_re.match(key):
                return (v, 0) if self._leave_alone(v) else (self.replacement, 1)
            return self.text(v)
        if isinstance(v, list):
            pairs = [self.value(e) for e in v]
            return [p[0] for p in pairs], sum(p[1] for p in pairs)
        if isinstance(v, dict):
            masked = {k: self.value(e, k) for k, e in v.items()}
            return {k: p[0] for k, p in masked.items()}, sum(p[1] for p in masked.values())
        return v, 0


@cache
def default() -> Masker:
    """The Masker of the shared pattern list."""
    return Masker((resources.files("homelabnext") / "credential_patterns.json").read_text("utf-8"))


def mask_text(s: str) -> tuple[str, int]:
    """``(masked text, number of credentials masked)`` by the shared list."""
    return default().text(s)


def mask_value(v: Any) -> tuple[Any, int]:
    """:meth:`Masker.value` by the shared list."""
    return default().value(v)


__all__ = ["Masker", "default", "mask_text", "mask_value"]
