# SPDX-License-Identifier: Apache-2.0
"""The speech gate (ADR-0059 decision 10): nothing reaches speech except through it.

:class:`Gate` works on whole sentences. It removes the unspeakable tokens of :mod:`.indicators`,
drops list and table markup beyond 3 items, stops at ``max_spoken_words`` per answer and says
whether it removed anything (the caller then appends :data:`ON_SCREEN`). :class:`GatedSpeech` is
the only way text reaches a :class:`Speaker` (the text-to-speech engine of a later step, chosen by
``tts.service``): it holds the engine privately, runs every sentence through the token removal once
more, and hands the engine one sentence at a time, so even text a caller composed by hand is
checked. The gate bounds and does not prove: a model that paraphrases a number gets a few words out.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol

from homelabnext.parley.cancel import Cancel
from homelabnext.parley.indicators import heal, plain_text, scrub

__all__ = [
    "ON_SCREEN",
    "Gate",
    "GateResult",
    "GatedSpeech",
    "Speaker",
    "lead_piece",
    "sentences",
]

ON_SCREEN = "The details are on your screen."
MAX_LIST_ITEMS = 3
_ITEM = re.compile(r"^\s*(?:[-*+•]|\d{1,3}[.)])\s+(.*)$")
_TABLE = re.compile(r"^\s*\|")
_TABLE_RULE = re.compile(r"^[\s|:\-]+$")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+")
# The first piece of an answer is voiced before anything plays, so a long first sentence is a long
# silence (2-4.5 s live, 2026-12-14). It is voiced in two parts at its first clause break (a comma,
# semicolon, colon or dash) when the lead has at least _LEAD_MIN words and at most _LEAD_MAX; the speaker
# voices the rest while the lead plays. Never mid-phrase: a sentence with no such break is said whole.
_CLAUSE_BREAK = re.compile(r"(?<=[,;:])\s+|\s+(?:-|\u2013|\u2014)\s+")
_LEAD_MIN, _LEAD_MAX, _SPLIT_FROM = 3, 12, 9


def lead_piece(sentence: str) -> list[str]:
    """``sentence`` as [lead, rest] at its first clause break, or [sentence] when it is short
    (under ``_SPLIT_FROM`` words) or has no break that leaves a lead of ``_LEAD_MIN``-``_LEAD_MAX`` words."""
    if len(sentence.split()) < _SPLIT_FROM:
        return [sentence]
    for m in _CLAUSE_BREAK.finditer(sentence):
        lead, rest = sentence[: m.start()].strip(), sentence[m.end() :].strip()
        n = len(lead.split())
        if n > _LEAD_MAX:
            break
        if n >= _LEAD_MIN and len(rest.split()) >= _LEAD_MIN:
            return [lead, rest]
    return [sentence]


class Speaker(Protocol):
    """What a text-to-speech engine offers the gate: one sentence of plain text to say."""

    def speak(self, sentence: str) -> None: ...


@dataclass(frozen=True)
class GateResult:
    text: str
    removed: bool  # a token, list item or word was left out


def sentences(text: str) -> list[str]:
    return [s for s in (p.strip() for p in _SENTENCE_END.split(text)) if s]


def _markup(text: str) -> tuple[str, bool]:
    """List and table markup beyond 3 items dropped; the rest made plain sentences."""
    out: list[str] = []
    items = 0
    dropped = False
    for line in text.split("\n"):
        if not line.strip():
            continue
        m = _ITEM.match(line)
        if m or _TABLE.match(line):
            if _TABLE.match(line) and _TABLE_RULE.match(line):
                continue
            items += 1
            if items > MAX_LIST_ITEMS:
                dropped = True
                continue
            body = m.group(1) if m else " ".join(c.strip() for c in line.strip(" |").split("|"))
            out.append(body.strip().rstrip(".,;:") + ".")
        else:
            out.append(line.strip())
    return " ".join(out), dropped


class Gate:
    def __init__(self, max_words: int = 70) -> None:
        self.max_words = max_words

    def answer(self, text: str) -> GateResult:
        """``text`` as it may be spoken: tokens removed, markup beyond 3 items dropped, at most
        ``max_words`` words (whole sentences; a first sentence over the limit is cut)."""
        text, dropped = _markup(heal(plain_text(text)))  # a token split at a line end first
        clean, found = scrub(text, remove=True)
        clean = " ".join(clean.split())
        kept: list[str] = []
        words = 0
        cut = False
        for sentence in sentences(clean):
            n = len(sentence.split())
            if words + n <= self.max_words:
                kept.append(sentence)
                words += n
                continue
            cut = True
            room = self.max_words - words
            if room >= 3:  # the sentence that crosses the limit is cut to what is left
                kept.append(" ".join(sentence.split()[:room]).rstrip(",;:") + ".")
            break
        return GateResult(" ".join(kept), bool(found or dropped or cut))


class GatedSpeech:
    """The only holder of the engine. ``say`` makes each sentence plain once more and hands it on."""

    def __init__(self, speaker: Speaker) -> None:
        self.__speaker = speaker

    def say(self, text: str, cancel: Cancel | None = None) -> int:
        """Say ``text`` one sentence at a time (the first in two at a clause break, :func:`lead_piece`);
        the number of pieces handed to the engine. A
        ``cancel`` that is set (barge-in) ends it before the next sentence."""
        said = 0
        clean, _ = scrub(text, remove=True)  # the whole text first: a token may span a full stop
        for i, sentence in enumerate(sentences(clean)):
            sentence = " ".join(sentence.split())
            # the first sentence in two parts at a clause break: the first sound comes sooner
            for piece in (lead_piece(sentence) if i == 0 else [sentence]) if sentence else []:
                if cancel is not None and cancel.is_set():
                    return said
                self.__speaker.speak(piece)
                said += 1
        return said
