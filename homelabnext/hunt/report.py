# SPDX-License-Identifier: Apache-2.0
"""One research report (a ``hnx-cti-research/1`` record) to one hypothesis card; nothing is stored.

No model is asked.  A report is untrusted text a model wrote from web pages, and nobody has
reviewed it.  A technique is taken only from a sentence that also cites a page: its id has to be in
the ATT&CK snapshot and the page in the report's own source list.  The record states no confidence,
so a card's is always ``low``.  Nothing named in the text is searched for: a hunt of such a card
reads the findings tagged with its techniques."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from homelabnext.detections.attack import KnownIdSnapshot
from homelabnext.lake import blue_planner as bp

from . import build, model

__all__ = ["KIND", "SCHEMA_IN", "build_report_card", "build_report_cards", "cited_sentences"]

#: the card's ``source.kind``; its ``lead_id`` is the report's run id
KIND = "cti.research_report"
SCHEMA_IN = "hnx-cti-research/1"
_RUN_ID = re.compile(r"[0-9a-f]{8,64}\Z")
_JOB = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T")
#: a card is amber, so a report marked higher than that gives none
_TLP = ("clear", "green", "amber")
_TECHNIQUE = re.compile(r"(?<![A-Za-z0-9.])T\d{4}(?:\.\d{3})?(?![A-Za-z0-9])")
_HEADING = re.compile(r"^(#{1,6})\s+")
_SOURCES_HEAD = re.compile(
    r"^\s*(#{1,6}\s*)?[*_]*\s*(?:\d+\.\s*)?(?:sources|references|bibliography|citations|works cited)"
    r"(?:\s+(?:cited|consulted|used))?(?:\s*\([^)]*\))?\s*:?\s*[*_]*\s*:?\s*#*\s*$",
    re.IGNORECASE,
)
#: the research service appends its list under this heading: "[1, 3] Title" and "URL: <address>"
_APPENDED = re.compile(r"^## Sources\b", re.MULTILINE)
_ENTRY = re.compile(r"^\[([\d, ]+)\][^\n]*\n[ \t]*URL:[ \t]*(\S+)", re.MULTILINE)
#: [1], [1, 3], [1-3], the same in lenticular brackets, and a link written right after it
_CITATION = re.compile(r"\[?[\[\u3010](\d+(?:\s*[,\u2013-]\s*\d+)*)[\]\u3011]\]?(?:\([^()\s]*\))?")
#: citations written after a full stop belong to the sentence before it
_TRAILING = re.compile(
    r"((?<![.!?])[.!?]{1,3}[\"\u201d*)]{0,3})"
    r"((?:\s*\[?[\[\u3010]\d[\d\s,\u2013-]*[\]\u3011]\]?(?:\([^()\s]*\))?)+)(?=\s|$|[.!?])"
)
#: every stop before a space ends a sentence, also one after "e.g.": a sentence cut short loses its
#: citation and gives no card, one cut late would take the next sentence's citation for its own
_SENTENCE_END = re.compile(r"\n\s*|(?<=[.!?])[\"\u201d*)]{0,3}\s+")
_MAX_URLS = 20
_MAX_HEAD = 200
_ATTACK_SITE = re.compile(r"https?://attack\.mitre\.org(?::\d+)?(?:[/?#]|\Z)")


def _prose(text: str) -> str:
    """``text`` without its source lists, whose titles name techniques the report never does."""
    kept, skipped = [], 0
    for line in text.splitlines():
        # one space between words first: a run of spaces would cost the pattern minutes
        head = " ".join(line.split())
        if m := _SOURCES_HEAD.match(head) if len(head) <= _MAX_HEAD else None:
            skipped = len((m.group(1) or "").strip()) or 6
        elif skipped and (h := _HEADING.match(line)) and len(h.group(1)) <= skipped:
            skipped = 0
        if not skipped:
            kept.append(line)
    return "\n".join(kept)


def _pages(text: str) -> dict[int, str]:
    """``{citation number: its address}`` from the last appended source list."""
    starts = [m.start() for m in _APPENDED.finditer(text)]
    out: dict[int, str] = {}
    for numbers, url in _ENTRY.findall(text[starts[-1] :] if starts else ""):
        for n in re.findall(r"\d+", numbers):
            out[int(n)] = url
    return out


def _numbers(citation: str) -> list[int]:
    out: list[int] = []
    for part in citation.split(","):
        found = [int(n) for n in re.findall(r"\d{1,6}", part)]
        if len(found) == 2 and 0 < found[1] - found[0] <= 100:
            found = list(range(found[0], found[1] + 1))
        out += found
    return out


def cited_sentences(record: Mapping[str, Any]) -> list[tuple[str, list[str], str]]:
    """``(sentence without its citations, the pages it cites, technique id)`` for every technique id
    in a sentence of the report's text.  A page counts when the sentence's citation number leads to
    it in the appended source list and the record's ``sources`` hold it too; no page: ``[]``."""
    text = str(record.get("report") or "")
    listed = {
        str(s.get("url")) for s in record.get("sources") or [] if isinstance(s, Mapping)
    }  # the driver's own list of what the report cites
    pages = _pages(text)
    out = []
    for line in _prose(text).splitlines():
        for sentence in _SENTENCE_END.split(_TRAILING.sub(r"\2\1\n", line)):
            # an id in an address is not a statement
            techniques = _TECHNIQUE.findall(re.sub(r"https?://[^\s\])]+", " ", sentence))
            if not techniques:
                continue
            urls = dict.fromkeys(
                url
                for citation in _CITATION.findall(sentence)
                for n in _numbers(citation)
                if (url := pages.get(n)) and url in listed and build._URL.match(url)
            )
            words = " ".join(_CITATION.sub("", sentence).replace("**", "").split())
            words = re.sub(r" (?=[.,;:!?])", "", words).lstrip("-* ")
            out += [(words, list(urls), t) for t in dict.fromkeys(techniques)]
    return out


def build_report_card(
    record: Mapping[str, Any], known: KnownIdSnapshot, *, days: int = model.DEFAULT_DAYS
) -> tuple[dict[str, Any] | None, str]:
    """``(card, "")``, or ``(None, why there is none)``.  The reasons are fixed words: nothing of
    the report is in them."""
    if record.get("schema") != SCHEMA_IN:
        return None, "not a report record"
    if record.get("status") != "ok":
        return None, "the run did not end ok"
    run_id, job = str(record.get("run_id") or ""), str(record.get("job") or "")
    finished = str(record.get("finished") or "")
    if not (_RUN_ID.match(run_id) and _JOB.match(job) and _DATE.match(finished)):
        return None, "no usable run id, job or date"
    if record.get("tlp") not in _TLP:
        return None, "marked above amber"
    if not isinstance(record.get("report"), str) or not isinstance(record.get("sources"), list):
        return None, "not a report record"
    found = cited_sentences(record)
    if not found:
        return None, "no technique id in the text"
    if not any(known.knows(t) for _, _, t in found):
        return None, "no known technique id"
    kept: dict[str, None] = {}
    urls: dict[str, None] = {}
    texts: dict[str, None] = {}
    for words, pages, technique in found:
        if known.knows(technique) and pages:
            kept[technique] = None
            urls.update(dict.fromkeys(pages))
            texts[build._quoted(words)] = None
    if not kept:
        return None, "no technique in a sentence that cites a listed page"
    techniques = list(kept)[: model.MAX_TECHNIQUES]
    dropped = [
        f"technique {bp.plain(t, 20)}: "
        + ("no listed page in its sentence" if known.knows(t) else "not a known ATT&CK id")
        for t in dict.fromkeys(t for _, _, t in found)
        if t not in kept
    ]
    pages = list(urls)[:_MAX_URLS]
    reasons = [
        "the report states no confidence",
        "from an unreviewed report: a model wrote it from public pages",
    ]
    if all(_ATTACK_SITE.match(u) for u in pages):
        reasons.append(
            "every cited page is from MITRE ATT&CK itself: that this technique is being used "
            "is the report's own claim"
        )
    not_hunted = [
        "the report's words: only findings tagged with the technique are read, nothing else it "
        "names is searched for"
    ]
    not_hunted += [
        f"technique {t}: past the {model.MAX_TECHNIQUES} a card holds"
        for t in list(kept)[model.MAX_TECHNIQUES :]
    ]
    card = {
        "schema": model.SCHEMA,
        "hypothesis_id": model.hypothesis_id(KIND, run_id),
        "techniques": techniques,
        "what_to_look_for": list(texts)[: build._MAX_TEXTS],
        "source": {
            "kind": KIND,
            "lead_id": run_id,
            "job": job,
            "date": finished[:10],
            "urls": pages,
        },
        "confidence": {"level": "low", "reasons": reasons},
        "coverage": dict.fromkeys(techniques, "unknown"),
        "already_checked": None,
        "plan": model.build_plan(techniques, [], days),
        "tlp": "amber",
        "dropped": dropped[: build._MAX_LINES],
        "not_hunted": not_hunted,
    }
    return model.check_card(card), ""


def build_report_cards(
    records: Sequence[Any], known: KnownIdSnapshot, *, days: int = model.DEFAULT_DAYS
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """The cards of ``records`` and, per reason, how many reports made none."""
    return build._collect(
        records, lambda r: build_report_card(r, known, days=days), "not a report record"
    )
