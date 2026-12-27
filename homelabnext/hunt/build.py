# SPDX-License-Identifier: Apache-2.0
"""One threat lead (a row of ``cti.threat_lead``) to one hypothesis card; nothing is stored.

No model is asked.  Technique ids are kept only when the ATT&CK snapshot knows them, the things to
search for are the blue planner's ``observables``, and the lead's free text is cleaned, cut and
quoted."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from homelabnext.detections.attack import KnownIdSnapshot
from homelabnext.lake import blue_planner as bp

from . import model

__all__ = ["MIN_SOURCES", "build_card", "build_cards"]

#: fewer sources than this and the confidence is low, whatever the lead says
MIN_SOURCES = 3
_URL = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{4,300}\Z")
_LEVELS = ("low", "medium", "high")
_MAX_TEXTS = 12
_LISTS = ("attack_techniques", "detection_logic", "telemetry_needed", "source_urls", "cves")
#: lead fields that name nothing to search for (``cves`` and the sources are read on their own)
_NOT_TEXT = frozenset(
    {"lead_id", "category", "cves", "matches_our_stack", "exposure_fix", "source_urls",
     "source_count", "confidence", "coverage", "already_checked", "generated_at", "status",
     # how the lead was picked, made and matched to this site: about the lead, not from it
     "topic_key", "family", "selection_score", "selection_reasons", "stack_matches",
     "inventory_source", "review_state", "ldr_research_id", "ldr_duration_s"}
)  # fmt: skip
#: what a producer writes in the place of a technique id when it has none
_NO_ID = frozenset({"", "-", "none", "(none)", "null", "n/a", "unknown"})
#: the lead's own fields; another field's name is read as a text of the lead too
_LEAD_KEYS = frozenset(
    {"topic", "summary", "attack_techniques", "detection_logic", "telemetry_needed"}
)
_ENTRY_KEYS = frozenset({"behavior", "observable"})
#: a field's name as a producer writes it: no address, path or file, so nothing the lead names
_FIELD_NAME = re.compile(r"[a-z][a-z0-9_]*\Z")
_NUMBER = re.compile(r"[-+]?\d+(?:\.\d+)?%?\Z")
#: the planner reads this much of one text
_PLANNER_CUT = 4000
_SPAN = re.compile(r"`([^`]*)`")
#: what makes a word look like a thing: a digit, an address or path mark, or a leading dash
_THING = re.compile(
    r"[0-9\\/_@=%$|\[\]]|\w[.:]\w|::|^\.[a-z]\w|^[-\u2010-\u2015\u2212]{1,2}\w|\(\.\)|\(dot\)|\{\.\}|\u3002",
    re.IGNORECASE,
)
_NOT_THINGS = frozenset({"e.g", "i.e", "etc"})
_IGNORABLE = re.compile(
    "[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2065\u2800\u3164\ufe00-\ufe0f\uffa0\ufff0-\ufff8"
    "\U000e0000-\U000e0fff]"
)
_MAX_LINES = 60
_MAX_NUMBERS = 20


def _visible(text: str) -> str:
    """``text`` without characters that show as nothing."""
    return "".join(
        c
        for c in text
        if unicodedata.category(c) not in ("Cf", "Co", "Cs") and not _IGNORABLE.match(c)
    )


def _quoted(value: Any) -> str:
    """One quoted line that renders as text: no invisible characters, entity, markup or link."""
    text = _visible(bp.clean(value, 300)).replace("&", "&amp;").replace("`", "'")
    for mark, entity in (("<", "&lt;"), (">", "&gt;"), ("[", "&#91;"), ("]", "&#93;")):
        text = text.replace(mark, entity)
    return "> " + text


def _strings(value: Any) -> list[str]:
    """Every text, number and unexpected key inside ``value``, however deep, without recursion."""
    out: list[str] = []
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            out.append(v)
        elif isinstance(v, int | float) and not isinstance(v, bool):
            out.append(str(v))
        elif isinstance(v, Mapping):
            for k, x in v.items():
                stack.append(x)
                if not _FIELD_NAME.match(str(k)):
                    stack.append(str(k))
        elif isinstance(v, list | tuple):
            stack += v
    return out[::-1]


def _plain_token(token: str) -> str:
    low = token.lower().replace("[.]", ".").replace("hxxp", "http")
    low = re.sub(r"^https?://", "", low).removeprefix("www.")
    return low.rstrip("./")


def _unread(lead: Mapping[str, Any], searched: set[str]) -> list[str]:
    """A line for each thing the lead's texts name that no read searches for: a backticked span, or
    a word that looks like an address, a path, a name with a dot or a switch; one line for all bare
    numbers; and a line for a text the planner cut.  A field's own name is not something named."""
    lines: dict[str, None] = {}
    numbers: dict[str, None] = {}
    for key, value in lead.items():
        if key in _NOT_TEXT:
            continue
        if key == "attack_techniques":
            value = [
                {k: x for k, x in t.items() if k != "technique_id"} if isinstance(t, Mapping) else t
                for t in value or []
            ]
        texts = _strings(value)
        if key not in _LEAD_KEYS:
            texts = [*([] if _FIELD_NAME.match(str(key)) else [str(key)]), *texts] if texts else []
        for text in texts:
            if len(text) > _PLANNER_CUT:
                lines[f"{key}: text past {_PLANNER_CUT} characters was not read"] = None
            text = _visible(unicodedata.normalize("NFKC", text))
            named = [t.strip() for t in _SPAN.findall(text)]
            for word in _SPAN.sub(" ", text).split():
                word = word.strip(",;:!?()\"'{}<>*").rstrip(".")
                if len(word) > 1 and _THING.search(word) and word.lower() not in _NOT_THINGS:
                    named.append(word)
            for name in named:
                if not name or _plain_token(name) in searched:
                    continue
                if _NUMBER.match(name):
                    numbers[name[:20]] = None
                else:
                    lines[f"{bp.clean(name, 80)}: named, not searched for"] = None
    if numbers:
        some = list(numbers)[:_MAX_NUMBERS]
        more = f" and {len(numbers) - len(some)} more" if len(numbers) > len(some) else ""
        lines = {f"bare numbers ({', '.join(some)}{more}): named, not searched for": None, **lines}
    return list(lines)


def _texts(lead: Mapping[str, Any]) -> list[str]:
    raw: list[Any] = []
    for t in lead.get("attack_techniques") or []:
        if isinstance(t, Mapping):
            raw += [t.get("behavior"), t.get("observable")]
    raw += lead.get("detection_logic") or []
    out = dict.fromkeys(_quoted(v) for v in raw if v)
    return [t for t in out if t != "> "][:_MAX_TEXTS]


def _techniques(
    lead: Mapping[str, Any], known: KnownIdSnapshot
) -> tuple[list[str], list[str], list[str]]:
    """The ids to hunt, a line per entry dropped, and those of them that named something."""
    unsearched: dict[str, None] = {}
    kept: dict[str, None] = {}
    dropped: dict[str, None] = {}
    for t in lead.get("attack_techniques") or []:
        raw = t.get("technique_id") if isinstance(t, Mapping) else None
        tid = str(raw or "").strip().upper()
        if isinstance(t, Mapping) and tid.lower() in _NO_ID:
            continue  # it claims no technique; what it describes is read by _unread
        if model._TECHNIQUE.match(tid) and known.knows(tid):
            kept[tid] = None
        else:
            line = f"technique {bp.plain(raw, 20) or '(none)'}: not a known ATT&CK id"
            dropped[line] = None
            unsearched[line] = None
    for tid in list(kept)[model.MAX_TECHNIQUES :]:
        unsearched[f"technique {tid}: past the {model.MAX_TECHNIQUES} a card holds"] = None
    return list(kept)[: model.MAX_TECHNIQUES], list(dropped), list(unsearched)


def _confidence(lead: Mapping[str, Any], urls: Sequence[str]) -> dict[str, Any]:
    said = str(lead.get("confidence") or "").strip().lower()
    level, reasons = (said, []) if said in _LEVELS else ("low", ["the lead states no confidence"])
    count = lead.get("source_count")
    sources = min(count, len(urls)) if type(count) is int else len(urls)
    if sources < MIN_SOURCES:
        level = "low"
        reasons.append(f"{sources} source(s), fewer than {MIN_SOURCES}")
    return {"level": level, "reasons": reasons}


def build_card(
    lead: Mapping[str, Any],
    known: KnownIdSnapshot,
    *,
    ignore_domains: Sequence[str] = (),
    ignore_networks: Sequence[str] = (),
    days: int = model.DEFAULT_DAYS,
) -> tuple[dict[str, Any] | None, str]:
    """``(card, "")``, or ``(None, why there is none)``.  ``coverage`` and ``already_checked`` are
    taken from the lead document when it carries them (they come from the planner's tables)."""
    lead_id = str(lead.get("lead_id") or "")
    if not re.fullmatch(r"[0-9a-f]{8,64}", lead_id):
        return None, "no lead id"
    if lead.get("matches_our_stack") is not True:
        return None, "does not match the stack"
    for key in _LISTS:
        if not isinstance(lead.get(key) or [], list):
            return None, f"malformed: {key} is not a list"
    techniques, dropped, not_hunted = _techniques(lead, known)
    if not techniques:
        return None, "no valid technique"
    found, skipped = bp.observables(
        lead, ignore_domains=ignore_domains, ignore_networks=ignore_networks
    )
    observables = []
    not_hunted += skipped  # whatever the planner left out, the lead named it
    for c in lead.get("cves") or []:
        if str(c).upper() not in {o.value for o in found}:
            line = f"{bp.clean(c, 80)}: not searched for as a CVE id"
            if line not in not_hunted and not any(x.startswith(bp.clean(c, 80)) for x in skipped):
                not_hunted.append(line)
    for o in found:
        if o.kind not in bp.DEFAULT_HUNTS:
            not_hunted.append(f"{bp.clean(o.value, 80)}: no table holds a {o.kind}")
        elif len(o.value) > model.MAX_VALUE:
            not_hunted.append(f"{bp.clean(o.value, 80)}: too long to search for")
        else:
            observables.append({"kind": o.kind, "value": o.value})
    searched = {_plain_token(o["value"]) for o in observables}
    searched |= {t.lower() for t in techniques}
    not_hunted += _unread(lead, searched)
    if len(not_hunted) > _MAX_LINES:
        more = len(not_hunted) - _MAX_LINES
        not_hunted = [*not_hunted[:_MAX_LINES], f"and {more} more"]
    urls = [u for u in (str(u).strip() for u in lead.get("source_urls") or []) if _URL.match(u)]
    urls = list(dict.fromkeys(urls))
    told = lead.get("coverage") if isinstance(lead.get("coverage"), Mapping) else {}
    checked = lead.get("already_checked")
    card = {
        "schema": model.SCHEMA,
        "hypothesis_id": model.hypothesis_id("cti.threat_lead", lead_id),
        "techniques": techniques,
        "what_to_look_for": _texts(lead),
        "source": {"kind": "cti.threat_lead", "lead_id": lead_id, "urls": urls},
        "confidence": _confidence(lead, urls),
        "coverage": {
            t: told[t] if told.get(t) in model.COVERAGE else "unknown" for t in techniques
        },
        "already_checked": (
            {
                "verdict": bp.plain(checked.get("verdict"), 40),
                "hits": checked["hits"] if type(checked.get("hits")) is int else None,
            }
            if isinstance(checked, Mapping)
            else None
        ),
        "plan": model.build_plan(techniques, observables, days),
        "tlp": "amber",
        "dropped": dropped + skipped,
        "not_hunted": not_hunted,
    }
    return model.check_card(card), ""


def build_cards(
    leads: Sequence[Any], known: KnownIdSnapshot, **settings: Any
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """The cards of ``leads`` and, per reason, how many leads made none."""
    return _collect(leads, lambda lead: build_card(lead, known, **settings), "not a lead")


def _collect(
    documents: Sequence[Any], one: Callable[[Mapping[str, Any]], tuple], not_one: str
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    cards: dict[str, dict[str, Any]] = {}
    without: dict[str, int] = {}
    for doc in documents:
        card, why = one(doc) if isinstance(doc, Mapping) else (None, not_one)
        if card is None:
            without[why] = without.get(why, 0) + 1
        else:
            cards.setdefault(card["hypothesis_id"], card)
    return list(cards.values()), without
