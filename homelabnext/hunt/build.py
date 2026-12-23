# SPDX-License-Identifier: Apache-2.0
"""One threat lead (a row of ``cti.threat_lead``) to one hypothesis card; nothing is stored.

No model is asked.  Technique ids are kept only when the ATT&CK snapshot knows them, the things to
search for are the blue planner's ``observables``, and the lead's free text is cleaned, cut and
quoted."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Mapping, Sequence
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
#: how the planner words the one thing it leaves out that a hunt would have searched for
_PAST_LIMIT = "past the per-case limit, not hunted"


def _quoted(value: Any) -> str:
    """One quoted line that renders as text: no invisible characters, markup, image or link."""
    text = "".join(c for c in bp.clean(value, 300) if unicodedata.category(c) != "Cf")
    text = text.replace("`", "'").replace("<", "&lt;").replace(">", "&gt;")
    return "> " + text.replace("![", "! [").replace("](", "] (")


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
        if model._TECHNIQUE.match(tid) and known.knows(tid):
            kept[tid] = None
        else:
            line = f"technique {bp.plain(raw, 20) or '(none)'}: not a known ATT&CK id"
            dropped[line] = None
            if tid:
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
    not_hunted += [line for line in skipped if line.endswith(_PAST_LIMIT)]
    for o in found:
        if o.kind not in bp.DEFAULT_HUNTS:
            not_hunted.append(f"{bp.clean(o.value, 80)}: no table holds a {o.kind}")
        elif len(o.value) > model.MAX_VALUE:
            not_hunted.append(f"{bp.clean(o.value, 80)}: too long to search for")
        else:
            observables.append({"kind": o.kind, "value": o.value})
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
    cards: dict[str, dict[str, Any]] = {}
    without: dict[str, int] = {}
    for lead in leads:
        card, why = (
            build_card(lead, known, **settings)
            if isinstance(lead, Mapping)
            else (None, "not a lead")
        )
        if card is None:
            without[why] = without.get(why, 0) + 1
        else:
            cards.setdefault(card["hypothesis_id"], card)
    return list(cards.values()), without
