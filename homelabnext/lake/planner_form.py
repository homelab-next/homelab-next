# SPDX-License-Identifier: Apache-2.0
"""The fields of the site's proposal form (docs/mcp.md, "A form for proposals") on a planner's note.

The planner writes its notes itself, so nobody asks it for the form. What it writes in each field is
site data, in ``proposals.form`` of its settings::

    form:
      file: /etc/example/proposal-form.json        the form, as the vault tool server reads it
      asks: {fix: {action: update, thing: "{product} on {asset}", from: "{reach|from}"}, ...}
      words: {from: {internet: outside, cross_vlan: inside}}

``asks`` has the fields for each decision a note can ask for (``blue_planner.DECISIONS``); a note
carries those of its first one. ``{name}`` is a value of the case (``blue_planner.PLACES``),
``{name|table}`` the word that ``words.table`` has for it, ``{name,other|table}`` that of the first
one with a word. Without a word a field with a list says ``unknown`` and why.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from homelabnext import proposal_form

from .blue_planner import DECISIONS, PLACES, clean

#: the front matter the planner writes itself, besides what the form reserves
_OWN = ("case_id", "lead_id", "verdict", "outcomes", "shadow", "tlp")
_PLACE = re.compile(r"\{([a-z_]+(?:,[a-z_]+)*)(?:\|([a-z_]+))?\}")


class PlannerFormError(ValueError):
    """``proposals.form`` is not usable; the message says where."""


@dataclass(frozen=True)
class NoteForm:
    form: proposal_form.Form
    asks: Mapping[str, Mapping[str, str]]
    words: Mapping[str, Mapping[str, str]]

    def fields(self, decision: str, places: Mapping[str, str]) -> tuple[dict[str, str], list[str]]:
        """The fields of a note that asks for ``decision``, and what the form finds wrong with them.
        A field that comes out empty is left out."""
        listed = {f.name: f for f in self.form.fields}
        out: dict[str, str] = {}
        for name, template in (self.asks.get(decision) or {}).items():
            lacking: list[str] = []
            text = clean(self._fill(template, places, lacking), self.form.limit(name))
            field = listed.get(name)  # None: the reason (gap_...) of a field with a list
            if field and field.options is not None and lacking:
                out[name] = proposal_form.UNKNOWN
                out[proposal_form.GAP + name] = clean(lacking[0], proposal_form.TEXT_MAX)
                continue
            if field and field.max_words is not None:
                text = " ".join(text.split()[: field.max_words])
            if text:
                out[name] = text
        return out, self.form.problems(out)

    def _fill(self, template: str, places: Mapping[str, str], lacking: list[str]) -> str:
        def put(m: re.Match[str]) -> str:
            names = m[1].split(",")
            if m[2] is None:
                return next((places[n] for n in names if places.get(n)), "")
            table = self.words[m[2]]
            for n in names:
                if (word := table.get(places.get(n, ""))) is not None:
                    return word
            said = ", ".join(f"{n} {places.get(n) or 'not recorded'}" for n in names)
            lacking.append(f"no word for {said}")
            return proposal_form.UNKNOWN

        return _PLACE.sub(put, template)


def _texts(raw: Any, what: str) -> dict[str, dict[str, str]]:
    if not isinstance(raw, dict):
        raise PlannerFormError(f"{what} is a mapping")
    for name, inner in raw.items():
        if not isinstance(inner, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in inner.items()
        ):
            raise PlannerFormError(f"{what}.{name} maps texts to texts")
    return raw


def load(raw: Any) -> NoteForm:
    """``proposals.form`` of the settings: every name in it is checked, so that a wrong one stops the
    run and is not found in a note."""
    if not isinstance(raw, dict) or set(raw) - {"words"} != {"file", "asks"}:
        raise PlannerFormError("proposals.form has file, asks, maybe words, and nothing else")
    try:
        form = proposal_form.load(str(raw["file"]))
    except proposal_form.FormError as exc:
        raise PlannerFormError(f"proposals.form: {exc}") from None
    words = _texts(raw.get("words") or {}, "proposals.form.words")
    asks = _texts(raw["asks"], "proposals.form.asks")
    if wrong := sorted(set(asks) - set(DECISIONS)):
        raise PlannerFormError(f"proposals.form.asks: {wrong[0]} is none of {', '.join(DECISIONS)}")
    names = set(form.names())
    if taken := sorted(names & set(_OWN)):
        raise PlannerFormError(f"proposals.form: the planner writes {taken[0]} itself")
    for decision, fields in asks.items():
        for name, template in fields.items():
            where = f"proposals.form.asks.{decision}.{name}"
            if name not in names:
                raise PlannerFormError(f"{where}: the form has no such field")
            if re.search(r"[{}]", _PLACE.sub("", template)):
                raise PlannerFormError(f"{where}: write a value as {{name}} or {{name|table}}")
            for several, table in _PLACE.findall(template):
                if wrong := [p for p in several.split(",") if p not in PLACES]:
                    raise PlannerFormError(f"{where}: no value is called {wrong[0]}")
                if table and table not in words:
                    raise PlannerFormError(f"{where}: words has no table {table}")
    return NoteForm(form, asks, words)
