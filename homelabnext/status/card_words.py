# SPDX-License-Identifier: Apache-2.0
"""What a card of the start page says: one plain sentence (docs/status.md, "Start page").  The
full text, the evidence and the id stay on the reading's own page and in the card's title.

A site writes the sentences: ``words.sources.<source>.red`` of views.yml, by item (``*`` for every
item of the source), each one form or a list of forms.  The first form whose placeholders can all
be filled from the reading, and that then fits a card, is taken.  A form may also be a mapping:
``say`` the sentence, ``has`` a fixed piece of text the evidence must contain for it to be said,
``read`` a piece of an alarm's summary with the placeholders where their values stand."""

from __future__ import annotations

import re
from collections.abc import Collection, Mapping, Sequence
from typing import Any

from . import hud_words as W
from .mapping import _MEASURED, _holds

__all__ = [
    "CUT",
    "SHORT",
    "alarm_words",
    "ended",
    "failed_line",
    "fill",
    "fit",
    "found_count",
    "listed",
    "number_words",
    "said_of",
    "trial_words",
    "unmeasured_words",
    "without_machines",
]

#: two lines of a card
SHORT = 110
NOT_SO = "Not so right now: "
_HOLE = re.compile(r"\{([a-z_]+)\}")
_EQ_ZERO = re.compile(r"= ([0-9]+)(?:\.0+)? \(want eq 0(?:\.0+)?\)$")
_LEADING = re.compile(r"(?:[a-z ]+: )?([0-9]+)(?![\w.,:%-])")
_MORE = re.compile(r",? and ([0-9]+) more$")
#: one name of a list: no spaces, figures with units or values
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.@-]*")
#: ``project-project-part-1``, a compose container whose service repeats its project's name
_COMPOSE = re.compile(r"([a-z0-9]+)-(\1(?:-[a-z0-9_-]+?)?)-[0-9]+")
#: a mapper cuts a summary here (:data:`.mapping.MAX_SUMMARY`): its last name may be half a name
CUT = 296
#: the query of a line that measures the measurement: how old an export is, whether a host or an
#: interface was read.  Such a line not holding says nothing about what the check is about.
_MEASURING = re.compile(
    r"read_ok|render_ok|view_ok|_measured\b|_hosts_total|_export_timestamp|_check_timestamp|"
    r"_measured_timestamp|_last_run_timestamp|_canary_timestamp|_new_files_timestamp|"
    r"publishing_last_success|_mtime_seconds"
)
UNMEASURED = "This could not be measured lately: "


def fit(text: str, limit: int = SHORT) -> str:
    """``text``, cut at a word when it is longer than a card holds."""
    text = text.strip()
    if len(text) <= limit:
        return text
    head = text[: limit - 1]
    if " " in head:
        head = head.rsplit(" ", 1)[0]
    return head.rstrip(" ,;:.(") + "\u2026"


def ended(text: str) -> str:
    """``text`` as a sentence: with a period, unless it ends one already or was cut."""
    text = text.rstrip(" ;:,")
    return text if not text or text.endswith((".", "?", "!", "\u2026")) else f"{text}."


#: the placeholders of an alarm's sentence that are not "the word after"
_SPECIAL = {
    "path": r"(?<!\S)(/[^\s,;:()]*)",
    "start": r"^([^\s,;:()]+)",
    "drive": r"(\S+) composite temperature",
}


def said_of(forms: Any, evidence: str) -> list[Any]:
    """``forms`` as a list, without those whose ``has`` text the evidence does not contain."""
    listed = [forms] if isinstance(forms, str | Mapping) else list(forms or ())
    return [f for f in listed if isinstance(f, str) or f.get("has", "") in evidence]


def failed_line(summary: str) -> str:
    """What the deciding line of a failed check says of itself: ``unmeasured`` when the check says
    it cannot measure, ``measuring`` when the line that does not hold measures the measurement,
    ``unknown`` when the line holds (which part failed cannot then be told), else empty."""
    reason = W._raw_reason(summary)
    if reason.startswith(("cannot measure", "could not measure")):
        return "unmeasured"
    m = _MEASURED.search(reason)
    if m is None:
        return ""
    if _holds(reason):
        return "unknown"
    query = reason[: m.start()].split(" and on()")[0]
    # a count that wants at least some is whether there is anything to judge
    presence = m[2].lower() == "min" and (query.startswith("count(") or "_expected" in query)
    return "measuring" if presence or _MEASURING.search(query) else ""


def unmeasured_words(title: str) -> str:
    """The sentence of a check that could not be measured, by its title."""
    first = title.partition(" ")[0]
    if first[1:] == first[1:].lower():  # not of a name or an acronym
        title = title[:1].lower() + title[1:]
    return f"{UNMEASURED}{title}."


def alarm_words(forms: Any, summary: str, host: str) -> str:
    """The site's sentence of an alarm, filled from the reading: ``{host}`` is its machine,
    ``{path}`` the first path of its summary, ``{start}`` the summary's first word, ``{drive}``
    the word before "composite temperature", and any other
    ``{word}`` what follows that word in the summary (``{job}`` of "the sync job a-to-b"; an
    underscore stands for a space, so ``{sync_job}`` is filled for a job of that kind only).
    A form with ``read`` takes its values from between that piece's fixed words instead, so a
    value with a space ("SYS FAN1") stays whole."""
    said_forms = said_of(forms, summary)
    if summary.endswith(("...", "\u2026")):  # cut: its last word may be half a name
        summary = summary.rstrip(".\u2026").rpartition(" ")[0]
    for form in said_forms:
        text = form if isinstance(form, str) else form["say"]
        values = {"host": host}
        read = "" if isinstance(form, str) else form.get("read", "")
        if read:
            values.update(_between(read, summary))
        else:
            for name in set(_HOLE.findall(text)) - {"host"}:
                pattern = _SPECIAL.get(name, rf"\b{name.replace('_', ' ')}\b:? +\(?([^\s,;:()]+)")
                m = re.search(pattern, summary, re.IGNORECASE)
                values[name] = m[1].rstrip(".") if m else ""
        if said := fill(text, values):
            return said
    return ""


def _between(read: str, summary: str) -> dict[str, str]:
    """The values that stand where ``read`` has its placeholders; none where it does not fit."""
    parts = _HOLE.split(read)
    pattern = "".join(
        f"(?P<{part}>.+?)" if n % 2 else re.escape(part) for n, part in enumerate(parts)
    )
    if parts[-1] == "":  # a value at the end of the piece ends with the clause
        pattern += r"(?=$|[,;:(]|\. )"
    m = re.search(pattern, summary)
    return {k: v.strip().rstrip(".") for k, v in m.groupdict().items()} if m else {}


_TRIAL = re.compile(
    r'(?:.*?"(.*)"|(.*)): ([0-9]+) of (the newest )?([0-9]+) runs? failed in the last (.+)'
)


def trial_words(said: str) -> str:
    """The sentence of a rule in trial with a failure, of the card's full text."""
    m = _TRIAL.fullmatch(said)
    if m is None:
        return ""
    item, name, failed, newest, runs, span = m.groups()
    span = "a day" if span == "day" else span
    return (
        f'The automation rule in trial "{item or name}" failed {failed} of '
        f"{newest or ''}{runs} times in {span}."
    )


def fill(forms: Any, values: Mapping[str, str]) -> str:
    """The first of ``forms`` whose every placeholder has a value and that then fits a card,
    filled; else the first that only has its values; else empty."""
    long = ""
    for form in [forms] if isinstance(forms, str | Mapping) else forms or ():
        text = form if isinstance(form, str) else form["say"]
        if all(values.get(name) for name in _HOLE.findall(text)):
            said = _HOLE.sub(
                # a count of one is a word: small, unless the sentence begins with it
                lambda m: values[m[1]].lower() if m[1] == "one" and m.start() else values[m[1]],
                text,
            )
            if len(said) <= SHORT:
                return said
            long = long or said
    return long


def found_count(summary: str) -> int | None:
    """The number of things a check found: of ``... = 2 (want eq 0)``, else the number its
    reason begins with."""
    reason = W._raw_reason(summary)
    if m := _EQ_ZERO.search(reason):
        return int(m[1])
    m = _LEADING.match(reason)
    return int(m[1]) if m else None


def listed(summary: str, hosts: Collection[str]) -> str:
    """The names a check's evidence lists after its last colon, without the machine's name and
    a compose prefix: ``a, b and 3 more``.  Empty when that part is not a list of names."""
    if len(summary) >= CUT:
        return ""
    _head, colon, tail = W._raw_reason(summary).rpartition(": ")
    if not colon:
        return ""
    more = 0
    if m := _MORE.search(tail):
        more, tail = int(m[1]), tail[: m.start()]
    names = []
    for part in re.split(r"[,;] ", tail):
        words = part.strip().rstrip(".").split(" ")
        if len(words) == 2 and words[0] in hosts:
            words = words[1:]
        if len(words) != 1 or not _NAME.fullmatch(words[0]):
            return ""
        m = _COMPOSE.fullmatch(words[0])
        names.append(m[2] if m else words[0])
    names = list(dict.fromkeys(names))
    more += max(0, len(names) - 2)
    shown = ", ".join(names[:2])
    return f"{shown} and {more} more" if more else shown


def _long_age(seconds: float) -> str:
    """``1 day 10 hours``: an age in words, its two largest units."""
    minutes = int(seconds // 60)
    units = ((minutes // 1440, "day"), (minutes // 60 % 24, "hour"), (minutes % 60, "minute"))
    first = next((n for n, (v, _) in enumerate(units) if v), 2)
    said = [
        f"{v} {word}{'' if v == 1 else 's'}"
        for v, word in units[first : first + 2]
        if v or not first
    ]
    return " ".join(said) or "0 minutes"


#: the common form of an age that is over its line, by the mapper that reads it
_AGE_FORMS = {
    "table-snapshot-age": "The newest data is {age} old.",
    "backup-snapshot-age": "The newest backup is {age} old.",
    "drill-records": "The last proven restore is {age} old.",
}


def number_words(
    value: Any, limit: W.Limit, state: str, builtin: str, title: str, forms: Sequence[str] | str
) -> str:
    """The sentence of a number that is on the wrong side of its line: the site's ``forms`` with
    ``{value}``, ``{line}``, ``{which}`` (warning line or limit) and, of a time, ``{age}``, else
    the common one.  Empty for any other reading."""
    v = value if isinstance(value, int | float) and not isinstance(value, bool) else None
    line = limit.fail if state == "fail" and limit.fail is not None else limit.warn
    if v is None or line is None or limit.rule or limit.unit is None or limit.unit in W.YES_NO:
        return ""
    if v > line if limit.below else v < line:
        return ""
    side = "under" if limit.below else "over"
    values = {"value": W.value_text(v, limit.unit), "line": W.value_text(line, limit.unit)}
    values["which"] = "limit" if state == "fail" else "warning line"
    if limit.unit == "seconds":
        values["age"] = _long_age(v)
    common = _AGE_FORMS.get(builtin) or f"{title}: {{value}}, {side} its {{line}} {{which}}."
    return fill(forms, values) or fill(common, values)


def without_machines(text: str, machines: Collection[str]) -> str:
    """``text`` without the names of the machines its card is headed with."""
    said = text
    for name in machines:
        n = re.escape(name)
        text = re.sub(rf"^{n}(?::| -)? +", "", text)
        text = re.sub(rf" +(?:on|at|of) {n}(?![\w./-])", "", text)
        text = re.sub(rf" *\({n}\)", "", text)
    return text[:1].upper() + text[1:] if text != said else text
