# SPDX-License-Identifier: Apache-2.0
"""The words of the status hub's HUD: every figure the HUD shows is written here.

Pure functions over plain rows, no I/O.  A reading is never a bare number (W1): it carries what
it is, the value with its unit, a state word with a shape (colour is never the only signal), and
what the value means against its limit.  A unit comes from two places only: the mapper kind (the
age mappers and ``job-last-run`` count seconds) or the lab's ``hud.units`` entry for that source.
A reading whose unit is unknown shows no figure of its own (it is told as the side of its limit it
stands on), and a thing with no source says ``not connected yet`` and reads NOT CONNECTED, never a
number and never OK.

The limits are the ones the source's registry mapping already holds (``warn_after_s`` and
``fail_after_s`` for the age mappers, ``thresholds`` for a Prometheus query), read at serve time.
"""

from __future__ import annotations

import html
import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .mapping import DRILL_FAIL_AFTER_S, DRILL_WARN_AFTER_S, NO_COPY, age_text
from .model import SEVERITY, STATES, SourceSpec, parse_iso

#: hub state -> the word shown (W2)
WORD = {"fail": "ACT", "warn": "WATCH", "stale": "UNKNOWN", "unknown": "UNKNOWN", "ok": "OK"}
#: hub state -> the shape shown beside the word, so colour is never the only signal
SHAPE = {"fail": "■", "warn": "▲", "stale": "?", "unknown": "?", "ok": "●"}
NO_SOURCE = "not connected yet"
#: the word and shape of a thing nothing feeds (no source, or a source never read): grey, not a state
NOT_CONNECTED = "NOT CONNECTED"
NOT_CONNECTED_SHAPE = "○"
#: ... and of a thing the hub reads only a part of: fine as far as it can see is not OK
PARTLY = "PARTLY CONNECTED"
PARTLY_SHAPE = "◐"
UNITS = ("seconds", "count", "percent", "celsius", "watts", "bytes", "up", "passed")
#: yes-or-no units: the words of 1 and of 0 (a limit in words would say nothing)
YES_NO = {"up": ("up", "down"), "passed": ("passed", "failed")}
#: mappers whose ``value`` is an age in seconds against ``warn_after_s`` / ``fail_after_s``
AGE_BUILTINS = frozenset({"table-snapshot-age", "backup-snapshot-age", "drill-records"})
#: mappers whose ``value`` is a count and whose limit is the age of the oldest entry
COUNT_BUILTINS = frozenset({"orchestrator-queue", "broker-pending", "records-lanes"})
_NAMES = {
    "table-snapshot-age": "newest data in {item}",
    "backup-snapshot-age": "newest backup of {item}",
    "drill-records": "last proven restore of {item}",
    "job-last-run": "scheduled job {item}",
    "invariants-results": "check {item}",
}
#: the same with a plain name for the item (a guest's name, a criterion's title), its id kept
_LABELLED = {
    "table-snapshot-age": "newest data in {label} ({item})",
    "job-last-run": "scheduled job {label} ({item})",
    "backup-snapshot-age": "newest backup of {label} ({item})",
    "drill-records": "last proven restore of {label} ({item})",
    "invariants-results": "{label} ({item})",
}


@dataclass(frozen=True)
class Limit:
    unit: str | None  # one of UNITS, or None when the hub cannot know it
    warn: float | None = None
    fail: float | None = None
    below: bool = False  # thresholds.direction == "below": the bounds are floors
    rule: str = ""  # a fixed phrase when the limit is not a number


@dataclass(frozen=True)
class Reading:
    key: str  # "source/module/item"
    source: str
    item: str
    state: str  # the effective hub state
    name: str  # W5
    value_text: str  # "30m", or "" when no unit is known (or the reading is silent)
    meaning: str  # W4
    sentence: str  # "{value_text}, {meaning}", or the mapper's own sentence
    short: str  # W9
    ratio: float | None  # value over its nearest warning bound: "closest to its limit"
    since: str  # RFC 3339
    observed_at: str
    what: str  # the source's own ``what:`` text
    limit_text: str  # "warns at 6h 0m, fails at 24h 0m", or the rule, or "no limit known"


def esc(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def clean_state(state: Any) -> str:
    """A state forced through the fixed table: a class name never comes from data."""
    return state if state in STATES else "unknown"


def state_tag(state: Any) -> str:
    """``■ ACT``: the shape and the word of a state."""
    s = clean_state(state)
    return f"{SHAPE[s]} {WORD[s]}"


#: the tag of a thing nothing feeds yet
NOT_CONNECTED_TAG = f"{NOT_CONNECTED_SHAPE} {NOT_CONNECTED}"
#: the tag of a thing whose readings are fine while a declared part of it is not read yet
PARTLY_TAG = f"{PARTLY_SHAPE} {PARTLY}"


def tag_html(look: str, tag: str) -> str:
    """``look`` and ``tag`` come from the fixed tables above, never from data."""
    return f'<span class="s {look}">{tag}</span>'


def state_html(state: Any) -> str:
    return tag_html(clean_state(state), state_tag(state))


def not_connected_html() -> str:
    return tag_html("unknown", NOT_CONNECTED_TAG)


def worst_state(states: Sequence[str]) -> str:
    """The worst of ``states`` (fail, stale, unknown, warn, ok); ``unknown`` for none."""
    got = [clean_state(s) for s in states]
    return max(got, key=lambda s: SEVERITY[s]) if got else "unknown"


# ---------------------------------------------------------------- the limit of a source
def limit_of(spec: SourceSpec | None, units: Mapping[str, str]) -> Limit:
    """The limit a source's registry mapping declares (see the module docstring)."""
    if spec is None:
        return Limit(None)
    m = spec.mapping
    builtin = m.get("builtin")
    if builtin in AGE_BUILTINS:
        warn, fail = m.get("warn_after_s"), m.get("fail_after_s")
        if builtin == "drill-records":
            warn = DRILL_WARN_AFTER_S if warn is None else warn
            fail = DRILL_FAIL_AFTER_S if fail is None else fail
        return Limit("seconds", _num(warn), _num(fail))
    if builtin in COUNT_BUILTINS:
        warn = m.get("warn_after_s")
        rule = (
            f"warns when the oldest has waited over {age_text(warn)}"
            if isinstance(warn, int | float) and not isinstance(warn, bool)
            else ""
        )
        return Limit("count", rule=rule)
    if builtin == "job-last-run":
        return Limit("seconds")
    th = m.get("thresholds")
    if isinstance(th, Mapping):
        unit = units.get(spec.id)
        return Limit(
            unit if unit in UNITS else None,
            _num(th.get("warn")),
            _num(th.get("fail")),
            below=th.get("direction") == "below",
        )
    unit = units.get(spec.id)
    return Limit(unit if unit in UNITS else None)


def _num(v: Any) -> float | None:
    return float(v) if isinstance(v, int | float) and not isinstance(v, bool) else None


# ---------------------------------------------------------------- values
def _plain(v: float) -> str:
    return str(int(v)) if float(v).is_integer() else f"{v:.1f}".rstrip("0").rstrip(".")


def _bytes(v: float) -> str:
    n = float(v)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1000 or unit == "TB":
            return f"{_plain(n) if unit == 'B' else f'{n:.1f}'} {unit}"
        n /= 1000
    return f"{n:.1f} TB"  # pragma: no cover


def value_text(value: Any, unit: str | None) -> str:
    """``value`` with its unit, in words; empty when no unit is known or the value is no number."""
    v = _num(value)
    if unit is None or v is None or not math.isfinite(v):
        return ""
    if unit == "seconds":
        return age_text(v)
    if unit == "count":
        return f"{_plain(v)} item" + ("" if v == 1 else "s")
    if unit == "percent":
        return f"{_plain(v)} %"
    if unit == "celsius":
        return f"{_plain(v)} °C"
    if unit == "watts":
        return f"{_plain(v)} W"
    if unit == "bytes":
        return _bytes(v)
    if unit in YES_NO:
        return YES_NO[unit][0 if v else 1]
    return ""


def meaning(state: str, value: Any, limit: Limit) -> str:
    """What the value means against its limit (W4)."""
    unit, warn, fail = limit.unit, limit.warn, limit.fail
    v = _num(value)
    if limit.rule:
        return limit.rule if v else ""  # nothing waits: a rule for the oldest says nothing
    if v is None:  # nothing was measured: "under the warning line" would be a false comparison
        return ""
    if unit is None or unit in YES_NO or (warn is None and fail is None):
        return ""
    w = value_text(warn, unit) if warn is not None else ""
    f = value_text(fail, unit) if fail is not None else ""
    if limit.below:
        if state == "ok":
            line = f"above the {w} warning floor" if w else f"above the {f} floor"
            return line + (f" (fails at or below {f})" if w and f else "")
        if state == "warn":
            return f"at or below the {w} warning floor" + (f"; fails at or below {f}" if f else "")
        if state == "fail":
            return f"at or below the {f or w} floor"
        return ""
    if state == "ok":
        if w:
            ratio = v / warn if warn else None
            if ratio is None:
                line = f"under the {w} warning line"
            elif ratio > 1:
                # the source judged it ok, the number is past the line: say both, never "close to"
                line = f"over the {w} warning line, but its source reports it as OK"
            elif ratio >= 0.8:
                line = f"close to the {w} warning line"
            elif ratio <= 0.5:
                line = f"well under the {w} warning line"
            else:
                line = f"under the {w} warning line"
            return line + (f" (fails at {f})" if f else "")
        return f"inside the {f} limit"
    if state == "warn":
        return f"over the {w} warning line" + (f"; fails at {f}" if f else "")
    if state == "fail":
        if f and fail is not None and v > fail:
            return f"over the {f} limit"
        return f"failed; its limit is {f or w}"
    return ""


def _against(state: str, limit: Limit) -> str:
    """:func:`meaning` for a value whose unit nobody declared: the side of its limit, no number."""
    if limit.warn is None and limit.fail is None:
        return ""
    where, past = ("above", "at or below") if limit.below else ("under", "at or over")
    if state == "ok":
        return f"{where} its {'warning' if limit.warn is not None else 'fail'} limit"
    if state == "warn":
        return f"{past} its warning limit"
    return f"{past} its limit" if state == "fail" else ""


def limit_text(limit: Limit) -> str:
    """The limit as one phrase for the 'limit' line of a reading's body; empty when none is known
    (nothing is then said about limits)."""
    if limit.rule:
        return limit.rule
    if limit.unit is None or limit.unit in YES_NO or (limit.warn is None and limit.fail is None):
        return ""
    word = "at or below" if limit.below else "over"
    parts = []
    if limit.warn is not None:
        parts.append(f"warns {word} {value_text(limit.warn, limit.unit)}")
    if limit.fail is not None:
        parts.append(f"fails {word} {value_text(limit.fail, limit.unit)}")
    return ", ".join(parts)


_DIGEST = re.compile(r"@[0-9a-f]{8}$")
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_VERDICT = re.compile(r"^(?:pass|fail|error)(?: at \S+)?: ")
_EXIT = re.compile(r"^\[exit \d+\] ")
#: the alert mapper's own "(since <time>)": the time the alert began, better than the hub's
_BEGAN = re.compile(r" \(since (\d{4}-\d\d-\d\dT[0-9:.]+Z)\)$")
_SEVERITY = re.compile(r"^(?:info|none|no severity|warning|critical|error|page): ")


def humanize(ident: str) -> str:
    """An id as words, for a thing with no title of its own: ``job-runs`` -> ``Job runs``."""
    text = re.sub(r"[-_]+", " ", ident).strip()
    return text[:1].upper() + text[1:]


def _bare(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", text.lower())


_TIMER = re.compile(r"timer:([\w.-]+)/([\w.-]+)@([\w.-]+)")
_OWN = re.compile(r"^(?:shadow:|hnx-)|\.(?:timer|service)$")


def _joined(role: list[str], unit: list[str]) -> list[str]:
    """The words of a role and of its unit, none said twice: ``status hub`` and ``hub pull`` make
    ``status hub pull``."""
    for big, small in ((role, unit), (unit, role)):
        if any(big[i : i + len(small)] == small for i in range(len(big))):
            return big
    same = (k for k in range(min(len(role), len(unit)), 0, -1) if role[-k:] == unit[:k])
    return role + unit[next(same, 0) :]


_ACRONYMS = {
    "acme",
    "api",
    "ci",
    "cti",
    "cve",
    "dns",
    "gpu",
    "ids",
    "llm",
    "nut",
    "siem",
    "ups",
    "vm",
}


def _spoken(words: Sequence[str]) -> str:
    """The words of an id as one phrase, its known acronyms in capitals."""
    return humanize(" ".join(w.upper() if w in _ACRONYMS else w for w in words))


def item_words(item: str) -> str:
    """An item's id as words, for the ids this project's own tools make: a scheduled job with its
    host (``timer:disk_scan/run@host-a`` -> ``Disk scan run on host-a``), a rule on trial and a
    timer's unit.  Any other id stays as it is, without the digest that tells two series apart."""
    bare = _DIGEST.sub("", item)
    if m := _TIMER.fullmatch(bare) or _TIMER.fullmatch(item):
        role, unit = (re.split(r"[-_]+", x) for x in (m[1], _OWN.sub("", _OWN.sub("", m[2]))))
        return f"{_spoken(_joined(role, unit))} on {m[3]}"
    if item.startswith("shadow:") or item.endswith(".timer"):
        return _spoken(re.split(r"[-_]+", _OWN.sub("", _OWN.sub("", bare))))
    return bare


def heading(title: str) -> str:
    """A title without its full stop: a colon and a sentence follow it in the lines."""
    return re.sub(r"(?<=[^.\s])\.$", "", title.strip())


def _titled(row: Mapping[str, Any]) -> str:
    """The summary, when the item is only that text made into an id (a queue keyed by title)."""
    item, summary = _bare(str(row.get("item", ""))), str(row.get("summary") or "")
    return heading(summary) if len(item) > 8 and _bare(summary).startswith(item) else ""


def alert_name(item: str) -> str:
    """``DiskFull:db1`` -> ``Disk full (db1)``: the rule's name as words and what it fired on."""
    rule, _, where = _DIGEST.sub("", item).partition(":")
    words = _CAMEL.sub(" ", rule)
    first, *rest = words.split(" ")  # an acronym keeps its capitals
    words = " ".join([first, *(w if len(w) > 1 and w.isupper() else w.lower() for w in rest)])
    return f"{words} ({where})" if where else words


def name_of(
    row: Mapping[str, Any], spec: SourceSpec | None, label: str | None = None, title: str = ""
) -> str:
    """What the reading is, in plain words (W5).  ``label``: a plain name for the item;
    ``title``: the source's title in the lab's words, for a kind with no phrase of its own."""
    builtin = spec.mapping.get("builtin") if spec is not None else None
    item = str(row.get("item", ""))
    if label and builtin in _LABELLED:
        return _LABELLED[builtin].format(label=label, item=item)
    if builtin in _NAMES:
        return _NAMES[builtin].format(item=item_words(item))
    if builtin and builtin.endswith("-alerts"):  # an alert list: the item is rule:target
        return alert_name(label or item)
    if titled := _titled(row):
        return titled
    if title and not label and spec is not None and item == spec.id:
        return title  # a source of one reading, which carries the source's own id
    said = label or item_words(item)
    return f"{title}: {said}" if title else f"{row.get('module', '')} / {said}"


#: the texts the standing checks' own tools write (a query, an address or JSON, then the finding)
_PROBED = re.compile(r"^.+ = (-?[0-9.]+(?:e[+-]?[0-9]+)?) \(want (eq|min|max) (-?[0-9.]+)\)$", re.I)
_ANSWERED = re.compile(r"^https?://\S+: HTTP ([0-9]{3})$")
_EXPECTED = {"eq": "", "min": "at least ", "max": "at most "}


#: a result as JSON that was cut to the length of a summary, so that it no longer parses
_CUT_JSON = re.compile(r'(?:\{\s*"[^"]*"\s*:|\[\s*[{\["]).*\.\.\.', re.S)


def _is_json(text: str) -> bool:
    try:
        return isinstance(json.loads(text), dict | list)
    except (ValueError, RecursionError):
        return bool(_CUT_JSON.fullmatch(text))


def _found(raw: str, limit: float) -> str:
    """A measured number, rounded for reading; as it was written when the rounded one would stand
    on another side of the limit (or of nothing) than the real one."""
    value = float(raw)
    rounded = round(value, 0 if abs(value) >= 100 else 2)
    if any((rounded > x, rounded < x) != (value > x, value < x) for x in (limit, 0.0)):
        return raw
    return str(int(rounded)) if rounded.is_integer() else str(rounded)


def _plain_check(text: str) -> str:
    """``count(...) = 3 (want eq 0)`` -> ``3 found, none expected``; any other text as it is.
    The limit is never rounded, and an answer is named without a judgement: the verdict stands
    beside it, and some addresses must answer 401."""
    if m := _PROBED.fullmatch(text):
        try:
            limit = float(m.group(3))
            found = _found(m.group(1), limit)
        except (ValueError, OverflowError):
            return text
        how = m.group(2).lower()
        expected = "none" if how == "eq" and limit == 0 else f"{_EXPECTED[how]}{m.group(3)}"
        return f"{found} found, {expected} expected"
    if m := _ANSWERED.fullmatch(text):
        return f"the answer was HTTP {m.group(1)}"
    if text.startswith("cannot measure: the query returned no series"):
        return "not measured: nothing delivers this figure yet, or it has stopped"
    if text.endswith(": connected") and " " not in text[:-11]:
        return "it accepts connections"
    if text.startswith(("{", "[")) and _is_json(text):
        return "the result stands in the technical text"
    return text


#: a count written as "3 job(s)" or "3 failed job(s)"; a word that takes another plural stays
_PLURAL = re.compile(r"\b(\d+)((?: \w+){0,1} \w+(?<![sy]))\(s\)")
#: the limit a query's summary ends with, in figures (:func:`.products.threshold_state`)
_NOTE = re.compile(r" \((?:warn|fail) at or (?:above|below) [^()]*\)$")


def _plurals(text: str) -> str:
    return _PLURAL.sub(lambda m: f"{m[1]}{m[2]}" + ("" if m[1] == "1" else "s"), text)


def plain_reason(summary: str, item: str) -> str:
    """A mapper's summary without the machine words the state and the name already say: the
    verdict and its run time, the exit code, the check's own id and an alert's severity.  A bare
    query with its number becomes a sentence; the page of the reading keeps the raw text."""
    text = _SEVERITY.sub("", _EXIT.sub("", _VERDICT.sub("", summary)))
    text = re.sub(rf"^(?:pass|fail|error)\s+{re.escape(item)}\s+", "", text, flags=re.IGNORECASE)
    text = _plurals(text)
    return _plain_check(text.strip()) or summary


def _raw_reason(summary: str) -> str:
    return _EXIT.sub("", _VERDICT.sub("", summary)).strip()


def broken_words(broken: str, reason: str) -> str:
    """A criterion's ``broken`` text with the number its check found: ``{n} disk(s) without a
    spare`` -> ``3 disks without a spare``.  Only for the part of a check that counts what is
    wrong (it wants none): the number of any other part, an age say, would make the text a lie.
    Empty then, and for a criterion with no such text."""
    m = _PROBED.fullmatch(_raw_reason(reason))
    if not broken or m is None or m[2].lower() != "eq" or not re.fullmatch(r"0+(?:\.0+)?", m[3]):
        return ""
    n = _found(m[1], 0.0)
    return _plurals(broken.replace("{n}", n)) if re.fullmatch(r"[1-9][0-9]*", n) else ""


def names(name: str, item: str) -> bool:
    """Whether a name of a views list stands for this item: the item itself, or one series of it
    (``name:label``, ``name@digest`` or ``name:label@digest``)."""
    return item == name or item.startswith((f"{name}:", f"{name}@"))


def found_wrong(reason: str) -> float | None:
    """The number of wrong things a check found, for a check that counts them (it wants none);
    None for every other text, an age or a measure among them."""
    m = _PROBED.fullmatch(_raw_reason(reason))
    if m is None or m[2].lower() != "eq" or not re.fullmatch(r"0+(?:\.0+)?", m[3]):
        return None
    try:
        return float(m[1])
    except ValueError:
        return None


#: what stands behind the finding of a check that does not hold: its name
CHECK = "Check: "


def wrong_first(name: str, item: str, raw: str, said: str, broken: str) -> tuple[str, str]:
    """``(name, sentence)`` of a check that does not hold.  A check is named by what is true when
    all is well, so a red line that starts with its name reads as good news: what is wrong comes
    first, the name behind it.  What is wrong is the criterion's own ``broken`` text with the
    number found, or the verdict the check's own tool wrote (``FAIL  <id>  <text>``).  With
    neither, the name says that it failed and the reason follows it as before."""
    if words := broken_words(broken, raw):
        return words, CHECK + name
    if said and re.match(rf"fail\s+{re.escape(item)}\s+\S", _raw_reason(raw), re.IGNORECASE):
        return said[:1].upper() + said[1:], CHECK + name
    return f"Check failed: {name.removeprefix('check ')}", said


def since(row: Mapping[str, Any]) -> str:
    """When the reading entered the state it is in: ``expires_at`` for a stale one; else the last
    history entry whose state is the recorded one; else ``observed_at``."""
    if row.get("state") == "stale":
        return str(row.get("expires_at") or row.get("observed_at") or "")
    reported = row.get("reported_state", row.get("state"))
    for entry in reversed(row.get("history") or []):
        if len(entry) == 2 and entry[1] == reported:
            return str(entry[0])
    return str(row.get("observed_at") or "")


# ---------------------------------------------------------------- time (W8)
def _ts(text: str) -> float | None:
    try:
        return parse_iso(text)
    except ValueError:
        return None


def ago(now: float, text: str) -> str:
    """``3h 10m`` for the time from ``text`` to ``now``; ``never`` when ``text`` is empty."""
    t = _ts(text) if text else None
    if t is None:
        return "never"
    return "under 1m" if now - t < 60 else age_text(now - t)


def clock_text(text: str) -> str:
    """``14:02Z``: the time of day, always UTC."""
    t = _ts(text) if text else None
    if t is None:
        return "an unknown time"
    return f"{text[11:16]}Z" if len(text) >= 16 and text[10] in "Tt " else "an unknown time"


def since_text(now: float, text: str) -> str:
    """``since 14:02Z (3h 10m ago)``, dated as :func:`stamp_text`."""
    return f"since {stamp_text(now, text)}"


def stamp_text(now: float, text: str) -> str:
    """``14:02Z (3h 10m ago)``, with its date when it is a day or more ago."""
    t = _ts(text) if text else None
    if t is None:
        return "an unknown time"
    clock = clock_text(text) if now - t < 86400 else f"{text[:10]} {clock_text(text)}"
    return f"{clock} ({ago(now, text)} ago)"


# ---------------------------------------------------------------- one reading
def reading(
    row: Mapping[str, Any],
    spec: SourceSpec | None,
    limit: Limit,
    source_row: Mapping[str, Any] | None = None,
    *,
    now: float,
    label: str | None = None,
    means: str = "",
    title: str = "",
    place: str = "",
    broken: str = "",
    text: Callable[[str], str] = str,
) -> Reading:
    """The words for one observation row.  ``label``: a plain name for its item; ``means``: what a
    reading of this source says, for a source whose own text is only a title; ``title``: the
    source's title in the lab's words; ``place``: where its things are, for one that is missing
    there; ``broken``: the words of a criterion that does not hold; ``text`` puts host names in
    place of addresses."""
    state = clean_state(row.get("state"))
    when = since(row)
    name = text(name_of(row, spec, label, title))
    summary = plain_reason(str(row.get("summary") or ""), str(row.get("item", "")))
    if m := _BEGAN.search(summary):
        when, summary = m.group(1), summary[: m.start()]
    # after the comparison of item and summary, before anything is cut short: a cut address can
    # be another host's
    summary = means if _titled(row) else text(summary)
    if place and summary == NO_COPY:
        summary = f"{summary} {place}"
    silent = state in ("stale", "unknown")
    vt = "" if silent else value_text(row.get("value"), limit.unit)
    ratio = None
    v, warn = _num(row.get("value")), limit.warn
    if not silent and limit.unit is not None and v is not None and not limit.below and warn:
        ratio = v / warn
    if state == "stale":
        mean = f"the hub has not been able to read this {since_text(now, when)}"
        sentence, short = mean[0].upper() + mean[1:] + ".", "not readable"
    elif state == "unknown":
        mean = "never read" if not row.get("observed_at") else "state unknown"
        sentence = summary or mean.capitalize()
        short = "unknown"
    elif vt:
        mean = meaning(state, row.get("value"), limit)
        sentence = f"{vt}, {mean}" if mean else vt
        fail_or_warn = limit.fail if limit.fail is not None else limit.warn
        if limit.unit in YES_NO:  # "passed" says it; a limit in words would say nothing
            short = vt
        elif fail_or_warn is not None and not limit.rule:
            short = f"now {vt}, limit {value_text(fail_or_warn, limit.unit)}"
        else:
            short = f"now {vt}"
    elif limit.rule or limit.unit is not None:
        mean = meaning(state, row.get("value"), limit)
        sentence = "; ".join(x for x in (summary, mean) if x) or WORD[state]
        short = WORD[state] if not summary else summary[:40]
    else:
        # a number nobody gave a unit says nothing; on which side of its limit it stands does
        mean = _against(state, limit) if v is not None else ""
        said = _NOTE.sub("", summary) if mean else summary
        if v is not None and mean and (not said or said.endswith(_plain(v))):
            sentence = mean
        else:
            sentence = " ".join(x for x in (said, mean and state != "ok" and f"({mean})") if x)
            sentence = sentence or WORD[state]
        short = WORD[state]
    if state == "fail" and spec is not None and spec.mapping.get("builtin") == "invariants-results":
        raw = str(row.get("summary") or "")
        name, sentence = wrong_first(name, str(row.get("item", "")), raw, sentence, broken)
    return Reading(
        key=f"{row.get('source')}/{row.get('module')}/{row.get('item')}",
        source=str(row.get("source", "")),
        item=str(row.get("item", "")),
        state=state,
        name=name,
        value_text=vt,
        meaning=mean,
        sentence=sentence,
        short=short,
        ratio=ratio,
        since=when,
        observed_at=str(row.get("observed_at") or ""),
        what=spec.what if spec is not None else "",
        limit_text=limit_text(limit),
    )


def adds(r: Reading) -> bool:
    """Whether the reading's sentence says more than its name and its state word already do."""
    return _bare(r.sentence) not in ("", _bare(r.name), _bare(WORD[r.state]))


def after_name(r: Reading) -> str:
    """What follows the reading's name in a line: ``: sentence``, ``. Check: its name`` behind a
    finding, nothing when there is no more to say."""
    if not adds(r):
        return ""
    return f"{'. ' if r.sentence.startswith(CHECK) else ': '}{r.sentence}"


def line_of(r: Reading) -> str:
    """``name: sentence`` without a closing stop; the name alone when there is no more to say."""
    return f"{r.name.rstrip('.')}{after_name(r).rstrip('.')}"


def alone(r: Reading) -> str:
    """:func:`line_of` for a reading that is all there is to tell: its state stands in for a
    sentence that would add nothing (``AI gateway: OK``)."""
    return line_of(r) if adds(r) else f"{line_of(r)}: {WORD[r.state]}"


# ---------------------------------------------------------------- a group (W6, W9)
def attention(bad: int, n: int, noun: str) -> str:
    """``1 of 3 tables needs attention``."""
    return f"{bad} of {n} {noun} need{'s' if bad == 1 else ''} attention".replace("  ", " ")


def all_ok(n: int, noun: str) -> str:
    """``Both tables are OK``, ``All 3 tables are OK``."""
    return f"{'Both' if n == 2 else f'All {n}'} {noun} are OK"


def names_text(names: Sequence[str], cap: int = 4) -> str:
    """``a, b and 3 more``."""
    shown = ", ".join(names[:cap])
    return shown + (f" and {len(names) - cap} more" if len(names) > cap else "")


def silence_words(silent: Sequence[tuple[str, str | None]], now: float) -> list[str]:
    """What the hub cannot read, as facts: which sources have never answered, which stopped and
    since when, and which were never connected.  ``silent``: ``(name, last read)``, where the last
    read is ``""`` for a source never connected and None for a probe that has failed since the
    first try (:func:`homelabnext.status.hud.never_read`)."""
    went = sorted((last, name) for name, last in silent if last)
    never = [name for name, last in silent if last == ""]
    mute = [name for name, last in silent if last is None]
    out = []
    if mute:
        out.append(f"No answer yet from {names_text(mute)}: every try has failed")
    if len(went) == 1:
        out.append(f"No fresh data from {went[0][1]} since {stamp_text(now, went[0][0])}")
    elif went:
        out.append(
            f"No fresh data from {names_text([name for _, name in went])}; "
            f"the oldest silence began {ago(now, went[0][0])} ago"
        )
    if never:
        out.append(f"Not connected yet: {names_text(never)}")
    return out


def group_words(
    readings: Sequence[Reading],
    silent: Sequence[tuple[str, str | None]],
    *,
    n_sources: int,
    noun: str,
    missing: Sequence[str],
    now: float,
    empty: str = "",
) -> tuple[str, str]:
    """``(sentence, short)`` for a mapped group.  ``readings``: those of sources the hub can read;
    ``silent``: ``(source's name, last read)`` of every selected source it cannot read, as in
    :func:`silence_words`.
    ``empty``: what an answer with no readings means, when the lab's words say it."""
    tail = missing_tail(missing)
    bad = [r for r in readings if r.state != "ok"]
    n = len(readings)
    if silent:
        parts = silence_words(silent, now)
        if bad:
            parts.append(attention(len(bad), n, noun))
        elif n:
            parts.append(f"The other {n} {noun} are OK" if n > 1 else "The other reading is OK")
        never = sum(1 for _, last in silent if last == "")
        if never == n_sources:
            short = NO_SOURCE
        elif never == len(silent):
            short = f"{never} of {n_sources} not connected"
        else:
            short = f"cannot read {len(silent)} of {n_sources}"
        return ". ".join(parts) + tail + ".", short
    if not readings:
        said = empty.rstrip(".") or "Connected, but no data yet"
        return said + tail + ".", "nothing listed" if empty else "no data yet"
    if bad:
        top = sorted(bad, key=lambda r: (-SEVERITY[r.state], r.name))[0]
        s = f"{attention(len(bad), n, noun)}. Worst: {line_of(top)}" if n > 1 else line_of(top)
        return s + tail + ".", attention(len(bad), n, "")
    if n == 1:
        r = readings[0]
        return alone(r) + tail + ".", r.short
    s = all_ok(n, noun)
    ranked = [r for r in readings if r.ratio is not None]
    if ranked:
        top = max(ranked, key=lambda r: (r.ratio or 0.0, r.name))
        s += f". Closest to its limit: {line_of(top)}"
    return s + tail + ".", f"{n} of {n} OK"


def missing_tail(missing: Sequence[str]) -> str:
    """The end of a sentence that names the declared parts nothing reads yet; "" for none."""
    return f". Not counted here yet: {', '.join(missing)}" if missing else ""


def waiting_words(count: int | None, notes: int = 0) -> tuple[str, str, str]:
    """``(state, sentence, short)`` of what waits for a person's decision: ``count`` requests and
    notes together, ``notes`` of them notes, told apart.  None: the count could not be taken,
    which is never told as "none"."""
    if count is None:
        return (
            "unknown",
            "Could not measure: the approval service did not answer.",
            "could not measure",
        )
    if not count:
        return "ok", "No request is waiting for a decision.", "none waiting"
    requests = count - notes
    parts = [
        f"{n} {word if n == 1 else word + 's'}"
        for n, word in ((requests, "request"), (notes, "note"))
        if n
    ]
    verb = "is" if count == 1 else "are"
    short = ", ".join(parts) if requests and notes else f"{count} waiting"
    return "warn", f"{' and '.join(parts)} {verb} waiting for a decision.", short


def notes_words(requests: int, notes: int) -> str | None:
    """The phone app's line about the notes, which are decided on the website; None: no note."""
    if not notes:
        return None
    parts = [f"{requests} {'request' if requests == 1 else 'requests'}"] if requests else []
    parts.append(f"{notes} {'note' if notes == 1 else 'notes'}")
    return f"{', '.join(parts)} on the website"


def unmapped_words(needs: str = "") -> tuple[str, str]:
    """``(sentence, short)`` of a group no source feeds; ``needs``: what is missing."""
    return ("Not connected yet" + (f": {needs.rstrip('.')}" if needs else "") + ".", NO_SOURCE)


# ---------------------------------------------------------------- history: trend and normal
#: a reading is "steady" when its first and last quarter differ by under this share of the limit
#: (of its range when it has no limit)
STEADY_SHARE = 0.10
NO_HISTORY = "no history yet"
SHORT_HISTORY = "not enough history yet (needs 24 h)"
SPARK_W = 124
SPARK_H = 30


def bound_of(limit: Limit) -> float | None:
    """The one bound a trend line draws: the failing one, else the warning one."""
    return limit.fail if limit.fail is not None else limit.warn


def _span(points: Sequence[tuple[int, float]]) -> str:
    secs = points[-1][0] - points[0][0]
    return "under 1m" if secs < 60 else age_text(secs)


def _quarters(values: Sequence[float]) -> tuple[float, float]:
    q = max(1, len(values) // 4)
    return sum(values[:q]) / q, sum(values[-q:]) / q


def trend_text(points: Sequence[tuple[int, float]], limit: Limit) -> str:
    """``steady over the last 6h 0m: from 30m to 31m, highest 40m``; empty when fewer than two
    points or the unit is unknown (a figure with no unit is never shown)."""
    if len(points) < 2 or limit.unit is None:
        return ""
    values = [v for _, v in points]
    first, last = _quarters(values)
    bound = bound_of(limit)
    scale = abs(bound) if bound else max(values) - min(values)
    if scale <= 0 or abs(last - first) <= STEADY_SHARE * scale:
        word = "steady"
    else:
        word = "rising" if last > first else "falling"
    u = limit.unit
    return (
        f"{word} over the last {_span(points)}: from {value_text(values[0], u)} to "
        f"{value_text(values[-1], u)}, highest {value_text(max(values), u)}"
    )


def normal_text(normal: tuple[float, float] | None, unit: str | None) -> str:
    """``usually 20m to 40m (last 7 days)``; with no range, the words that say why not."""
    if unit is None:
        return ""
    if normal is None:
        return SHORT_HISTORY
    return f"usually {value_text(normal[0], unit)} to {value_text(normal[1], unit)} (last 7 days)"


def spark(
    points: Sequence[tuple[int, float]], limit: float | None, state: Any, title: str = ""
) -> str:
    """The trend line as inline SVG: attributes only, colour by a class from the fixed state
    table.  ``title`` is its text alternative (the trend words).  Empty with fewer than two points."""
    if len(points) < 2:
        return ""
    t0, t1 = points[0][0], points[-1][0]
    values = [v for _, v in points]
    lo, hi = min(values), max(values)
    pad = 2.5

    def x(t: float) -> float:
        return pad + (SPARK_W - 2 * pad) * ((t - t0) / (t1 - t0) if t1 > t0 else 0.0)

    def y(v: float) -> float:
        frac = (v - lo) / (hi - lo) if hi > lo else 0.5
        return SPARK_H - pad - (SPARK_H - 2 * pad) * frac

    pts = " ".join(f"{x(t):.1f},{y(v):.1f}" for t, v in points)
    line = ""
    if limit is not None and lo <= limit <= hi and hi > lo:
        line = f'<line x1="0" y1="{y(limit):.1f}" x2="{SPARK_W}" y2="{y(limit):.1f}"/>'
    last = points[-1]
    return (
        f'<svg class="sp {clean_state(state)}" width="{SPARK_W}" height="{SPARK_H}" '
        f'viewBox="0 0 {SPARK_W} {SPARK_H}" role="img"><title>{esc(title or "trend")}</title>'
        f'{line}<polyline points="{pts}"/>'
        f'<circle cx="{x(last[0]):.1f}" cy="{y(last[1]):.1f}" r="2.2"/></svg>'
    )
