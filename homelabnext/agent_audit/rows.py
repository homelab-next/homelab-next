# SPDX-License-Identifier: Apache-2.0
"""One agent audit event as one flat row of the lake's ``soc.agent_audit`` table.

The event is a canonical agent event (``schema_version`` 1: ``event_id``, ``session_id``,
``timestamp_utc``, ``source``, ``actor``, ``action``, ``tool``, ``model``, ``mcp``,
``tool_policy`` ...). The row keeps the fields a query filters and groups on, the ATT&CK tag
(:func:`homelabnext.agent_audit.attack.tag`) and the event, its credentials replaced by typed
labels (:func:`screened`: a sender's own masking is never relied on). Every field that is
absent or not of the expected kind is simply absent from the row; the audit trail never refuses
an event for its shape (the receiver refuses what is not a JSON object).
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import re
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from datetime import UTC, datetime
from typing import Any

from homelabnext import tlp as _tlp
from homelabnext.agent.screen import SECRET_TYPES, Screener
from homelabnext.made_id import MADE_ID, as_unicode, content_id

from .attack import tag

__all__ = ["RAW_MAX", "canonical_json", "row_from_event", "screened"]

_log = logging.getLogger(__name__)

#: the longest event id a row takes
EVENT_ID_MAX = 128

#: the table's ``raw_data`` limit in characters (schema ``agent_audit.v1.json``); a longer event
#: is cut to it, the flat columns above still hold what was asked of it
RAW_MAX = 262144

#: column -> (path in the event, limit in characters)
_TEXT: dict[str, tuple[tuple[str, ...], int]] = {
    "session_id": (("session_id",), 256),
    "correlation_id": (("correlation_id",), 256),
    "source_app": (("source", "app"), 64),
    "host_id": (("host_id",), 253),
    "actor_type": (("actor", "type"), 64),
    "actor_id": (("actor", "id"), 256),
    "action_type": (("action", "type"), 128),
    "action_outcome": (("action", "outcome"), 64),
    "tool_name": (("tool", "name"), 256),
    "tool_qualified": (("tool", "qualified"), 512),
    "mcp_server": (("mcp", "server_id"), 256),
    "model_id": (("model", "id"), 256),
    "policy_rule_id": (("tool_policy", "rule_id"), 256),
    "policy_action": (("tool_policy", "action"), 64),
}


def canonical_json(event: Mapping[str, Any]) -> str:
    """The event's canonical JSON: sorted keys, no spaces (the text its fallback uid hashes)."""
    return json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


#: the envelope's own identifiers, kept as they are at the top level: the trail is grouped by them,
#: and the screener takes a ``session_id`` for a credential
_IDS = frozenset({"event_id", "session_id", "correlation_id"})

# What an agent's command lines hold beside the screener's shapes (measured on a real trail): a
# literal put in a short variable (``K="..."``), the rest of a header a sender masked only in part,
# and a long random run on its own (an argument of grep, a part of a URL).
_ASSIGNED = re.compile(
    r"(?<![A-Za-z0-9_])(?P<k>[A-Za-z_][A-Za-z0-9_]{0,63})\s{0,3}=\s{0,3}\\*[\"']?"
    r"(?P<v>[A-Za-z0-9+/_-]{20,512})(?![A-Za-z0-9+/_-])"
)
_HERE = re.compile(r"<<<\s{0,3}\\*[\"']?(?P<v>[A-Za-z0-9+/_-]{20,512})(?![A-Za-z0-9+/_-])")
_AFTER_MASK = re.compile(
    r"(?i)(?:<redacted>|\[redacted\])\s{1,3}(?:auth=)?(?P<v>[A-Za-z0-9+/_.=-]{16,512})"
)
_RUN = re.compile(r"(?<![A-Za-z0-9+/_-])(?P<v>[A-Za-z0-9]{32,512})(?![A-Za-z0-9+/_-])")
_URL_RUN = re.compile(r"(?<=/)(?P<v>[A-Za-z0-9]{32,512})(?![A-Za-z0-9+_-])")
# a capability URL (a calendar feed, a share link): its last path part is the credential
_CAPABILITY = re.compile(r"(?i)https?://[^\s\"'\\<>]{1,256}?/(?P<v>[0-9a-f]{64})(?![A-Za-z0-9_-])")
#: names whose random-looking value identifies something public
_PUBLIC_NAME = re.compile(
    r"(?i)(?:sha\d*(?:sum)?|hash|digest|checksum|commit|rev|ref|head|base|uuid|uid|id|etag|md5)$"
)
#: a value this long is replaced wherever the event repeats it
_REPEAT_MIN = 16


def _random(value: str, *, mixed: bool) -> bool:
    """A run that reads as generated, not written: digits and letters (``mixed``: both cases too,
    which no hex digest has) with many different characters."""
    has = [any(f(c) for c in value) for f in (str.isdigit, str.islower, str.isupper)]
    if not has[0] or not (all(has) if mixed else has[1] or has[2]):
        return False
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in Counter(value).values()) >= (
        4.0 if mixed else 3.0
    )


def _literals(text: str) -> Iterator[tuple[int, int]]:
    for m in _ASSIGNED.finditer(text):
        v = m.group("v")
        if not _PUBLIC_NAME.search(m.group("k")) and "/" not in v[:1] and _random(v, mixed=False):
            yield m.span("v")
    for m in _HERE.finditer(text):
        if _random(m.group("v"), mixed=False):
            yield m.span("v")
    for m in _AFTER_MASK.finditer(text):
        if _random(m.group("v"), mixed=False):
            yield m.span("v")
    for m in _CAPABILITY.finditer(text):
        yield m.span("v")
    for rx in (_RUN, _URL_RUN):
        for m in rx.finditer(text):
            if _random(m.group("v"), mixed=True):
                yield m.span("v")


def screened(event: Mapping[str, Any]) -> dict[str, Any]:
    """``event`` with every credential found in its text replaced by ``[REDACTED:<type>:<n>]``:
    the screener's secret types (personal data and addresses stay) and the literals above. Each
    string is screened on its own and under the name of its field, so ``{"password": "x"}`` is
    found as ``password=x`` is; a value found once is replaced wherever the event repeats it."""
    screener = Screener(types=SECRET_TYPES)
    labels: dict[str, str] = {}

    def keep(value: str, label: str) -> str:
        if len(value) >= _REPEAT_MIN and not value.isalpha():
            labels.setdefault(value, label)
        return label

    def text(value: str, key: str | None) -> str:
        if key is not None and value.strip():
            lead = f"{key}="
            for start, _end, kind, found in screener.find(lead + value[:512]):
                if start == len(lead):
                    return keep(value, screener.label(kind, found))
        out, done = screener.screen(value)
        for r in done:
            keep(value[r.start : r.end], r.label)
        pos, parts = 0, []
        for start, end in sorted(_literals(out)):
            if start < pos:
                continue
            parts += [
                out[pos:start],
                keep(out[start:end], screener.label("secret", out[start:end])),
            ]
            pos = end
        return "".join(parts) + out[pos:]

    def walk(node: Any, key: str | None, leaf: Callable[[str, str | None], str]) -> Any:
        if isinstance(node, str):
            return leaf(node, key)
        if isinstance(node, Mapping):
            return {k: walk(v, str(k), leaf) for k, v in node.items()}
        if isinstance(node, (list, tuple)):
            return [walk(v, key, leaf) for v in node]
        return node

    def rest(leaf: Callable[[str, str | None], str], doc: Mapping[str, Any]) -> dict[str, Any]:
        return {k: v if k in _IDS else walk(v, str(k), leaf) for k, v in doc.items()}

    clean = rest(text, event)
    if not labels:
        return clean
    again = re.compile("|".join(map(re.escape, sorted(labels, key=len, reverse=True))))
    return rest(lambda value, _key: again.sub(lambda m: labels[m.group(0)], value), clean)


def _dig(event: Mapping[str, Any], path: tuple[str, ...]) -> Any:
    node: Any = event
    for key in path:
        if not isinstance(node, Mapping):
            return None
        node = node.get(key)
    return node


def _text(value: Any, limit: int) -> str | None:
    if isinstance(value, str) and value.strip():
        return value[:limit]
    return None


def _time(value: Any, now: datetime | None) -> str:
    """RFC 3339 UTC of ``timestamp_utc``; the receive time when it is missing or unreadable."""
    if isinstance(value, str):
        try:
            when = datetime.fromisoformat(value.strip())
        except ValueError:
            when = None
        if when is not None:
            if when.tzinfo is None:
                when = when.replace(tzinfo=UTC)
            return when.astimezone(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return (
        (now or datetime.now(UTC))
        .astimezone(UTC)
        .isoformat(timespec="microseconds")
        .replace("+00:00", "Z")
    )


#: what no event id holds: control characters and lone surrogates
_NOT_IN_ID = re.compile("[\x00-\x1f\x7f-\x9f\ud800-\udfff]")


def _usable(given: Any) -> bool:
    """Whether a sender's ``event_id`` names the row as it is (never trimmed or cut)."""
    return (
        isinstance(given, str)
        and len(given) <= EVENT_ID_MAX
        and given == given.strip()
        and not _NOT_IN_ID.search(given)
        and not MADE_ID.fullmatch(given)
    )


def _uid(event: Mapping[str, Any], canonical: str) -> str:
    given = event.get("event_id")
    if given is None or given == "":  # no id: the content names the row
        if as_unicode(event) != event:  # written out, two events could read alike
            return content_id(event)
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    if _usable(given):
        return given
    made = content_id(event)
    _log.warning("an event's event_id is malformed: its row is %s, made from the content", made)
    return made


def row_from_event(
    event: Mapping[str, Any], tlp: str, *, now: datetime | None = None
) -> dict[str, Any]:
    """The row of ``event`` for a table whose rows carry the label ``tlp`` (a canonical TLP 2.0
    label; anything else raises ``ValueError``). ``now`` is the receive time, used only when the
    event has no readable ``timestamp_utc``.

    The row has ``uid`` (the ``event_id``, else the SHA-256 of the canonical JSON, so a resent
    event without an id is the same row). An ``event_id`` that is there and is not text of at most
    :data:`EVENT_ID_MAX` characters without surrounding space or control characters does not drop
    the event and is not repaired: the uid is made from the content (:mod:`homelabnext.made_id`)
    and ``raw_data`` says ``event_id_made``. Then ``time``, ``tlp``, the flat columns, the ATT&CK
    columns when the tool is tagged, and ``raw_data``. The uid is taken from the event as
    received, the tag from it too, every other text from the :func:`screened` one; a lone
    surrogate is written out.
    """
    if not isinstance(event, Mapping):
        raise TypeError("an agent event is a JSON object")
    label = str(_tlp.parse_stored(tlp))
    text = as_unicode(event)
    canonical = canonical_json(text)
    clean = screened(text)
    given = event.get("event_id")
    if given not in (None, "") and not _usable(given):
        clean["event_id_made"] = True
    row: dict[str, Any] = {
        "uid": _uid(event, canonical),
        "time": _time(event.get("timestamp_utc"), now),
        "tlp": label,
    }
    for column, (path, limit) in _TEXT.items():
        value = _text(_dig(clean, path), limit)
        if value is not None:
            row[column] = value
    blocked = _dig(event, ("tool_policy", "blocked"))
    if isinstance(blocked, bool):
        row["policy_blocked"] = blocked
    found = tag(text)
    if found:
        row["attack_tactic_id"] = found["tactic_id"]
        row["attack_tactic"] = found["tactic"]
        row["attack_technique_id"] = found["technique_id"]
        row["attack_technique"] = found["technique"]
    row["raw_data"] = canonical_json(clean)[:RAW_MAX]
    return row
