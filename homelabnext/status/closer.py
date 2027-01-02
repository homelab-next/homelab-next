# SPDX-License-Identifier: Apache-2.0
"""``hnx status closer``: the small service that closes one security alert with a reason
(ADR-0072 decisions 9 and 10, ``docs/status.md``, "Close one alert").

It runs as a user of its own and listens on a Unix socket; only the hub's user is answered
(``SO_PEERCRED``, :func:`.sender.serve`).  A request is ``{item, occurrence, person, reason,
note}`` and nothing else: the alert's id comes from the hub's own state file, never from the form,
and ``occurrence`` is the digest of what the person saw.  Its one power is the broker action
``alert.close``; it is a broker caller, never an approval relay.

A ledger row (the alert and its digest) is written before the broker is asked and removed only
where the broker surely closed nothing, so an unsure close counts against the hourly cap and is
told of.  The hub and the collector read the ledger and never write it."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

from conformance.protocols.broker import BrokerError, Denied, InvalidArguments
from homelabnext.case_alerts import REASONS, note_of
from homelabnext.state import StateError, StateStore

from .hub import PREFIX, effective_state
from .model import SourceSpec
from .sender import _ITEM, _PERSON, LEDGER_MODE, _log_safe, _no_doubles, prepare_ledger

__all__ = [
    "DEFAULT_ACTION",
    "DEFAULT_MAX_PER_HOUR",
    "OK_CODES",
    "SAID",
    "Closer",
    "alert_of",
    "announce",
    "ledger_key",
]

DEFAULT_ACTION = "alert.close"
DEFAULT_MAX_PER_HOUR = 30
#: longer than the handler's own 30 s
BROKER_TIMEOUT_S = 45.0
FIELDS = frozenset({"item", "occurrence", "person", "reason", "note"})
DIGEST = re.compile(r"[0-9a-f]{32}")
_ID = re.compile(r"[0-9]{1,12}")
_log = logging.getLogger(__name__)
OK_CODES = frozenset({"closed", "closed-earlier"})

SAID = {
    "closed": "The alert is closed.",
    "closed-earlier": "The alert is closed: the earlier press closed it, or may have.",
    "already-closed": "The alert was closed already, nothing was changed.",
    "bad-request": "The request was not understood, nothing was closed.",
    "not-allowed": "Only the hub may ask for this, nothing was closed.",
    "unknown-item": "The hub does not know this alert any more, nothing was closed.",
    "stale": "The hub's list of alerts is old, nothing was closed.",
    "changed": "The alert changed since you read it, nothing was closed. Read it again.",
    "in-case": "The alert is in a case: it is closed with its case. Nothing was closed.",
    "not-listed": "This alert's customer is not one the hub may close, nothing was closed.",
    "no-resolution": "The case manager has no resolution for this reason, nothing was closed.",
    "unknown-alert": "The case manager has no such alert, nothing was closed.",
    "not-read": "The case manager could not be read, nothing was closed.",
    "cap": "The limit of closed alerts for one hour is reached, nothing was closed.",
    "held": "The lab holds this action at the moment, nothing was closed.",
    "refused": "The close was refused, nothing was closed.",
    "broker-down": "The service that closes alerts cannot be reached, nothing was closed.",
    "unconfirmed": "No clear answer came back, so it is not known whether the alert was closed. "
    "Look at it in the case manager.",
    "state-unreadable": "The hub's readings could not be read, nothing was closed.",
}
#: what the handler answers where it wrote nothing
_HANDLER = frozenset(
    {"already-closed", "changed", "in-case", "not-listed", "no-resolution", "unknown-alert",
     "not-read"}
)  # fmt: skip


def answer(code: str) -> dict[str, Any]:
    return {"ok": code in OK_CODES, "code": code, "message": SAID[code]}


def ledger_key(alert_id: str | int, occurrence: str) -> str:
    return hashlib.sha256(f"{alert_id}:{occurrence}".encode("ascii")).hexdigest()[:32]


def alert_of(
    specs: Mapping[str, SourceSpec], data: Mapping[str, Any], key: str, now: float
) -> tuple[str, Mapping[str, Any] | None]:
    """``(why not, details)`` of the reading ``key``, from the hub's state: ``""`` and the alert's
    details where it can be closed."""
    if not _ITEM.fullmatch(key):
        return "unknown-item", None
    spec = specs.get(key.partition("/")[0])
    record = data.get(f"{PREFIX}/obs/{key}")
    if spec is None or spec.mapping.get("builtin") != "case-alerts" or record is None:
        return "unknown-item", None
    if not isinstance(record, Mapping):
        raise TypeError("the reading is not a mapping")
    if not record:
        return "unknown-item", None
    raw_details = record.get("details")
    if raw_details is not None and not isinstance(raw_details, Mapping):
        raise TypeError("the reading's details are not a mapping")
    details = raw_details or {}
    ident, seen = details.get("id"), details.get("digest")
    if not ident and not seen:
        return "unknown-item", None
    if isinstance(ident, bool) or not _ID.fullmatch(str(ident or "")):
        raise ValueError("the reading's alert id is not in form")
    if not (isinstance(seen, str) and DIGEST.fullmatch(seen)):
        raise ValueError("the reading's digest is not in form")
    if effective_state(record["latest"], now) == "stale":
        return "stale", None
    if details.get("in_case") is not False:
        return "in-case", details
    return "", details


#: a row still "asking" after this long: the closer did not get to write what became of it
ASKING_S = 120


def announce(
    ledger: str | os.PathLike[str],
    told: str | os.PathLike[str],
    views: Mapping[str, Any],
    sender: Any,
    now: float,
) -> int:
    """One loud message per alert closed from the hub, or perhaps closed, and not yet told,
    whatever the persons' settings say; how many were sent.  It names the alert by its id and
    never holds its title or the note.  Marked told (``told``: the collector's own file) only
    after it went, and never where the channel's ceiling would put its notice in its place."""
    from homelabnext.notify import Message

    from . import messages

    block = views.get("messages")
    if not block:
        return 0
    rows = StateStore(ledger, read_only=True).items()
    done = StateStore(told).items()
    admits = getattr(sender, "admits", None)
    count = 0
    for key, row in sorted(rows.items(), key=lambda kv: kv[1]["at"]):
        outcome = str(row["outcome"])
        prev = done.get(key)
        seen: set[str] = set()
        if isinstance(prev, Mapping):
            if "outcome" not in prev and "outcomes" not in prev:
                continue  # an entry from before outcomes were kept still counts as told
            seen.update(str(x) for x in (prev.get("outcomes") or ()))
            if "outcome" in prev:
                seen.add(str(prev["outcome"]))
            if outcome in seen:
                continue
        elif prev is not None:
            continue
        # a future timestamp after a backward clock step must not stay silent
        if outcome == "asking" and 0 <= now - row["at"] < ASKING_S:
            continue
        source = str(row["item"]).partition("/")[0]
        category = ((views.get("sources") or {}).get(source) or {}).get("category")
        if category not in block["categories"]:
            category = block["change_category"]
        reason = REASONS[row["reason"]][0]
        closed = "was closed" if outcome == "closed" else "may have been closed"
        message = Message(
            key=f"{messages.PREFIX}-alert-close/{key}",
            title="An alert closed from the hub",
            body=f"Alert {row['alert_id']} ({row['severity']}) {closed} as {reason}, "
            f"by {row['person']}.",
            level="warn",
            priority=messages.PRIORITY["loud"],
            tags=("status", "alerts"),
            topic=messages.topic_of(views, category),
        )
        if admits and not admits(message):
            _log.warning(
                "the message about alert %s is above the ceiling", _log_safe(row["alert_id"])
            )
            continue
        sender.send(message)
        entry: dict[str, Any] = {"at": now, "outcome": outcome}
        if seen:
            entry["outcomes"] = sorted(seen | {outcome})
        StateStore(told).put(key, entry)
        done[key] = entry
        count += 1
    return count


def _request(raw: bytes) -> dict[str, str] | None:
    try:
        doc = json.loads(raw, object_pairs_hook=_no_doubles)
    except (ValueError, RecursionError):
        return None
    if not (isinstance(doc, dict) and set(doc) == FIELDS):
        return None
    if not all(isinstance(v, str) for v in doc.values()):
        return None
    note = note_of(doc["note"])
    if (
        note is None
        or doc["reason"] not in REASONS
        or not _ITEM.fullmatch(doc["item"])
        or not DIGEST.fullmatch(doc["occurrence"])
        or not _PERSON.fullmatch(doc["person"])
    ):
        return None
    return {**doc, "note": note}


class Closer:
    """``specs``: the registry's status sources; ``state``: the hub's state file, read only;
    ``ledger``: its own; ``broker``: a broker client as its own user."""

    def __init__(
        self,
        specs: Sequence[SourceSpec],
        *,
        state: str | os.PathLike[str],
        ledger: str | os.PathLike[str],
        broker: Any,
        max_per_hour: int = DEFAULT_MAX_PER_HOUR,
        action: str = DEFAULT_ACTION,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.specs = {s.id: s for s in specs}
        self.state = Path(state)
        self.ledger = Path(ledger)
        self.broker = broker
        self.max_per_hour = max_per_hour
        self.action = action
        self.clock = clock

    def _store(self) -> StateStore:
        """A corrupt ledger stops every close and stays where it is: started empty it would
        forget the cap and the closes not yet told."""
        return StateStore(self.ledger, quarantine=False, new_file_mode=LEDGER_MODE)

    def prepare(self) -> None:
        prepare_ledger(self._store(), self.ledger)

    def handle(self, raw: bytes) -> dict[str, Any]:
        request = _request(raw)
        if request is None:
            return answer("bad-request")
        try:
            return answer(self._close(**request))
        except (StateError, OSError, KeyError, TypeError, ValueError) as exc:
            _log.error("the closer could not read or write its own files: %s", _log_safe(exc))
            return answer("state-unreadable")

    def _close(self, item: str, occurrence: str, person: str, reason: str, note: str) -> str:
        now = self.clock()
        data = StateStore(self.state, read_only=True).items()
        try:
            why, details = alert_of(self.specs, data, item, now)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            _log.error("the hub's reading cannot be read (%s)", type(exc).__name__)
            return "state-unreadable"
        if why:
            return why
        assert details is not None
        if details["digest"] != occurrence:
            return "changed"
        ident = str(details["id"])
        key = ledger_key(ident, occurrence)
        row = {
            "item": item,
            "alert_id": ident,
            "severity": str(details.get("severity") or ""),
            "person": person,
            "reason": reason,
            "at": now,
            "outcome": "asking",
        }
        before: list[dict[str, Any] | None] = []
        said: list[str] = []

        def reserve(rows: dict[str, Any]) -> bool:
            old = rows.get(key)
            if old and old["outcome"] == "closed":
                said.append("already-closed")
                return False
            # future tries after a backward clock step do not lock the hourly cap
            tries = [at for r in rows.values() for at in r["tries"] if now - 3600 < at <= now]
            if len(tries) >= self.max_per_hour:
                said.append("cap")
                return False
            before.append(old)
            rows[key] = {**row, "tries": [*(old or {}).get("tries", []), now]}
            return True

        self._store().rewrite(reserve)
        if said:
            return said[0]
        params = {"alert_id": int(ident), "digest": occurrence, "reason": reason}
        code = self._ask({**params, "person": person, "note": note})
        try:
            settled = self._settle(key, code, before[0])
            if isinstance(settled, str):
                code = settled
        except (StateError, OSError) as exc:
            # the row stays "asking", so its message still goes, as "may have been closed"
            _log.error(
                "alert %s: the answer was %s but the ledger could not be written: %s",
                ident, code, _log_safe(exc),
            )  # fmt: skip
        _log.info("alert %s: %s asked by %s: %s", ident, reason, person, code)
        return code

    def _settle(self, key: str, code: str, before: Mapping[str, Any] | None) -> str:
        was_unsure = (
            code == "already-closed" and before is not None and before.get("outcome") == "unsure"
        )
        settled = "closed-earlier" if was_unsure else code

        def settle(rows: dict[str, Any]) -> bool:
            if code in ("closed", "unconfirmed"):
                rows[key]["outcome"] = "closed" if code == "closed" else "unsure"
            elif was_unsure:
                assert before is not None
                rows[key] = {**before, "outcome": "closed"}
            elif before:  # nothing was closed by this ask; an earlier unsure one stays
                rows[key] = dict(before)
            else:
                del rows[key]
            return True

        self._store().rewrite(settle)
        return settled

    def _ask(self, params: Mapping[str, Any]) -> str:
        """The code.  ``unconfirmed`` is every case where the alert may have been closed."""
        try:
            result = self.broker.call(self.action, params)
        except (Denied, InvalidArguments) as exc:
            reason = getattr(exc, "reason", "invalid")
            _log.error("the broker refused the close: %s", _log_safe(reason))
            return "held" if reason == "approval-required" else "refused"
        except BrokerError as exc:
            _log.error(
                "the broker did not close or did not say: %s",
                _log_safe(getattr(exc, "reason", "broker-error")),
            )
            unsent = (FileNotFoundError, ConnectionRefusedError, PermissionError)
            return "broker-down" if isinstance(exc.__context__, unsent) else "unconfirmed"
        output = result.get("output") if isinstance(result, Mapping) else None
        if isinstance(output, Mapping):
            if output.get("closed") is True:
                return "closed"
            if output.get("refused") in _HANDLER:
                return str(output["refused"])
        _log.error("the broker's answer does not say what became of the alert")
        return "unconfirmed"
