# SPDX-License-Identifier: Apache-2.0
"""The broker handler behind ``alert.close`` (ADR-0072 decisions 10 and 11): close one alert of
the case store with a reason a person picked.

It reads the alert, then makes **one** write: status Closed, the resolution of the reason (looked
up by name, refused where the product has no such name), a note "Closed from the hub by PERSON:
REASON" with the person's own note under what was there, and the reason in the alert's context.
It writes nothing for an alert of a customer the settings do not list, one already closed, one in a
case, one whose status is not open, or one that is no longer as the person saw it (the digest of
:mod:`homelabnext.case_alerts`).  The product has no condition on a write, so a change between the
read and the write is lost.  It has no other call: no case, no merge, no reopen, no delete.

The note and the person are strings from end to end: data in one JSON field, never a command.

The answer is one JSON document, ``{"closed": true, "alert_id"}`` or ``{"refused": CODE,
"alert_id"}``, and exit 0 wherever it is certain that nothing is left unknown.  Exit 1: it could
not work after it may have written (or its settings or key are missing).

The site's settings are one file (:data:`DEFAULT_SETTINGS`): ``cases_url`` (https),
``customers`` (the numbers of the customers whose alerts may be closed) and ``cases_ca_file`` for a
private CA.  The key is the handler's one secret, ``CLOSE_CASES_KEY``: an account with
``alerts_read`` and ``alerts_write`` and no other right (decision 13).  Guide: docs/broker.md,
"Closing one alert"."""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from conformance.protocols.cases import CasesError
from homelabnext._http import check_plaintext
from homelabnext._yaml import load_unique
from homelabnext.case_alerts import OPEN_STATUSES, REASONS, digest, facts, note_of
from homelabnext.conform.adapters.cases_iris import IrisCases

DEFAULT_SETTINGS = "/etc/hnx-alert-close/settings.yml"
_CLOSED = ("Closed", "Merged")
#: seconds for one call; the handler document allows 30 for all of them
TIMEOUT_S = 6.0
_DIGEST = re.compile(r"[0-9a-f]{32}")
_UNSEEN = r"\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ud800-\udfff"
_PERSON = re.compile(rf"[^{_UNSEEN}<>{{}}%]" + r"{1,128}")
_PARAMS = {"alert_id", "digest", "reason", "person", "note"}


class AlertCloseError(RuntimeError):
    """The handler cannot work; the message is safe to print."""


def load_settings(path: str | Path) -> dict[str, Any]:
    """The site's file; an unknown key is refused, so a typing mistake is never a silent
    default."""
    doc = load_unique(Path(path), AlertCloseError)
    need, may = {"cases_url", "customers"}, {"cases_ca_file"}
    if not isinstance(doc, dict) or not need <= set(doc) <= need | may:
        raise AlertCloseError(
            f"the settings file must hold {sorted(need)} and may hold {sorted(may)}"
        )
    customers = doc["customers"]
    if not (isinstance(customers, list) and all(type(c) is int and c > 0 for c in customers)):
        raise AlertCloseError("customers is a list of the case store's customer numbers")
    if any(not isinstance(doc[k], str) or not doc[k] for k in set(doc) - {"customers"}):
        raise AlertCloseError("the settings file's URL and path are texts")
    try:
        check_plaintext(doc["cases_url"], credentials=True, allow_plaintext=False)
    except ValueError:
        raise AlertCloseError("cases_url must be https: the key is never sent in clear") from None
    return doc


def parse_params(doc: Any) -> dict[str, Any]:
    """The broker has checked the same against the handler document."""
    if not isinstance(doc, Mapping) or set(doc) != _PARAMS:
        raise AlertCloseError(f"the params are {', '.join(sorted(_PARAMS))}")
    ident, seen, reason = doc["alert_id"], doc["digest"], doc["reason"]
    person, note = doc["person"], doc["note"]
    if not (
        type(ident) is int
        and 0 < ident < 10**12
        and isinstance(seen, str)
        and _DIGEST.fullmatch(seen)
        and reason in REASONS
        and isinstance(person, str)
        and _PERSON.fullmatch(person)
        and isinstance(note, str)
        and note_of(note) == note
    ):
        raise AlertCloseError("a parameter is not in the allowed form")
    return dict(doc)


def _refused(params: Mapping[str, Any], doc: Mapping[str, Any], customers: list[int]) -> str:
    """Why this alert, as just read, is not to be written to; empty where it is."""
    seen = facts(doc)
    if seen["customer_id"] not in customers:
        return "not-listed"
    if seen["status"] in _CLOSED:
        return "already-closed"
    if seen["in_case"]:
        return "in-case"
    if seen["status"] not in OPEN_STATUSES or digest(seen) != params["digest"]:
        return "changed"
    return ""


def close(cases: IrisCases, params: Mapping[str, Any], customers: list[int]) -> dict[str, Any]:
    """Read, judge, write once.  Raises ``CasesError`` only where the write may have happened."""
    params = parse_params(params)
    ident = params["alert_id"]

    def refused(code: str) -> dict[str, Any]:
        return {"refused": code, "alert_id": ident}

    words, resolution = REASONS[params["reason"]]
    try:
        # found by name before reading the alert, so the read stands right before the write
        resolutions = cases._lookup(
            "res",
            "/manage/alert-resolutions/list",
            "resolution_status_id",
            "resolution_status_name",
        )
        if resolution not in resolutions:
            return refused("no-resolution")
        closed = cases._alert_status_id("Closed")
        status, answer = cases._call("GET", f"/alerts/{ident}")
        if status in (400, 404):
            return refused("unknown-alert")
        if status != 200 or not isinstance(answer, dict) or answer.get("status") != "success":
            return refused("not-read")
        doc = answer["data"]
        if why := _refused(params, doc, customers):
            return refused(why)
    except (CasesError, KeyError, TypeError, ValueError) as exc:
        print(f"alert.close: the case store could not be read: {type(exc).__name__}",
              file=sys.stderr)  # fmt: skip
        return refused("not-read")
    said = f"Closed from the hub by {params['person']}: {words}"
    lines = [str(doc.get("alert_note") or "").rstrip(), said, params["note"]]
    context = doc.get("alert_context")
    body = {
        "alert_status_id": closed,
        "alert_resolution_status_id": resolutions[resolution],
        "alert_note": "\n".join(x for x in lines if x),
        "alert_context": {**(context if isinstance(context, dict) else {}), "hnx_reason": words},
    }
    cases._ok("POST", f"/alerts/update/{ident}", body)
    return {"closed": True, "alert_id": ident}


def main() -> int:
    try:
        settings = load_settings(os.environ.get("HNX_ALERT_CLOSE_SETTINGS") or DEFAULT_SETTINGS)
        key = os.environ.get("CLOSE_CASES_KEY", "")
        if not key:
            raise AlertCloseError("the broker did not hand over CLOSE_CASES_KEY")
        cases = IrisCases(
            settings["cases_url"],
            token=lambda: key,
            ca_file=settings.get("cases_ca_file"),
            timeout=TIMEOUT_S,
        )
        result = close(cases, json.load(sys.stdin), settings["customers"])
    except CasesError as exc:
        # the class only: a product's message can quote what was sent
        print(f"alert.close: the write got no success ({type(exc).__name__})", file=sys.stderr)
        return 1
    except (AlertCloseError, OSError, ValueError) as exc:
        why = str(exc) if isinstance(exc, AlertCloseError) else type(exc).__name__
        print(f"alert.close: {why}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
