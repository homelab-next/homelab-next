# SPDX-License-Identifier: Apache-2.0
"""The details, delivered by code from the tool results and never from the model's words (ADR-0059
decision 11).

* the page's detail panel gets the turn's stored results as plain text (control, format and bidi
  characters removed, capped); the page sets it as a text node;
* the operator's notification channel gets one message per turn, posted as the broker's
  ``notify.post`` (:class:`homelabnext.broker.client.BrokerClient`), so the broker's audit, rate
  limit, emergency switch and TLP gate apply (the site declares the channel ``red``; the message
  carries no TLP field of its own: the operator does not need one). The case number and name are the title; the body is the same text with every
  address, host name, URL, mail address and path defanged, at most :data:`NOTIFY_BYTES` bytes with
  "more on the page"; no click action, attachment or link is asked for. PARLEY holds no notification
  address, topic or token, and sends no bearer and no identity: the broker takes the caller from
  the socket's peer credentials.

A delivery the broker denies, holds (the emergency switch) or fails, or a broker that cannot be
reached, leaves the details on the page only: :meth:`Delivery.send` returns False and the caller
keeps the spoken answer and adds a fixed sentence. Nothing of the details is logged or recorded
here, and the broker's reason is not kept.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from typing import Any, Protocol

from homelabnext.parley.dispatch import Detail
from homelabnext.parley.indicators import defang
from homelabnext.parley.reducers import MAX_ROWS, reduce_tool

__all__ = [
    "ACTION",
    "NOTIFY_BYTES",
    "PAGE_CHARS",
    "BrokerLike",
    "Delivery",
    "facts",
    "printable",
    "render",
]

NOTIFY_BYTES = 3500
ACTION = "notify.post"
PAGE_CHARS = 20000
MORE = "\n... more on the page"
_DEPTH = 6
_TITLE_CAP = 150


def printable(text: str, cap: int = PAGE_CHARS) -> str:
    """Text with control, format (bidi, zero-width) and line-separator characters removed."""
    out = []
    for ch in text:
        cat = unicodedata.category(ch)
        if ch in ("\n", "\t") or cat not in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp"):
            out.append(ch)
        elif ch in ("\r", "\u2028", "\u2029", "\x85"):
            out.append("\n")
    clean = "".join(out)
    return clean if len(clean) <= cap else clean[: cap - 1].rstrip() + "…"


def _lines(value: Any, indent: int, out: list[str]) -> None:
    pad = "  " * indent
    if indent > _DEPTH:
        out.append(f"{pad}...")
    elif isinstance(value, Mapping):
        for k, v in value.items():
            if isinstance(v, (Mapping, list)) and v:
                out.append(f"{pad}{k}:")
                _lines(v, indent + 1, out)
            else:
                out.append(f"{pad}{k}: {'' if v is None else v}")
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (Mapping, list)):
                out.append(f"{pad}-")
                _lines(item, indent + 1, out)
            else:
                out.append(f"{pad}- {item}")
    else:
        out.append(f"{pad}{value}")


def _proposal_titles(doc: Any) -> str | None:
    """The proposals waiting, as their titles only (the operator asks for more by voice): no file
    names, dates or status on the page. None when the answer is not the expected shape."""
    rows = doc.get("proposals") if isinstance(doc, Mapping) else None
    if not isinstance(rows, list):
        return None
    titles = [
        " ".join(str(r.get("title") or "(no title)").split())
        for r in rows
        if isinstance(r, Mapping)
    ]
    total = doc.get("total")
    count = total if type(total) is int and total >= len(titles) else len(titles)
    head = f"{count} proposal{'' if count == 1 else 's'} waiting"
    more = f"\n... and {count - len(titles)} more" if count > len(titles) else ""
    return (
        "\n".join([head + (":" if titles else ""), *(f"{i}. {t}" for i, t in enumerate(titles, 1))])
        + more
    )


def _approval_lines(doc: Any) -> str | None:
    """The requests waiting for approval, one line each: who asked, for what, on what, and whether
    it is approved already. None when the answer is not the expected shape."""
    rows = doc.get("approvals") if isinstance(doc, Mapping) else None
    if not isinstance(rows, list):
        return None
    lines = []
    for r in rows:
        if not isinstance(r, Mapping):
            continue
        actor = str(r.get("actor") or "an agent").removeprefix("profile:")
        line = f"{actor}: {r.get('action') or '(no action)'}"
        if r.get("target"):
            line += f" on {r['target']}"
        if r.get("approved") is True:
            line += " (approved, not yet run)"
        lines.append(" ".join(line.split()))
    n = len(lines)
    head = f"{n} approval{'' if n == 1 else 's'} waiting"
    ready = doc.get("proposals_on_page")
    if type(ready) is int and ready > 0:
        tail = [
            f"({ready} of the proposals {'is' if ready == 1 else 'are'} ready for your verdict)"
        ]
    else:
        tail = []
    return "\n".join(
        [head + (":" if lines else ""), *(f"{i}. {t}" for i, t in enumerate(lines, 1)), *tail]
    )


#: a tool whose page shows a short form of its answer, not every field
_PAGE_FORMS: dict[str, Callable[[Any], str | None]] = {
    "list_proposals_waiting": _proposal_titles,
    "list_approvals_waiting": _approval_lines,
}


def render(details: Iterable[Detail]) -> str:
    """The stored results as plain text, one block per result: the tool's name, then ``key: value``
    lines (a list as ``-`` lines), or the tool's short page form (:data:`_PAGE_FORMS`). An answer
    that is not JSON is shown as the text it is."""
    blocks = []
    for d in details:
        try:
            doc = json.loads(d.text)
            form = _PAGE_FORMS.get(d.tool)
            short = form(doc) if form else None
            if short is not None:
                blocks.append(short)
                continue
            body: list[str] = []
            _lines(doc, 0, body)
            text = "\n".join(body)
        except (ValueError, RecursionError):
            text = d.text
        blocks.append(f"{d.tool}\n{text}")
    return "\n\n".join(blocks)


def facts(details: Iterable[Detail]) -> tuple[bool, bool]:
    """(an answer held an indicator-bearing field or text, an answer held more than 5 rows). An
    answer a reducer cannot read counts as holding an indicator."""
    indicators = rows = False
    for d in details:
        try:
            r = reduce_tool(d.tool, d.text)
        except Exception:
            indicators = True
            continue
        indicators = indicators or r.indicators > 0
        rows = rows or r.rows > MAX_ROWS
    return indicators, rows


def _cut(text: str, limit: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= limit:
        return text
    room = limit - len(MORE.encode())
    return raw[:room].decode("utf-8", "ignore").rstrip() + MORE


class BrokerLike(Protocol):
    """What the delivery uses of :class:`~homelabnext.broker.client.BrokerClient`."""

    def call(self, action: str, params: Mapping[str, Any] | None = None) -> Any: ...

    def actions(self) -> dict[str, Any]: ...


class Delivery:
    """The broker's ``notify.post`` for one channel, or none (the details are then on the page only)."""

    def __init__(self, broker: BrokerLike | None, channel: str | None) -> None:
        self._broker = broker
        self._channel = channel

    @property
    def configured(self) -> bool:
        return self._broker is not None

    def granted(self) -> str:
        """For ``--check``, nothing is sent: does the broker's manifest carry ``notify.post`` for
        this principal? ``granted``, ``not granted``, ``unreachable`` or ``off`` (no broker set)."""
        if self._broker is None:
            return "off"
        try:
            rows = self._broker.actions().get("actions")
        except Exception:
            return "unreachable"
        names = (
            {r.get("action") for r in rows if isinstance(r, Mapping)}
            if isinstance(rows, list)
            else set()
        )
        return "granted" if ACTION in names else "not granted"

    def send(self, title: str, text: str, case_id: int | None = None) -> bool:
        """One ``notify.post``; True when the broker executed it. The text is defanged here, so
        nothing a caller passes goes out as an address, host name or link."""
        if self._broker is None:
            return False
        params: dict[str, Any] = {
            "channel": self._channel,
            "title": " ".join(defang(title).split())[:_TITLE_CAP] or "PARLEY details",
            "body": _cut(defang(text), NOTIFY_BYTES),
            "severity": "info",
        }
        if case_id is not None:
            params["case_id"] = str(case_id)
        try:
            result = self._broker.call(ACTION, params)
        except Exception:  # denied, held, invalid, unreachable: all only a failed delivery
            return False
        return not _held(result)


def _held(result: Any) -> bool:
    """A result that says the call was queued or held rather than executed."""
    if not isinstance(result, Mapping):
        return False
    return bool(result.get("awaiting_approval") or result.get("held")) or result.get("state") in (
        "pending",
        "held",
    )
