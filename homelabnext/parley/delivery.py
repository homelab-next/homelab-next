# SPDX-License-Identifier: Apache-2.0
"""The details, delivered by code from the tool results and never from the model's words (ADR-0059
decision 11).

* the page's detail panel gets the turn's stored results as plain text (control, format and bidi
  characters removed, capped); the page sets it as a text node;
* the operator's one ntfy topic (from the settings; no second channel) gets one message per turn:
  the case number and name as the title, the same text with every address, host name, URL, mail
  address and path defanged, at most :data:`NTFY_BYTES` bytes with "more on the page", no click
  action, no attachment and no link. It is sent by the repository's one ntfy sender
  (:class:`homelabnext.notify.senders.NtfySender`), which follows no redirect and uses no proxy.

A delivery that fails never loses anything: :meth:`Delivery.send` returns False and the caller
keeps the spoken answer and adds a fixed sentence.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Iterable, Mapping
from typing import Any

from homelabnext.notify.core import Message, Sender
from homelabnext.parley.dispatch import Detail
from homelabnext.parley.indicators import defang
from homelabnext.parley.reducers import MAX_ROWS, reduce_tool

__all__ = [
    "NTFY_BYTES",
    "PAGE_CHARS",
    "Delivery",
    "facts",
    "printable",
    "render",
]

NTFY_BYTES = 3500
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


def render(details: Iterable[Detail]) -> str:
    """The stored results as plain text, one block per result: the tool's name, then ``key: value``
    lines (a list as ``-`` lines). An answer that is not JSON is shown as the text it is."""
    blocks = []
    for d in details:
        try:
            body: list[str] = []
            _lines(json.loads(d.text), 0, body)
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


class Delivery:
    """The one ntfy topic of the settings, or none (the details are then on the page only)."""

    def __init__(self, sender: Sender | None, topic: str | None) -> None:
        self._sender = sender
        self._topic = topic

    @property
    def configured(self) -> bool:
        return self._sender is not None

    def send(self, key: str, title: str, text: str) -> bool:
        """One message; True when it was delivered. The text is defanged here, so nothing a caller
        passes goes out as an address, host name or link."""
        if self._sender is None:
            return False
        body = _cut(defang(text), NTFY_BYTES)
        head = " ".join(defang(title).split())[:_TITLE_CAP] or "PARLEY details"
        try:
            self._sender.send(
                Message(
                    key=key, title=head, body=body, tags=("parley",), topic=self._topic, tlp="red"
                )
            )
        except Exception:  # whatever the sender raises is only a failed delivery
            return False
        return True
