# SPDX-License-Identifier: Apache-2.0
"""A notification channel's TLP ceiling (ADR-0033 decision 13: notification channels, and logs
and error text that reach one, are egress points).

:class:`CeilingSender` wraps a sender and applies the shared egress check
(:func:`homelabnext.tlp_egress.egress_check`) to every message before it leaves: the message's
label is the strictest of the label it claims (``Message.tlp``; none is ``red``) and every TLP
marker in its title, body, tags, link, topic and email target.  A notification is not stored, so
it has no recorded label.  A message above the channel's ceiling is not sent as written: a fixed
notice goes in its place, at the same level and priority, to the channel's default topic and no
extra email target, carrying only the fixed ``recovered`` tag when the message was a recovery and
saying only that a notification was withheld and at which label.  So the page still arrives and
nothing the message's producer wrote leaves.  The notifier's state is unchanged by the swap: it
still holds the problem as sent, and the recovery, labelled at least as strictly as the problem
(:meth:`Notifier._recover`), goes through the same check.

A channel has no default ceiling (decision 6: a reader with no declared TLP ceiling is refused):
its ceiling is declared once, as the ``tlp_ceiling`` of the registry's ``notify`` row (service
schema 2.8), or by the command that pages (``--notify-ceiling``), ``red`` for a channel only the
lab's operators read; a command is refused without either, and when both are given they must
agree (:func:`channel_ceiling`).  No producer in this repository
labels its messages yet, so on a channel below ``red`` every one of their pages arrives as the
notice: safe, and only useful once producers claim labels.
"""

from __future__ import annotations

import logging
from dataclasses import replace

from homelabnext import tlp
from homelabnext.tlp_egress import NO_RECORD, egress_check

from .core import Message, Sender

__all__ = [
    "WITHHELD_TITLE",
    "CeilingSender",
    "ceiling_arg",
    "ceiling_from_flag",
    "channel_ceiling",
]

WITHHELD_TITLE = "Notification withheld (TLP)"

log = logging.getLogger("homelabnext.notify")


class CeilingSender:
    """Send through ``inner`` what ``ceiling`` (a parsed label) admits; a notice in place of the
    rest.  ``withheld`` counts the messages replaced."""

    def __init__(self, inner: Sender, ceiling: tlp.Label) -> None:
        if type(ceiling) is not tlp.Label:
            raise TypeError(f"ceiling must be a Label, not {type(ceiling).__name__}")
        self.inner = inner
        self.ceiling = ceiling
        self.withheld = 0

    def __repr__(self) -> str:
        return f"CeilingSender({self.inner!r}, ceiling={self.ceiling})"

    def _check(self, message: Message):
        body = [
            message.title,
            message.body,
            list(message.tags),
            message.click or "",
            message.topic or "",
            message.email or "",
        ]
        return egress_check(self.ceiling, message.tlp, recorded=NO_RECORD, body=body)

    def admits(self, message: Message) -> bool:
        """Whether :meth:`send` would send ``message`` as written, not the withheld notice."""
        return self._check(message).allowed

    def send(self, message: Message) -> None:
        decision = self._check(message)
        if decision.allowed:
            self.inner.send(message)
            return
        self.withheld += 1
        log.warning(
            "notification withheld: labelled %s, above the channel's %s ceiling",
            decision.label,
            self.ceiling,
        )
        notice = replace(
            message,
            title=WITHHELD_TITLE,
            body=(
                f"A {message.level} notification labelled {decision.label} is above this "
                f"channel's {self.ceiling} ceiling and was not sent; read it where it is held."
            ),
            tags=("recovered",) if "recovered" in message.tags else (),
            click=None,
            topic=None,
            email=None,
            tlp=str(self.ceiling),
        )
        self.inner.send(notice)


def ceiling_from_flag(value: object) -> tlp.Label:
    """``--notify-ceiling`` parsed as a declaration: a parsed label is itself, and ``None`` (the
    flag not given) or anything but a label is refused (``ValueError``), never read as ``red``: a
    channel without a declared ceiling is refused (ADR-0033 decision 6)."""
    if value is None:
        raise ValueError(
            "--notify-ceiling: a notification channel must declare its TLP ceiling "
            "(red for a channel only the lab's operators read; ADR-0033 decision 6)"
        )
    if type(value) is tlp.Label:
        return value
    try:
        return tlp.parse(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"--notify-ceiling: {exc}") from None


def channel_ceiling(
    declared: object, registry: object = None, *, capability: str = "notify"
) -> tlp.Label:
    """The ceiling of the channel the ``capability`` row of ``registry`` names: the row's
    ``tlp_ceiling`` (declared once, per receiver) or ``declared`` (``--notify-ceiling``, parsed or
    None).  Both given and different is refused (``ValueError``), so two commands paging one
    channel cannot disagree; neither given is refused as :func:`ceiling_from_flag` refuses it."""
    row = registry.by_capability(capability) if registry is not None else None
    stated = getattr(row, "tlp_ceiling", None)
    if stated is None:
        return ceiling_from_flag(declared)
    from_row = tlp.parse(stated)
    if declared is not None and ceiling_from_flag(declared) != from_row:
        raise ValueError(
            f"--notify-ceiling {ceiling_from_flag(declared)} disagrees with the registry's "
            f"{capability} row ({row.name}: tlp_ceiling {from_row}); drop the flag or change the row"
        )
    return from_row


def ceiling_arg(value: str) -> tlp.Label:
    """:func:`ceiling_from_flag` as an argparse ``type``: a bad label is a usage error."""
    import argparse

    try:
        return ceiling_from_flag(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None
