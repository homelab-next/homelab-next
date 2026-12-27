# SPDX-License-Identifier: Apache-2.0
"""Contract for ``events``: a durable pub/sub bus with at-least-once delivery and a DLQ.

* ``publish(subject, data, msg_id=)`` is idempotent per ``msg_id`` (a repeat is dropped).
* A *consumer* (durable, named) sees every matching message published after it was created, and
  nothing published before (a new consumer does not replay the history: JetStream's default
  ``DeliverPolicy.All`` would), in publish order per subject.  ``*`` matches one dotted token,
  ``>`` the rest.
* ``fetch`` never blocks: it returns what is deliverable now (possibly nothing).
* A delivery must be settled: ``ack`` (done), ``nack`` (redeliver, attempt + 1) or ``term``
  (never redeliver).  After ``max_deliver`` failed attempts, or on ``term``, the message goes to
  the consumer's dead-letter list and is never delivered again.  A delivery that is never settled
  (its consumer crashed and was reopened) is a failed attempt too, as JetStream counts every
  delivery against ``MaxDeliver``: a poison message that kills its consumer each time ends in the
  dead letters, not in an endless redelivery loop.  The dead letters are durable state of the
  consumer: a reopened consumer still has them.
* Durables are independent: a message one consumer acked is still delivered to every other
  (no work-queue retention).
* Only the first settlement of a delivery counts; settling it again is a no-op.
* At least once: re-opening a durable consumer (``consumer()`` with the same name, as a
  restarted process does) resumes where it left off.  Acked messages are not delivered again,
  messages published in between are, and every delivery that was fetched but never settled is
  redelivered (attempt + 1).  A delivery handed out before the reopen can no longer be settled:
  its ``ack``, ``nack`` or ``term`` is a no-op, whether the live delivery is still in flight or
  already settled (a stale ``nack`` does not requeue an acked message, a stale ``term`` does not
  dead-letter the live one).

**ADR-0040 decision 6 (leave-the-product export).** :class:`EventPortability` (contract 1.1,
optional, feature ``portable``), ``jsonl`` format.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from conformance.protocols.migration import Migratable

if TYPE_CHECKING:  # named in signatures only: not data types of this contract
    from pathlib import Path

#: members newer than 1.0 (ADR-0041 decision 3)
SINCE = {
    "EventPortability.export": "1.1",
    "EventPortability.export_formats": "1.1",
    "EventPortability.import_": "1.1",
    "EventPortability.slot": "1.1",
    "EventPortability.inventory": "1.1",
}

__all__ = ["Consumer", "Delivery", "EventBus", "EventPortability", "EventsError"]


class EventsError(Exception):
    pass


@dataclass
class Delivery:
    seq: int
    subject: str
    data: bytes
    msg_id: str | None
    attempt: int  # 1 on first delivery
    _settle: Callable[[str], None] | None = field(default=None, repr=False)  # impl hook

    def _do(self, how: str) -> None:
        if self._settle is None:
            raise EventsError("delivery is not attached to a consumer")
        self._settle(how)

    def ack(self) -> None:
        self._do("ack")

    def nack(self) -> None:
        self._do("nack")

    def term(self) -> None:
        self._do("term")


@runtime_checkable
class Consumer(Protocol):
    def fetch(self, n: int = 1) -> Sequence[Delivery]: ...

    def dead_letters(self) -> Sequence[Delivery]: ...


@runtime_checkable
class EventBus(Protocol):
    def publish(self, subject: str, data: bytes, *, msg_id: str | None = None) -> int:
        """Returns the sequence number (the existing one for a repeated ``msg_id``)."""

    def consumer(self, name: str, subject: str, *, max_deliver: int = 3) -> Consumer:
        """Create (or reopen, same name) a durable consumer on a subject pattern."""


@runtime_checkable
class EventPortability(Migratable, Protocol):
    """Optional (feature ``portable``): leave this product with everything the bus holds (ADR-0040
    decision 6).  A provider without it claims the contract all the same.

    That is every message it keeps, in order with its ``msg_id``, and every durable consumer:
    its subject and ``max_deliver``, what it has still to get with the attempts made, and its
    dead letters.  A delivery not yet settled at the export is delivered again after the import,
    as after a consumer's restart; one that had no attempt left is a dead letter.  ``import_``
    makes the bus hold what the export holds, except that no dead letter runs again: a message a
    durable has dead-lettered in the store stays one of its dead letters.  Where the export holds
    another message under that number, or none, one export message that says the same (subject,
    data and ``msg_id``) takes its place, one for one: an equal message that did not fail is
    still delivered.  Equal messages without a ``msg_id`` cannot be told apart: where the numbers of
    the two stores differ, one that waits can take the dead one's place.  Publish with a
    ``msg_id``.  A message acked since the export is
    delivered again, as at-least-once delivery allows: stop consumers before the last export.
    Running it twice changes nothing more.
    It verifies the whole tree first and raises
    ``homelabnext.modules.importcheck.ImportRefused``, having changed nothing.  Messages are not
    archived by this: what a stream has already dropped is in the lake or nowhere.

    **The conformance checks of this feature need a throwaway store of their own**, and a second
    one from the same factory: they import, which replaces all a store holds.  They write only
    into a store whose adapter has ``disposable = True``, set from the target's settings and never
    by default, and that shows nothing through this contract; else they fail as not proved."""

    def inventory(self) -> Mapping[str, Any]:
        """What the bus holds, as JSON values, read without delivering anything:
        ``messages`` (each ``seq``, ``subject``, ``data`` in base64, ``msg_id``) in order, and
        ``durables``, by name."""

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        """Write everything the bus holds into the empty directory ``dest`` in ``fmt`` (one of
        ``export_formats``) and return the manifest."""
