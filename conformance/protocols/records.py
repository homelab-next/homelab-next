# SPDX-License-Identifier: Apache-2.0
"""Contract for ``records``: the propose -> decide -> complete lifecycle.

Agents can write only into the ``inbox`` lane; only the decision maker moves notes into
``decided/approved|denied|completed``.  A completion request moves every note it names from
approved to completed in one step (all-or-nothing).

A name is taken when a note of that name is in *any* lane, the inbox or a decided one: ``propose``
then raises ``FileExistsError``, so no namesake can be filed for a later decision to overwrite.

A decision is final and atomic.  ``approve`` and ``deny`` take a note from the inbox only: a note
that is not there (unknown, or already approved, denied or completed) raises
``FileNotFoundError`` and nothing moves.  Of two decisions on one note, even concurrent ones,
at most one succeeds and the note ends in exactly one lane (a loser of a real race raises
``FileNotFoundError``).  The suite's ``decide-is-atomic`` (a SHOULD) can only race what runs in
its own process, one preemption at a time: it stops one decision before a line of the adapter's
own package and runs the other whole in between.  That finds a check-then-act window inside one
decision (check, copy, unlink); it cannot find a race that needs both decisions preempted (a lock
file taken by check-then-create), one inside the server behind a remote adapter, or one in code
it does not trace.  This clause is the contract either way.  Subject = :class:`RecordsTarget`, which the fake builds from ``homelabnext.records`` over a
temporary directory.

**The lifecycle (contract 1.2, ADR-0044), :class:`RecordsLifecycleTarget`, feature
``lifecycle``.** The whole tree (findings, tasks, holds, recalls, the deconfliction ledger),
its events, the person's decisions and the refusals.  A provider of :class:`RecordsTarget` alone
claims the contract: the lifecycle checks are reported as skipped, "target does not declare
feature(s) lifecycle".  A refusal raises an exception whose ``reason`` is the refusal's code
(as ``conformance.protocols.broker.BrokerError`` carries it).  The subject is configured with:

- the agents ``profile:triage`` (addressed by recalls, TLP ceiling red), ``profile:scribe`` (a
  grader of the ledger, not addressed, ceiling amber) and ``profile:controller`` (reads every
  part of a recall);
- the people ``sso:operator-one`` and ``sso:operator-two``, and an allowlisted approver that is
  an agent, ``sso:robot``;
- the actions ``service.restart`` (execute, needs an approval and an approved record) and
  ``exercise.run`` (the same, and needs an active ledger entry for its ``host``).

**ADR-0040 decision 6 (leave-the-product export).** :class:`RecordsPortability` (contract 1.1,
optional, feature ``portable``), ``markdown-tree`` format.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from conformance.protocols.migration import Migratable

if TYPE_CHECKING:  # named in signatures only: not data types of this contract
    from pathlib import Path

#: members newer than 1.0 (ADR-0041 decision 3)
SINCE = {
    "RecordsLifecycleTarget.act": "1.2",
    "RecordsLifecycleTarget.approve": "1.2",
    "RecordsLifecycleTarget.approve_request": "1.2",
    "RecordsLifecycleTarget.complete": "1.2",
    "RecordsLifecycleTarget.completion_request": "1.2",
    "RecordsLifecycleTarget.deny": "1.2",
    "RecordsLifecycleTarget.list": "1.2",
    "RecordsLifecycleTarget.person": "1.2",
    "RecordsLifecycleTarget.propose": "1.2",
    "RecordsLifecycleTarget.read": "1.2",
    "RecordsLifecycleTarget.run": "1.2",
    "RecordsLifecycleTarget.submit": "1.2",
    "RecordsLifecycleTarget.now": "1.2",
    "RecordsLifecycleTarget.tick": "1.2",
    "RecordsPortability.export": "1.1",
    "RecordsPortability.export_formats": "1.1",
    "RecordsPortability.import_": "1.1",
    "RecordsPortability.slot": "1.1",
}

__all__ = ["RecordsLifecycleTarget", "RecordsPortability", "RecordsTarget"]


@runtime_checkable
class RecordsTarget(Protocol):
    def propose(self, note: Mapping[str, Any], body: str = "") -> str:
        """Agent side.  Returns the note name.  Raises ValueError (naming the field) when the
        note is invalid, FileExistsError when the name is taken in any lane, PermissionError for
        a lane violation."""

    def completion_request(self, related: Sequence[str], body: str, *, agent: str) -> str: ...

    def list(self, lane: str) -> Sequence[str]: ...

    def read(self, lane: str, name: str) -> tuple[Mapping[str, Any], str]: ...

    # decision-maker side (never given to agents)
    def approve(self, name: str) -> None:
        """Inbox -> approved, atomically.  FileNotFoundError when ``name`` is not in the inbox."""

    def deny(self, name: str, reason: str | None = None) -> None:
        """Inbox -> denied, atomically.  FileNotFoundError when ``name`` is not in the inbox."""

    def complete(self, name: str) -> None: ...


@runtime_checkable
class RecordsLifecycleTarget(RecordsTarget, Protocol):
    def act(self, actor: str, action: str, params: Mapping[str, Any] | None = None) -> Any:
        """The agent ``actor`` does a records action (``finding.file``, ``task.update``,
        ``records.read``, ``recall.ack``, ...) and gets its result."""

    def submit(
        self,
        actor: str,
        action: str,
        params: Mapping[str, Any],
        *,
        target: str,
        related: str | None = None,
    ) -> str:
        """File a request of a gated action, naming the approved record it carries out."""

    def approve_request(self, request_id: str, approver: str) -> None: ...

    def run(self, actor: str, request_id: str) -> Any:
        """Run an approved request: what a hold, a record or the ledger refuses, refuses here."""

    def person(self, approver: str, op: str, fields: Mapping[str, Any]) -> Mapping[str, Any]:
        """A person's operation: ``records-pending``, ``records-decide``, ``hold-place``,
        ``hold-release``, ``recall-raise``, ``recall-resolve``."""

    def now(self) -> datetime:
        """The time the store judges by now (UTC); a scenario dates what it files from it."""

    def tick(self, seconds: float) -> None:
        """Test hook (``clock-control``): move the clock the store judges time by."""


@runtime_checkable
class RecordsPortability(Migratable, Protocol):
    """Optional (feature ``portable``): leave this product with everything it holds (ADR-0040
    decision 6).  A provider without it claims the contract all the same.

    ``import_`` makes the store hold exactly what the export holds, ids and links unchanged, so
    running it twice changes nothing more.  It verifies the whole tree first and raises
    ``homelabnext.modules.importcheck.ImportRefused``, having changed nothing.

    **The conformance checks of this feature need a throwaway store of their own**, and a second
    one from the same factory: they import, which replaces all a store holds.  They write only
    into a store whose adapter has ``disposable = True``, set from the target's settings and never
    by default, and that shows nothing through this contract; else they fail as not proved."""

    def export(self, dest: Path, fmt: str) -> dict[str, Any]:
        """Write everything the store holds into the empty directory ``dest`` in ``fmt`` (one of
        ``export_formats``) and return its manifest."""
