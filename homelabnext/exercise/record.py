# SPDX-License-Identifier: Apache-2.0
"""The run record: what crosses from the half that runs a chain to the half that scores it.

One JSON file per run, written on the Caldera guest and read on a host with a lake login.  This
module holds the values and their reading and writing; it does no I/O beyond the two small file
helpers and never reads a clock.  A time without a zone is refused, never guessed.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext.state import atomic_write_text

__all__ = [
    "EXEC_NOT_RUN",
    "RUN_STATUSES",
    "RecordError",
    "RunRecord",
    "StepRecord",
    "load_record",
    "parse_time",
    "write_record",
]

#: the step's ``exec_status`` when Caldera says it did not execute
EXEC_NOT_RUN = "not_run"
RUN_STATUSES = ("refused", "finished", "stopped", "timed_out", "failed")
GUARD_STATES = ("passed", "refused")
_TECHNIQUE = re.compile(r"T\d{4}(\.\d{3})?\Z")


class RecordError(ValueError):
    """A run record that is not whole or not well formed."""


def parse_time(value: Any) -> datetime:
    """``value`` (an ISO 8601 text or a datetime with a zone) as UTC."""
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value)
        except ValueError:
            raise RecordError(f"not a time: {value!r}") from None
    if not isinstance(value, datetime):
        raise RecordError(f"not a time: {value!r}")
    if value.tzinfo is None or value.utcoffset() is None:
        raise RecordError("a time without a zone was given")
    return value.astimezone(UTC)


def _opt_time(value: Any) -> datetime | None:
    return None if value in (None, "") else parse_time(value)


@dataclass(frozen=True)
class StepRecord:
    """One step of a chain as Caldera ran it (or did not)."""

    step_no: int
    tactic: str
    technique: str  # an ATT&CK id, T1234 or T1234.001
    ability_id: str
    ability_name: str
    target: str  # the guest's host name
    started_at: datetime | None
    finished_at: datetime | None
    exec_status: str  # EXEC_NOT_RUN, or what Caldera reported ("success", "failed", ...)
    command: str = ""  # as Caldera ran it; text from the guest, shown to a person only

    def __post_init__(self) -> None:
        if not isinstance(self.step_no, int) or isinstance(self.step_no, bool) or self.step_no < 1:
            raise RecordError("a step number is a whole number from 1")
        if not _TECHNIQUE.match(self.technique):
            raise RecordError(
                f"step {self.step_no}: not an ATT&CK technique id: {self.technique!r}"
            )
        if not self.target.strip():
            raise RecordError(f"step {self.step_no}: a step needs a target")
        if not self.exec_status:
            raise RecordError(f"step {self.step_no}: a step needs an exec_status")
        for name in ("started_at", "finished_at"):
            value = getattr(self, name)
            if value is not None:
                object.__setattr__(self, name, parse_time(value))
        if (
            self.started_at is not None
            and self.finished_at is not None
            and self.finished_at < self.started_at
        ):
            raise RecordError(f"step {self.step_no}: it finished before it started")

    @property
    def ran(self) -> bool:
        """The step executed: Caldera did not say otherwise and both times are known."""
        return (
            self.exec_status != EXEC_NOT_RUN
            and self.started_at is not None
            and self.finished_at is not None
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "step_no": self.step_no,
            "tactic": self.tactic,
            "technique": self.technique,
            "ability_id": self.ability_id,
            "ability_name": self.ability_name,
            "target": self.target,
            "started_at": None if self.started_at is None else self.started_at.isoformat(),
            "finished_at": None if self.finished_at is None else self.finished_at.isoformat(),
            "exec_status": self.exec_status,
            "command": self.command,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> StepRecord:
        try:
            return cls(
                step_no=data["step_no"],
                tactic=str(data.get("tactic", "")),
                technique=str(data["technique"]),
                ability_id=str(data.get("ability_id", "")),
                ability_name=str(data.get("ability_name", "")),
                target=str(data["target"]),
                started_at=_opt_time(data.get("started_at")),
                finished_at=_opt_time(data.get("finished_at")),
                exec_status=str(data["exec_status"]),
                command=str(data.get("command", "")),
            )
        except KeyError as exc:
            raise RecordError(f"a step lacks {exc.args[0]!r}") from None


@dataclass(frozen=True)
class RunRecord:
    """One run: who, what, when, what the guard said, and each step."""

    run_id: str
    chain_id: str
    chain_sha256: str
    caldera_version: str
    caldera_operation_id: str
    started_by: str
    started_at: datetime
    finished_at: datetime | None
    targets: tuple[str, ...]
    guard: str  # "passed" or "refused"
    guard_reasons: tuple[str, ...]
    status: str  # one of RUN_STATUSES
    steps_planned: int
    steps: tuple[StepRecord, ...] = field(default=())
    cleanup: tuple[str, ...] = ()  # what still needs a person's hand; empty: nothing

    def __post_init__(self) -> None:
        if not self.run_id:
            raise RecordError("a run needs an id")
        if self.guard not in GUARD_STATES:
            raise RecordError(f"guard is one of {GUARD_STATES}")
        if self.status not in RUN_STATUSES:
            raise RecordError(f"status is one of {RUN_STATUSES}")
        object.__setattr__(self, "started_at", parse_time(self.started_at))
        if self.finished_at is not None:
            object.__setattr__(self, "finished_at", parse_time(self.finished_at))
        object.__setattr__(self, "targets", tuple(self.targets))
        object.__setattr__(self, "guard_reasons", tuple(self.guard_reasons))
        object.__setattr__(self, "steps", tuple(self.steps))
        object.__setattr__(self, "cleanup", tuple(self.cleanup))
        numbers = [s.step_no for s in self.steps]
        if len(set(numbers)) != len(numbers):
            raise RecordError("two steps share a number")
        if self.steps_planned < len(self.steps):
            raise RecordError("more steps than were planned")

    @property
    def steps_run(self) -> int:
        return sum(1 for s in self.steps if s.ran)

    def as_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "chain_id": self.chain_id,
            "chain_sha256": self.chain_sha256,
            "caldera_version": self.caldera_version,
            "caldera_operation_id": self.caldera_operation_id,
            "started_by": self.started_by,
            "started_at": self.started_at.isoformat(),
            "finished_at": None if self.finished_at is None else self.finished_at.isoformat(),
            "targets": list(self.targets),
            "guard": self.guard,
            "guard_reasons": list(self.guard_reasons),
            "status": self.status,
            "steps_planned": self.steps_planned,
            "steps_run": self.steps_run,
            "steps": [s.as_dict() for s in self.steps],
            "cleanup": list(self.cleanup),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> RunRecord:
        if not isinstance(data, Mapping):
            raise RecordError("a run record is a JSON object")
        steps = data.get("steps", [])
        if not isinstance(steps, Sequence) or isinstance(steps, str):
            raise RecordError("steps is a list")
        try:
            return cls(
                run_id=str(data["run_id"]),
                chain_id=str(data.get("chain_id", "")),
                chain_sha256=str(data.get("chain_sha256", "")),
                caldera_version=str(data.get("caldera_version", "")),
                caldera_operation_id=str(data.get("caldera_operation_id", "")),
                started_by=str(data.get("started_by", "")),
                started_at=parse_time(data["started_at"]),
                finished_at=_opt_time(data.get("finished_at")),
                targets=tuple(str(t) for t in data.get("targets", ())),
                guard=str(data["guard"]),
                guard_reasons=tuple(str(r) for r in data.get("guard_reasons", ())),
                status=str(data["status"]),
                steps_planned=int(data.get("steps_planned", len(steps))),
                steps=tuple(StepRecord.from_dict(s) for s in steps),
                cleanup=tuple(str(x) for x in data.get("cleanup", ())),
            )
        except KeyError as exc:
            raise RecordError(f"a run record lacks {exc.args[0]!r}") from None


def load_record(path: str | os.PathLike[str]) -> RunRecord:
    """Read one run record file."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RecordError(f"cannot read the run record {path}: {exc}") from None
    return RunRecord.from_dict(data)


def write_record(record: RunRecord, path: str | os.PathLike[str]) -> None:
    """Write ``record`` to ``path`` whole or not at all (the shared atomic writer)."""
    text = json.dumps(record.as_dict(), indent=2, sort_keys=True) + "\n"
    atomic_write_text(Path(path), text)
