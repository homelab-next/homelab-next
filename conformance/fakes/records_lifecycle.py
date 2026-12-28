# SPDX-License-Identifier: Apache-2.0
"""The lifecycle half of the ``records`` fake (contract 1.2, ADR-0044): the reference broker
over the fake's own records tree, configured with the suite's fixture from the example broker."""

from __future__ import annotations

import json
import shutil
import tempfile
from collections.abc import Mapping
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from functools import cache
from pathlib import Path
from typing import Any

import yaml

from homelabnext.broker.service import BrokerService, load_manifest
from homelabnext.modules.importcheck import build_manifest
from homelabnext.records.export import INDEX, event_index

from .portable import PortableRecordsTarget

EXAMPLES = Path(__file__).resolve().parents[2] / "examples" / "broker"
START = datetime(2026, 3, 1, 12, 0, 0, tzinfo=UTC)
TRIAGE, SCRIBE, CONTROLLER = "profile:triage", "profile:scribe", "profile:controller"
READS = ["records.read", "records.list", "deconfliction.match", "recall.status"]
EVENTS = ["task.update", "task.close", "hold.release", "deconfliction.close"]
FILES = ["proposal.file", "task.file", "hold.place", "finding.file", "deconfliction.register"]


class _Clock:
    def __init__(self) -> None:
        self.offset = timedelta(0)

    def __call__(self) -> datetime:
        self.offset += timedelta(seconds=1)  # two writes are never of one second
        return START + self.offset


def _manifest() -> dict[str, Any]:
    doc = yaml.safe_load((EXAMPLES / "manifest.yml").read_text(encoding="utf-8"))
    next(x for x in doc["lanes"] if x["name"] == "proposals")["note_types"] = [
        "proposal",
        "completion-request",
    ]
    restart = next(a for a in doc["actions"] if a["action"] == "service.restart")
    doc["actions"].append(
        restart
        | {"action": "exercise.run", "requires": {"approved_record": True, "deconflicted": "host"}}
    )
    doc["handler_docs"].append("handlers/exercise-run.handler.json")
    both = [*FILES, *EVENTS, *READS, "recall.ack", "service.restart", "exercise.run"]
    doc |= {
        "dev_identity": False,
        "callers": [
            {"uid": 61001, "profile": TRIAGE, "recall": True},
            {"uid": 61002, "profile": SCRIBE},
            {"uid": 61003, "profile": CONTROLLER},
        ],
        "grants": [
            {"profile": TRIAGE, "actions": both, "max_tier": "execute", "tlp_ceiling": "red"},
            {"profile": SCRIBE, "actions": both, "max_tier": "execute", "tlp_ceiling": "amber"},
            {
                "profile": CONTROLLER,
                "actions": ["recall.status"],
                "max_tier": "read",
                "recall_sees_all": True,
            },
        ],
        "approvers": [
            {"issuer": "sso", "subject": "operator-one"},
            {"issuer": "sso", "subject": "operator-two"},
            {"issuer": "sso", "subject": "robot", "kind": "agent"},
        ],
        "allow_agent_approvers": True,
        "deconfliction": {"graders": [SCRIBE]},
    }
    return doc


@cache
def _fixture() -> tuple[tempfile.TemporaryDirectory, dict[str, Any], list[dict[str, Any]]]:
    """The broker's configuration, written and validated once a process (it is only read)."""
    held = tempfile.TemporaryDirectory(prefix="hnx-conform-records-broker-")
    home = Path(held.name) / "broker"
    shutil.copytree(EXAMPLES, home)
    doc = json.loads((home / "handlers/service-restart.handler.json").read_text("utf-8"))
    doc["action"] = "exercise.run"
    doc["params_schema"]["properties"]["host"] = {"type": "string"}
    (home / "handlers/exercise-run.handler.json").write_text(json.dumps(doc), "utf-8")
    (home / "manifest.yml").write_text(yaml.safe_dump(_manifest()), "utf-8")
    return (held, *load_manifest(home / "manifest.yml"))


class Lifecycle:
    """``RecordsLifecycleTarget``'s own members, over ``<data>/records``."""

    _data: Path
    #: a defective fake's broker
    broker_class: type[BrokerService] = BrokerService
    _service: BrokerService | None = None
    _state: tempfile.TemporaryDirectory | None = None

    @property
    def _broker(self) -> BrokerService:
        if self._service is None:
            held, manifest, docs = _fixture()
            self._state = tempfile.TemporaryDirectory(prefix="hnx-conform-records-state-")
            self.clock = _Clock()
            self._service = self.broker_class(
                Path(self._state.name) / "state",
                deepcopy(manifest),
                handler_docs=deepcopy(docs),
                base_dir=Path(held.name) / "broker",
                data_root=self._data,
                clock=self.clock,
                resolve_secret=lambda name: "a-stand-in",
            )
        return self._service

    def act(self, actor: str, action: str, params: Mapping[str, Any] | None = None) -> Any:
        return self._broker.call(actor, action, dict(params or {}))

    def submit(self, actor, action, params, *, target, related=None) -> str:
        return self._broker.submit(actor, action, dict(params), target=target, related=related)

    def approve_request(self, request_id: str, approver: str) -> None:
        self._broker.approve(request_id, approver)

    def run(self, actor: str, request_id: str) -> Any:
        return self._broker.run(actor, request_id)

    def person(self, approver: str, op: str, fields: Mapping[str, Any]) -> Any:
        return self._broker.records_relay(op, approver, dict(fields))

    def now(self) -> datetime:
        _ = self._broker
        return START + self.clock.offset

    def tick(self, seconds: float) -> None:
        _ = self._broker
        self.clock.offset += timedelta(seconds=seconds)

    def reopen(self) -> None:
        """Forget the broker: the tree under it was replaced."""
        self._service = None


class LifecycleRecordsTarget(Lifecycle, PortableRecordsTarget):
    """The ``records`` fake at 1.2: the lanes, the export and the lifecycle over one tree."""

    features = PortableRecordsTarget.features | {"lifecycle", "clock-control"}


def make(**config: Any) -> LifecycleRecordsTarget:
    """Conformance factory for ``conformance/targets/broker-reference.yml``."""
    return LifecycleRecordsTarget()


class _BlindToHolds(BrokerService):
    def _records_refusal(self, request, params, reader=None):
        found = super()._records_refusal(request, params, reader)
        return None if found and found[0] == "record-held" else found


class _NoAckGate(BrokerService):
    def _gated_finding(self, actor, note):
        return note


class _AnyoneDecides(BrokerService):
    def _judge_person(self, approver, authors=()):
        return None


class HoldBlindRecordsTarget(LifecycleRecordsTarget):
    """Defect: a hold stops nothing."""

    broker_class = _BlindToHolds


class UngatedRecordsTarget(LifecycleRecordsTarget):
    """Defect: a finding is taken before the recall is acked."""

    broker_class = _NoAckGate


class AnyDeciderRecordsTarget(LifecycleRecordsTarget):
    """Defect: whoever asks decides."""

    broker_class = _AnyoneDecides


class ForgettingRecordsTarget(LifecycleRecordsTarget):
    """Defect: an export leaves the events behind."""

    def export(self, dest, fmt):
        super().export(dest, fmt)
        for path in [*Path(dest).rglob("*.yml"), *Path(dest).glob(INDEX)]:
            path.unlink()
        return build_manifest(dest, self.slot, fmt, self._limits)


class TrustingRecordsTarget(LifecycleRecordsTarget):
    """Defect: an import takes whatever events the tree holds."""

    def import_(self, src, manifest, limits=None):
        with tempfile.TemporaryDirectory() as tmp:
            own = Path(tmp, "tree")
            shutil.copytree(src, own)
            (own / INDEX).unlink(missing_ok=True)
            if index := event_index(own):
                (own / INDEX).write_bytes(index)
            return super().import_(
                own, build_manifest(own, self.slot, self.export_formats[0]), limits
            )
