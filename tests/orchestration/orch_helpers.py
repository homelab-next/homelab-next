# SPDX-License-Identifier: Apache-2.0
"""Shared fixtures of the orchestration telemetry tests: the schema's own examples as the job
records, a fixed clock, and the turn source adapter on a loopback fake of the gateway's usage
log (:mod:`conformance.fakes.gateway_usage_api`), holding the example jobs' calls."""

from __future__ import annotations

import json
from pathlib import Path

from conformance.fakes.gateway_usage_api import KEY_ENV, FakeUsage
from conformance.protocols.inference import TURN_FIELDS
from homelabnext.conform.adapters.gateway_usage import make as make_turn_source
from homelabnext.events.envelope import canonical_body
from homelabnext.status.model import parse_iso

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).resolve().parent
EXAMPLES = ROOT / "schemas" / "events" / "examples"
CONTROLLER_EXAMPLE = "agent.job.finished.controller.json"
#: a controller backend name as it is emitted (local_backend_used, verbatim): a leading dot
DOTTED_EXAMPLE = "agent.job.finished.dotted-backend.json"
#: a run with its trace and its parent's (1.3)
TRACED_EXAMPLE = "agent.job.finished.traced.json"
#: a run of an incident recall (1.4)
RECALL_EXAMPLE = "agent.job.finished.recall.json"
#: a memory pass (1.5)
PASS_EXAMPLE = "agent.job.finished.pass.json"
#: well after every example job finished (the last at 03:00)
T0 = parse_iso("2026-01-01T06:00:00Z")
#: a neutral turn record with every value unknown (``BLANK | {...}`` fills a test's turn)
BLANK = dict.fromkeys(TURN_FIELDS)
#: the turn source adapter, as ``--turn-source`` names it
TURN_SOURCE = "homelabnext.conform.adapters.gateway_usage:make"
CLIENT_ADDRESS = "192.0.2.10"  # no-raw-endpoint: allow a planted client address the store must drop
#: values planted in the records that a store or a page must never hold
NEVER = (
    "fake prompt text",
    "fake model output",
    "fake free text",
    "fake upstream text",
    "upstream.example.com",
    CLIENT_ADDRESS,
    "user-fake",
    "end-user-fake",
    "fake-key-hash",
    "fake-cache-key",
    "team-fake",
    "fake-session",
    "agent-triage",
)
#: in every record: what the gateway writes and a turn drops, and what it never writes
_PLANTED = {
    "key": "agent-triage",
    "owner": "profile:agent-triage",
    "note": "fake free text never stored",
    "messages": "fake prompt text that must never be stored",
    "response": "fake model output that must never be stored",
    "api_base": "https://upstream.example.com/v1",
    "client_address": CLIENT_ADDRESS,
    "user": "user-fake",
    "end_user": "end-user-fake",
    "key_hash": "fake-key-hash-0001",
    "cache_key": "fake-cache-key",
    "team_id": "team-fake",
    "session_id": "fake-session",
}
__all__ = [
    "BLANK", "KEY_ENV", "NEVER", "ROOT", "T0", "TURN_SOURCE", "FakeGateway", "body", "examples",
    "turn_source",
]  # fmt: skip


def _record(
    turn_id: str, tag: str, ts: str, tokens: tuple[int, int], duration_ms: int, **kw
) -> dict:
    """One usage record of the gateway: a served chat call unless ``kw`` says otherwise."""
    return _PLANTED | {
        "ts": ts, "turn_id": turn_id, "gateway_tag": tag, "model_role": "mdl:triage-large",
        "deployment": "example-27b", "call_type": "chat", "status": 200, "error_code": None,
        "input_tokens": tokens[0], "output_tokens": tokens[1], "cache_read_tokens": None,
        "cache_hit": None, "cost_usd": 0.0, "ttft_ms": None, "duration_ms": duration_ms,
    } | kw  # fmt: skip


def records() -> list[dict]:
    """The calls of the example jobs (run-0004 made none) and one of another job."""
    return [
        _record("req-a1", "run-0001", "2026-01-01T00:00:13Z", (20000, 1500), 2100,
                ttft_ms=400, cache_read_tokens=12000, cache_hit=False),
        _record("req-a2", "run-0001", "2026-01-01T00:02:00Z", (21000, 1700), 3000,
                ttft_ms=250, cache_read_tokens=16000, cache_hit=True),
        _record("req-x9", "another-job", "2026-01-01T00:30:00Z", (5, 5), 1000, cost_usd=0.5),
        # a failure, with a role and a call type that are no names
        _record("req-b1", "gw-run-0002", "2026-01-01T01:00:40Z", (9000, 400), 5000,
                model_role="mdl triage <large>", call_type="ops@upstream.example.com",
                status=503, error_code="fake upstream text never stored"),
        # a deployment that is no name
        _record("req-c1", "run-0003", "2026-01-01T02:00:05Z", (39000, 2000), 4000,
                model_role="mdl:triage-small", ttft_ms=500, cache_read_tokens=31000, cache_hit=False,
                deployment="https://upstream.example.com/v1/models/example-4b"),
    ]  # fmt: skip


class FakeGateway(FakeUsage):
    """The fake usage log holding :func:`records`."""

    def __init__(self, **kw):
        super().__init__(records(), **kw)


def turn_source(gw: FakeUsage, **kw):
    """The adapter's turn source on the fake gateway ``gw``, with the reader's key set."""
    return make_turn_source(base_url=gw.url, env=KEY_ENV, **kw)


def examples() -> list[dict]:
    """The four triage ``agent.job.finished`` examples (completed, failed, no usage, shadow), in
    file order; ``controller`` (the controller's own test event), ``dotted-backend`` and
    ``traced`` are checked on their own, ``recall`` by the agent-ops tests and ``pass`` by the
    schema tests."""
    return [
        json.loads(p.read_text(encoding="utf-8"))
        for p in sorted(EXAMPLES.glob("agent.job.finished.*.json"))
        if p.name
        not in (CONTROLLER_EXAMPLE, DOTTED_EXAMPLE, TRACED_EXAMPLE, RECALL_EXAMPLE, PASS_EXAMPLE)
    ]


def body(event: dict) -> bytes:
    return canonical_body(event)
