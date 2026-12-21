# SPDX-License-Identifier: Apache-2.0
"""The events intake (homelabnext.events.intake): the forwarder's server side.

Every answer of the forwarder contract (docs/events.md) is exercised over loopback HTTP, with the
in-memory bus of the conformance fakes behind it, and the real senders (``HttpForwarder`` and the
``Publisher`` outbox) are run against it end to end."""

from __future__ import annotations

import copy
import http.client
import json
from pathlib import Path

import pytest

from conformance.fakes.event_bus import FakeEventBus
from homelabnext.events.envelope import canonical_body
from homelabnext.events.forwarder import LOOPBACK as LOOP
from homelabnext.events.forwarder import HttpForwarder, MisconfiguredError, PermanentError
from homelabnext.events.intake import (
    MAX_BODY_BYTES,
    Intake,
    IntakeConfigError,
    make_server,
    parse_config,
)
from homelabnext.events.publisher import Publisher, RetryPolicy
from homelabnext.state import StateStore

REPO = Path(__file__).resolve().parents[2]
EXAMPLE = json.loads((REPO / "schemas/events/examples/agent.job.failed.valid.json").read_text())
CONTROLLER_TOKEN = "c" * 40
OTHER_TOKEN = "o" * 40
TOKENS = {
    "secret:orchestration/events-token": CONTROLLER_TOKEN,
    "secret:dataflow/events": OTHER_TOKEN,
}


def _config(tmp_path, **over):
    doc = {
        "state": str(tmp_path / "intake.json"),
        "publishers": [
            {"name": "agent-jobs", "token": "secret:orchestration/events-token",
             "types": ["homelabnext.agent.job.failed", "homelabnext.agent.job.finished",
                       "homelabnext.agent.job.started", "homelabnext.agent.job.accepted",
                       "homelabnext.agent.job.rejected"],
             "sources": ["svc:orchestrator"]},
            {"name": "dataflow", "token": "secret:dataflow/events",
             "types": ["homelabnext.status.observed"], "sources": ["svc:dataflow"]},
        ],
    }  # fmt: skip
    doc.update(over)
    return parse_config(doc)


class FlakyBus(FakeEventBus):
    """Refuses the next ``fail`` publishes (a bus outage), then stores as the fake does."""

    def __init__(self) -> None:
        super().__init__()
        self.fail = 0
        self.closed = 0

    def publish(self, subject, data, *, msg_id=None):
        if self.fail:
            self.fail -= 1
            raise ConnectionError("the bus is unreachable")
        return super().publish(subject, data, msg_id=msg_id)

    def close(self):
        self.closed += 1


@pytest.fixture
def intake(tmp_path):
    bus = FlakyBus()
    made = []

    def factory():
        made.append(1)
        return bus

    it = Intake(_config(tmp_path), factory, lookup=TOKENS.get)
    server = make_server(it, LOOP, 0)
    import threading

    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    url = f"http://{LOOP}:{server.server_address[1]}"
    yield type("Ctx", (), {"intake": it, "bus": bus, "url": url, "made": made, "tmp": tmp_path})
    server.shutdown()
    server.server_close()


def _post(url, body, *, token=CONTROLLER_TOKEN, ctype="application/cloudevents+json",
          path="/v1/events", extra=None):  # fmt: skip
    host, port = url.removeprefix("http://").split(":")
    conn = http.client.HTTPConnection(host, int(port), timeout=5)
    headers = {"Content-Type": ctype}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    headers.update(extra or {})
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    conn.request("POST", path, body=raw, headers=headers)
    resp = conn.getresponse()
    out = resp.status, json.loads(resp.read() or b"{}")
    conn.close()
    return out


def _event(**data):
    ev = copy.deepcopy(EXAMPLE)
    ev["data"].update(data)
    return ev


def test_publishes_onto_the_bus_under_the_type_with_the_id_as_message_id(intake):
    status, body = _post(intake.url, EXAMPLE, extra={"Idempotency-Key": EXAMPLE["id"]})
    assert (status, body) == (202, {"duplicate": False})
    [msg] = intake.bus._log
    assert msg.subject == "homelabnext.agent.job.failed" and msg.msg_id == EXAMPLE["id"]
    assert msg.data == canonical_body(EXAMPLE)  # the canonical body, whatever was posted
    assert intake.intake.bus_state == "ok"


def test_a_repeat_is_a_duplicate_and_a_changed_body_under_the_same_id_is_refused(intake):
    assert _post(intake.url, EXAMPLE)[0] == 202
    assert _post(intake.url, EXAMPLE) == (200, {"duplicate": True})
    assert len(intake.bus._log) == 1
    status, _ = _post(intake.url, _event(reason="timeout"))
    assert status == 409 and len(intake.bus._log) == 1


@pytest.mark.parametrize(
    ("token", "status"),
    [(None, 401), ("", 401), ("x" * 40, 401), (CONTROLLER_TOKEN + "x", 401)],
)
def test_a_missing_or_unknown_token_is_401_and_publishes_nothing(intake, token, status):
    assert _post(intake.url, EXAMPLE, token=token)[0] == status
    assert intake.bus._log == [] and intake.made == []


def test_a_caller_allowed_part_of_the_controllers_set_is_refused_at_start(tmp_path):
    """The first live deploy allowed agent.job.failed and .finished but not .started: the first
    job's started was refused (403) and, held at the head of the controller's in-order outbox,
    stopped every event behind it. Such a caller is refused before the intake starts."""
    partial = {"name": "agent-jobs", "token": "secret:orchestration/events-token",
               "types": ["homelabnext.agent.job.failed", "homelabnext.agent.job.finished"],
               "sources": ["svc:orchestrator"]}  # fmt: skip
    with pytest.raises(IntakeConfigError) as e:
        _config(tmp_path, publishers=[partial])
    assert "publishers[0].types" in str(e.value) and "homelabnext.agent.job.started" in str(e.value)
    # a caller allowed none of the set (another producer's) is not affected
    assert _config(tmp_path).publishers[1].types == {"homelabnext.status.observed"}


def test_a_token_publishes_only_its_own_types_and_sources(intake):
    # SEC6: agent.job.failed is what A02 resubmits on; only the controller's token may raise it
    assert _post(intake.url, EXAMPLE, token=OTHER_TOKEN)[0] == 403
    other = dict(EXAMPLE, source="svc:not-the-controller")
    assert _post(intake.url, other)[0] == 403
    assert intake.bus._log == []


@pytest.mark.parametrize(
    "body",
    [b"not json", b"[]", json.dumps(dict(EXAMPLE, specversion="0.3")).encode(),
     json.dumps({**EXAMPLE, "data": {"run_id": "r"}}).encode(), b'{"a": NaN}'],
)  # fmt: skip
def test_an_invalid_event_is_400(intake, body):
    status, out = _post(intake.url, body)
    assert status == 400 and "error" in out
    assert intake.bus._log == []


def test_an_idempotency_key_other_than_the_id_is_400(intake):
    assert _post(intake.url, EXAMPLE, extra={"Idempotency-Key": "other"})[0] == 400


def test_content_type_size_and_path_are_checked(intake):
    assert _post(intake.url, EXAMPLE, ctype="text/plain")[0] == 415
    assert _post(intake.url, EXAMPLE, ctype="application/json; charset=utf-8")[0] == 202
    assert _post(intake.url, EXAMPLE, path="/events")[0] == 404
    big = json.dumps(_event(idempotency_key="k" * (MAX_BODY_BYTES + 1))).encode()
    assert _post(intake.url, big)[0] == 413


def test_a_bus_outage_is_503_records_nothing_and_the_retry_goes_through(intake):
    intake.bus.fail = 1
    assert _post(intake.url, EXAMPLE)[0] == 503
    assert intake.intake.bus_state == "down" and intake.bus.closed == 1
    assert StateStore(str(intake.tmp / "intake.json")).keys() == []
    assert _post(intake.url, EXAMPLE) == (202, {"duplicate": False})  # a new connection
    assert len(intake.made) == 2 and len(intake.bus._log) == 1


def test_healthz_needs_no_token_and_reports_the_last_publish(intake):
    host, port = intake.url.removeprefix("http://").split(":")
    conn = http.client.HTTPConnection(host, int(port), timeout=5)
    conn.request("GET", "/healthz")
    resp = conn.getresponse()
    assert (resp.status, json.loads(resp.read())) == (200, {"status": "ok", "bus": "unknown"})


def test_the_outbox_publisher_delivers_through_the_intake_exactly_once(intake):
    """The sender side of the contract (HttpForwarder + Publisher) against the real intake."""
    fwd = HttpForwarder(intake.url + "/v1/events", auth=lambda: f"Bearer {CONTROLLER_TOKEN}")
    pub = Publisher(fwd, StateStore(str(intake.tmp / "pub.json")),
                    policy=RetryPolicy(max_attempts=1, base_s=0.0, factor=1.0, max_s=0.0))  # fmt: skip
    intake.bus.fail = 1
    assert pub.publish(EXAMPLE).status == "pending"  # 503: transient, kept
    assert [r.status for r in pub.flush()] == ["sent"]
    assert len(intake.bus._log) == 1
    # a wrong token is a configuration fault at the sender: the event stays pending
    bad = HttpForwarder(intake.url + "/v1/events", auth=lambda: "Bearer " + "z" * 40)
    with pytest.raises(MisconfiguredError):
        bad.forward(_event(run_id="run-0009"))
    # an id collision is permanent at the sender
    with pytest.raises(PermanentError):
        HttpForwarder(intake.url + "/v1/events", auth=lambda: f"Bearer {CONTROLLER_TOKEN}").forward(
            _event(reason="timeout")
        )


def test_the_newest_ids_are_kept_and_the_oldest_pruned(tmp_path):
    bus = FakeEventBus()
    it = Intake(
        _config(tmp_path, max_ids=2), lambda: bus, lookup=TOKENS.get, clock=iter(range(9)).__next__
    )
    hdr = {"Authorization": f"Bearer {CONTROLLER_TOKEN}", "Content-Type": "application/json"}
    for i in range(3):
        ev = dict(EXAMPLE, id=f"evt-{i}")
        assert it.handle(hdr, json.dumps(ev).encode()).status == 202
    assert sorted(StateStore(str(tmp_path / "intake.json")).keys()) == ["evt-1", "evt-2"]


def _pub(name="a", ref="secret:a", types=("homelabnext.a.b",), sources=("svc:a",), **extra):
    """One publisher entry (its token is a secret reference unless a case says otherwise)."""
    return {"name": name, "token": ref, "types": list(types), "sources": list(sources), **extra}


@pytest.mark.parametrize(
    "over",
    [
        {"state": "relative.json"},
        {"publishers": []},
        {"publishers": [_pub(ref="plain-value")]},  # a value, not a reference
        {"publishers": [_pub(extra=1)]},
        {"publishers": [_pub(types=())]},
        {"publishers": [_pub(types=("*",))]},
        {"publishers": [_pub(), _pub(name="b", sources=("svc:b",))]},  # one token twice
        {"max_ids": 0},
        {"unknown": 1},
    ],
)
def test_the_configuration_is_refused_when_unusable(tmp_path, over):
    with pytest.raises(IntakeConfigError):
        _config(tmp_path, **over)


def test_a_publisher_whose_token_is_unset_or_not_one_line_is_refused_at_start(tmp_path):
    with pytest.raises(IntakeConfigError, match="is not set"):
        Intake(_config(tmp_path), FakeEventBus, lookup={}.get)
    bad = dict(TOKENS, **{"secret:dataflow/events": "tok\nen"})
    with pytest.raises(IntakeConfigError, match="one clean line") as exc:
        Intake(_config(tmp_path), FakeEventBus, lookup=bad.get)
    assert "tok" not in str(exc.value)
