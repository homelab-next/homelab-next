# SPDX-License-Identifier: Apache-2.0
"""The broker's outbox relay (``hnx broker relay``, :mod:`homelabnext.broker.relay`).

Hermetic: the bus is the JetStream adapter over its in-process wire fake
(:class:`conformance.fakes.jetstream_wire.FakeJetStreamWire`), wrapped where a test needs the bus
to be down, to lose a PubAck, or the relay to crash between the publish and the mark.
"""

from __future__ import annotations

import contextlib
import json
import logging
import textwrap
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from conformance.fakes.jetstream_wire import FakeJetStreamWire
from conformance.protocols.events import EventsError
from homelabnext.broker import cli as broker_cli
from homelabnext.broker.relay import (
    BROKER_SOURCE,
    OutboxRelay,
    RelayBusy,
    RelayFirstStart,
    RelayStore,
)
from homelabnext.broker.service import BrokerService
from homelabnext.broker.state import StateDir
from homelabnext.conform.adapters import nats_jetstream as nj
from homelabnext.conform.adapters._env import AdapterConfigError
from homelabnext.events.envelope import build_event
from tests import plain_broker_example

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = plain_broker_example.directory() / "manifest.yml"
STREAM, PREFIX = "HNX", "hnx"
SECRET = "fake-nats-broker-password-7c1"  # scrub-allow: fake placeholder
MARKER = "fake-body-marker-should-never-be-logged"


class Clock:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


class Wire:
    """The fake server behind a switch: ``down`` refuses everything, ``lose_acks`` stores a
    publish and then loses its PubAck.  Closing this wire never closes the server."""

    def __init__(self, server: FakeJetStreamWire) -> None:
        self.server, self.down, self.lose_acks = server, False, 0

    def request(self, subject, payload=b"", *, headers=None, timeout):
        if self.down:
            url = f"nats://{SECRET}@bus.invalid:4222"  # no-raw-endpoint: allow must not leak
            raise nj.WireError(f"connection refused to {url}")
        msg = self.server.request(subject, payload, headers=headers, timeout=timeout)
        if headers and "Nats-Msg-Id" in headers and self.lose_acks:
            self.lose_acks -= 1
            raise nj.WireError("no reply within 5.0s")
        return msg

    def pull(self, *a, **kw):
        return self.server.pull(*a, **kw)

    def close(self) -> None:
        pass


class Bus:
    """A connect() for the relay: a fresh adapter over the switchable wire, counted."""

    def __init__(self) -> None:
        self.server = FakeJetStreamWire()
        self.wire = Wire(self.server)
        self.connects = 0

    def __call__(self):
        self.connects += 1
        if self.wire.down:
            raise nj.WireError(f"cannot connect: nats://hnx-broker:{SECRET}@bus.invalid:4222")
        return nj.make(wire=self.wire, scratch=False, stream=STREAM, subject_prefix=PREFIX)

    def stored(self) -> list[tuple[str, dict, str]]:
        """(subject, event, Nats-Msg-Id) of every message in the stream, in sequence order."""
        st = self.server.streams.get(STREAM)
        if st is None:
            return []
        return [
            (m.subject, json.loads(m.data), m.headers.get("Nats-Msg-Id"))
            for _, m in sorted(st.msgs.items())
        ]


def event(i: int, etype: str = "homelabnext.decision.requested") -> dict:
    data = {
        "decision_id": f"req-{i:04d}",
        "spec": "broker-approval",
        "subject": f"requests/req-{i:04d}.json",
        "action": "service.restart",
        "actor": "profile:triage",
        "request_digest": "sha256:" + "0" * 64,
    }
    if etype == "homelabnext.decision.returned":
        data = {"decision_id": f"req-{i:04d}", "verdict": "accept", "confidence": 1.0,
                "tier_used": "human"}  # fmt: skip
    return build_event(etype, BROKER_SOURCE, data, dedupe_key=f"k{i}", subject=f"req-{i:04d}")


def emit(state: StateDir, n: int) -> list[str]:
    """``n`` events whose ids sort in the *opposite* order of emission."""
    evs = [event(i) for i in range(n)]
    evs.sort(key=lambda e: e["id"], reverse=True)
    for ev in evs:
        assert state.put_outbox(ev)
    return [e["id"] for e in evs]


def relay(state: StateDir, bus: Bus, clock: Clock | None = None, **kw) -> OutboxRelay:
    return OutboxRelay(state, bus, clock=clock or Clock(), **kw)


def pending(state: StateDir) -> list[dict]:
    """What the relay still has to publish, in order."""
    return [ev for _, ev in RelayStore(state.root).entries()]


def delivered(state: StateDir, event_id: str) -> dict | None:
    return RelayStore(state.root).get("delivered", f"{event_id}.json")


# ---------------------------------------------------------------- order and dedupe
def test_publishes_in_emit_order_with_the_event_id_as_msg_id(tmp_path):
    state, bus = StateDir(tmp_path / "state"), Bus()
    ids = emit(state, 5)
    assert [e["id"] for e in state.outbox()] == ids  # emit order, not file-name order
    assert relay(state, bus).drain() == 5
    stored = bus.stored()
    assert [ev["id"] for _, ev, _ in stored] == ids
    assert all(mid == ev["id"] for _, ev, mid in stored)
    assert {s for s, _, _ in stored} == {f"{PREFIX}.homelabnext.decision.requested"}
    assert all(ev["source"] == "svc:broker" for _, ev, _ in stored)
    assert pending(state) == [] and delivered(state, ids[0])["seq"] == 1
    assert relay(state, bus).drain() == 0 and len(bus.stored()) == 5  # delivered stays delivered


def test_bounded_batch(tmp_path):
    state, bus = StateDir(tmp_path / "state"), Bus()
    ids = emit(state, 5)
    r = relay(state, bus, batch=2)
    assert r.pass_once() == 2 and [ev["id"] for _, ev, _ in bus.stored()] == ids[:2]
    assert r.pass_once() == 2 and r.pass_once() == 1 and r.pass_once() == 0


def test_a_lost_puback_is_republished_and_deduplicated(tmp_path):
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    ids = emit(state, 3)
    bus.wire.lose_acks = 1  # the server stores the first event, the PubAck never arrives
    r = relay(state, bus, clock)
    assert r.pass_once() == 0 and r.failures == 1
    assert [e["id"] for e in pending(state)] == ids  # nothing marked, order kept
    assert r.pass_once() == 0  # backing off
    clock.t += 1.0
    assert r.pass_once() == 3
    assert [ev["id"] for _, ev, _ in bus.stored()] == ids  # stored once each
    assert delivered(state, ids[0])["seq"] == 1


def test_crash_between_publish_and_mark_republishes_under_the_same_id(tmp_path, monkeypatch):
    state, bus = StateDir(tmp_path / "state"), Bus()
    ids = emit(state, 2)

    class Crash(BaseException):
        pass

    def crash(*_a, **_kw):
        raise Crash

    monkeypatch.setattr(RelayStore, "mark", crash)
    with pytest.raises(Crash):  # the process dies after the PubAck, before the marker
        relay(state, bus).pass_once()
    monkeypatch.undo()
    after = StateDir(tmp_path / "state")  # a restarted relay over the same directory
    assert [e["id"] for e in pending(after)] == ids
    assert relay(after, bus).drain() == 2
    assert [ev["id"] for _, ev, _ in bus.stored()] == ids  # the republish was a duplicate
    assert delivered(after, ids[0])["seq"] == 1 and pending(after) == []


def test_bus_down_then_up_keeps_order_and_backs_off(tmp_path):
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    ids = emit(state, 3)
    bus.wire.down = True
    r = relay(state, bus, clock, backoff_base_s=1.0, backoff_max_s=4.0)
    waits = []
    for _ in range(4):
        assert r.pass_once() == 0
        waits.append(r.pause_until - clock.t)
        clock.t = r.pause_until
    assert waits == [1.0, 2.0, 4.0, 4.0] and bus.stored() == []
    bus.wire.down = False
    assert r.pass_once() == 3 and r.failures == 0
    assert [ev["id"] for _, ev, _ in bus.stored()] == ids


def test_a_failed_event_holds_back_the_ones_after_it(tmp_path):
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    ids = emit(state, 3)
    r = relay(state, bus, clock)
    real = bus.wire.request
    calls = {"n": 0}

    def flaky(subject, payload=b"", *, headers=None, timeout):
        if headers and "Nats-Msg-Id" in headers:
            calls["n"] += 1
            if calls["n"] == 2:
                raise nj.WireError("connection reset")
        return real(subject, payload, headers=headers, timeout=timeout)

    bus.wire.request = flaky
    assert r.pass_once() == 1
    assert [ev["id"] for _, ev, _ in bus.stored()] == ids[:1]
    assert [e["id"] for e in pending(state)] == ids[1:]
    clock.t = r.pause_until
    assert r.pass_once() == 2 and [ev["id"] for _, ev, _ in bus.stored()] == ids


def test_nothing_secret_or_from_the_body_is_logged(tmp_path, caplog, monkeypatch):
    monkeypatch.setenv("HNX_SECRET_EVENTS_BROKER", SECRET)
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    ev = event(1)
    ev["data"]["action"] = MARKER
    ev = build_event(ev["type"], ev["source"], ev["data"], dedupe_key="m", subject="req-0001")
    state.put_outbox(ev)
    stats = tmp_path / "relay-stats.json"
    r = relay(state, bus, clock, stats_file=stats)
    caplog.set_level(logging.DEBUG, logger="homelabnext.broker.relay")
    bus.wire.lose_acks = 1  # the publish fails with a message naming the endpoint
    r.pass_once()
    clock.t = r.pause_until
    bus.wire.down = True  # and the reconnect fails with one carrying the secret
    r.pass_once()
    clock.t = r.pause_until
    bus.wire.down = False
    assert r.pass_once() == 1
    r.close()
    text = caplog.text + stats.read_text()
    assert ev["id"] in caplog.text and "WireError" in text
    assert SECRET not in text and MARKER not in text and "bus.invalid" not in text
    doc = json.loads(stats.read_text())
    assert doc["pending"] == 0 and doc["published"] == 1 and doc["state"] == "ok"


def test_one_relay_per_state_directory(tmp_path):
    state = StateDir(tmp_path / "state")
    a, b = relay(state, Bus()), relay(StateDir(tmp_path / "state"), Bus())
    a.acquire()
    with pytest.raises(RelayBusy):
        b.acquire()
    a.close()
    b.acquire()
    b.close()


def test_an_outbox_file_from_before_the_order_field_is_still_relayed(tmp_path):
    state, bus = StateDir(tmp_path / "state"), Bus()
    old = event(9)
    (state.root / "outbox" / f"{old['id']}.json").write_text(json.dumps(old))
    assert state.outbox() == [old]
    r = relay(state, bus, since="1970-01-01T00:00:00Z")  # the first start: publish them all
    assert r.drain() == 1 and bus.stored()[0][1] == old


# ---------------------------------------------------------------- the broker through to the bridge
def test_the_broker_decision_reaches_the_st2_bridge(tmp_path):
    """A gated request's approval is in the outbox; the relay publishes it; the StackStorm bridge
    (consuming before the relay runs) forwards it, source pin included."""
    from homelabnext.workflows import st2_bridge as sb
    from homelabnext.workflows.st2_runtime import BROKER_SOURCE as A03_SOURCE

    assert BROKER_SOURCE == A03_SOURCE
    t = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
    svc = BrokerService.from_manifest(
        EXAMPLE,
        tmp_path / "state",
        data_root=tmp_path / "data",
        clock=lambda: t,
        resolve_secret={"DEMO_API_TOKEN": "fake-demo-token-4b1d"}.__getitem__,
    )
    assert svc.source == BROKER_SOURCE
    bus = Bus()
    config = sb.load_bridge(ROOT / "workflows" / "stackstorm" / "bridge.json")
    sub = next(s for s in config.subscriptions if s.subject == "homelabnext.decision.returned")
    assert BROKER_SOURCE in sub.sources

    class Poster:
        def __init__(self):
            self.events = []

        def post(self, ev):
            self.events.append(ev)
            return 202

    poster = Poster()
    # the bridge consumes with its own lease, as it does in production (sb.ACK_WAIT_S)
    bridge_bus = nj.make(
        wire=bus.wire, scratch=False, stream=STREAM, subject_prefix=PREFIX, ack_wait=sb.ACK_WAIT_S
    )
    bridge = sb.Bridge(bridge_bus, config, poster)
    bridge.open()
    rid = svc.submit("profile:triage", "service.restart", {"grace_s": 30}, target="svc:queue")
    t += timedelta(seconds=30)
    svc.approve(rid, "sso:operator-one")
    assert relay(svc.state, bus).drain() == 2
    assert [ev["type"] for _, ev, _ in bus.stored()] == [
        "homelabnext.decision.requested",
        "homelabnext.decision.returned",
    ]
    while bridge.poll():
        pass
    # both reach StackStorm: the request (the proposal-validate rule, C-024) and the verdict
    req, fwd = sorted(poster.events, key=lambda e: e["type"] != "homelabnext.decision.requested")
    assert req["type"] == "homelabnext.decision.requested" and req["subject"] == rid
    assert fwd["type"] == "homelabnext.decision.returned" and fwd["subject"] == rid
    assert fwd["data"]["verdict"] == "accept" and fwd["source"] == BROKER_SOURCE


# ---------------------------------------------------------------- the CLI and the adapter's credential
def provision(server: FakeJetStreamWire, *, max_bytes: int = 1 << 30) -> None:
    """What the operator does once: the standing stream and its DLQ, each with limits
    (``max_bytes=0``: created by a client that provisions, without any)."""
    if max_bytes:
        made = nj.provision_streams(
            Wire(server), stream=STREAM, subject_prefix=PREFIX, max_bytes=max_bytes
        )
        assert made == [STREAM, f"{STREAM}_DLQ"]
        assert server.streams[f"{STREAM}_DLQ"].config["max_bytes"] == max_bytes // 4
        # the evidence leaves only by the limits: no user may purge or delete a message
        for name in made:
            config = server.streams[name].config
            assert config["deny_delete"] is True and config["deny_purge"] is True, name
    else:
        nj.make(wire=Wire(server), scratch=False, stream=STREAM, subject_prefix=PREFIX).close()


def test_a_new_stream_can_refuse_rather_than_evict():
    """Round 5: ``discard: new`` (and with it a per-subject cap) on a stream the provisioner
    creates, so a full stream refuses a publish instead of evicting the evidence; the DLQ keeps
    discarding old; a cap without ``discard: new`` is refused."""
    server = FakeJetStreamWire()
    made = nj.provision_streams(Wire(server), stream=STREAM, subject_prefix=PREFIX,
                                max_bytes=1 << 20, discard="new", max_msgs_per_subject=1000)  # fmt: skip
    assert made == [STREAM, f"{STREAM}_DLQ"]
    cfg = server.streams[STREAM].config
    assert cfg["discard"] == "new" and cfg["max_msgs_per_subject"] == 1000
    assert cfg["discard_new_per_subject"] is True and cfg["deny_delete"] is True
    assert server.streams[f"{STREAM}_DLQ"].config["discard"] == "old"
    for bad in ({"discard": "oldest"}, {"max_msgs_per_subject": 10},
                {"discard": "new", "max_msgs_per_subject": 0},
                {"discard": "new", "max_msgs_per_subject": True}):  # fmt: skip
        with pytest.raises(EventsError):
            nj.provision_streams(Wire(FakeJetStreamWire()), stream=STREAM, subject_prefix=PREFIX,
                                 max_bytes=1 << 20, **bad)  # fmt: skip


def test_the_provisioner_checks_its_own_stream_bodies_before_sending():
    """Round 7 (security F1): the server does not check a STREAM.CREATE body against any grant,
    and a republish, mirror, sources or subject transform aimed at ``$JS.API.*`` turns the
    stream into a JetStream client.  ``provision_streams`` checks every configuration it renders
    before it sends one; a body carrying any of them (or lacking a deny flag) is refused."""
    sent: list[tuple[str, dict]] = []

    class Spy(Wire):
        def request(self, subject, payload=b"", *, headers=None, timeout):
            if ".STREAM.CREATE." in subject:
                sent.append((subject, json.loads(payload)))
            return super().request(subject, payload, headers=headers, timeout=timeout)

    nj.provision_streams(Spy(FakeJetStreamWire()), stream=STREAM, subject_prefix=PREFIX,
                         max_bytes=1 << 20, discard="new", max_msgs_per_subject=10)  # fmt: skip
    assert [s for s, _ in sent] == [f"$JS.API.STREAM.CREATE.{STREAM}",
                                    f"$JS.API.STREAM.CREATE.{STREAM}_DLQ"]  # fmt: skip
    for _, body in sent:
        nj.check_stream_config(body)  # what it rendered passes its own check
    good = sent[0][1]
    for bad in (
        {**good, "republish": {"src": f"{PREFIX}.a", "dest": "$JS.API.STREAM.DELETE.X"}},
        {**good, "mirror": {"name": "OTHER"}},
        {**good, "sources": [{"name": "OTHER"}]},
        {**good, "subject_transform": {"src": f"{PREFIX}.>", "dest": "$JS.API.>"}},
        {**good, "subjects": ["$JS.API.STREAM.DELETE.X"]},
        {**good, "subjects": ["_R_.>"]},
        {**good, "deny_delete": False},
        {k: v for k, v in good.items() if k != "deny_purge"},
        # round 7 follow-up (N3): a literal prefix's ">" or a named stream's dead-letter
        # advisory, nothing else (the docstring's promise, now the code's)
        {**good, "subjects": [">"]},
        {**good, "subjects": ["*.>"]},
        {**good, "subjects": [f"{PREFIX}.*.>"]},
        {**good, "subjects": [f"{PREFIX}.a"]},
        {**good, "subjects": [f"{PREFIX}..>"]},
        {**good, "subjects": []},
        {k: v for k, v in good.items() if k != "subjects"},
        {**good, "subjects": "hnx.>"},
        {**good, "subjects": ["$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.>"]},
        {**good, "subjects": ["$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.*.*"]},
        {**good, "subjects": ["$JS.EVENT.ADVISORY.CONSUMER.MSG_TERMINATED.HNX.x"]},
        {**good, "subjects": ["$JS.EVENT.ADVISORY.CONSUMER.MAX_DELIVERIES.HNX.*.>"]},
    ):
        with pytest.raises(EventsError):
            nj.check_stream_config(bad)
    nj.check_stream_config({**good, "subjects": [f"{PREFIX}.a.b.>"]})


def test_the_provisioner_checks_every_body_before_creating_any(monkeypatch):
    """Round 7 follow-up (N3): a refused dead-letter configuration is refused before the main
    stream is created, not after it: no request at all is sent."""
    sent: list[str] = []

    class Spy(Wire):
        def request(self, subject, payload=b"", *, headers=None, timeout):
            sent.append(subject)
            return super().request(subject, payload, headers=headers, timeout=timeout)

    real = nj.check_stream_config

    def refuse_the_dlq(config):
        if config["name"].endswith("_DLQ"):
            raise EventsError("refused")
        real(config)

    monkeypatch.setattr(nj, "check_stream_config", refuse_the_dlq)
    with pytest.raises(EventsError):
        nj.provision_streams(Spy(FakeJetStreamWire()), stream=STREAM, subject_prefix=PREFIX,
                             max_bytes=1 << 20)  # fmt: skip
    assert sent == []


def test_a_client_account_names_its_calls_under_the_import_prefix():
    """Round 5: a client of the events bus role lives in an account of its own that imports the
    bus account's JetStream calls under ``JS.<account>.API``: with ``api_prefix`` every API call
    the bus makes is named there (none under ``$JS.API``), its publishes and acks are not."""
    server = FakeJetStreamWire()
    provision(server)
    seen = []

    class Imported(Wire):
        def request(self, subject, *a, **kw):
            seen.append(subject)
            return super().request(subject.replace("JS.HNX.API.", "$JS.API.", 1), *a, **kw)

    bus = nj.make(wire=Imported(server), scratch=False, provision=False, stream=STREAM,
                  subject_prefix=PREFIX, api_prefix="JS.HNX.API")  # fmt: skip
    assert bus.publish("homelabnext.decision.returned", b"{}", msg_id="m-1") == 1
    assert bus.api(f"STREAM.INFO.{STREAM}")["config"]["name"] == STREAM
    assert [s.split(".")[:3] for s in seen if "API" in s] == [["JS", "HNX", "API"]] * 3
    assert not [s for s in seen if s.startswith("$JS.API.")]
    for bad in ("", "JS.*.API", "JS..API", "$JS.HNX.API", "JS.H NX"):
        with pytest.raises(EventsError):
            nj.make(wire=Imported(server), scratch=False, provision=False, stream=STREAM,
                    subject_prefix=PREFIX, api_prefix=bad)  # fmt: skip


def test_a_refused_default_api_call_names_the_prefix_to_pass():
    """Round 6: a client of the events bus role left at the default ``$JS.API`` is refused its
    first call (its account reaches JetStream under ``JS.<account>.API`` only); the error says
    so.  NatsPyWire raises it (the pinned-server test in tests/roles drives the real path)."""
    msg = nj.permission_denied("$JS.API.STREAM.INFO.HNX_BROKER")
    assert msg.startswith("permission denied: publish $JS.API.STREAM.INFO.HNX_BROKER; ")
    assert "on an events_bus-managed bus pass api_prefix JS.<account>.API" in msg
    for other in (
        "lab.homelabnext.decision.x",
        "JS.HNX.API.STREAM.INFO.S",
        "$JS.ACK.S.d.1.1.1.1.0",
    ):
        assert "api_prefix" not in nj.permission_denied(other), other


def test_a_relay_at_the_default_api_prefix_logs_the_hint_and_holds_the_outbox(
    tmp_path, caplog, monkeypatch
):
    """Round 7 (design B1): the refused ``$JS.API`` call is the connect's first stream lookup
    (``make()``), so it reaches the relay as a CONNECT failure.  The relay logs the subject and
    the prefix to pass (rebuilt from the subject: nothing else the error carries), keeps every
    event in the outbox with backoff, and marks none undeliverable however long it lasts."""
    monkeypatch.setenv("HNX_SECRET_EVENTS_BROKER", SECRET)
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    ids = emit(state, 3)
    real = bus.wire.request

    def refusing(subject, payload=b"", *, headers=None, timeout):
        if subject.startswith("$JS.API."):  # NatsPyWire's refusal, plus a tail that must not leak
            raise nj.WireError(f"{nj.permission_denied(subject)} [{SECRET}@bus.invalid]",
                               permanent=True)  # fmt: skip
        return real(subject, payload, headers=headers, timeout=timeout)

    bus.wire.request = refusing
    stats = tmp_path / "relay-stats.json"
    r = relay(state, bus, clock, max_attempts=1, max_undeliverable_run=1, stats_file=stats)
    caplog.set_level(logging.DEBUG, logger="homelabnext.broker.relay")
    run_until_idle(r, clock, 10)
    assert bus.connects == 10 and r.failures == 10  # every pass retried the connect
    hint = (
        "connect failed (WireError): permission denied: publish $JS.API.STREAM.INFO.HNX; "
        "on an events_bus-managed bus pass api_prefix JS.<account>.API"
    )
    assert hint in caplog.text and "events stay in the outbox" in caplog.text
    assert SECRET not in caplog.text and "bus.invalid" not in caplog.text
    # held, not drained: nothing undeliverable, every event still pending, in order
    assert [e["id"] for e in pending(state)] == ids
    assert RelayStore(state.root).count("undeliverable") == 0 and not r.holding
    doc = json.loads(stats.read_text())
    assert doc["state"] == "warn" and doc["pending"] == 3 and doc["undeliverable"] == 0
    assert doc["last_error"].endswith("connect: WireError") and SECRET not in stats.read_text()
    # any other permanent refusal is logged by its class alone, as before
    caplog.clear()
    bus.wire.request = real
    bus.wire.down = True
    clock.t = r.pause_until
    r.pass_once()
    assert "connect failed (WireError); retrying" in caplog.text and "api_prefix" not in caplog.text
    # once the target names the prefix (here: the refusal gone), the outbox drains in order
    bus.wire.down = False
    clock.t = r.pause_until
    assert r.pass_once() == 3 and [ev["id"] for _, ev, _ in bus.stored()] == ids


def test_only_a_refused_api_call_is_logged_with_its_subject():
    from homelabnext.broker.relay import _refused_api_call

    def err(msg, permanent=True):
        return nj.WireError(msg, permanent=permanent)

    assert _refused_api_call(err(nj.permission_denied("$JS.API.STREAM.INFO.S"))) == (
        nj.permission_denied("$JS.API.STREAM.INFO.S")
    )
    for other in (
        err(nj.permission_denied("$JS.API.STREAM.INFO.S"), permanent=False),  # an outage
        err(nj.permission_denied("lab.homelabnext.decision.x")),  # not an API call
        err("permission denied: publish $JS.API.STREAM.INFO.S nats://u:p@h:4222"),  # not literal
        err("permission denied: publish $JS.API.*"),
        err("cannot connect: permission denied: publish $JS.API.STREAM.INFO.S"),  # not the start
        ValueError("permission denied: publish $JS.API.STREAM.INFO.S"),  # no permanent flag
    ):
        assert _refused_api_call(other) is None, other


def test_relay_cli_once(tmp_path, monkeypatch, capsys):
    shared = FakeJetStreamWire()
    mod = tmp_path / "mods" / "relay_fake_bus.py"
    mod.parent.mkdir()
    mod.write_text(
        textwrap.dedent(
            """
            from homelabnext.conform.adapters import nats_jetstream as nj

            WIRE = None
            DOWN = False

            def make(**config):
                if DOWN:
                    raise nj.WireError("cannot connect")
                return nj.make(wire=WIRE, **config)
            """
        )
    )
    monkeypatch.syspath_prepend(str(mod.parent))
    import relay_fake_bus

    relay_fake_bus.WIRE = Wire(shared)
    target = tmp_path / "events-target.yml"
    target.write_text(
        "name: relay-test\ncapabilities:\n  events:\n    adapter: relay_fake_bus:make\n"
        "    config: {duplicate_window: 60.0}\n"
    )
    state = StateDir(tmp_path / "state")
    ids = emit(state, 2)
    argv = ["relay", "--state", str(state.root), "--events-target", str(target),
            "--stream", STREAM, "--subject-prefix", PREFIX, "--once"]  # fmt: skip
    relay_fake_bus.DOWN = True
    assert broker_cli.main(argv) == 1
    assert "published 0, 2 pending" in capsys.readouterr().out
    relay_fake_bus.DOWN = False
    # the relay never creates the stream: missing (or unbounded) is a failed connect, not a create
    assert broker_cli.main(argv) == 1 and STREAM not in shared.streams
    provision(shared, max_bytes=0)
    assert broker_cli.main(argv) == 1
    capsys.readouterr()
    shared.streams.clear()
    provision(shared)
    assert broker_cli.main(argv) == 0
    assert "published 2, 0 pending" in capsys.readouterr().out
    stored = shared.streams[STREAM]
    assert [json.loads(m.data)["id"] for _, m in sorted(stored.msgs.items())] == ids
    held = OutboxRelay(state, relay_fake_bus.make)
    held.acquire()
    try:
        assert broker_cli.main(argv) == 2
        assert "another relay" in capsys.readouterr().err
    finally:
        held.close()


def test_the_adapter_takes_a_password_by_secret_name_only(monkeypatch):
    seen = {}

    def fake_wire(url, **kw):
        seen.update(kw, url=url)
        return FakeJetStreamWire()

    monkeypatch.setattr(nj, "NatsPyWire", fake_wire)
    endpoint = "tls://192.0.2.10:4222"  # no-raw-endpoint: allow a documentation-range bus
    monkeypatch.setenv("HNX_ENDPOINT_EVENTS", endpoint)
    kw = {"scratch": False, "stream": STREAM, "subject_prefix": PREFIX}
    monkeypatch.delenv("HNX_SECRET_EVENTS_BROKER", raising=False)
    with pytest.raises(AdapterConfigError, match="HNX_SECRET_EVENTS_BROKER"):
        nj.make(user="hnx-broker", password_secret="secret:events/broker", **kw)
    with pytest.raises(nj.EventsError, match="secret name"):
        nj.make(user="hnx-broker", password_secret=SECRET, **kw)
    with pytest.raises(nj.EventsError, match="password_secret"):
        nj.make(user="hnx-broker", **kw)
    monkeypatch.setenv("HNX_SECRET_EVENTS_BROKER", SECRET)
    bus = nj.make(user="hnx-broker", password_secret="secret:events/broker", **kw)
    assert seen["user"] == "hnx-broker" and seen["password"]() == SECRET
    assert SECRET not in repr(bus) and SECRET not in repr(seen["url"])


def _recording_wire(monkeypatch) -> list[dict]:
    made: list[dict] = []

    def fake_wire(url, **kw):
        made.append({**kw, "url": url})
        return FakeJetStreamWire()

    monkeypatch.setattr(nj, "NatsPyWire", fake_wire)
    monkeypatch.setenv("HNX_SECRET_EVENTS_BROKER", SECRET)
    return made


@pytest.mark.parametrize(
    "endpoint",
    [
        "nats://203.0.113.9:4222",  # no-raw-endpoint: allow a documentation-range host
        "nats://events.lab.example:4222",  # no-raw-endpoint: allow a documentation host
    ],
)
def test_a_password_never_goes_over_plaintext_nats_to_another_host(monkeypatch, endpoint):
    """The reviewer's exp3: make() handed user + password to nats.connect for a plain nats://
    endpoint on another host.  Now it refuses before any connection is made."""
    made = _recording_wire(monkeypatch)
    monkeypatch.setenv("HNX_ENDPOINT_EVENTS", endpoint)
    kw = {"scratch": False, "stream": STREAM, "subject_prefix": PREFIX}
    with pytest.raises(nj.EventsError, match="plaintext nats") as err:
        nj.make(user="hnx-broker", password_secret="secret:events/broker", **kw)
    assert made == [] and SECRET not in str(err.value)
    # explicitly allowed (the lab), and without credentials, it connects
    nj.make(user="hnx-broker", password_secret="secret:events/broker", allow_plaintext=True, **kw)
    nj.make(**kw)
    assert [m["url"] for m in made] == [endpoint, endpoint]


@pytest.mark.parametrize(
    "endpoint",
    # no-raw-endpoint: allow the loopback and TLS cases of the plaintext rule under test
    ["nats://127.0.0.1:4222", "tls://203.0.113.9:4222"],  # no-raw-endpoint: allow the rule's cases
)
def test_tls_or_loopback_carries_the_password(monkeypatch, endpoint, tmp_path):
    made = _recording_wire(monkeypatch)
    monkeypatch.setenv("HNX_ENDPOINT_EVENTS", endpoint)
    ca = str(tmp_path / "ca.pem") if endpoint.startswith("tls") else None
    nj.make(
        user="hnx-broker",
        password_secret="secret:events/broker",
        ca_file=ca,
        scratch=False,
        stream=STREAM,
        subject_prefix=PREFIX,
    )
    assert made[0]["url"] == endpoint and made[0]["ca_file"] == ca
    assert made[0]["password"]() == SECRET


def test_a_ca_file_needs_a_tls_endpoint():
    loopback = "nats://127.0.0.1:4222"  # no-raw-endpoint: allow the refusal under test
    with pytest.raises(nj.EventsError, match="tls://"):
        nj.NatsPyWire(loopback, ca_file="/nonexistent/ca.pem")


def _fake_nats(monkeypatch, *, handshake_first: bool = True) -> dict:
    """A stand-in for nats-py (the CI test job does not install the extra): records what
    NatsPyWire hands ``nats.connect``.  ``handshake_first``: the installed client knows
    ``tls_handshake_first`` (2.7 and later)."""
    import sys
    import types

    seen: dict = {}

    async def connect(url, **kw):
        seen.update(kw, url=url)
        return types.SimpleNamespace(is_closed=True)

    class Client:
        if handshake_first:

            async def connect(self, servers="", tls=None, tls_handshake_first=False): ...
        else:

            async def connect(self, servers="", tls=None): ...

    errors = types.ModuleType("nats.errors")
    for name in ("Error", "NoRespondersError", "MaxPayloadError", "TimeoutError"):
        setattr(errors, name, type(name, (Exception,), {}))
    mods = {
        "nats": types.ModuleType("nats"),
        "nats.errors": errors,
        "nats.aio": types.ModuleType("nats.aio"),
        "nats.aio.client": types.ModuleType("nats.aio.client"),
    }
    mods["nats"].connect, mods["nats"].errors = connect, errors
    mods["nats.aio.client"].Client = Client
    for name, mod in mods.items():
        monkeypatch.setitem(sys.modules, name, mod)
    return seen


def test_a_tls_endpoint_does_the_handshake_before_anything_else(monkeypatch):
    """The reviewer's tls_downgrade: for tls:// nats-py upgraded only when the server's INFO
    said tls_required, so a server (or a man in the middle) that did not ask got the CONNECT,
    password included, in clear.  tls:// now always handshakes first."""
    import ssl

    seen = _fake_nats(monkeypatch)
    endpoint = "tls://192.0.2.10:4222"  # no-raw-endpoint: allow a documentation-range bus
    w = nj.NatsPyWire(endpoint, user="hnx-broker", password=lambda: SECRET)
    w.close()
    assert seen["url"] == endpoint and seen["tls_handshake_first"] is True
    assert isinstance(seen["tls"], ssl.SSLContext) and seen["tls"].verify_mode == ssl.CERT_REQUIRED
    seen.clear()
    loopback = "nats://127.0.0.1:4222"  # no-raw-endpoint: allow a loopback bus, never dialled
    nj.NatsPyWire(loopback, user="hnx-broker", password=lambda: SECRET).close()
    assert "tls_handshake_first" not in seen and "tls" not in seen


def test_a_nats_py_without_handshake_first_refuses_a_tls_endpoint(monkeypatch):
    seen = _fake_nats(monkeypatch, handshake_first=False)
    endpoint = "tls://192.0.2.10:4222"  # no-raw-endpoint: allow a documentation-range bus
    with pytest.raises(nj.EventsError, match="handshake first"):
        nj.NatsPyWire(endpoint, user="hnx-broker", password=lambda: SECRET)
    assert seen == {}  # nothing was dialled


def test_a_server_that_never_asks_for_tls_never_sees_the_connect():
    """End to end with the real nats-py: a fake server answers a tls:// client in plaintext
    and never says tls_required.  The client fails the handshake; no CONNECT, no password."""
    pytest.importorskip("nats")
    import socket
    import threading

    srv = socket.socket()
    srv.bind(("localhost", 0))
    srv.listen(4)
    srv.settimeout(0.05)
    got: list[bytes] = []
    done = threading.Event()

    def serve():
        while not done.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            data = b""
            with conn, contextlib.suppress(OSError):
                conn.sendall(
                    b'INFO {"server_id":"fake","version":"2.10.22","auth_required":true,'
                    b'"max_payload":1048576,"headers":true,"proto":1}\r\n'
                )
                conn.settimeout(2)
                while chunk := conn.recv(4096):
                    data += chunk
            got.append(data)

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    endpoint = f"tls://localhost:{srv.getsockname()[1]}"
    try:
        with pytest.raises(nj.WireError):
            nj.NatsPyWire(endpoint, user="hnx-broker", password=lambda: SECRET, connect_timeout=1)
    finally:
        done.set()
        t.join(10)
        srv.close()
    assert got, "the client never connected"
    sent = b"".join(got)
    assert b"CONNECT" not in sent and SECRET.encode() not in sent
    assert sent[:1] == b"\x16"  # a TLS handshake record (ClientHello), before anything else


def test_a_stream_whose_dedup_window_is_shorter_than_configured_is_refused():
    """COR7: the relay target's duplicate_window did nothing on a standing stream (the window is
    the stream's; provision=False only checked max_bytes).  Asking for a day on a stream that
    keeps message ids for an hour is a configuration error now, not a silent no-op."""
    server = FakeJetStreamWire()
    nj.provision_streams(
        Wire(server), stream=STREAM, subject_prefix=PREFIX, max_bytes=1 << 30,
        duplicate_window=3600.0,
    )  # fmt: skip
    kw = {"wire": Wire(server), "scratch": False, "provision": False, "stream": STREAM,
          "subject_prefix": PREFIX}  # fmt: skip
    with pytest.raises(nj.EventsError, match="dedupes message ids for 3600s"):
        nj.make(duplicate_window=86400.0, **kw)
    nj.make(duplicate_window=3600.0, **kw)
    nj.make(**kw)  # a client that does not publish (the bridge) asks for nothing


@pytest.mark.static
def test_the_documented_and_lab_windows_agree():
    """The relay targets (docs/broker.md, the lab's) ask for no more than the streams they are
    documented or provisioned with keep."""
    import re

    import yaml

    target = yaml.safe_load((ROOT / "compose/lab-in-a-box/broker/events-relay.yml").read_text())
    lab = target["capabilities"]["events"]["config"]["duplicate_window"]
    assert lab <= 86400.0  # the lab's stream: provision_streams' default (broker_e2e.py)
    doc = (ROOT / "docs" / "broker.md").read_text()
    [relay_doc] = re.findall(r"duplicate_window: ([0-9.]+)", doc)
    stack = (ROOT / "docs" / "stackstorm.md").read_text()
    [stream_ns] = re.findall(r'"duplicate_window": ([0-9]+)', stack)
    assert float(relay_doc) <= int(stream_ns) / 1e9


# ---------------------------------------------------------------- poison, malformed files, --skip
class Refuse:
    """A bus wrapper refusing, for good, the publishes whose msg id is in ``ids`` (``None``:
    every publish), the way NatsPyWire reports a permission violation or max_payload."""

    def __init__(self, bus: Bus, ids: set[str] | None) -> None:
        self.bus, self.ids, self.tries = bus, ids, 0
        real = bus.wire.request

        def request(subject, payload=b"", *, headers=None, timeout):
            mid = (headers or {}).get("Nats-Msg-Id")
            if mid and (self.ids is None or mid in self.ids):
                self.tries += 1
                raise nj.WireError("permission denied: publish", permanent=True)
            return real(subject, payload, headers=headers, timeout=timeout)

        bus.wire.request = request


def run_until_idle(r: OutboxRelay, clock: Clock, passes: int = 50) -> None:
    for _ in range(passes):
        r.pass_once()
        clock.t = max(clock.t, r.pause_until)


def test_a_poison_event_becomes_undeliverable_and_the_rest_go_on(tmp_path):
    """The reviewer's exp1 A: an event the bus refuses for good stalled the relay forever."""
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    ids = emit(state, 4)
    refuse = Refuse(bus, {ids[1]})
    r = relay(state, bus, clock, max_attempts=3, stats_file=tmp_path / "stats.json")
    assert r.pass_once() == 1 and r.failures == 1  # retried first, with backoff
    run_until_idle(r, clock)
    assert [ev["id"] for _, ev, _ in bus.stored()] == [ids[0], ids[2], ids[3]]
    assert refuse.tries == 3 and pending(state) == []
    mark = RelayStore(state.root).get("undeliverable", f"{ids[1]}.json")
    assert mark["status"] == "undeliverable" and mark["attempts"] == 3
    assert mark["reason"] == "WireError" and mark["event"]["id"] == ids[1]
    doc = json.loads((tmp_path / "stats.json").read_text())
    assert doc["state"] == "fail" and doc["undeliverable"] == 1 and doc["pending"] == 0


def test_an_invalid_subject_is_permanent_too():
    bus = Bus()()
    with pytest.raises(nj.PublishRefused) as err:
        bus.publish("homelabnext.bad subject", b"{}", msg_id="x")
    assert err.value.permanent


def test_an_outage_never_makes_an_event_undeliverable(tmp_path):
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    ids = emit(state, 2)
    bus.wire.lose_acks = 10**6  # no PubAck, ever: transport, not the event
    r = relay(state, bus, clock, max_attempts=1)
    run_until_idle(r, clock, 20)
    assert RelayStore(state.root).count("undeliverable") == 0
    assert [e["id"] for e in pending(state)] == ids


def test_a_bus_refusing_everything_holds_instead_of_draining(tmp_path):
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    emit(state, 6)
    Refuse(bus, None)
    r = relay(state, bus, clock, max_attempts=1, max_undeliverable_run=2)
    run_until_idle(r, clock)
    assert r.undeliverable == 2 and r.holding and len(pending(state)) == 4
    assert r.stats()["state"] == "fail" and r.stats()["holding"] is True


@pytest.mark.parametrize(
    "content,reason",
    [
        ('{"queued": ["x", 1, 2], "event": {"id": "NAME", "type": "t"}}', "bad-queued"),
        ('{"queued": [1], "event": {"id": "NAME", "type": "t"}}', "bad-queued"),
        ('{"queued": 7, "event": {"id": "NAME"}}', "no-type"),
        ('{"queued": 7, "event": {"id": "other", "type": "t"}}', "bad-id"),
        ("{trunc", "not-json"),
        ("[1, 2]", "not-an-object"),
        ('{"type": "homelabnext.decision.requested"}', "bad-id"),  # old format, no id
    ],
)
def test_a_malformed_outbox_file_is_quarantined_not_fatal(tmp_path, content, reason):
    """The reviewer's exp1 B/C/E: such a file raised out of every pass, forever."""
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    ids = emit(state, 2)
    name = "bad-file"
    (state.root / "outbox" / f"{name}.json").write_text(content.replace("NAME", name))
    r = relay(state, bus, clock)
    assert r.drain() == 2 and [ev["id"] for _, ev, _ in bus.stored()] == ids
    record = RelayStore(state.root).get("quarantine", f"{name}.json")
    assert record["reason"] == reason and record["file"] == f"{name}.json"
    assert r.stats()["quarantined"] == 1 and r.stats()["state"] == "fail"
    assert state.prune_outbox(force=True) == 3  # the broker removes all three, bad one included
    assert state.outbox() == [] and r.pending() == 0


def test_skip_is_the_operators_escape(tmp_path, capsys):
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    ids = emit(state, 3)
    assert broker_cli.main(["relay", "--state", str(state.root), "--skip", ids[0]]) == 0
    assert "skipped" in capsys.readouterr().out
    assert broker_cli.main(["relay", "--state", str(state.root), "--skip", "nope"]) == 2
    assert relay(state, bus, clock).drain() == 2
    assert [ev["id"] for _, ev, _ in bus.stored()] == ids[1:]
    mark = RelayStore(state.root).get("undeliverable", f"{ids[0]}.json")
    assert mark["status"] == "skipped"


def test_the_adapter_marks_a_permission_violation_permanent():
    """NatsPyWire: the server drops a denied publish and says so out of band (error_cb); the
    request then times out, and that timeout is reported as permanent for that subject."""
    w = object.__new__(nj.NatsPyWire)
    w._denied = set()

    def run(coro, timeout):
        coro.close()
        w._denied.add("hnx.homelabnext.decision.returned")  # error_cb, meanwhile
        raise nj.WireError("no reply within 6.0s")

    w._run = run
    with pytest.raises(nj.WireError) as err:
        w.request("hnx.homelabnext.decision.returned", b"{}", timeout=5.0)
    assert err.value.permanent
    w._denied = set()
    w._run = lambda coro, t: (coro.close(), (_ for _ in ()).throw(nj.WireError("no reply")))
    with pytest.raises(nj.WireError) as err:
        w.request("hnx.other", b"{}", timeout=5.0)
    assert not err.value.permanent
    m = nj._PERMISSION_DENIED.search('nats: Permissions Violation for Publish to "a.b.c"')
    assert m and m.group(1) == "a.b.c"


@pytest.mark.static
def test_a_denied_jetstream_api_call_is_permanent_though_nats_py_lowercases_it():
    """Found live (round 4): nats-py hands the server's -ERR over lowercased
    (``permissions violation for publish to "$js.api.consumer.create..."``), so a denied
    ``$JS.API`` request timed out as an outage instead of a permanent refusal.  (The error
    callback lives inside the connection; its lowering is checked in the source.)"""
    w = object.__new__(nj.NatsPyWire)
    w._denied = set()
    subject = "$JS.API.CONSUMER.CREATE.HNXE2E.evil"
    seen = []

    def run(coro, timeout):
        coro.close()
        # what nats-py's error_cb receives: the -ERR text, lowercased
        seen.append(f'nats: permissions violation for publish to "{subject.lower()}"')
        m = nj._PERMISSION_DENIED.search(seen[-1])
        w._denied.add(m.group(1).lower())
        raise nj.WireError("no reply within 6.0s")

    w._run = run
    with pytest.raises(nj.WireError) as err:
        w.request(subject, b"{}", timeout=5.0)
    assert err.value.permanent
    src = Path(nj.__file__).read_text()
    assert "self._denied.add(m.group(1).lower())" in src


def _nats_py_raises(error_name: str) -> nj.WireError:
    """What NatsPyWire._run turns nats-py's ``error_name`` into (a stand-in errors module, an
    event loop on a thread: no server, no extra needed)."""
    import asyncio
    import threading
    import types

    errors = types.SimpleNamespace(
        **{n: type(n, (Exception,), {}) for n in ("NoRespondersError", "MaxPayloadError")},
        TimeoutError=type("TimeoutError", (Exception,), {}),
        Error=type("Error", (Exception,), {}),
    )
    loop = asyncio.new_event_loop()
    t = threading.Thread(target=loop.run_forever, daemon=True)
    t.start()
    w = object.__new__(nj.NatsPyWire)
    w._errors, w._loop = errors, loop

    async def boom():
        raise getattr(errors, error_name)()

    try:
        w._run(boom(), 5)
    except nj.WireError as exc:
        return exc
    finally:
        loop.call_soon_threadsafe(loop.stop)
        t.join(5)
        loop.close()
    raise AssertionError("no WireError")


def test_no_responders_is_an_outage_never_a_reason_to_drop_an_event(tmp_path):
    """The reviewer's r2: NoRespondersError was permanent, so a JetStream restart (or a leader
    election) that answered nothing for a minute made the pending events undeliverable."""
    assert not _nats_py_raises("NoRespondersError").permanent
    assert _nats_py_raises("MaxPayloadError").permanent  # the message itself: still permanent
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    ids = emit(state, 5)
    r = relay(state, bus, clock)  # max_attempts=5, max_undeliverable_run=3
    real, t0 = bus.wire.request, clock.t

    def request(subject, payload=b"", *, headers=None, timeout):
        if headers and "Nats-Msg-Id" in headers and clock.t - t0 < 60:
            raise _nats_py_raises("NoRespondersError")  # JetStream restarting for a minute
        return real(subject, payload, headers=headers, timeout=timeout)

    bus.wire.request = request
    run_until_idle(r, clock, 60)
    assert RelayStore(state.root).count("undeliverable") == 0 and not r.holding
    assert [ev["id"] for _, ev, _ in bus.stored()] == ids


def test_a_restart_keeps_holding_instead_of_sacrificing_more_events(tmp_path):
    """The reviewer's r2: the hold lived in memory, so every restart of a relay facing a bus that
    refuses everything made another max_undeliverable_run events undeliverable."""
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    emit(state, 9)
    refuse = Refuse(bus, None)
    r = relay(state, bus, clock, max_attempts=1, max_undeliverable_run=2)
    run_until_idle(r, clock)
    assert r.holding and RelayStore(state.root).count("undeliverable") == 2
    assert RelayStore(state.root).holding
    r.close()
    r2 = relay(state, bus, clock, max_attempts=1, max_undeliverable_run=2)  # systemd restart
    assert r2.holding and r2.stats()["holding"] is True
    run_until_idle(r2, clock)
    assert RelayStore(state.root).count("undeliverable") == 2 and len(pending(state)) == 7
    refuse.ids = set()  # the operator fixed the ACL: the first publish ends the hold
    clock.t = max(clock.t, r2.pause_until)
    run_until_idle(r2, clock)
    assert pending(state) == [] and not r2.holding and not RelayStore(state.root).holding


def test_once_per_timer_tick_still_counts_attempts(tmp_path):
    """--once makes one attempt per run: with the count in memory a poison event never reached
    max_attempts and held everything behind it, run after run."""
    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    ids = emit(state, 3)
    Refuse(bus, {ids[0]})
    for _ in range(2):
        assert relay(state, bus, clock, max_attempts=3).drain() == 0  # a fresh process each
    assert RelayStore(state.root).attempts() == {ids[0]: 2}
    assert relay(state, bus, clock, max_attempts=3).drain() == 2  # the third attempt: given up
    assert RelayStore(state.root).count("undeliverable") == 1
    assert [ev["id"] for _, ev, _ in bus.stored()] == ids[1:]
    assert RelayStore(state.root).get("undeliverable", f"{ids[0]}.json")["attempts"] == 3
    assert RelayStore(state.root).attempts() == {}


def test_once_drains_past_a_batch_that_was_all_quarantined(tmp_path):
    state, bus = StateDir(tmp_path / "state"), Bus()
    ids = emit(state, 2)
    for i in (1, 2):  # sort before the broker's own (same queued, smaller name)
        foreign = build_event("homelabnext.decision.returned", "svc:someone-else",
                              {"decision_id": f"req-000{i}", "verdict": "accept",
                               "confidence": 1.0, "tier_used": "human"},
                              dedupe_key=f"f{i}", subject=f"req-000{i}")  # fmt: skip
        foreign["id"] = f"0forged{i}"
        _forge(state, foreign, 1)
    r = relay(state, bus, batch=2)
    assert [ev["id"] for _, ev in RelayStore(state.root).entries()][:2] == ["0forged1", "0forged2"]
    assert r.drain() == 2 and [ev["id"] for _, ev, _ in bus.stored()] == ids
    assert RelayStore(state.root).count("quarantine") == 2


def test_an_unreadable_outbox_file_is_quarantined_not_a_crash_loop(tmp_path, monkeypatch):
    """read_outbox_file caught only decode errors: a file the relay may not read raised out of
    every pass (a crash loop under systemd)."""
    state, bus = StateDir(tmp_path / "state"), Bus()
    ids = emit(state, 2)
    locked = state.root / "outbox" / "locked.json"
    locked.write_text("{}")
    (state.root / "outbox" / "adir.json").mkdir()  # a directory named like an event
    real = Path.read_bytes

    def read_bytes(self):
        if self == locked:
            raise PermissionError(13, "Permission denied", str(self))
        return real(self)

    monkeypatch.setattr(Path, "read_bytes", read_bytes)
    assert relay(state, bus).drain() == 2 and [ev["id"] for _, ev, _ in bus.stored()] == ids
    store = RelayStore(state.root)
    assert store.get("quarantine", "locked.json")["reason"] == "unreadable"
    assert store.get("quarantine", "adir.json")["reason"] == "unreadable"


def test_skip_takes_the_relay_lock(tmp_path, capsys):
    """--skip beside a running relay could mark an event the relay was publishing: it now needs
    the lock, so the relay must be stopped first."""
    state = StateDir(tmp_path / "state")
    ids = emit(state, 1)
    held = OutboxRelay(state, Bus())
    held.acquire()
    try:
        argv = ["relay", "--state", str(state.root), "--skip", ids[0]]
        assert broker_cli.main(argv) == 2
        assert "another relay" in capsys.readouterr().err
        assert RelayStore(state.root).done(f"{ids[0]}.json") is None
    finally:
        held.close()
    assert broker_cli.main(argv) == 0


def test_a_long_lived_consumer_bounds_what_it_waits_for():
    """_expect_dead grew by one per terminated delivery, forever, in a consumer that never asked
    for its dead letters (the bridge)."""
    bus = Bus()()
    cons = bus.consumer("c", "homelabnext.>", max_deliver=1)
    cons.EXPECT_DEAD_MAX = 4
    for i in range(10):
        bus.publish("homelabnext.decision.requested", b"{}", msg_id=f"m{i}")
    for d in cons.fetch(10):
        d.term()
    assert len(cons._expect_dead) == 4
    assert len(cons.dead_letters()) == 10 and cons._expect_dead == set()


# ---------------------------------------------------------------- the first start and growth
def test_the_first_start_supersedes_history_before_since(tmp_path, capsys):
    """Upgrading a broker whose outbox holds files from before the relay: they were never meant
    for a bus, so the first start publishes nothing older than --since (and needs it)."""
    state, bus = StateDir(tmp_path / "state"), Bus()
    olds = []
    for i, when in enumerate(("2026-01-01T00:00:00Z", "2026-03-01T00:00:00Z")):
        old = event(10 + i)
        old["time"] = when
        (state.root / "outbox" / f"{old['id']}.json").write_text(json.dumps(old))
        olds.append(old)
    [new] = emit(state, 1)
    with pytest.raises(RelayFirstStart, match="--since"):
        relay(state, bus).acquire()
    r = relay(state, bus, since="2026-02-01T00:00:00Z")
    r.acquire()
    assert r.drain() == 2
    assert [ev["id"] for _, ev, _ in bus.stored()] == [olds[1]["id"], new]
    assert delivered(state, olds[0]["id"])["status"] == "superseded"
    r.close()
    # initialized: a later start needs no --since
    old = event(20)
    (state.root / "outbox" / f"{old['id']}.json").write_text(json.dumps(old))
    assert relay(state, bus).drain() == 1


def test_an_idle_pass_reads_only_what_is_pending(tmp_path, monkeypatch):
    """Delivered events leave the outbox (the broker prunes them; the relay keeps the copy), so
    a pass costs O(pending), and delivered markers past retention go once pruned."""
    import homelabnext.broker.relay as relay_mod

    state, bus, clock = StateDir(tmp_path / "state"), Bus(), Clock()
    emit(state, 30)
    r = relay(state, bus, clock, retain_s=100.0, wall=lambda: 10**10)
    assert r.drain() == 30
    assert len(list((state.root / "outbox").glob("*.json"))) == 30  # until the broker prunes
    assert state.prune_outbox(force=True) == 30 and state.outbox() == []
    reads = []
    real = relay_mod.read_outbox_file
    monkeypatch.setattr(relay_mod, "read_outbox_file", lambda p: reads.append(p) or real(p))
    fresh = event(99)["id"]
    state.put_outbox(event(99))
    assert r.pass_once() == 1 and len(reads) == 1
    assert r.pass_once() == 0 and len(reads) == 1  # idle: nothing parsed
    store = RelayStore(state.root)
    assert store.count("delivered") == 31
    # retention: old markers go once their outbox file is gone, the fresh one's file is still there
    assert store.sweep(retain_s=100.0, now=10**10) == 30
    assert store.get("delivered", f"{fresh}.json") is not None


# ---------------------------------------------------------------- the relay's own user
def _forge(state: StateDir, ev: dict, queued: int) -> None:
    """A file someone other than the broker put into outbox/ (bypassing put_outbox)."""
    doc = {"queued": queued, "event": ev}
    (state.root / "outbox" / f"{ev['id']}.json").write_text(json.dumps(doc))


def test_the_relay_publishes_only_the_brokers_valid_events(tmp_path):
    """Whoever can drop a file into outbox/ must not get it published under the broker's bus
    user: the envelope and type schema must hold, the source must be the broker's and the type
    one the broker emits; anything else is quarantined and later events go on."""
    state, bus = StateDir(tmp_path / "state"), Bus()
    [first] = emit(state, 1)
    foreign = build_event("homelabnext.decision.returned", "svc:someone-else",
                          {"decision_id": "req-0009", "verdict": "accept", "confidence": 1.0,
                           "tier_used": "human"}, dedupe_key="f", subject="req-0009")  # fmt: skip
    broken = event(8, "homelabnext.decision.returned")
    broken["data"] = {"verdict": "maybe"}  # fails the type's schema
    example = ROOT / "schemas" / "events" / "examples" / "agent.job.failed.valid.json"
    other_type = {**json.loads(example.read_text()), "source": BROKER_SOURCE}
    other_type["id"] = "evt-other-type"
    for n, ev in enumerate((foreign, broken, other_type), start=100):
        _forge(state, ev, n)
    last = event(7, "homelabnext.decision.returned")
    state.put_outbox(last)
    assert relay(state, bus).drain() == 2
    assert [ev["id"] for _, ev, _ in bus.stored()] == [first, last["id"]]
    store = RelayStore(state.root)
    reasons = {e["id"]: store.get("quarantine", f"{e['id']}.json")["reason"]
               for e in (foreign, broken, other_type)}  # fmt: skip
    assert reasons == {foreign["id"]: "not-the-broker", broken["id"]: "invalid-event",
                       other_type["id"]: "not-a-broker-type"}  # fmt: skip


def test_the_relay_only_reads_the_outbox_and_needs_nothing_else(tmp_path, monkeypatch):
    """The relay runs as its own user that may read outbox/ and write relay/ only: a full pass
    changes nothing outside relay/ and opens nothing of the broker's other state."""
    state, bus = StateDir(tmp_path / "state"), Bus()
    emit(state, 3)
    root = state.root

    def snapshot():
        return {
            str(p.relative_to(root)): (p.stat().st_mtime_ns, p.stat().st_mode)
            for p in root.rglob("*")
            if not str(p.relative_to(root)).startswith("relay")
        }

    before = snapshot()
    opened = []
    real_open = Path.open

    def spy(self, *a, **kw):
        opened.append(self)
        return real_open(self, *a, **kw)

    monkeypatch.setattr(Path, "open", spy)
    r = OutboxRelay(root, bus)  # a path: no StateDir (which would read audit/ and more)
    assert r.drain() == 3
    r.close()
    assert snapshot() == before
    outside = [p for p in opened if p.parent.name != "outbox" and "relay" not in p.parts]
    assert outside == []


def test_a_user_gets_its_own_inbox_prefix(monkeypatch):
    """Replies arrive on _INBOX.<user>, so the server can grant each user its own inbox instead of
    _INBOX.> (where any client reads every other client's replies)."""
    made = _recording_wire(monkeypatch)
    loopback = "nats://127.0.0.1:4222"  # no-raw-endpoint: allow a loopback bus, never dialled
    monkeypatch.setenv("HNX_ENDPOINT_EVENTS", loopback)
    kw = {"scratch": False, "stream": STREAM, "subject_prefix": PREFIX}
    nj.make(user="hnx-broker", password_secret="secret:events/broker", **kw)
    nj.make(user="hnx-broker", password_secret="secret:events/broker", inbox_prefix="_I.b", **kw)
    assert [m["inbox_prefix"] for m in made] == ["_INBOX.hnx-broker", "_I.b"]
    with pytest.raises(nj.EventsError, match="user name"):
        nj.make(user="a.b", password_secret="secret:events/broker", **kw)
