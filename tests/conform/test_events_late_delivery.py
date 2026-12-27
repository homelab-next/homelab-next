# SPDX-License-Identifier: Apache-2.0
"""A product may acknowledge a publish before its consumers can be handed the message (NATS
JetStream does): the ``events`` checks wait for a delivery they are owed, and still fail a bus
that never makes it."""

from conformance.fakes.event_bus import FakeConsumer, FakeEventBus, NackDiscardsEventBus
from conformance.fakes.jetstream_wire import FakeJetStreamWire
from conformance.suites import events
from homelabnext.conform.adapters import nats_jetstream


class _LateConsumer(FakeConsumer):
    """The first fetch after a publish or a nack finds nothing: an event, not a delay."""

    seen = 0
    nacked = False

    def fetch(self, n=1):
        if self.nacked or self.seen != len(self.bus._log):
            self.seen, self.nacked = len(self.bus._log), False
            return []
        return super().fetch(n)

    def _settle(self, msg, delivery, how, token):
        self.nacked = self.nacked or how == "nack"
        super()._settle(msg, delivery, how, token)


class _LateBus(FakeEventBus):
    consumer_class = _LateConsumer


def test_every_check_passes_on_a_bus_whose_messages_arrive_late():
    failed = {}
    for spec in events.SUITE.specs:
        if "portable" in spec.requires:  # the export's checks move no messages over time
            continue
        res = events.SUITE.bind(spec.id)(_LateBus())
        if res.status != "pass":
            failed[spec.id] = res.evidence
    assert failed == {}


def test_a_bus_that_never_redelivers_is_caught_after_the_wait(monkeypatch):
    monkeypatch.setattr(events, "ARRIVAL_S", 0.05)
    res = events.SUITE.bind("nack-redelivers-with-attempt-count")(NackDiscardsEventBus())
    assert res.status == "fail" and "did not come back" in res.evidence, res.evidence


class _IgnoresNak(FakeJetStreamWire):
    """A server that drops ``-NAK``: the message comes back only when its lease runs out."""

    def _ack(self, reply, body):
        if not body.startswith(b"-NAK"):
            super()._ack(reply, body)


def test_the_wait_does_not_take_a_lapsed_lease_for_a_redelivery():
    bus = nats_jetstream.make(wire=_IgnoresNak(), ack_wait=3.0)  # the lab target's lease
    try:
        res = events.SUITE.bind("nack-redelivers-with-attempt-count")(bus)
    finally:
        bus.close()
    assert res.status == "fail" and "did not come back" in res.evidence, res.evidence
