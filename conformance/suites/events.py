# SPDX-License-Identifier: Apache-2.0
"""``events``: durable pub/sub with at-least-once delivery, redelivery and a DLQ."""

from __future__ import annotations

import time

from conformance.fakes.event_bus import (
    BrokenDlqEventBus,
    CrashLoopEventBus,
    DoubleSettleEventBus,
    DoublingEventBus,
    ForgetfulPortableEventBus,
    HalfEventBus,
    InMemoryDlqEventBus,
    KeepingEventBus,
    LosesUnsettledEventBus,
    LostEventBus,
    MemoryEventBus,
    NackDiscardsEventBus,
    PortableEventBus,
    RenamingEventBus,
    ReplayingEventBus,
    RestartsAtTailEventBus,
    RevivingEventBus,
    SettledNackRequeuesEventBus,
    SlotlessEventBus,
    StaleNackRequeuesEventBus,
    StaleSettleEventBus,
    StaleTermEventBus,
    WorkQueueEventBus,
)
from homelabnext.conform.core import Mutant, Suite

from . import _portable
from ._util import uniq

SUITE = Suite(
    "events",
    "publish/consume with acknowledgement, bounded redelivery and dead letters",
    "conformance.protocols.events:EventBus",
    version="1.1.0",
)


def _subject(bus, leaf="a"):
    return f"conf.{uniq('t').replace('-', '')}.{leaf}"


#: how long a check waits for a delivery the bus owes it.  A fetch returns what is deliverable
#: now, and a product may acknowledge a publish before its consumers can be handed the message
#: (NATS JetStream does), so one empty fetch right after a publish proves nothing.  It must stay
#: below the redelivery lease of the bus under test (the lab's ``ack_wait`` is 3 s): a longer wait
#: takes the lease running out for the redelivery a nack or a reopen asks for.
ARRIVAL_S = 1.0


def _receive(c, n=1, want=1):
    """Up to ``n`` deliveries: fetch until ``want`` have arrived, or ``ARRIVAL_S`` has passed.
    ``want=0`` is one fetch."""
    deadline = time.monotonic() + ARRIVAL_S
    got = list(c.fetch(n))
    while len(got) < want and time.monotonic() < deadline:
        time.sleep(0.01)
        got += c.fetch(n - len(got))
    return got


@SUITE.check("delivers-in-publish-order", "one consumer sees messages in the order published")
def _(bus):
    s = _subject(bus)
    c = bus.consumer(uniq("c"), s)
    for i in range(5):
        bus.publish(s, f"m{i}".encode())
    got = [d.data for d in _receive(c, 10, want=5)]
    assert got == [f"m{i}".encode() for i in range(5)], f"got {got}"


@SUITE.check("fetch-never-blocks-when-empty", "fetch on an empty consumer returns nothing")
def _(bus):
    c = bus.consumer(uniq("c"), _subject(bus))
    assert list(c.fetch(5)) == []


@SUITE.check("ack-settles-once", "an acknowledged message is not delivered again")
def _(bus):
    s = _subject(bus)
    c = bus.consumer(uniq("c"), s)
    bus.publish(s, b"x")
    (d,) = _receive(c)
    d.ack()
    assert list(c.fetch(5)) == [], "acked message was redelivered"


@SUITE.check("nack-redelivers-with-attempt-count", "a nacked message returns with attempt + 1")
def _(bus):
    s = _subject(bus)
    c = bus.consumer(uniq("c"), s, max_deliver=3)
    bus.publish(s, b"x")
    (d1,) = _receive(c)
    assert d1.attempt == 1, f"first attempt is {d1.attempt}"
    d1.nack()
    back = _receive(c)
    assert back, f"a nacked message did not come back within {ARRIVAL_S} s"
    (d2,) = back
    assert d2.data == b"x" and d2.attempt == 2, f"redelivery attempt {d2.attempt}"


@SUITE.check(
    "dlq-after-max-deliver", "after max_deliver failed attempts the message is dead-lettered"
)
def _(bus):
    s = _subject(bus)
    c = bus.consumer(uniq("c"), s, max_deliver=2)
    bus.publish(s, b"poison")
    for _ in range(2):
        (d,) = _receive(c)
        d.nack()
    assert list(c.fetch(5)) == [], "message delivered beyond max_deliver"
    dead = c.dead_letters()
    assert [d.data for d in dead] == [b"poison"], f"dead letters: {[d.data for d in dead]}"


@SUITE.check("term-dead-letters-immediately", "term sends the message to the DLQ without retries")
def _(bus):
    s = _subject(bus)
    c = bus.consumer(uniq("c"), s, max_deliver=5)
    bus.publish(s, b"bad")
    (d,) = _receive(c)
    d.term()
    assert list(c.fetch(5)) == []
    assert [x.data for x in c.dead_letters()] == [b"bad"]


@SUITE.check(
    "dead-letters-survive-reopen",
    "a dead-lettered message is still in the consumer's dead letters after it is reopened",
)
def _(bus):
    s, name = _subject(bus), uniq("c")
    c = bus.consumer(name, s, max_deliver=5)
    bus.publish(s, b"bad")
    (d,) = _receive(c)
    d.term()
    assert [x.data for x in c.dead_letters()] == [b"bad"], "term did not dead-letter"
    c = bus.consumer(name, s, max_deliver=5)
    got = [x.data for x in c.dead_letters()]
    assert got == [b"bad"], f"after a reopen the dead letters are {got}"
    assert list(c.fetch(5)) == [], "a dead-lettered message was delivered after a reopen"


@SUITE.check(
    "unsettled-deliveries-count-toward-max-deliver",
    "a delivery never settled (the consumer crashed on it) counts as an attempt: after "
    "max_deliver of them the message is dead-lettered",
)
def _(bus):
    s, name = _subject(bus), uniq("c")
    c = bus.consumer(name, s, max_deliver=3)
    bus.publish(s, b"poison")
    attempts = []
    for _ in range(5):  # the process dies holding the message, five times
        got = _receive(c, want=1 if len(attempts) < 3 else 0)
        if not got:
            break
        attempts.append(got[0].attempt)
        c = bus.consumer(name, s, max_deliver=3)
    assert attempts == [1, 2, 3], f"delivered at attempts {attempts} with max_deliver=3"
    assert [x.data for x in c.dead_letters()] == [b"poison"], "the crash-loop message is not dead"


@SUITE.check("publish-dedups-on-msg-id", "a repeated msg_id is published once")
def _(bus):
    s = _subject(bus)
    c = bus.consumer(uniq("c"), s)
    mid = uniq("id")
    first = bus.publish(s, b"x", msg_id=mid)
    second = bus.publish(s, b"x", msg_id=mid)
    assert first == second, f"sequence differs for a repeat: {first} vs {second}"
    assert len(_receive(c, 10)) == 1, "duplicate msg_id delivered twice"


@SUITE.check(
    "durables-are-independent",
    "two consumers each receive every message, even one the other has already acked",
)
def _(bus):
    s = _subject(bus)
    c1, c2 = bus.consumer(uniq("c"), s), bus.consumer(uniq("c"), s)
    bus.publish(s, b"x")
    got = _receive(c1, 5)
    assert len(got) == 1, f"the first durable got {len(got)} messages"
    got[0].ack()  # settled by one durable: still undelivered to the other (no work-queue retention)
    assert [d.data for d in _receive(c2, 5)] == [b"x"], (
        "a message one durable acked is gone for another"
    )


@SUITE.check("only-matching-subjects-delivered", "a consumer sees its subject and nothing else")
def _(bus):
    base = _subject(bus, "x").rsplit(".", 1)[0]
    c = bus.consumer(uniq("c"), base + ".a")
    bus.publish(base + ".b", b"other")
    bus.publish(base + ".a", b"mine")
    assert [d.data for d in _receive(c, 10)] == [b"mine"]


@SUITE.check(
    "unsettled-redelivered-on-reopen",
    "a message fetched but never settled is delivered again after the consumer restarts",
)
def _(bus):
    s, name = _subject(bus), uniq("c")
    c = bus.consumer(name, s)
    bus.publish(s, b"x")
    (d1,) = _receive(c)  # the process "crashes" here: no ack, nack or term
    c = bus.consumer(name, s)
    got = _receive(c, 5)
    assert [d.data for d in got] == [b"x"], f"after restart got {[d.data for d in got]}"
    assert got[0].attempt == d1.attempt + 1, f"redelivery attempt {got[0].attempt}"
    got[0].ack()
    assert list(c.fetch(5)) == [], "acked redelivery was delivered again"


@SUITE.check(
    "durable-resumes-after-reopen",
    "a reopened durable consumer continues after its last ack, including messages sent meanwhile",
)
def _(bus):
    s, name = _subject(bus), uniq("c")
    c = bus.consumer(name, s)
    for i in range(4):
        bus.publish(s, f"m{i}".encode())
    for d in _receive(c, 2, want=2):
        d.ack()
    bus.publish(s, b"m4")
    c = bus.consumer(name, s)
    got = [d.data for d in _receive(c, 10, want=3)]
    assert got == [b"m2", b"m3", b"m4"], f"after reopen got {got}"


@SUITE.check(
    "settle-twice-is-noop",
    "only the first ack/nack/term of a delivery counts",
)
def _(bus):
    s = _subject(bus)
    c = bus.consumer(uniq("c"), s, max_deliver=5)
    bus.publish(s, b"acked")
    (d,) = _receive(c)
    d.ack()
    d.nack()
    assert list(c.fetch(5)) == [], "a nack after an ack redelivered the message"
    bus.publish(s, b"nacked")
    (e,) = _receive(c)
    e.nack()
    e.nack()
    first = _receive(c, 5)
    assert [x.data for x in first] == [b"nacked"], f"got {[x.data for x in first]}"
    first[0].ack()
    assert list(c.fetch(5)) == [], "a second nack queued the message twice"


SETTLE = ("ack", "nack", "term")


@SUITE.check(
    "stale-delivery-settles-nothing",
    "no ack, nack or term of an earlier delivery, or of one handed out before a reopen, settles "
    "the live one or revives a settled message",
)
def _(bus):
    def settle(d, how):
        getattr(d, how)()

    def reopened(how_stale, live_first):
        """A consumer restarts; the old process's late settlement lands before (or after) the
        new process settles its own delivery."""
        s, name = _subject(bus), uniq("c")
        c = bus.consumer(name, s, max_deliver=5)
        bus.publish(s, b"reopened")
        (old,) = _receive(c)
        c = bus.consumer(name, s, max_deliver=5)
        (live,) = _receive(c)
        if live_first:
            live.ack()  # done: a stale settlement must neither requeue nor dead-letter it
            settle(old, how_stale)
        else:
            settle(old, how_stale)  # stale: must be a no-op
            live.nack()  # the live delivery failed: the message must come back
        return c

    for how in SETTLE:
        c = reopened(how, live_first=False)
        got = [d.data for d in _receive(c, 5)]
        assert got == [b"reopened"], f"a stale {how} settled the live delivery: redelivered {got}"
        assert list(c.dead_letters()) == [], f"a stale {how} dead-lettered the live delivery"
        c = reopened(how, live_first=True)
        got = [d.data for d in c.fetch(5)]
        assert got == [], f"a stale {how} after the live ack delivered the message again: {got}"
        assert list(c.dead_letters()) == [], f"a stale {how} after the live ack dead-lettered it"
    # without a reopen: a second settlement of a delivery after its redelivery was fetched
    for how in SETTLE:
        s = _subject(bus)
        c = bus.consumer(uniq("c"), s, max_deliver=5)
        bus.publish(s, b"again")
        (first,) = _receive(c)
        first.nack()
        (second,) = _receive(c)
        settle(first, how)  # settled already: must not count, and must not touch ``second``
        second.nack()
        got = [d.data for d in _receive(c, 5)]
        assert got == [b"again"], f"a second {how} settled the redelivery: redelivered {got}"
        assert list(c.dead_letters()) == [], f"a second {how} dead-lettered the redelivery"


@SUITE.check(
    "new-consumer-starts-at-creation",
    "a new durable consumer sees what is published after it was created, not the history",
)
def _(bus):
    s = _subject(bus)
    bus.publish(s, b"before")
    c = bus.consumer(uniq("c"), s)
    bus.publish(s, b"after")
    got = [d.data for d in _receive(c, 10)]
    assert got == [b"after"], f"a new consumer was handed {got}"


@SUITE.check(
    "star-wildcard-matches-one-token",
    "'*' matches exactly one token",
    severity="should",
    requires=["wildcards"],
)
def _(bus):
    base = _subject(bus, "x").rsplit(".", 1)[0]
    c = bus.consumer(uniq("c"), base + ".*")
    bus.publish(base + ".a", b"1")
    bus.publish(base + ".a.deep", b"2")
    assert [d.data for d in _receive(c, 10)] == [b"1"]


def _seed(bus):
    root = uniq("port")
    subject, name = f"{root}.one", uniq("worker")
    worker = bus.consumer(name, f"{root}.*", max_deliver=3)
    ids = [uniq("msg") for _ in range(4)]
    for i, msg_id in enumerate(ids[:3]):
        bus.publish(subject, bytes([i, 255]), msg_id=msg_id)
    done, dead, _open = worker.fetch(3)
    done.ack()
    dead.term()  # the third stays unsettled
    bus.publish(subject, b"not yet delivered", msg_id=ids[3])
    return root, name, ids


def _held(bus):
    return dict(bus.inventory())


def _change(bus, made):
    root, name, _ = made
    worker = bus.consumer(name, f"{root}.*", max_deliver=3)
    for d in worker.fetch(10):
        d.ack()
    bus.publish(f"{root}.one", b"later", msg_id=uniq("msg"))


def _empty(bus):
    held = bus.inventory()
    return not held["messages"] and not held["durables"]


def _probe(bus, made):
    root, name, ids = made
    assert bus.publish(f"{root}.one", b"again", msg_id=ids[3]) == 4, "a msg_id was forgotten"
    worker = bus.consumer(name, f"{root}.*", max_deliver=3)
    got = [(d.seq, d.data, d.attempt) for d in worker.fetch(10)]
    want = [(3, bytes([2, 255]), 2), (4, b"not yet delivered", 1)]
    assert got == want, f"the consumer resumes with {[(s, a) for s, _, a in got]}"
    assert [d.seq for d in worker.dead_letters()] == [2], "the dead letter is gone"


_fill = _portable.register(SUITE, _seed, _held, _change, _empty, probe=_probe)


@SUITE.check(
    "import-keeps-dead-letters",
    "a message dead-lettered after the export stays a dead letter when that export is imported, "
    "and is not delivered again",
    requires=_portable.FEATURE,
    since=_portable.SINCE,
)
def _(bus):
    root, name, ids = _fill(bus)

    with _portable.second(bus, _empty) as other, _portable.tmp() as d:
        manifest = _portable.export(bus, d, to=other)
        worker_there = other.consumer(name, f"{root}.*", max_deliver=3)
        other.publish(f"{root}.one", b"not yet delivered", msg_id=ids[3])  # here it is number 1
        worker_there.fetch(1)[0].term()
        other.import_(d, manifest)
        got = other.consumer(name, f"{root}.*", max_deliver=3).fetch(10)
        assert [x.seq for x in got] == [3], (
            f"after the import {[x.seq for x in got]} is delivered: a dead letter runs again "
            "under another number"
        )

    def worker():
        return bus.consumer(name, f"{root}.*", max_deliver=3)

    with _portable.tmp() as d:
        manifest = _portable.export(bus, d)
        worker().fetch(10)[-1].term()  # the fourth, not yet delivered at the export
        bus.import_(d, manifest)
        got = worker().fetch(10)
        assert [x.seq for x in got] == [3], (
            f"after the import {[x.seq for x in got]} is delivered: a dead letter runs again, or "
            "one still to be got was lost"
        )
        got[0].term()  # and one the export has waiting for another attempt
        bus.import_(d, manifest)
    again = [x.seq for x in worker().fetch(10)]
    assert not again, f"after the import {again} is delivered: a dead letter runs again"
    dead = sorted(x.seq for x in worker().dead_letters())
    assert dead == [2, 3, 4], f"the dead letters after the import are {dead}"


def make_fake():
    return PortableEventBus()


MUTANTS = {
    "nack-discards": Mutant(
        NackDiscardsEventBus,
        "nack-redelivers-with-attempt-count",
        "a nacked message is dropped: no redelivery and no dead letter",
    ),
    "dlq-drops-messages": Mutant(
        BrokenDlqEventBus,
        "dlq-after-max-deliver",
        "exhausted messages vanish instead of being dead-lettered",
    ),
    "loses-unsettled-on-restart": Mutant(
        LosesUnsettledEventBus,
        "unsettled-redelivered-on-reopen",
        "a message fetched but not settled is lost when the consumer restarts",
    ),
    "restart-at-tail": Mutant(
        RestartsAtTailEventBus,
        "durable-resumes-after-reopen",
        "reopening a durable consumer skips everything not yet delivered",
    ),
    "work-queue-retention": Mutant(
        WorkQueueEventBus,
        "durables-are-independent",
        "a message one durable acked is removed for every other (WorkQueue retention)",
    ),
    "dead-letters-in-client-memory": Mutant(
        InMemoryDlqEventBus,
        "dead-letters-survive-reopen",
        "the dead-letter list lives in process memory and is empty after a reopen",
    ),
    "crash-loop-never-dead-letters": Mutant(
        CrashLoopEventBus,
        "unsettled-deliveries-count-toward-max-deliver",
        "an unsettled delivery does not count against max_deliver (the reference fake did this)",
    ),
    "stale-delivery-settles": Mutant(
        StaleSettleEventBus,
        "stale-delivery-settles-nothing",
        "a stale delivery settles the live redelivery of the same message",
    ),
    "stale-term-dead-letters-live": Mutant(
        StaleTermEventBus,
        "stale-delivery-settles-nothing",
        "a stale term dead-letters the live redelivery (term is settled by message)",
    ),
    "stale-nack-requeues-acked": Mutant(
        StaleNackRequeuesEventBus,
        "stale-delivery-settles-nothing",
        "a stale nack from before a reopen requeues a message the live delivery acked",
    ),
    "settled-nack-requeues": Mutant(
        SettledNackRequeuesEventBus,
        "settle-twice-is-noop",
        "a nack of a delivery no longer in flight requeues the message unless already queued",
    ),
    "new-consumer-replays-history": Mutant(
        ReplayingEventBus,
        "new-consumer-starts-at-creation",
        "a new durable consumer is handed every message published before it existed",
    ),
    "double-settle": Mutant(
        DoubleSettleEventBus,
        "settle-twice-is-noop",
        "a delivery can be settled more than once",
    ),
    "export-loses-a-record": Mutant(
        LostEventBus,
        "import-restores-every-record",
        "the export leaves a record out",
        features=_portable.FEATURE,
    ),
    "import-renames-messages": Mutant(
        RenamingEventBus,
        "import-restores-every-record",
        "imported messages lose their ids",
        features=_portable.FEATURE,
    ),
    "import-forgets-consumers": Mutant(
        ForgetfulPortableEventBus,
        "import-restores-every-record",
        "durable consumers are not moved",
        features=_portable.FEATURE,
    ),
    "import-doubles": Mutant(
        DoublingEventBus,
        "import-twice-adds-nothing",
        "an import adds copies of what it already holds",
        features=_portable.FEATURE,
    ),
    "import-from-memory": Mutant(
        MemoryEventBus,
        "import-restores-into-a-second-store",
        "the export is never read back",
        features=_portable.FEATURE,
    ),
    "import-keeps-held-records": Mutant(
        KeepingEventBus,
        "import-restores-every-record",
        "records already held win over the export's",
        features=_portable.FEATURE,
    ),
    "import-revives-dead-letters": Mutant(
        RevivingEventBus,
        "import-keeps-dead-letters",
        "a message dead-lettered since the export is delivered again",
        features=_portable.FEATURE,
    ),
    "import-before-refusing": Mutant(
        HalfEventBus,
        "import-refuses-a-changed-export",
        "data is written before the refusal",
        features=_portable.FEATURE,
    ),
    "import-ignores-the-slot": Mutant(
        SlotlessEventBus,
        "import-refuses-another-slots-manifest",
        "another slot's export is taken",
        features=_portable.FEATURE,
    ),
}
