# SPDX-License-Identifier: Apache-2.0
"""In-memory event bus with durable consumers, redelivery and a dead-letter list."""

from __future__ import annotations

import base64
import itertools
import json

from conformance.fakes.portable_defects import (
    IgnoresTheSlot,
    ImportsBeforeRefusing,
    ImportsFromMemory,
    KeepsHeldRecords,
)
from conformance.fakes.portable_tree import (
    ChangesIds,
    DoublesHeldRecords,
    DropsDetail,
    LosesARecord,
    TreePortable,
    canonical_json,
    json_lines,
)
from conformance.protocols.events import Delivery


def subject_matches(pattern: str, subject: str) -> bool:
    p, s = pattern.split("."), subject.split(".")
    for i, tok in enumerate(p):
        if tok == ">":
            return len(s) > i
        if i >= len(s):
            return False
        if tok != "*" and tok != s[i]:
            return False
    return len(p) == len(s)


class _Msg:
    __slots__ = ("data", "msg_id", "seq", "subject")

    def __init__(self, seq: int, subject: str, data: bytes, msg_id: str | None):
        self.seq, self.subject, self.data, self.msg_id = seq, subject, data, msg_id


class FakeConsumer:
    def __init__(self, bus: FakeEventBus, name: str, pattern: str, max_deliver: int, start: int):
        self.bus, self.name, self.pattern, self.max_deliver = bus, name, pattern, max_deliver
        self._cursor = start  # next sequence to consider for first delivery
        self._redeliver: list[_Msg] = []
        self._attempts: dict[int, int] = {}
        # seq -> the token of the one delivery of it that may still be settled.  Keyed by
        # delivery, not by message: a stale delivery (an earlier one of the same message, or one
        # handed out before a reopen) must not settle the live redelivery.
        self._in_flight: dict[int, int] = {}
        self._tokens = itertools.count(1)
        self._dead: list[Delivery] = []

    def fetch(self, n: int = 1) -> list[Delivery]:
        out: list[Delivery] = []
        while len(out) < n and self._redeliver:
            out.append(self._deliver(self._redeliver.pop(0)))
        while len(out) < n and self._cursor <= len(self.bus._log):
            msg = self.bus._log[self._cursor - 1]
            self._cursor += 1
            if subject_matches(self.pattern, msg.subject):
                out.append(self._deliver(msg))
        return out

    def _deliver(self, msg: _Msg) -> Delivery:
        attempt = self._attempts.get(msg.seq, 0) + 1
        self._attempts[msg.seq] = attempt
        token = next(self._tokens)
        self._in_flight[msg.seq] = token
        d = Delivery(msg.seq, msg.subject, msg.data, msg.msg_id, attempt)
        d._settle = lambda how, m=msg, dl=d, t=token: self._settle(m, dl, how, t)
        return d

    def _settle(self, msg: _Msg, delivery: Delivery, how: str, token: int) -> None:
        if self._in_flight.get(msg.seq) != token:
            return  # settled already, or superseded by a later delivery: a no-op
        del self._in_flight[msg.seq]
        if how == "ack":
            return
        if how == "term" or delivery.attempt >= self.max_deliver:
            self._dead_letter(delivery)
            return
        self._redeliver.append(msg)

    def _dead_letter(self, delivery: Delivery) -> None:
        self._dead.append(delivery)

    def dead_letters(self) -> list[Delivery]:
        return list(self._dead)

    def pending(self) -> int:
        """Messages not settled for good: queued for redelivery, in flight, or not yet delivered."""
        fresh = sum(
            1 for m in self.bus._log[self._cursor - 1 :] if subject_matches(self.pattern, m.subject)
        )
        return len(self._redeliver) + len(self._in_flight) + fresh

    def _reopen(self) -> None:
        """A restart: whatever was fetched but not settled becomes deliverable again - unless that
        delivery was its last allowed attempt: an unsettled delivery counts against
        ``max_deliver`` like a nack (JetStream counts every delivery), so a message whose
        consumer crashes on it every time is dead-lettered, not delivered forever."""
        pending = sorted(self._in_flight)
        self._in_flight.clear()
        by_seq = {m.seq: m for m in self._redeliver}
        for s in pending:
            msg = self.bus._log[s - 1]
            if self._attempts.get(s, 0) >= self.max_deliver:
                self._dead_letter(
                    Delivery(msg.seq, msg.subject, msg.data, msg.msg_id, self._attempts[s])
                )
            else:
                by_seq[s] = msg
        self._redeliver = [by_seq[s] for s in sorted(by_seq)]


class FakeEventBus:
    features = frozenset({"wildcards"})
    consumer_class = FakeConsumer

    def __init__(self) -> None:
        self._log: list[_Msg] = []
        self._ids: dict[str, int] = {}
        self._consumers: dict[str, FakeConsumer] = {}

    def publish(self, subject: str, data: bytes, *, msg_id: str | None = None) -> int:
        if not subject or " " in subject:
            raise ValueError("bad subject")
        if msg_id is not None and msg_id in self._ids:
            return self._ids[msg_id]
        seq = len(self._log) + 1
        self._log.append(_Msg(seq, subject, bytes(data), msg_id))
        if msg_id is not None:
            self._ids[msg_id] = seq
        return seq

    def consumer(self, name: str, subject: str, *, max_deliver: int = 3) -> FakeConsumer:
        if name in self._consumers:
            c = self._consumers[name]
            c._reopen()
            return c
        c = self.consumer_class(self, name, subject, max_deliver, len(self._log) + 1)
        self._consumers[name] = c
        return c


class _DroppingConsumer(FakeConsumer):
    def _dead_letter(self, delivery: Delivery) -> None:  # the message vanishes
        return


class BrokenDlqEventBus(FakeEventBus):
    """Exhausted messages are discarded instead of dead-lettered."""

    consumer_class = _DroppingConsumer


class _NackDiscardingConsumer(FakeConsumer):
    def _settle(self, msg: _Msg, delivery: Delivery, how: str, token: int) -> None:
        # a nack is taken as an ack
        super()._settle(msg, delivery, "ack" if how == "nack" else how, token)


class NackDiscardsEventBus(FakeEventBus):
    """Defect: a nacked message is never redelivered."""

    consumer_class = _NackDiscardingConsumer


class _ForgetfulConsumer(FakeConsumer):
    def _reopen(self) -> None:  # unsettled deliveries are lost on restart
        self._in_flight.clear()


class LosesUnsettledEventBus(FakeEventBus):
    """Fetched-but-unsettled messages are lost when the consumer is reopened (at-most-once)."""

    consumer_class = _ForgetfulConsumer


class RestartsAtTailEventBus(FakeEventBus):
    """Reopening a durable consumer starts a fresh one at the end of the log."""

    def consumer(self, name: str, subject: str, *, max_deliver: int = 3) -> FakeConsumer:
        c = self.consumer_class(self, name, subject, max_deliver, len(self._log) + 1)
        self._consumers[name] = c
        return c


class _ResettlingConsumer(FakeConsumer):
    def _settle(self, msg: _Msg, delivery: Delivery, how: str, token: int) -> None:
        self._in_flight[msg.seq] = token  # every settlement counts, not only the first
        super()._settle(msg, delivery, how, token)


class DoubleSettleEventBus(FakeEventBus):
    """A second nack (or a nack after an ack) queues the message again."""

    consumer_class = _ResettlingConsumer


class ReplayingEventBus(FakeEventBus):
    """Defect: a new durable consumer starts at the beginning of the log, so it is handed every
    message published before it existed."""

    def consumer(self, name: str, subject: str, *, max_deliver: int = 3) -> FakeConsumer:
        new = name not in self._consumers
        c = super().consumer(name, subject, max_deliver=max_deliver)
        if new:
            c._cursor = 1
        return c


class _StaleSettlingConsumer(FakeConsumer):
    def _settle(self, msg: _Msg, delivery: Delivery, how: str, token: int) -> None:
        # keyed by message, not by delivery: any delivery of a message in flight settles it
        super()._settle(msg, delivery, how, self._in_flight.get(msg.seq, -1))


class StaleSettleEventBus(FakeEventBus):
    """Defect: settlement is tracked per message, so a stale delivery - an earlier one of the
    same message, or one handed out before a reopen - settles the live redelivery (a late ack
    from a crashed process swallows the new process's nack: the message is lost)."""

    consumer_class = _StaleSettlingConsumer


class _StaleTermConsumer(FakeConsumer):
    def _settle(self, msg: _Msg, delivery: Delivery, how: str, token: int) -> None:
        if how == "term" and msg.seq in self._in_flight:  # term is routed by message
            token = self._in_flight[msg.seq]
        super()._settle(msg, delivery, how, token)


class StaleTermEventBus(FakeEventBus):
    """Defect: ``ack`` and ``nack`` settle per delivery, but ``term`` settles the message, so a
    stale ``term`` from a crashed process dead-letters the live redelivery."""

    consumer_class = _StaleTermConsumer


class _StaleNackRequeuesConsumer(FakeConsumer):
    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._generation = 0

    def _reopen(self) -> None:
        self._generation += 1
        super()._reopen()

    def _deliver(self, msg: _Msg) -> Delivery:
        d = super()._deliver(msg)
        gen, live = self._generation, d._settle

        def settle(how: str) -> None:
            if gen != self._generation and how == "nack":
                # "to be safe": requeue unless the message is in flight or queued already
                queued = any(m.seq == msg.seq for m in self._redeliver)
                if msg.seq not in self._in_flight and not queued:
                    self._redeliver.append(msg)
                return
            live(how)  # type: ignore[misc]

        d._settle = settle
        return d


class StaleNackRequeuesEventBus(FakeEventBus):
    """Defect: a stale ``ack`` or ``term`` from before a reopen is ignored, but a stale ``nack``
    is honoured "to be safe" and requeues the message - even after the live delivery was acked,
    so an acked message is delivered again."""

    consumer_class = _StaleNackRequeuesConsumer


class _NackRequeuesConsumer(FakeConsumer):
    def _settle(self, msg: _Msg, delivery: Delivery, how: str, token: int) -> None:
        if how == "nack" and self._in_flight.get(msg.seq) != token:
            queued = any(m.seq == msg.seq for m in self._redeliver)
            if msg.seq not in self._in_flight and not queued:
                self._redeliver.append(msg)
            return
        super()._settle(msg, delivery, how, token)


class SettledNackRequeuesEventBus(FakeEventBus):
    """Defect: a ``nack`` of a delivery that is no longer in flight still requeues the message
    unless it is already queued, so a nack after an ack redelivers an acked message."""

    consumer_class = _NackRequeuesConsumer


class _CrashLoopConsumer(FakeConsumer):
    def _reopen(self) -> None:  # every unsettled delivery comes back, however many attempts it had
        pending = sorted(self._in_flight)
        self._in_flight.clear()
        by_seq = {m.seq: m for m in self._redeliver}
        by_seq.update({s: self.bus._log[s - 1] for s in pending})
        self._redeliver = [by_seq[s] for s in sorted(by_seq)]


class CrashLoopEventBus(FakeEventBus):
    """Defect (the reference fake did this): only a nack counts against ``max_deliver``, so a
    poison message whose consumer crashes before settling it is redelivered forever."""

    consumer_class = _CrashLoopConsumer


class _WorkQueueConsumer(FakeConsumer):
    def _settle(self, msg: _Msg, delivery: Delivery, how: str, token: int) -> None:
        if how == "ack" and self._in_flight.get(msg.seq) == token:
            self.bus._acked_once.add(msg.seq)  # gone for every consumer
        super()._settle(msg, delivery, how, token)

    def fetch(self, n: int = 1) -> list[Delivery]:
        out = []
        for d in super().fetch(n):
            if d.seq in self.bus._acked_once:
                self._in_flight.pop(d.seq, None)
                continue
            out.append(d)
        return out


class WorkQueueEventBus(FakeEventBus):
    """Defect: a stream with WorkQueue retention (one word in a JetStream stream config): a
    message one durable acked is removed for every other durable."""

    consumer_class = _WorkQueueConsumer

    def __init__(self) -> None:
        super().__init__()
        self._acked_once: set[int] = set()


class _ForgetfulDlqConsumer(FakeConsumer):
    def _reopen(self) -> None:
        super()._reopen()
        self._dead = []  # the dead-letter list lived in the crashed process's memory


class InMemoryDlqEventBus(FakeEventBus):
    """Defect: the dead-letter list is client memory, so a reopened durable reports none."""

    consumer_class = _ForgetfulDlqConsumer


def _said(msg):
    """What makes two buses' messages the same one."""
    return msg.subject, msg.data, msg.msg_id


class PortableEventBus(TreePortable, FakeEventBus):
    """The bus fake with ``jsonl`` export/import: ``messages.jsonl`` and ``durables.jsonl``."""

    features = frozenset({"wildcards", "portable"})
    slot = "events"
    export_formats = ("jsonl",)

    def inventory(self):
        return {
            "messages": [
                {
                    "seq": m.seq,
                    "subject": m.subject,
                    "data": base64.b64encode(m.data).decode("ascii"),
                    "msg_id": m.msg_id,
                }
                for m in self._log
            ],
            "durables": {name: self._durable(c) for name, c in sorted(self._consumers.items())},
        }

    def _durable(self, c):
        """A consumer as a restart would leave it: nothing in flight."""
        queued = {m.seq for m in c._redeliver}
        dead = [[d.seq, d.attempt] for d in c._dead]
        for seq in c._in_flight:
            if c._attempts.get(seq, 0) >= c.max_deliver:
                dead.append([seq, c._attempts[seq]])
            else:
                queued.add(seq)
        return {
            "subject": c.pattern,
            "max_deliver": c.max_deliver,
            "next": c._cursor,
            "redeliver": [[seq, c._attempts.get(seq, 0)] for seq in sorted(queued)],
            "dead": sorted(dead),
        }

    def _write(self, dest):
        held = self.inventory()
        counts = {"messages": len(held["messages"]), "durables": len(held["durables"])}
        (dest / "index.json").write_bytes(canonical_json(counts))
        rows = [{"name": name, **d} for name, d in held["durables"].items()]
        (dest / "messages.jsonl").write_bytes(b"".join(map(canonical_json, held["messages"])))
        (dest / "durables.jsonl").write_bytes(b"".join(map(canonical_json, rows)))

    def _load(self, staged):
        if set(staged) != {"index.json", "messages.jsonl", "durables.jsonl"}:
            raise ValueError("an events export is index.json and two .jsonl files")
        counts = json.loads(staged["index.json"])
        for kind in ("messages", "durables"):
            if len(json_lines(staged[f"{kind}.jsonl"])) != counts[kind]:
                raise ValueError("a file does not hold as many lines as the index says")
        durables = {}
        for row in json_lines(staged["durables.jsonl"]):
            name = row.pop("name")
            if name in durables:
                raise ValueError("a durable is named twice")
            durables[name] = row
        return self._built({"messages": json_lines(staged["messages.jsonl"]), "durables": durables})

    def _built(self, held):
        """The bus that holds ``held``; raises when it does not add up."""
        log, ids, consumers = [], {}, {}
        for row in held["messages"]:
            data = base64.b64decode(row["data"], validate=True)
            msg = _Msg(row["seq"], row["subject"], data, row["msg_id"])
            if msg.seq != len(log) + 1 or msg.msg_id in ids:
                raise ValueError("messages are numbered from 1 and a msg_id names one")
            log.append(msg)
            if msg.msg_id is not None:
                ids[msg.msg_id] = msg.seq
        for name, d in held["durables"].items():
            c = self.consumer_class(self, name, d["subject"], d["max_deliver"], d["next"])
            seqs = [seq for seq, _ in [*d["redeliver"], *d["dead"]]]
            if not all(1 <= seq <= len(log) for seq in seqs) or not 1 <= d["next"] <= len(log) + 1:
                raise ValueError("a durable names a message the export does not hold")
            for seq, attempt in d["redeliver"]:
                c._redeliver.append(log[seq - 1])
                c._attempts[seq] = attempt
            for seq, attempt in d["dead"]:
                m = log[seq - 1]
                c._dead.append(Delivery(seq, m.subject, m.data, m.msg_id, attempt))
            consumers[name] = c
        return log, ids, consumers

    def _apply(self, loaded):
        self._keep_dead(loaded)
        self._log, self._ids, self._consumers = loaded

    def _keep_dead(self, loaded):
        """No dead letter runs again.  A dead letter held here stays one: at its own number where
        the export holds that message there, else as one export message that says the same, one
        for one, so that an equal message which did not fail is still got."""
        log, _, consumers = loaded
        for name, c in consumers.items():
            held = self._consumers.get(name)
            if held is None:
                continue
            claimed, moved = set(), []
            for seq, attempt in self._durable(held)["dead"]:
                said = _said(self._log[seq - 1])
                if seq <= len(log) and _said(log[seq - 1]) == said:
                    claimed.add(seq)
                    self._dead_letter_again(log, c, log[seq - 1], attempt)
                else:
                    moved.append((said, attempt))
            for said, attempt in moved:
                free = [m for m in log if m.seq not in claimed and _said(m) == said]
                if free:
                    msg = min(free, key=lambda m: (self._standing(c, m), m.seq))
                    claimed.add(msg.seq)
                    self._dead_letter_again(log, c, msg, attempt)

    def _standing(self, c, msg):
        """Which equal message takes a dead letter's place first: one the export has dead, then
        one still to be got, then one acked."""
        if any(d.seq == msg.seq for d in c._dead):
            return 0
        waiting = any(m.seq == msg.seq for m in c._redeliver)
        return 1 if waiting or c._cursor <= msg.seq else 2

    def _dead_letter_again(self, log, c, msg, attempt):
        if any(d.seq == msg.seq for d in c._dead):
            return
        if c._cursor <= msg.seq and subject_matches(c.pattern, msg.subject):
            before = log[c._cursor - 1 : msg.seq - 1]  # not handed out yet: still to be got
            c._redeliver += [m for m in before if subject_matches(c.pattern, m.subject)]
            c._cursor = msg.seq + 1
        c._redeliver = [m for m in c._redeliver if m.seq != msg.seq]
        c._dead.append(Delivery(msg.seq, msg.subject, msg.data, msg.msg_id, attempt))

    # -- what the defects work on --------------------------------------------------------------

    def _state(self):
        return json.loads(json.dumps(self.inventory()))

    def _set(self, state):
        self._log, self._ids, self._consumers = self._built(state)

    def _keep(self, held, new):
        by_seq = {m["seq"]: m for m in held["messages"]}
        return {
            "messages": [by_seq.get(m["seq"], m) for m in new["messages"]],
            "durables": {n: held["durables"].get(n, d) for n, d in new["durables"].items()},
        }

    def _lose(self, state):
        state["messages"].pop()  # the newest, which no durable has been handed yet
        last = len(state["messages"]) + 1
        for d in state["durables"].values():
            d["next"] = min(d["next"], last)
        return state

    def _rekey(self, state):
        for m in state["messages"]:
            m["msg_id"] = m["msg_id"] and f"{m['msg_id']}-moved"
        return state

    def _strip(self, state):
        return {"messages": state["messages"], "durables": {}}

    def _double(self, held, new):
        for m in held["messages"]:
            seq = len(new["messages"]) + 1
            new["messages"].append({**m, "seq": seq, "msg_id": None})
        return new


class LostEventBus(LosesARecord, PortableEventBus):
    pass


class RenamingEventBus(ChangesIds, PortableEventBus):
    pass


class ForgetfulPortableEventBus(DropsDetail, PortableEventBus):
    pass


class DoublingEventBus(DoublesHeldRecords, PortableEventBus):
    pass


class MemoryEventBus(ImportsFromMemory, PortableEventBus):
    pass


class KeepingEventBus(KeepsHeldRecords, PortableEventBus):
    pass


class HalfEventBus(ImportsBeforeRefusing, PortableEventBus):
    pass


class SlotlessEventBus(IgnoresTheSlot, PortableEventBus):
    pass


class RevivingEventBus(PortableEventBus):
    """Defect: a message dead-lettered since the export is delivered again after the import."""

    def _keep_dead(self, loaded):
        return
