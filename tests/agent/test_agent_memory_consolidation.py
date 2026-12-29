# SPDX-License-Identifier: Apache-2.0
"""The store of consolidated memory (ADR-0050 plan step 3): rungs, what a run and a pass may
write, expiry, the review queue and retraction through a transcript, on both backends.  A pass
only suggests a correction, retirement, merge or demotion (the operator's answer of 2026-12-25)."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from agent_support import digest as digest_of_item
from agent_support import item, labelled_pack, library, spec, uid, verified
from memory_admin_support import operator

from homelabnext.agent import compile_profile
from homelabnext.agent.consolidation import CURSOR_KEY, MIGRATED_KEY, digest
from homelabnext.agent.memory import (
    QUEUE_CLEARED,
    QUEUE_TITLE,
    FileBackend,
    InMemoryBackend,
    MemoryLimitError,
    MemoryStore,
    MemoryUpdateError,
    fold,
    memory_block_input,
    state_records,
)
from homelabnext.memory_admin import MemoryAdmin, MemoryAdminError
from homelabnext.notify import FakeSender, Notifier
from homelabnext.state import StateStore

T0 = datetime(2026, 1, 15, 10, 0, tzinfo=UTC)
TTL = timedelta(days=14)
CONSOLIDATION = "memory-consolidation"
ROLES = {"main-reasoner": {"bindings": [{"backend": "svc:local"}]}}


class Clock:
    def __init__(self, t=T0):
        self.t = t

    def __call__(self):
        return self.t

    def tick(self, **kw):
        self.t += timedelta(**(kw or {"minutes": 1}))


def profile(*, reads_untrusted=True, limits=None, plain=False, **block):
    s = spec()
    if limits:
        s["memory_limits"] = limits
    if not plain:
        s["memory_consolidation"] = {
            "model_role": "mdl:main-reasoner",
            "budgets": dict(s["budgets"]),
            **block,
        }
        s["reads_untrusted"] = reads_untrusted
    return verified(compile_profile(s, library(), roles=ROLES))


@pytest.fixture(params=["memory", "file"])
def backend(request, tmp_path):
    if request.param == "memory":
        return InMemoryBackend()
    return FileBackend(tmp_path / "memory.json", deny_path=tmp_path / "memory-deny.json")


def up(op, key, value=None, sources=(), reason=None, expect=None, **extra):
    u = {"scope": "analyst", "op": op, "key": key, **extra}
    if value is not None:
        u["value"] = value
    if sources:
        u["sources"] = list(sources)
    if reason:
        u["consolidation_reason"] = reason
    if expect is not None:
        u["expect_rev"] = expect
    return u


class World:
    """One profile, one store, a clock that only moves when a test moves it."""

    def __init__(self, backend, prof=None, **kw):
        self.backend, self.profile = backend, prof or profile(**kw)
        self.clock = Clock()
        self.store = MemoryStore(backend, now=self.clock)
        self.transcripts = 1000

    def run(self, *updates, findings=(1,)):
        """An ordinary run's report."""
        items = [item(n, "clear") for n in findings]
        pack, h = labelled_pack(items, profile=self.profile)
        out = self.store.apply_updates(self.profile, list(updates), pack=pack, pack_hash=h)
        self.last_pack = h
        self.clock.tick()
        return out

    def transcript(
        self, *, rendered=None, truncated=False, redacted=False, pairs=(), n=None, pack_id=None
    ):
        """A transcript of a run that finishes now: ``(uid number, record)``."""
        self.transcripts += 1
        n = n or self.transcripts
        self.clock.tick()
        return n, {
            "uid": uid(n),
            "run_id": f"run-{n}",
            "pack_id": pack_id or digest_of_item(90_000 + n),
            "finished_at": self.clock.t.isoformat().replace("+00:00", "Z"),
            "truncated": truncated,
            "redacted": redacted,
            "rendered": list(rendered if rendered is not None else [uid(5000 + n)]),
            "pairs": [list(g) for g in pairs],
        }

    def pass_pack(self, transcripts, **kw):
        items = [item(n, "clear") for n, _ in transcripts]
        return labelled_pack(
            items,
            profile=self.profile,
            purpose="consolidate",
            transcripts=[t for _, t in transcripts],
            **kw,
        )

    def consolidate(self, *updates, transcripts=None, **kw):
        """A pass's report.  Each update without sources cites the first transcript."""
        transcripts = transcripts or [self.transcript()]
        cite = [transcripts[0][1]["uid"]]
        batch = [dict(u, sources=u.get("sources") or cite) for u in updates]
        pack, h = self.pass_pack(transcripts, **kw)
        self.last_pass = h
        self.clock.tick()
        return self.store.apply_updates(self.profile, batch, pack=pack, pack_hash=h)

    def refused(self, kind, *updates, **kw):
        """The whole batch is refused with reason ``kind``; the log and cursor do not move."""
        before = self.backend.load(self.profile["id"])
        with pytest.raises((MemoryUpdateError, MemoryLimitError)) as err:
            self.consolidate(*updates, **kw)
        assert err.value.refusal == kind, err.value
        assert self.backend.load(self.profile["id"]) == before

    def entry(self, key, scope="analyst"):
        return self.backend.load(self.profile["id"])["entries"][scope][key]

    def rev(self, key):
        return self.entry(key)["rev"]

    def cursor(self, key=CURSOR_KEY):
        scope = self.backend.load(self.profile["id"]).get("entries", {}).get(CONSOLIDATION, {})
        return scope.get(key, {}).get("value")

    def same(self, key, reason, **extra):
        """A pass's update that keeps ``key``'s value."""
        value = self.entry(key)["value"]
        return up("replace", key, value, reason=reason, expect=self.rev(key), **extra)

    def block(self):
        scopes = list(self.profile["memory_scopes"])
        rows = memory_block_input(self.store, self.profile, scopes)
        return {r["key"]: r for r in rows}

    def note(self, key="a", value="A"):
        """A note: written by a run, confirmed by a pass."""
        self.run(up("add", key, value, [uid(1)]))
        self.consolidate(up("verify", key, reason="confirmed", expect=self.rev(key)))
        assert self.entry(key)["rung"] == "note"

    def review(self, tmp_path, *, approve=(), reject=()):
        admin = MemoryAdmin(self.backend, now=self.clock)
        out = admin.review(
            self.profile["id"],
            by=operator(tmp_path),
            approve=[decision(r) for r in approve],
            reject=[decision(r) for r in reject],
        )
        self.clock.tick()
        return out["pending"]

    def index(self, tmp_path, key="a", value="A", kind="fact"):
        self.note(key, value)
        self.consolidate(self.same(key, "promoted", kind=kind))
        row = next(r for r in self.review(tmp_path) if r["key"] == key)
        self.review(tmp_path, approve=[row])
        assert self.entry(key)["rung"] == "index"

    def later(self):
        """A write an hour and more ago: what an expiry sweep confirms against."""
        self.run(up("add", f"later-{self.clock.t:%j%H}", "v", [uid(1)]))
        self.clock.tick(hours=2)

    def shown(self):
        return {e["key"]: e["value"] for e in self.store.index_entries(self.profile)["entries"]}

    def admin(self):
        return MemoryAdmin(self.backend, now=self.clock)

    def retract(self, source, tmp_path, reason="planted"):
        admin, who = self.admin(), operator(tmp_path)
        seen = admin.dependents(source, by=who)
        return admin.retract(source, reason, by=who, confirm=seen["confirm"])


def decision(row):
    return {k: row[k] for k in ("scope", "key", "rev", "value_digest")}


@pytest.fixture
def world(backend):
    return World(backend)


# ------------------------------------------------------------ rungs and runs


def test_a_profile_without_the_block_gets_no_rung_and_no_expiry(backend):
    w = World(backend, plain=True)
    w.run(up("add", "a", "A", [uid(1)]))
    w.clock.tick(days=400)
    assert set(w.entry("a")) & {"rung", "hyp_since", "kind"} == set()
    assert set(w.block()) == {"a"}
    assert w.store.expire(w.profile) == 0
    assert w.store.index_entries(w.profile) == {"entries": [], "withheld": 0}


def test_a_runs_add_and_replace_land_as_hypothesis(world):
    world.run(up("add", "a", "A", [uid(1)]))
    since = world.entry("a")["hyp_since"]
    assert world.entry("a")["rung"] == "hypothesis"
    world.run(up("replace", "a", "B", [uid(1)]))
    world.run(up("verify", "a", sources=[uid(1)]))
    assert world.entry("a")["rung"] == "hypothesis"
    assert world.entry("a")["hyp_since"] == since  # neither restarts the clock


def test_a_replaced_notes_value_is_its_shadow_in_the_memory_block(world):
    world.note("a", "confirmed value")
    head = world.rev("a")
    world.run(up("replace", "a", "new value", [uid(1)]))
    row = world.block()["a"]
    assert row["value_digest"] == digest("new value")
    assert row["shadow"] == {"rev": head, "value_digest": digest("confirmed value")}
    assert row["rev"] == world.rev("a")
    pack, _ = labelled_pack(profile=world.profile, memory_block=list(world.block().values()))
    assert pack["memory"][0]["shadow"] == row["shadow"]


def test_a_run_may_not_change_an_index_entry(world, tmp_path):
    world.index(tmp_path)
    for u in (
        up("replace", "a", "B", [uid(1)]),
        up("retire", "a"),
        up("verify", "a", sources=[uid(1)]),
    ):
        with pytest.raises(MemoryUpdateError, match="index entry"):
            world.run(u)
    assert world.shown() == {"a": "A"}


@pytest.mark.parametrize(
    "extra", [{"rung": "note"}, {"kind": "fact"}, {"expect_rev": 1}, {"rung": "index"}]
)
def test_a_run_sets_none_of_the_pass_fields(world, extra):
    with pytest.raises(MemoryUpdateError, match="consolidation pass only"):
        world.run(up("add", "a", "A", [uid(1)], **extra))


def test_two_updates_of_one_key_and_a_retire_with_an_add_are_refused(world):
    world.run(up("add", "a", "A", [uid(1)]))
    for batch in (
        [up("replace", "a", "B", [uid(1)]), up("replace", "a", "C", [uid(1)])],
        [up("retire", "a"), up("add", "a", "B", [uid(1)])],
    ):
        with pytest.raises(MemoryUpdateError) as err:
            world.run(*batch)
        assert err.value.refusal == "per-key"


# ------------------------------------------------------------ the pass


def test_a_passs_add_is_a_hypothesis_and_its_cursor_advances(world):
    t = world.transcript()
    out = world.consolidate(up("add", "a", "A", reason="corrected"), transcripts=[t])
    assert world.entry("a")["rung"] == "hypothesis" and out["suggested"] == 0
    assert world.cursor() == world.cursor(MIGRATED_KEY) is not None
    older = world.cursor()
    world.consolidate()  # an empty report moves the cursor too
    assert world.cursor() > older and world.cursor(MIGRATED_KEY) == older
    assert CONSOLIDATION not in {r["key"] for r in world.block().values()}
    assert set(world.block()) == {"a"}


def test_a_confirmation_needs_a_later_run(world):
    early = world.transcript()
    world.run(up("add", "a", "A", [uid(1)]))
    world.refused(
        "source",
        up("verify", "a", reason="confirmed", expect=world.rev("a")),
        transcripts=[early],
    )


def test_a_confirmation_may_not_cite_what_the_entry_already_holds(world):
    world.run(up("add", "a", "A", [uid(1)]))
    u = up("verify", "a", reason="confirmed", expect=world.rev("a"))
    n, t = world.transcript(n=1)  # the closure holds uid(1) itself
    world.refused("source", u, transcripts=[(n, t)])
    world.run(up("add", "b", "B", [uid(2000)]), findings=(2000,))
    # another uid with the digest of an item the entry holds: an alias of it, by the pack's pairs
    n, t = world.transcript(n=3000)
    pack, h = labelled_pack(
        [{"uid": uid(n), "digest": digest_of_item(2000), "tlp": "clear"}],
        profile=world.profile,
        purpose="consolidate",
        transcripts=[t],
    )
    again = up("verify", "b", sources=[uid(n)], reason="confirmed", expect=world.rev("b"))
    with pytest.raises(MemoryUpdateError) as err:
        world.store.apply_updates(world.profile, [again], pack=pack, pack_hash=h)
    assert err.value.refusal == "source"


@pytest.mark.parametrize("flag", ["truncated", "redacted"])
def test_a_truncated_or_redacted_transcript_cannot_be_the_only_cite(world, flag):
    world.run(up("add", "a", "A", [uid(1)]))
    u = up("verify", "a", reason="confirmed", expect=world.rev("a"))
    partial = world.transcript(**{flag: True})
    world.refused("source", u, transcripts=[partial])
    whole = world.transcript()
    world.consolidate(
        dict(u, sources=[partial[1]["uid"], whole[1]["uid"]]), transcripts=[partial, whole]
    )
    assert world.entry("a")["rung"] == "note"


def test_what_a_pass_update_must_carry(world):
    world.run(up("add", "a", "A", [uid(1)]))
    head = world.rev("a")
    ok = up("verify", "a", reason="confirmed", expect=head)
    world.refused("expect-rev", dict(ok, expect_rev=head + 1))
    world.refused("expect-rev", up("verify", "a", reason="confirmed"))
    world.refused("expect-rev", up("add", "new", "N", reason="corrected", expect=1))
    world.refused("schema", up("verify", "a", expect=head))
    world.refused("source", dict(ok, sources=[uid(1)]))  # no transcript
    world.refused("schema", up("add", "i", "I", reason="corrected", rung="index"))
    world.refused("schema", up("add", "i", "I", reason="confirmed"))


def test_more_retirements_than_max_retires_refuse_the_batch(backend):
    w = World(backend, max_retires=1)
    w.run(up("add", "a", "A", [uid(1)]), up("add", "b", "B", [uid(1)]))
    w.refused(
        "retire-cap",
        *[up("retire", k, reason="contradicted", expect=w.rev(k)) for k in ("a", "b")],
    )


def test_a_pass_never_corrects_or_retires_by_itself(world, tmp_path):
    world.note("a", "A")
    head = world.rev("a")
    out = world.consolidate(up("replace", "a", "B", reason="corrected", expect=head))
    e = world.entry("a")
    assert out["suggested"] == 1 and (e["value"], e["rung"]) == ("A", "note")
    assert world.block()["a"]["value_digest"] == digest("A")
    world.consolidate(up("retire", "a", reason="contradicted", expect=world.rev("a")))
    assert world.entry("a")["status"] == "live"
    [row] = world.review(tmp_path)
    assert row["what"] == "retirement" and row["current"] == "A" and row["proposed"] is None
    world.review(tmp_path, approve=[row])
    assert world.entry("a")["status"] == "retired"


def test_an_approved_value_change_lands_as_hypothesis_beside_its_shadow(world, tmp_path):
    world.note("a", "A")
    world.consolidate(up("replace", "a", "B", reason="corrected", expect=world.rev("a")))
    [row] = world.review(tmp_path)
    assert (row["current"], row["proposed"], row["to"]) == ("A", "B", "hypothesis")
    world.review(tmp_path, approve=[row])
    assert (world.entry("a")["value"], world.entry("a")["rung"]) == ("B", "hypothesis")


def test_a_merge_survivor_takes_the_lowest_merged_rung(world, tmp_path):
    world.note("a", "A")
    world.run(up("add", "b", "B", [uid(1)]))  # a hypothesis
    world.consolidate(
        up("retire", "b", reason="merged", expect=world.rev("b")),
        world.same("a", "merged"),
    )
    assert world.entry("a")["rung"] == "note"  # nothing until the operator says so
    rows = {r["key"]: r for r in world.review(tmp_path)}
    assert rows["a"]["what"] == "demotion" and rows["a"]["to"] == "hypothesis"
    world.review(tmp_path, approve=rows.values())
    assert world.entry("a")["rung"] == "hypothesis" and world.entry("b")["status"] == "retired"


def test_a_revert_to_the_shadow_restores_note(world, tmp_path):
    world.note("a", "A")
    world.run(up("replace", "a", "B", [uid(1)]))
    world.consolidate(up("replace", "a", "A", reason="contradicted", expect=world.rev("a")))
    [row] = world.review(tmp_path)
    assert row["to"] == "note"
    world.review(tmp_path, approve=[row])
    e = world.entry("a")
    assert (e["value"], e["rung"]) == ("A", "note") and "shadow" not in e


def test_an_index_entry_holds_at_most_32_closure_identifiers(world):
    for start in range(1, 41, 8):
        nums = range(start, start + 8)
        op = "add" if start == 1 else "replace"
        world.run(up(op, "a", "A", [uid(n) for n in nums]), findings=nums)
    assert len(state_records(world.backend.load(world.profile["id"]))[-1]["closure"]) > 32
    world.consolidate(up("verify", "a", reason="confirmed", expect=world.rev("a")))
    world.refused("source", world.same("a", "promoted", kind="fact"))


# ------------------------------------------------------------ promotion and review


def test_a_promotion_is_pending_until_the_operator_approves_it(world, tmp_path):
    world.note("a", "A")
    out = world.consolidate(world.same("a", "promoted", kind="fact"))
    assert out["pending"] == 1 and world.entry("a")["rung"] == "note" and world.shown() == {}
    [row] = world.review(tmp_path)
    assert row["what"] == "promotion" and row["kind"] == "fact" and row["closure"]
    for wrong in (dict(row, rev=row["rev"] - 1), dict(row, value_digest=digest("B"))):
        with pytest.raises(MemoryAdminError, match="does not match"):
            world.review(tmp_path, approve=[wrong])
    world.review(tmp_path, approve=[row])
    assert world.shown() == {"a": "A"} and world.entry("a")["kind"] == "fact"
    assert world.backend.load(world.profile["id"])["log"][-1]["by"]


@pytest.mark.parametrize("who", [None, "operator", "profile:reader", {"user": "root"}])
def test_review_accepts_only_an_operator_principal(world, who):
    world.note("a", "A")
    world.consolidate(world.same("a", "promoted", kind="fact"))
    before = world.backend.load(world.profile["id"])
    with pytest.raises(TypeError, match="OperatorPrincipal"):
        world.admin().review(world.profile["id"], by=who)
    assert world.backend.load(world.profile["id"]) == before


def test_the_old_value_renders_while_a_change_is_pending(world, tmp_path):
    world.index(tmp_path)
    world.consolidate(up("replace", "a", "B", reason="corrected", expect=world.rev("a")))
    assert world.shown() == {"a": "A"}
    [row] = world.review(tmp_path)
    world.review(tmp_path, approve=[row])
    assert world.shown() == {"a": "B"} and world.entry("a")["rung"] == "index"


def test_a_rejected_value_is_not_proposed_again(world, tmp_path):
    world.index(tmp_path)

    def change(v):
        return up("replace", "a", v, reason="corrected", expect=world.rev("a"))

    world.consolidate(change("B"))
    world.review(tmp_path, reject=world.review(tmp_path))
    assert world.review(tmp_path) == [] and world.shown() == {"a": "A"}
    world.refused("deny", change("B"))
    world.consolidate(change("C"))  # a changed value may be proposed


def test_a_rejected_promotion_is_not_proposed_again(world, tmp_path):
    world.note("a", "A")

    def promote():
        return world.same("a", "promoted", kind="fact")

    world.consolidate(promote())
    world.review(tmp_path, reject=world.review(tmp_path))
    world.refused("deny", promote())


def test_auto_promote_writes_index_only_for_a_profile_that_reads_nothing_untrusted(backend):
    w = World(backend, reads_untrusted=False, auto_promote=True)
    w.note("a", "A")
    w.consolidate(w.same("a", "promoted", kind="fact"))
    assert w.shown() == {"a": "A"}


def queue_of_one(backend):
    w = World(backend, max_pending=1)
    for key in ("a", "b"):
        w.note(key, key.upper())
    w.consolidate(w.same("a", "promoted", kind="fact"))
    return w


def promote_b(w):
    return w.same("b", "promoted", kind="fact")


def test_a_batch_past_max_pending_is_refused_and_the_cursor_stays(backend):
    w = queue_of_one(backend)
    cursor = w.cursor()
    w.refused("pending-full", promote_b(w))
    assert w.cursor() == cursor


def test_the_same_window_applies_after_the_queue_is_cleared(backend, tmp_path):
    w = queue_of_one(backend)
    window = [w.transcript()]
    w.refused("pending-full", promote_b(w), transcripts=window)
    w.review(tmp_path, approve=w.review(tmp_path))
    w.consolidate(promote_b(w), transcripts=window)
    assert w.cursor() > "" and w.entry("b")["pending"] == {"kind": "fact"}


def test_a_withdrawal_does_not_count_against_max_pending(backend, tmp_path):
    w = World(backend, max_pending=1)
    w.index(tmp_path, "a", "A")
    w.note("b", "B")
    w.consolidate(up("retire", "a", reason="contradicted", expect=w.rev("a")))
    w.consolidate(promote_b(w))  # the queue holds one promotion, beside the withdrawal
    w.refused("pending-full", w.same("a", "demoted"))
    assert w.shown() == {"a": "A"}


# ------------------------------------------------------------ expiry, migration, live state


def test_an_expired_hypothesis_leaves_every_block_at_once_then_is_retired(world):
    world.run(up("add", "a", "A", [uid(1)]))
    world.clock.tick(days=13)
    world.run(up("replace", "a", "B", [uid(1)]))  # neither restarts the clock
    world.run(up("verify", "a", sources=[uid(1)]))
    world.clock.tick(days=1)
    assert world.block() == {}
    assert world.store.read(world.profile, "analyst")["entries"] == {}
    assert world.entry("a")["status"] == "live"
    world.later()
    assert world.store.expire(world.profile) == 1
    assert world.entry("a")["status"] == "retired" and world.entry("a")["expired"]


def test_an_expired_hypothesis_reverts_to_its_shadow(world):
    world.note("a", "A")
    world.run(up("replace", "a", "B", [uid(1)]))
    world.clock.tick(days=15)
    world.consolidate()  # its cursor write is a recorded time past the ttl
    world.clock.tick(hours=2)
    assert world.store.expire(world.profile) == 1
    e = world.entry("a")
    assert (e["status"], e["value"], e["rung"]) == ("live", "A", "note")


def test_expiry_takes_500_in_one_transaction_outside_the_caps(backend, monkeypatch):
    w = World(backend, limits={"records": {"analyst": 1202}, "bytes": {"analyst": 4_000_000}})
    for start in range(0, 1201, 64):
        keys = range(start, min(start + 64, 1201))
        w.run(*[up("add", f"k-{i}", "v", [uid(1)]) for i in keys])
    w.clock.tick(days=15)
    w.later()
    calls = []
    real = backend.transact
    monkeypatch.setattr(backend, "transact", lambda *a: (calls.append(1), real(*a))[1])
    assert [w.store.expire(w.profile) for _ in range(4)] == [500, 500, 201, 0]
    assert len(calls) == 4  # one for each sweep
    log = backend.load(w.profile["id"])["log"]
    assert len(log) == 2403  # the scope is at its record cap, and expiry wrote past it


def test_one_wrong_clock_retires_nothing(world):
    world.run(up("add", "a", "A", [uid(1)]))
    real = world.clock.t
    world.clock.tick(days=400)  # one jump forward
    assert world.store.expire(world.profile) == 0
    world.clock.t = real
    assert world.store.expire(world.profile) == 0 and set(world.block()) == {"a"}


def test_migration_spreads_the_first_clocks_over_one_ttl(backend):
    w = World(backend, plain=True)
    w.run(*[up("add", f"k-{i}", "v", [uid(1)]) for i in range(40)])
    before = backend.load(w.profile["id"])["log"]
    opted = profile()
    w.profile = opted
    w.clock.tick(days=400)
    assert len(w.block()) == 40 and w.store.expire(opted) == 0  # no clock before the first pass
    w.consolidate()
    assert backend.load(opted["id"])["log"][: len(before)] == before  # appended, never rewritten
    w.clock.tick(days=13)
    assert len(w.block()) == 40  # no clock is older than the ttl yet
    w.clock.tick(days=8)  # three weeks after the first pass
    assert 5 < len(w.block()) < 35
    w.clock.tick(days=8)
    assert w.block() == {}


def test_live_only_entries_are_never_promoted_and_only_they_retire_as_live_state(backend):
    w = World(backend)
    pack, h = live_pack(w.profile)
    w.store.apply_updates(w.profile, [up("add", "host-up", "up", [uid(7)])], pack=pack, pack_hash=h)
    w.clock.tick()
    assert w.entry("host-up")["live_only"] is True
    w.run(up("add", "kept", "K", [uid(1)]))
    w.refused("schema", up("retire", "kept", reason="live-state", expect=w.rev("kept")))
    w.consolidate(up("verify", "host-up", reason="confirmed", expect=w.rev("host-up")))
    w.refused(
        "schema",
        w.same("host-up", "promoted", kind="fact"),
    )
    w.consolidate(up("retire", "host-up", reason="live-state", expect=w.rev("host-up")))


def live_pack(prof):
    from agent_support import labelled_manifest, resolved

    from homelabnext.agent import assemble_pack

    manifest = labelled_manifest("green")
    next(s for s in manifest["sections"] if s["name"] == "findings")["live"] = True
    items = [item(7, "clear")]
    return assemble_pack(
        manifest,
        {"sections": {"findings": "up", "memory": "-"}, "items": {"findings": items}},
        resolved_uids=resolved({uid(7): "clear"}, items),
        profile=prof,
    )


# ------------------------------------------------------------ retraction


def test_retract_reaches_through_a_transcript_after_its_pack_is_purged(world, tmp_path):
    source = uid(77)  # read by the run whose transcript the pass cites; never written
    t = world.transcript(rendered=[source])
    world.consolidate(up("add", "a", "A", reason="corrected"), transcripts=[t])
    assert source not in state_records(world.backend.load(world.profile["id"]))[0]["closure"]
    owner = world.profile["id"]

    def purge_packs(raw, deny):
        raw["exposure"] = {k: v for k, v in raw["exposure"].items() if k.startswith("transcript:")}
        return raw

    world.backend.transact(owner, purge_packs)
    out = world.retract(source, tmp_path)
    assert [r["key"] for r in out["retired"]] == ["a"]
    assert world.entry("a")["status"] == "retired"
    assert world.block() == {}


def test_a_transcript_of_a_retracted_source_cannot_be_cited(world, tmp_path):
    source = uid(77)
    world.run(up("add", "a", "A", [uid(1)]))
    world.retract(source, tmp_path)
    bad = world.transcript(rendered=[source])
    world.refused("deny", up("add", "b", "B", reason="corrected"), transcripts=[bad])


def retired_through(world, tmp_path, key="a"):
    """``key`` retired by an approved suggestion that cited a transcript reading uid(77)."""
    t = world.transcript(rendered=[uid(77)])
    world.consolidate(
        up("retire", key, reason="contradicted", expect=world.rev(key)), transcripts=[t]
    )
    world.review(tmp_path, approve=world.review(tmp_path))
    assert world.entry(key)["status"] == "retired"


def test_retract_restores_a_retirement_got_through_a_transcript(world, tmp_path):
    world.note("a", "A")
    retired_through(world, tmp_path)
    out = world.retract(uid(77), tmp_path)
    assert [r["key"] for r in out["restored"]] == ["a"]
    e = world.entry("a")
    assert (e["status"], e["value"], e["rung"]) == ("live", "A", "hypothesis")


def test_retract_does_not_restore_a_value_whose_closure_is_denied(world, tmp_path):
    world.run(up("add", "a", "A", [uid(1)]))
    retired_through(world, tmp_path)
    world.retract(uid(1), tmp_path)
    out = world.retract(uid(77), tmp_path)
    assert "restored" not in out and world.entry("a")["status"] == "retired"
    assert [r["key"] for r in out["unrestored"]] == ["a"]


def test_a_purge_takes_the_value_out_of_suggestions_and_shadows(world, tmp_path):
    world.note("a", "SHADOWED")
    world.run(up("replace", "a", "B", [uid(1)]))
    world.consolidate(up("replace", "a", "PROPOSED", reason="corrected", expect=world.rev("a")))
    for value in ("PROPOSED", "SHADOWED"):
        world.admin().purge(world.profile["id"], digest(value), "leaked", by=operator(tmp_path))
    stored = str(world.backend.load(world.profile["id"]))
    assert not any(x in stored for x in ("PROPOSED", "SHADOWED", digest("SHADOWED")))


def test_fold_reproduces_every_field(world, tmp_path):
    world.index(tmp_path)
    world.note("b", "B")
    world.run(up("replace", "b", "B2", [uid(1)]), up("add", "c", "C", [uid(1)]))
    world.consolidate(up("replace", "a", "A2", reason="corrected", expect=world.rev("a")))
    world.review(tmp_path, reject=world.review(tmp_path))
    world.clock.tick(days=15)
    world.consolidate()
    stored = world.backend.load(world.profile["id"])
    assert fold(state_records(stored)) == stored["entries"]


def test_a_proposed_value_is_shown_to_nobody_but_the_operator(world, tmp_path):
    world.note("a", "A")
    world.consolidate(up("replace", "a", "PROPOSED", reason="corrected", expect=world.rev("a")))
    reads = [
        world.store.read(world.profile, "analyst"),
        world.store.history(world.profile, "analyst", "a"),
        world.store.as_of(world.profile, "analyst", world.clock.t),
        world.block(),
        world.store.index_entries(world.profile),
    ]
    assert "PROPOSED" not in str(reads)
    assert world.review(tmp_path)[0]["proposed"] == "PROPOSED"


def test_the_index_withholds_what_is_above_the_ceiling(world, tmp_path):
    world.index(tmp_path)
    s = spec()
    s["memory_consolidation"] = {"model_role": "mdl:main-reasoner", "budgets": s["budgets"]}
    s["tlp_ceiling"], s["data_tier"] = "clear", "cloud-allowed"
    s["mcp"], s["capabilities"] = [], []
    low = verified(compile_profile(s, library(), roles=ROLES))
    assert world.store.index_entries(low) == {"entries": [], "withheld": 1}


def test_a_transcript_exposure_is_kept_by_uid_and_charged_to_exposure_bytes(backend):
    w = World(backend, limits={"exposure_bytes": 65536})
    t = w.transcript()
    w.consolidate(up("add", "a", "A", reason="corrected"), transcripts=[t])
    exposure = backend.load(w.profile["id"])["exposure"]
    assert exposure[f"transcript:{t[1]['uid']}"]["rendered"] == t[1]["rendered"]
    big = [w.transcript(rendered=[uid(n) for n in range(a, a + 1000)]) for a in (10_000, 20_000)]
    cites = [t[1]["uid"] for t in big]
    w.refused("budget", up("add", "b", "B", cites, reason="corrected"), transcripts=big)


def test_live_only_is_inherited_through_mem_sources_and_needs_no_other_source(world):
    pack, h = live_pack(world.profile)
    world.store.apply_updates(
        world.profile, [up("add", "up", "up", [uid(7)])], pack=pack, pack_hash=h
    )
    rows = list(world.block().values())
    ref = f"mem:{world.profile['id']}/analyst/up@{world.rev('up')}"
    for key, sources, expected in (("again", [ref], True), ("mixed", [ref, uid(1)], None)):
        pack, h = labelled_pack([item(1, "clear")], profile=world.profile, memory_block=rows)
        world.store.apply_updates(
            world.profile, [up("add", key, "v", sources)], pack=pack, pack_hash=h
        )
        assert world.entry(key).get("live_only") is expected


def test_a_full_review_queue_pages_and_the_next_accepted_pass_recovers(backend, tmp_path):
    w = queue_of_one(backend)
    sender = FakeSender()
    w.store = MemoryStore(
        backend, now=w.clock, notifier=Notifier(sender, StateStore(tmp_path / "n.json"))
    )
    w.refused("pending-full", promote_b(w))
    assert [m.title for m in sender.sent] == [QUEUE_TITLE]
    w.review(tmp_path, approve=w.review(tmp_path))
    w.consolidate(promote_b(w))
    assert [m.title for m in sender.sent] == [QUEUE_TITLE, QUEUE_CLEARED]


def test_a_passs_report_applies_through_apply_report(world):
    t = world.transcript()
    pack, h = world.pass_pack([t])
    report = {
        "pack_id": h,
        "profile": world.profile["id"],
        "status": "ok",
        "summary": "one pass",
        "cites": [{"source": "findings", "ref": "f1"}],
        "unknowns": [],
        "memory_updates": [up("add", "a", "A", [t[1]["uid"]], "corrected")],
    }
    world.clock.tick()
    out = world.store.apply_report(world.profile, report, pack=pack, pack_hash=h)
    assert out["expired"] == 0 and world.entry("a")["rung"] == "hypothesis"
    assert world.cursor() is not None


def test_the_review_commands_decision_is_scope_key_rev_and_digest(capsys):
    from homelabnext.memory_admin.cli import _parser

    d = digest("A")
    args = _parser().parse_args(
        ["review", "profile:reader", "--approve", f"analyst/a@3={d}", "--state", "s.json"]
    )
    assert args.approve == [{"scope": "analyst", "key": "a", "rev": 3, "value_digest": d}]
    assert args.apply is False
    with pytest.raises(SystemExit):
        _parser().parse_args(["review", "p", "--reject", "analyst/a", "--state", "s.json"])


def merge_into_index(w):
    """A pass that keeps ``a`` as it is and merges ``b`` into it."""
    return (
        up("retire", "b", reason="merged", expect=w.rev("b")),
        w.same("a", "merged"),
    )


def test_a_merge_that_adds_sources_to_an_index_entry_waits_for_review(world, tmp_path):
    world.index(tmp_path)
    world.index(tmp_path, "b", "B")  # equal rungs: a merge does not lower the survivor
    before = world.entry("a")
    closure = world.store.index_entries(world.profile)["entries"][0]["closure"]
    world.consolidate(*merge_into_index(world))
    e = world.entry("a")
    assert (e["sources"], e["rung"]) == (before["sources"], "index")
    [row] = [r for r in world.review(tmp_path) if r["key"] == "a"]
    assert row["what"] == "merge" and row["to"] == "index" and len(row["closure"]) > len(closure)
    world.review(tmp_path, approve=[row])
    assert world.shown()["a"] == "A" and world.entry("a")["sources"] != before["sources"]


def test_a_merge_of_nothing_writes_no_revision(world, tmp_path):
    world.index(tmp_path)
    world.note("c", "C")
    for key in ("a", "c"):
        rev = world.rev(key)
        world.consolidate(world.same(key, "merged"))
        assert world.rev(key) == rev


def test_a_merge_cannot_take_an_index_entry_past_32_closure_identifiers(world, tmp_path):
    world.index(tmp_path)
    refused = None
    for n in range(40):
        world.index(tmp_path, f"b{n}", "B")
        u = (up("retire", f"b{n}", reason="merged", expect=world.rev(f"b{n}")),)
        u += (world.same("a", "merged"),)
        try:
            world.consolidate(*u)
        except MemoryUpdateError as exc:
            refused = exc.refusal
            break
        world.review(tmp_path, approve=world.review(tmp_path))
    assert refused == "source"
    closure = world.store.index_entries(world.profile)["entries"][0]["closure"]
    assert len(closure) <= 32


def test_a_waiting_suggestion_outlives_other_writes(world, tmp_path):
    world.note("a", "A")
    world.consolidate(up("retire", "a", reason="contradicted", expect=world.rev("a")))
    [old] = world.review(tmp_path)
    assert "changed_since" not in old
    world.run(up("verify", "a", sources=[uid(1)]))
    [row] = world.review(tmp_path)
    assert row["what"] == "retirement" and row["changed_since"]["suggested_at_rev"] == old["rev"]
    world.run(up("replace", "a", "B", [uid(1)]))
    [row] = world.review(tmp_path)
    assert row["current"] == "B" and row["value_digest"] == digest("B") != old["value_digest"]
    with pytest.raises(MemoryAdminError, match="does not match"):
        world.review(tmp_path, approve=[dict(row, value_digest=old["value_digest"])])
    with pytest.raises(MemoryAdminError, match="does not match"):
        world.review(tmp_path, approve=[old])


def test_a_newer_suggestion_says_what_it_replaced(world, tmp_path):
    world.index(tmp_path)
    world.consolidate(up("retire", "a", reason="contradicted", expect=world.rev("a")))
    world.consolidate(up("replace", "a", "B", reason="corrected", expect=world.rev("a")))
    [row] = world.review(tmp_path)
    assert row["what"] == "change" and row["replaces"]["what"] == "retirement"


@pytest.mark.parametrize("status", ["deferred", "partial", "ok"])
def test_only_a_completed_pass_moves_the_cursor(world, status):
    pack, h = world.pass_pack([world.transcript()])
    report = {
        "pack_id": h,
        "profile": world.profile["id"],
        "status": status,
        "summary": "one pass",
        "cites": [{"source": "findings", "ref": "f1"}] if status != "deferred" else [],
        "unknowns": [],
        "memory_updates": [],
    }
    world.store.apply_report(world.profile, report, pack=pack, pack_hash=h)
    assert (world.cursor() is not None) is (status == "ok")


@pytest.mark.parametrize("status", ["partial", "ok"])
def test_a_pass_that_writes_moves_the_cursor_only_when_it_is_ok(world, status):
    pack, h = world.pass_pack([world.transcript()])
    report = {
        "pack_id": h,
        "profile": world.profile["id"],
        "status": status,
        "summary": "one pass",
        "cites": [{"source": "findings", "ref": "f1"}],
        "unknowns": [],
        "memory_updates": [
            up("add", "a", "A", [pack["transcripts"][0]["uid"]], reason="corrected")
        ],
    }
    world.store.apply_report(world.profile, report, pack=pack, pack_hash=h)
    assert world.entry("a")["value"] == "A"
    assert (world.cursor() is not None) is (status == "ok")


def test_runs_a_partial_pass_leaves_in_the_window_confirm_nothing_twice(world):
    """The next pass is shown the same runs again: one run counts once for an entry."""

    def partial(*updates, transcripts):
        pack, h = world.pass_pack(transcripts)
        world.clock.tick()
        world.store.apply_updates(
            world.profile, list(updates), pack=pack, pack_hash=h, completed=False
        )

    world.run(up("add", "old", "O", [uid(1)]))
    seen = world.transcript()  # finished after "old" was written
    cite = [seen[1]["uid"]]
    partial(up("add", "new", "N", cite, reason="corrected"), transcripts=[seen])
    confirm = up("verify", "old", sources=cite, reason="confirmed", expect=world.rev("old"))
    partial(confirm, transcripts=[seen])
    assert world.cursor() is None and world.entry("old")["rung"] == "note"
    # the run that the pass wrote "new" from does not confirm it, shown again
    again = up("verify", "new", sources=cite, reason="confirmed", expect=world.rev("new"))
    world.refused("source", again, transcripts=[seen])
    # nor does it confirm "old" a second time
    twice = up("verify", "old", sources=cite, reason="confirmed", expect=world.rev("old"))
    world.refused("schema", twice, transcripts=[seen])


def test_the_run_that_wrote_a_hypothesis_does_not_confirm_it(world):
    world.run(up("add", "a", "A", [uid(1)]))
    confirm = up("verify", "a", reason="confirmed", expect=world.rev("a"))
    world.refused("source", confirm, transcripts=[world.transcript(pack_id=world.last_pack)])
    world.consolidate(confirm)


def test_a_retire_and_a_fresh_add_end_the_waiting_suggestion(world, tmp_path):
    world.note("a", "A")
    world.consolidate(up("retire", "a", reason="contradicted", expect=world.rev("a")))
    [old] = world.review(tmp_path)
    world.run(up("retire", "a"))
    world.run(up("add", "a", "NEW", [uid(1)]))
    assert world.review(tmp_path) == []
    with pytest.raises(MemoryAdminError, match="does not match"):
        world.review(tmp_path, approve=[old])
    assert (world.entry("a")["status"], world.entry("a")["value"]) == ("live", "NEW")
    records = world.store.history(world.profile, "analyst", "a")["records"]
    [ended] = [r for r in records if "ends_suggestion" in r]
    assert ended["op"] == "retire" and ended["ends_suggestion"]["what"] == "retirement"


@pytest.mark.parametrize("purged", ["PROPOSED", "A"])
def test_a_purge_ends_the_waiting_suggestion(world, tmp_path, purged):
    world.note("a", "A")
    world.consolidate(up("replace", "a", "PROPOSED", reason="corrected", expect=world.rev("a")))
    [old] = world.review(tmp_path)
    world.admin().purge(world.profile["id"], digest(purged), "leaked", by=operator(tmp_path))
    assert world.review(tmp_path) == []
    before = world.entry("a")
    with pytest.raises(MemoryAdminError, match="does not match"):
        world.review(tmp_path, approve=[old])
    assert world.entry("a") == before
    records = world.store.history(world.profile, "analyst", "a")["records"]
    # the line that says so: on the suggestion itself, or on the retire the purge made
    said = [r for r in records if "ends_suggestion" in r or "ended" in r.get("suggestion", {})]
    assert len(said) == 1
    stored = world.backend.load(world.profile["id"])
    assert fold(state_records(stored))["analyst"]["a"].get("suggestion") is None


def test_a_run_that_only_verified_an_entry_does_not_confirm_it(world):
    world.run(up("add", "a", "A", [uid(1)]))
    world.run(up("verify", "a", sources=[uid(2)]), findings=(2,))
    confirm = up("verify", "a", reason="confirmed", expect=world.rev("a"))
    world.refused("source", confirm, transcripts=[world.transcript(pack_id=world.last_pack)])


def test_the_stated_limit_a_clock_wrong_for_hours_with_a_write_between_expires(world):
    world.run(up("add", "a", "A", [uid(1)]))
    world.clock.tick(days=400)
    world.later()  # a write under the wrong clock, then two more wrong hours
    assert world.store.expire(world.profile) == 1


def test_review_end_to_end_through_the_command(tmp_path, monkeypatch, capsys):
    from memory_admin_support import RUNTIME_UID, operators_file, trusted

    from homelabnext.memory_admin import cli

    w = World(FileBackend(tmp_path / "memory.json", deny_path=tmp_path / "memory-deny.json"))
    w.note("a", "A")
    w.consolidate(w.same("a", "promoted", kind="fact"))
    monkeypatch.setattr(cli, "DEFAULT_OPERATORS", str(operators_file(tmp_path)))
    # the state file is the agent runtime's, not the operator's: the test's uid owns both
    monkeypatch.setattr(cli, "_owner", lambda path: RUNTIME_UID)
    monkeypatch.setattr(cli, "check_root_owned", lambda *a, **k: [])
    argv = ["review", w.profile["id"], "--state", str(tmp_path / "memory.json")]

    def call(*extra):
        with trusted(tmp_path):
            code = cli.main([*argv, *extra])
        out = capsys.readouterr()
        return code, out

    code, out = call()
    [row] = json.loads(out.out)["pending"]
    wanted = f"{row['scope']}/{row['key']}@{row['rev']}={row['value_digest']}"
    code, out = call("--approve", wanted)  # without --apply it decides nothing
    assert code == 0 and json.loads(out.out)["dry_run"] and w.shown() == {}
    code, out = call("--approve", wanted, "--apply", "--no-index")
    assert code == 0 and json.loads(out.out)["pending"] == [] and w.shown() == {"a": "A"}
    code, out = call("--approve", wanted, "--apply", "--no-index")
    assert code == 1 and "does not match" in out.err
