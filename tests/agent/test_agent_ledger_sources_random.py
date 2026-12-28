# SPDX-License-Identifier: Apache-2.0
"""The fleet ledger's five sources, cut at random (ADR-0035): each source is read in its own
pages at its own instant, a batch is sometimes lost before it is written, and records of the
starts, reports and audit trail are sometimes read again. The ledger ends the same every time,
with the warm tier at its default and at nothing."""

import json
import random
from datetime import UTC, datetime, timedelta

import pytest

from homelabnext.agent.ledger import PAGE_RECORDS, Feed, fold
from homelabnext.agent.ledger_tiers import Caps
from homelabnext.agent.memory import MAX_UPDATES
from homelabnext.identity.uid import UID_RE
from homelabnext.projects.model import Change

BEGIN = datetime(2027, 1, 15, 8, 0, tzinfo=UTC)
SOURCES = ("starts", "jobs", "reports", "audit", "projects")


def _stamp(second):
    return (BEGIN + timedelta(seconds=second)).strftime("%Y-%m-%dT%H:%M:%SZ")


def _uid(second, n):
    ms = int((BEGIN + timedelta(seconds=second)).timestamp() * 1000)
    h = f"{ms:012x}"
    uid = f"{h[:8]}-{h[8:]}-7000-8000-{n:012x}"
    assert UID_RE.fullmatch(uid)
    return uid


def _world(rng):
    """``source -> [(published at, record)]``, each in the order of publication."""
    world = {name: [] for name in SOURCES}
    for n in range(24):
        run, start = f"run-{n}", rng.randrange(0, 8000) * 2
        end = start + rng.randrange(20, 600)
        data = {
            "run_id": run,
            "agent_key": "responder",
            "attempt": 1,
            "priority": 50,
            "shadow": False,
            "queue_wait_seconds": 1,
            "cloud_fallback_used": False,
            "resubmits": 0,
        }
        event = {
            "specversion": "1.0",
            "id": f"evt-{n}",
            "source": "svc:orchestrator",
            "type": "homelabnext.agent.job.started",
            "time": _stamp(start),
            "subject": run,
            "data": data,
        }
        world["starts"].append((start + rng.randrange(0, 15), event))  # not always in order
        outcome = rng.choice(["completed", "completed", "completed", "failed"])
        done = {"run_id": run, "profile": "profile:responder", "outcome": outcome}
        world["jobs"].append((end, {**done, "finished_at": _stamp(end)}))
        for k in range(rng.choice([0, 1, 1, 2])):
            body = {
                "pack_id": f"sha256:{rng.randrange(16**64):064x}",
                "profile": "profile:responder",
                "status": "partial",
                "summary": "s",
                "cites": [],
                "unknowns": [],
                "memory_updates": [],
            }
            job = {"run_id": run, "agent_key": "responder", "response_body": json.dumps(body)}
            world["reports"].append((end + k, {**job, "finished_at": _stamp(end + k)}))
        if rng.random() < 0.4:
            at = rng.randrange(start + 1, end)
            record = {
                "audit_id": f"aud-{n}",
                "at": _stamp(at),
                "caller": "profile:responder",
                "action": "notes.write",
                "operation": "submit",
                "outcome": "denied",
                "reason": "not-granted",
                "args": {},
                "run_id": run,
            }
            world["audit"].append((at, record))
    for n in range(12):
        made = rng.randrange(0, 3000)
        closed = made + rng.randrange(1, 600)
        uid = _uid(made, n)
        for at, version, status in ((made, 1, "todo"), (closed, 2, "done")):
            change = Change(uid, "task", version, "updated", status, at=_stamp(at))
            world["projects"].append((at, change))
    for records in world.values():
        records.sort(key=lambda r: r[0])
    return world


def _run(world, rng, caps):
    entries, clock = {}, 0
    for _turn in range(2000):
        feeds = {}
        # at the end nothing is read again, so that no run is held back by its own records
        read_all = all(int(entries.get(f"cursor-{n}", "0")) == len(world[n]) for n in SOURCES)
        order = list(SOURCES)
        rng.shuffle(order)
        for name in order:
            clock += rng.randrange(0, 600)
            done = int(entries.get(f"cursor-{name}", "0"))
            published = sum(at <= clock for at, _ in world[name])
            stop = min(published, done + rng.randint(1, PAGE_RECORDS))
            # these three may be read again; the other two are counted by their cursor alone
            back = 0 if read_all or name in ("jobs", "projects") else rng.randrange(0, 4)
            records = [r for _, r in world[name][max(0, done - back) : stop]]
            rng.shuffle(records)
            feeds[name] = Feed(records, str(max(done, stop)), stop < published)
        now = BEGIN + timedelta(seconds=clock)
        limits = {"profile:responder": 10**8}
        batch = fold(entries, now=now, caps=caps, limits=limits, **feeds)
        assert len(batch.updates) <= MAX_UPDATES
        if rng.random() < 0.1:
            continue  # the process stopped before the write
        for u in batch.updates:
            if u["op"] == "retire":
                del entries[u["key"]]
            else:
                assert u["op"] == "replace" or u["key"] not in entries
                entries[u["key"]] = u["value"]
        if read_all and not any(not u["key"].startswith("cursor-") for u in batch.updates):
            break
    else:
        pytest.fail(f"no end: {batch.lines}")
    ledger = {}
    for key, text in entries.items():
        if not key.startswith("cursor-"):
            value = json.loads(text)
            value.pop("folded_at", None)
            ledger[key] = value
    return ledger


@pytest.mark.parametrize("caps", [Caps(), Caps(warm=0)], ids=["default", "no-warm"])
@pytest.mark.parametrize("seed", [1, 2, 3, 4])
def test_the_ledger_ends_the_same_however_the_sources_are_cut(seed, caps):
    world = _world(random.Random(seed))
    ledgers = [_run(world, random.Random(f"{seed}-{n}"), caps) for n in range(3)]
    assert ledgers[1] == ledgers[0]
    assert ledgers[2] == ledgers[0]
    assert not any(k.startswith(("run-", "task-")) for k in ledgers[0])
