# SPDX-License-Identifier: Apache-2.0
"""A property of ``hnx secrets rotate`` over seeded random sequences of rotations, hand writes,
deploys, finishes, ways back, failing requests and two runs at once: a value that any verifier
still accepts is never destroyed without ``--force``, and nothing is called done unless every
destroyed version was refused."""

from __future__ import annotations

import datetime
import random
import sys
from pathlib import Path

import pytest

from homelabnext.secretseed import SeedError, ValueStore, load_spec, rotate

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "overlay"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_secret_rotate import FAULTS, Verifier
from test_secret_seed import FakeStore

TOKEN = "fake-operator-token"
NOW = datetime.datetime(2026, 6, 1, tzinfo=datetime.UTC)
NAME, KEY = "app/session-key", "secret/app/session-key"
WHO = ["service:gw", "service:sidecar"]


def live(bao) -> set[str]:
    """The values some version of the name still holds."""
    held = [bao.values[KEY], *(v["data"] for v in bao.older.get(KEY, []) if not v["destroyed"])]
    return {d["value"] for d in held}


class World:
    def __init__(self, bao, verifiers, spec, seed: int):
        self.bao, self.verifiers, self.spec = bao, verifiers, spec
        self.rng = random.Random(seed)
        self.kv = ValueStore.from_env()
        self.n = 0
        self.raced = False  # another run got in since this step began
        self.log: list[str] = []

    def accepted(self) -> set[str]:
        return set().union(*(v.accept for v in self.verifiers))

    def registry(self):
        return self.rng.choice([WHO, WHO, WHO, None])

    # ------------------------------------------------------------------- one step each
    def rotate(self):
        rotate.rotate(NAME, self.spec, self.kv, verifiers=self.registry(), now=NOW)

    def hand(self):
        self.n += 1
        value = self.rng.choice([f"hand-{self.n}", *sorted(live(self.bao))])
        self.bao.put(KEY, {"value": value})

    def deploy(self):
        verifier = self.rng.choice(self.verifiers)
        held = sorted(live(self.bao))
        verifier.accept = set(self.rng.sample(held, self.rng.randint(1, min(2, len(held)))))

    def back(self):
        older = rotate.stored(self.kv, NAME, NOW).older
        if older:
            v = self.rng.choice(older)
            rotate.back(NAME, self.spec, self.kv, version=v, verifiers=self.registry(), now=NOW)

    def finish(self):
        older = rotate.stored(self.kv, NAME, NOW).older
        named = self.rng.sample(older, self.rng.randint(0, len(older)))
        for verifier in self.verifiers:
            verifier.status = self.rng.choice([None, None, None, 500])
        refused_by_all = {v for v in live(self.bao) if v not in self.accepted()}
        before = live(self.bao)
        accepted = self.accepted()
        code, why = rotate.finish(
            NAME, self.spec, self.kv, verifiers=self.registry(), versions=named, now=NOW
        )
        for verifier in self.verifiers:
            verifier.status = None
        self.bao.fault = None  # the checks below are no part of the run
        gone = before - live(self.bao)
        assert gone <= refused_by_all and not gone & accepted, (why, self.log[-4:])
        if code == 0 and not self.raced:  # (what was written meanwhile it never saw)
            assert not rotate.stored(self.kv, NAME, NOW).older, (why, self.log[-4:])

    def force(self):
        older = rotate.stored(self.kv, NAME, NOW).older
        if not older:
            return
        named = [self.rng.choice(older)]
        try:
            rotate.finish(
                NAME,
                self.spec,
                self.kv,
                verifiers=self.registry(),
                versions=named,
                force="by hand",
                now=NOW,
            )
        finally:  # what a forced finish took away, no verifier gets back
            for verifier in self.verifiers:
                verifier.accept &= live(self.bao)

    # ---------------------------------------------------------------------- the runner
    def step(self):
        ops = ["rotate", "hand", "deploy", "deploy", "back", "finish", "finish", "finish", "force"]
        op = self.rng.choice(ops)
        other = None
        fault = None
        if self.rng.random() < 0.3:
            fault = (self.rng.randint(1, 12), self.rng.choice(FAULTS))
        elif self.rng.random() < 0.3:
            other = (self.rng.randint(1, 12), self.rng.choice(["rotate", "hand", "back"]))
        self.log.append(f"{op} fault={fault} other={other}")
        self.raced = False
        start = len(self.bao.calls)
        busy = []

        def hook(method, path, n):
            if busy:
                return None
            if fault and n - start == fault[0]:
                return fault[1]
            if other and n - start == other[0]:
                busy.append(True)
                self.raced = True
                try:
                    getattr(self, other[1])()
                except SeedError:
                    pass
                finally:
                    busy.clear()
            return None

        forced = op == "force"
        before, accepted = live(self.bao), self.accepted()
        self.bao.fault = hook
        try:
            getattr(self, op)()
        except SeedError:
            pass
        finally:
            self.bao.fault = None
            for verifier in self.verifiers:
                verifier.status = None
        if not forced:
            assert not (before - live(self.bao)) & accepted, self.log[-4:]
            assert self.accepted() <= live(self.bao), self.log[-4:]


@pytest.mark.parametrize("seed", range(16))
def test_no_accepted_value_is_destroyed_and_nothing_unmeasured_is_done(tmp_path, monkeypatch, seed):
    old = "-".join(["marked", "old", "value"])
    with (
        FakeStore({KEY: {"value": old}}, tokens=(TOKEN,)) as bao,
        Verifier(old) as gateway,
        Verifier(old) as sidecar,
    ):
        monkeypatch.setenv("BAO_ADDR", bao.url)
        monkeypatch.setenv("BAO_TOKEN", TOKEN)
        probes = "".join(
            f'  - {{match: "app/*", verifier: "{who}", url: "{v.url}"}}\n'
            for who, v in zip(WHO, (gateway, sidecar), strict=True)
        )
        path = tmp_path / "secrets.yml"
        path.write_text(
            "secrets_version: " + '1\nrules:\n  - {match: "app/*", kind: token}\nprobes:\n' + probes
        )
        world = World(bao, [gateway, sidecar], load_spec(path), seed)
        for _ in range(60):
            world.step()
