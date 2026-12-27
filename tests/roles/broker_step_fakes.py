# SPDX-License-Identifier: Apache-2.0
"""A running broker for the two roles that step one to a new image: the compose file an earlier run
left, its data folder, and a ``docker`` and a ``tar`` that log their arguments to one file."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from rolerun import fake

IDLE = '{"celery@broker": []}'


def queues(*rows: tuple) -> str:
    """As the real tool prints it, one row on a line; a queue that is not durable is always there.
    A row is (name, messages, durable) and, if it has any, its consumers."""
    every = [("reply.transient", 3, False), *rows]
    keys = ("name", "messages", "durable", "consumers")
    lines = [json.dumps(dict(zip(keys, (*row, 0)[:4], strict=True))) for row in every]
    return "[\n" + "\n,".join(lines) + "\n]\n"


EMPTY = queues()


@dataclass
class Broker:
    """``pin`` is the role's default image; ``service`` the broker's compose service."""

    tmp: Path
    pin: str
    service: str
    data: str  # the data folder's name under the data root
    producers: list[str]
    consumers: list[str]
    others: dict = field(default_factory=dict)  # more services of the compose file

    @property
    def repository(self) -> str:
        return self.pin.split("@")[0].rsplit(":", 1)[0]

    @property
    def tag(self) -> str:
        return self.pin.split("@")[0].rsplit(":", 1)[1]

    @property
    def copies(self) -> Path:
        return self.tmp / "data" / "export" / f"broker-before-{self.tag}"

    def image(self, tag: str) -> str:
        return f"{self.repository}:{tag}@sha256:{'a' * 64}"

    def rendered(self, tag: str, hostname: str = "", env_file: str = "", without: str = "") -> None:
        """The compose file and the data an earlier run left."""
        svc = {"image": self.image(tag), **({"hostname": hostname} if hostname else {})}
        if env_file:
            svc["env_file"] = [env_file]
        (self.tmp / "app").mkdir(exist_ok=True)
        rest = [*self.producers, *self.consumers]
        services = {
            self.service: svc,
            **{n: {"image": n} for n in rest if n != without},
            **self.others,
        }
        (self.tmp / "app" / "docker-compose.yml").write_text(yaml.safe_dump({"services": services}))
        node = self.tmp / "data" / self.data / "mnesia" / "node@0123456789ab"
        node.mkdir(parents=True, exist_ok=True)
        (node / "queues").write_text("definitions")
        (self.tmp / "data" / "export").mkdir(exist_ok=True)

    def path_with_fakes(
        self,
        answer: str = EMPTY,
        rc: int = 0,
        later: str | None = None,
        stuck: str | None = None,
        active: str = IDLE,
        active_rc: int = 0,
    ) -> str:
        """``docker`` answers the first queue listing with ``answer`` and any later one with
        ``later`` (else ``answer`` again); with ``stuck``, that until an ``up`` named a consumer.
        ``compose ps --services`` lists the file ``running`` (else every service). While a file of
        that name exists: ``removed`` (no
        containers, until an ``up`` names the broker), ``image.absent``, ``pull.fails``. ``tar
        --compare`` fails while ``tar.differs`` exists. ``celery inspect active`` answers ``active``;
        ``docker ps`` prints the file ``containers``; with ``up.fails``, every ``up`` after the first fails."""
        bindir = self.tmp / "brokerbin"
        bindir.mkdir(exist_ok=True)
        log = str(self.tmp / "docker.log")
        fake(
            bindir / "docker",
            f"""
import os, sys, yaml
a = sys.argv[1:]
there = lambda name: os.path.exists(os.path.join({str(self.tmp)!r}, name))
before = open({log!r}).read().splitlines() if os.path.exists({log!r}) else []
read = any("list_queues" in c for c in before)
drains = any(" up " in c and {self.consumers[-1]!r} in c.split() for c in before)
open({log!r}, "a").write(" ".join(a) + "\\n")
if a[:1] == ["compose"] and a[3] in ("up", "stop"):  # as docker compose does
    known = yaml.safe_load(open(a[2]))["services"]
    for name in [x for x in a[4:] if not x.startswith("-") and not x.isdigit()]:
        if name not in known:
            sys.exit("no such service: " + name)
if a[:2] == ["image", "inspect"]:
    sys.exit(1 if there("image.absent") else 0)
if a[:1] == ["pull"]:
    sys.exit(1 if there("pull.fails") else 0)
if a[:1] == ["ps"]:
    left = os.path.join({str(self.tmp)!r}, "containers")
    sys.stdout.write(open(left).read() if os.path.exists(left) else "")
    sys.exit(0)
if "up" in a and there("up.fails") and any(" up " in c for c in before):
    sys.exit("port is already allocated")
if "inspect" in a and "active" in a:
    sys.stdout.write({active!r})
    sys.exit({active_rc})
if there("removed"):
    if "up" in a and {self.service!r} in a:
        os.remove(os.path.join({str(self.tmp)!r}, "removed"))
    elif "exec" in a or "start" in a:
        sys.exit("no container")
if "ps" in a and "--services" in a:
    running = os.path.join({str(self.tmp)!r}, "running")
    every = chr(10).join(yaml.safe_load(open(a[2]))["services"])
    sys.stdout.write(open(running).read() if os.path.exists(running) else every)
if "list_queues" in a:
    if {stuck!r} is not None and not drains:
        sys.stdout.write({stuck!r})
        sys.exit(0)
    sys.stdout.write({later!r} if read and {later!r} is not None else {answer!r})
    sys.exit({rc})
""",
        )
        fake(
            bindir / "tar",
            f"""
import os, sys
open({log!r}, "a").write("tar " + " ".join(sys.argv[1:]) + "\\n")
if "--compare" in sys.argv and os.path.exists({str(self.tmp / "tar.differs")!r}):
    sys.exit(1)
real = {shutil.which("tar")!r}
os.execv(real, [real] + sys.argv[1:])
""",
        )
        return f"{bindir}:{os.environ['PATH']}"

    def calls(self) -> list[str]:
        log = self.tmp / "docker.log"
        return log.read_text().splitlines() if log.exists() else []

    def services_of(self, verb: str) -> list[list[str]]:
        """The services each ``docker compose <verb>`` call named, in order."""
        found = []
        for call in self.calls():
            words = call.split()
            if words[0] == "compose" and words[3] == verb:
                found.append([w for w in words[4:] if not w.startswith("-") and w != "120"])
        return found

    def first_up(self) -> list[str]:
        return next(c for c in self.calls() if " up -d " in c).split()

    def readings(self) -> int:
        return len([c for c in self.calls() if "list_queues" in c])

    def assert_stepped(self, old_tag: str, name: str = "") -> None:
        """The image asked for first, stopped in order, read again, copied, compared, listed."""
        calls = self.calls()
        assert self.services_of("stop") == [self.producers, self.consumers, [self.service]], calls
        keys = [
            "image inspect",
            " stop " + " ".join(self.producers),
            " up -d ",
            "await_startup",
            "list_queues",
            " stop " + " ".join(self.consumers),
            f" stop --timeout 120 {self.service}",
            "tar --create",
            "tar --compare",
        ]
        order = [next(i for i, c in enumerate(calls) if k in c) for k in keys]
        assert order == sorted(order), calls
        up = self.services_of("up")[0]
        assert {self.service, *self.consumers} <= set(up) and not set(up) & set(self.producers), up
        stopped, broker_stopped = order[5], order[6]
        assert [c for c in calls[stopped:broker_stopped] if "list_queues" in c], calls
        copy = self.copies / (name or f"{self.data}-{old_tag}.tar")
        assert copy.stat().st_size > 0 and oct(copy.stat().st_mode & 0o777) == "0o600"
        assert oct(self.copies.stat().st_mode & 0o777) == "0o700"
        row = json.loads((self.copies / "listing.jsonl").read_text().splitlines()[-1])
        body = copy.read_bytes()
        assert row == {
            "key": copy.name,
            "size": len(body),
            "sha256": hashlib.sha256(body).hexdigest(),
        }

    def assert_kept(self) -> None:
        """A refused step: everything started again and nothing recreated, no copy left."""
        everything = [self.service, *self.consumers, *self.producers]
        assert self.services_of("up")[-1] == everything, self.calls()
        last = [c for c in self.calls() if " up " in c][-1]
        assert "--no-recreate" in last and "--no-deps" not in last
        assert not list(self.copies.glob("*.tar*"))

    def assert_left_stopped(self, started: list[str]) -> None:
        """A refused step on a stack found stopped: what it may have started is stopped again."""
        stops = self.services_of("stop")[-len(started) :]
        assert stops == [[name] for name in started], self.calls()
        assert len(self.services_of("up")) == 1, self.calls()
