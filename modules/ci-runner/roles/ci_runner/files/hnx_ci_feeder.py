#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: ci-runner-feeder
#   kind: service
#   purpose: Keep the CI runner host's spool supplied with single-use runner registrations minted with a repository-admin credential that never leaves the trusted side, remove registrations that were orphaned, and turn the repository's pool switch on only while the pool answers.
#   owner: platform
#   trigger: [manual, role:ci_runner]
#   inputs: --repo, --host and --tag (or --pool TAG=USER@ADDRESS, repeatable), --ssh-key, --labels; the forge token from HNX_CI_FORGE_TOKEN, or the forge CLI's own stored login (--token-command)
#   outputs: registrations pushed over SSH to the host's forced command; deleted orphan registrations; the runner-selection variable
#   exit:
#     "0": stopped, or with --once one round done
#     "1": a round failed and --once was given
#     "2": usage error
"""The registration feeder for the ephemeral CI runner pool (modules/ci-runner README).

The runner host holds no forge credential at all. This loop, on a trusted machine that holds one,
mints one single-use ("just in time") runner registration per idle slot through the forge's REST
API and pushes it to the host's spool through an SSH key whose only command is the slot script's
``feed``. A registration is good for one job: the runner it registers deletes itself when its job
ends.

Every ``--reap-every`` rounds it lists the repository's runners and deletes the ones that carry
the pool's name prefix, are offline and not busy, and are neither spooled nor held by a slot
(a registration whose VM died before it connected). With ``--selection-var`` it sets that
repository variable (the workflow's switch) to ``--on-value`` while the host answers with a golden
image and slots, and to ``--off-value`` after ``--down-after`` seconds without that, so new workflow
runs are never routed to a pool that is gone.

One feeder can serve several runner hosts (``--pool TAG=USER@ADDRESS``, repeatable, one SSH key and
known-hosts file for all). Each host is fed from its own status and buffer, its registrations are
named ``hnx-ci-TAG-...`` and its orphans and idle runners are only those with that prefix, so one
host's spooled registrations are never another's orphans. The switch is on while any host answers
and off only once none has for ``--down-after``. A host that fails does not stop the others' round.

The REST allowance is the whole account's, so the feeder spends little of it: an ``--also``
repository's demand is asked once for all hosts and at most every ``--demand-interval`` seconds,
and GETs are conditional (an unchanged answer, 304, is free). When the forge refuses for the rate
limit, nothing is asked until the time it names (an hour at most); the hosts are still watched.
Once an hour the journal gets the number of calls sent.
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

API = "https://api.github.com"
PREFIX = "hnx-ci-"
LIVE = {"booting", "running"}
IDLE = {"waiting", "done"}
CACHED = 256  # GET answers kept per repository, least recently asked dropped first
HOUR = 3600.0


class RateLimited(RuntimeError):
    """A REST call refused, or not sent, because the allowance is used up."""


def secondary(e: urllib.error.HTTPError) -> bool:
    """Whether a refusal's text names a secondary rate limit, which may come with no header. Only
    its start is read, and none of it is printed."""
    try:
        return b"secondary rate limit" in e.read(4096).lower()
    except Exception:  # no body, or it cannot be read: not known to be a limit
        return False


class Budget:
    """What every Forge of one token shares: the lockout and the count of calls."""

    def __init__(self, clock=time.monotonic, wall=time.time):
        self.clock, self.wall = clock, wall
        self.until: float | None = None
        self.since = clock()
        self.sent = self.unchanged = 0

    def blocked(self) -> bool:
        if self.until is None:
            return False
        if self.clock() < self.until:
            return True
        self.until = None
        print("feeder: rate limit over, asking the forge again", flush=True)
        return False

    def refused(self, e: urllib.error.HTTPError) -> bool:
        """Whether ``e`` is a rate limit; if so, ask nothing until the time it names, else for a
        minute. Every 429 is one; a 403 only when its headers or its text say so."""
        head = e.headers or {}
        retry = head.get("retry-after")
        spent = head.get("x-ratelimit-remaining") == "0"
        if e.code != 429 and not (e.code == 403 and (retry or spent or secondary(e))):
            return False
        wait = 60.0
        with contextlib.suppress(TypeError, ValueError):
            if retry:
                wait = float(retry)
            elif spent:
                wait = float(head.get("x-ratelimit-reset")) - self.wall()
        wait = min(HOUR, wait) if wait > 0 else 60.0
        self.until = self.clock() + wait
        print(f"feeder: rate limited (HTTP {e.code}), no REST calls for {wait:.0f} s", flush=True)
        return True

    def report(self) -> None:
        if self.clock() - self.since < HOUR:
            return
        print(
            f"feeder: REST calls in the last hour: {self.sent} sent, "
            f"{self.unchanged} of them answered 304",
            flush=True,
        )
        self.since, self.sent, self.unchanged = self.clock(), 0, 0


class Forge:
    """The few REST calls the feeder makes, with a token it never prints."""

    def __init__(
        self,
        repo: str,
        token: str,
        api: str = API,
        opener=urllib.request.urlopen,
        budget: Budget | None = None,
    ):
        self.repo, self._token, self.api, self._open = repo, token, api, opener
        self.budget = budget or Budget()
        self._seen: collections.OrderedDict[str, tuple[str, bytes]] = collections.OrderedDict()

    def call(self, method: str, path: str, body: dict | None = None) -> dict | None:
        req = urllib.request.Request(
            f"{self.api}/repos/{self.repo}{path}",
            method=method,
            data=None if body is None else json.dumps(body).encode(),
            headers={
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "hnx-ci-feeder",
            },
        )
        if self.budget.blocked():
            raise RateLimited(f"{method} not sent: rate limited")
        hit = self._seen.get(path) if method == "GET" else None
        if hit:
            req.add_header("If-None-Match", hit[0])
        self.budget.sent += 1
        try:
            with self._open(req, timeout=30) as r:
                raw = r.read()
                etag = r.headers.get("ETag") if method == "GET" else None
        except urllib.error.HTTPError as e:
            if e.code == 304 and hit:
                self.budget.unchanged += 1
                raw, etag = hit[1], hit[0]
            elif self.budget.refused(e):
                raise RateLimited(f"{method} refused: HTTP {e.code}") from None
            else:
                raise
        if etag:
            self._seen[path] = (etag, raw)
            self._seen.move_to_end(path)
            while len(self._seen) > CACHED:
                self._seen.popitem(last=False)
        return json.loads(raw) if raw else None

    def mint(self, name: str, labels: list[str], group: int = 1) -> str:
        out = self.call(
            "POST",
            "/actions/runners/generate-jitconfig",
            {"name": name, "runner_group_id": group, "labels": labels, "work_folder": "_work"},
        )
        return out["encoded_jit_config"]

    def runners(self) -> list[dict]:
        out, page = [], 1
        while True:
            doc = self.call("GET", f"/actions/runners?per_page=100&page={page}") or {}
            got = doc.get("runners", [])
            out += got
            if len(got) < 100:
                return out
            page += 1

    def queued_jobs(self, labels: list[str]) -> int:
        """Jobs of this repository waiting for a runner that carries all of ``labels``."""
        want, n = set(labels), 0
        for state in ("queued", "in_progress"):
            doc = self.call("GET", f"/actions/runs?status={state}&per_page=100") or {}
            for run in doc.get("workflow_runs", []):
                jobs = self.call("GET", f"/actions/runs/{int(run['id'])}/jobs?per_page=100") or {}
                n += sum(
                    1
                    for j in jobs.get("jobs", [])
                    if j.get("status") == "queued" and want <= set(j.get("labels", []))
                )
        return n

    def delete_runner(self, rid: int) -> None:
        self.call("DELETE", f"/actions/runners/{int(rid)}")

    def get_var(self, name: str) -> str | None:
        try:
            return (self.call("GET", f"/actions/variables/{name}") or {}).get("value")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise

    def set_var(self, name: str, value: str) -> None:
        if self.get_var(name) is None:
            self.call("POST", "/actions/variables", {"name": name, "value": value})
        else:
            self.call("PATCH", f"/actions/variables/{name}", {"name": name, "value": value})


class Host:
    """The runner host's forced command over SSH: ``status`` and ``put <name>``."""

    def __init__(self, target: str, key: str, known_hosts: str | None, run=subprocess.run):
        self._run = run
        self.base = ["ssh", "-i", key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                     "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15"]  # fmt: skip
        if known_hosts:
            self.base += [
                "-o",
                f"UserKnownHostsFile={known_hosts}",
                "-o",
                "StrictHostKeyChecking=yes",
            ]
        self.base.append(target)

    def status(self) -> dict:
        r = self._run([*self.base, "status"], capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise RuntimeError(f"status: exit {r.returncode}: {r.stderr.strip()[:200]}")
        return json.loads(r.stdout)

    def put(self, name: str, jit: str) -> None:
        r = self._run(
            [*self.base, "put", name], input=jit, capture_output=True, text=True, timeout=60
        )
        if r.returncode != 0:
            raise RuntimeError(f"put {name}: exit {r.returncode}: {r.stderr.strip()[:200]}")


def wanted(status: dict, buffer: int) -> int:
    """How many registrations to mint now: one per slot waiting for one, plus a small buffer,
    less what is already spooled; never more than the slots in total."""
    states = [s.get("state") for s in status.get("slots", {}).values()]
    # only a slot that says it waits (or just finished) is idle: one whose state cannot be read is
    # never counted, so an unreadable slot directory cannot make the feeder mint for every slot
    idle = sum(1 for s in states if s in IDLE)
    target = min(status.get("slots_total", 0), idle + buffer)
    return max(0, target - len(status.get("spooled", [])))


def held(status: dict) -> set[str]:
    names = set(status.get("spooled", []))
    for s in status.get("slots", {}).values():
        if s.get("runner") and s.get("state") in LIVE:
            names.add(s["runner"])
    return names


def orphans(runners: list[dict], keep: set[str], prefix: str = PREFIX) -> list[dict]:
    return [
        r
        for r in runners
        if str(r.get("name", "")).startswith(prefix)
        and r.get("status") == "offline"
        and not r.get("busy")
        and r.get("name") not in keep
    ]


def supply(status: dict, tag: str) -> int:
    """Registrations of one ``--also`` repository already spooled or held by a slot that has not
    yet started a job (a booting VM): they will take its queued jobs."""
    mark = f"{PREFIX}{tag}-"
    n = sum(1 for x in status.get("spooled", []) if str(x).startswith(mark))
    for s in status.get("slots", {}).values():
        if s.get("state") == "booting" and str(s.get("runner", "")).startswith(mark):
            n += 1
    return n


def idle_runners(runners: list[dict], prefix: str = PREFIX) -> list[dict]:
    """Pool runners that are connected and run no job: a VM holding a slot for work that is not
    coming (or whose job another runner took)."""
    return [
        r
        for r in runners
        if str(r.get("name", "")).startswith(prefix)
        and r.get("status") == "online"
        and not r.get("busy")
    ]


def booting(status: dict, tag: str) -> int:
    """Slots of one ``--also`` repository whose VM is up and has not started a job yet."""
    mark = f"{PREFIX}{tag}-"
    return sum(
        1
        for s in status.get("slots", {}).values()
        if s.get("state") == "booting" and str(s.get("runner", "")).startswith(mark)
    )


def taken(status: dict, also: list[str]) -> int:
    """The main repository's share of one host: its spooled registrations and the slots that are not
    idle, less those named for an ``--also`` repository. A busy slot whose runner is unknown counts
    here, so a reserve is never given away on a guess."""
    marks = tuple(f"{PREFIX}{x}-" for x in also)
    names = [str(x) for x in status.get("spooled", [])]
    names += [
        str(s.get("runner") or "")
        for s in status.get("slots", {}).values()
        if s.get("state") not in IDLE
    ]
    return sum(1 for x in names if not (marks and x.startswith(marks)))


def unstarted(status: dict, also: list[str], busy: set[str]) -> int:
    """The main repository's runners of one host that wait for a job or will soon: spooled, booting,
    or up and not in ``busy``. A slot whose runner is unknown is not one of them."""
    marks = tuple(f"{PREFIX}{x}-" for x in also)
    names = {str(x) for x in status.get("spooled", [])}
    names |= {
        str(s["runner"])
        for s in status.get("slots", {}).values()
        if s.get("runner") and s.get("state") not in IDLE
    }
    return sum(1 for x in names - busy if not (marks and x.startswith(marks)))


def new_name(tag: str) -> str:
    return f"{PREFIX}{tag}-{time.strftime('%m%d%H%M%S', time.gmtime())}-{secrets.token_hex(3)}"


class Target:
    """One pool host the feeder serves: its tag, its forced-command client and what is scoped to
    it. ``scope`` is the runner-name prefix that is this host's alone: with one ``--host`` it is the
    whole pool's ``hnx-ci-`` (as always); with ``--pool`` it is ``hnx-ci-<tag>-``, so one host's
    spooled registrations are never another host's orphans or idle runners."""

    def __init__(self, tag: str, host, scoped: bool, clock_now: float):
        self.tag, self.host = tag, host
        self.scope = f"{PREFIX}{tag}-" if scoped else PREFIX
        self.scoped = scoped
        self.last_live = clock_now
        self.status: dict | None = None  # this round's answer, None when it gave none
        self.seen: dict[int, float] = {}  # runner id -> when this process first saw it idle
        # --also index -> (round its demand was asked in, registrations that answer has had)
        self.covered: dict[int, tuple[int, int]] = {}

    def extra_tag(self, tag: str) -> str:
        """The name tag of an ``--also`` repository's registrations on this host."""
        return f"{self.tag}-{tag}" if self.scoped else tag


class Feeder:
    """``host`` is one Host (the single ``--host``/``--tag`` form) or a list of ``(tag, Host)``
    pairs (``--pool``): every round each host is fed from its own status and buffer, and the pool
    switch stays on while any host answers."""

    def __init__(self, forge: Forge, host, args, clock=time.monotonic):
        self.forge, self.args, self.clock = forge, args, clock
        scoped = isinstance(host, list)
        pairs = host if scoped else [(args.tag, host)]
        self.targets = [Target(t, h, scoped, clock()) for t, h in pairs]
        self.host = self.targets[0].host
        self.extras = list(getattr(args, "extras", []) or [])  # [(Forge, labels, tag)]
        self.reserve = getattr(args, "reserve", 0)
        self.warm = getattr(args, "warm", 0)
        # (round asked in, when, names of the main repository's runners with a job)
        self.working: tuple[int, float, set[str]] | None = None
        self.rounds = 0
        self.routed: str | None = None
        self.budget = getattr(forge, "budget", None) or Budget()
        # --also index -> (round asked in, when, queued jobs or None when the question failed)
        self.asked: dict[int, tuple[int, float, int | None]] = {}

    def route(self, value: str) -> None:
        if not self.args.selection_var or value == self.routed:
            return
        if self.forge.get_var(self.args.selection_var) != value:
            self.forge.set_var(self.args.selection_var, value)
            print(f"feeder: {self.args.selection_var} = {value}", flush=True)
        self.routed = value

    def route_unless_limited(self, value: str) -> None:
        # the budget has said so once; asked again when the limit is over
        with contextlib.suppress(RateLimited):
            self.route(value)

    def demand(self, i: int) -> tuple[int, float, int | None]:
        """The queued jobs of one ``--also`` repository: asked at most once a round, for all its
        hosts, and at most every ``--demand-interval`` seconds. A failed question leaves no
        number, so an older one is never used after it."""
        forge, labels, tag = self.extras[i]
        now = self.clock()
        last = self.asked.get(i)
        every = getattr(self.args, "demand_interval", 0)
        if last and (last[0] == self.rounds or now - last[1] < every):
            return last
        try:
            queued = forge.queued_jobs(labels)
        except RateLimited:
            raise
        except Exception as e:  # its API failing must not stop the main repository's feed
            print(f"feeder: {tag} demand failed: {type(e).__name__}: {str(e)[:200]}", flush=True)
            queued = None
        self.asked[i] = (self.rounds, now, queued)
        return self.asked[i]

    def busy(self) -> set[str]:
        """The main repository's runners that have a job, asked as seldom as a demand. An older
        answer only makes the feeder wait a little before it tops up."""
        now, last = self.clock(), self.working
        every = getattr(self.args, "demand_interval", 0)
        if last and (last[0] == self.rounds or now - last[1] < every):
            return last[2]
        names = {str(r.get("name", "")) for r in self.forge.runners() if r.get("busy")}
        self.working = (self.rounds, now, names)
        return names

    def round(self) -> None:
        self.rounds += 1
        self.budget.blocked()  # says when a limit is over
        self.budget.report()
        errors: list[Exception] = []
        for t in self.targets:
            t.status = None
            try:
                t.status = t.host.status()
            except Exception as e:  # unreachable, refused, garbled: the host is not answering
                print(f"feeder: host {t.tag} status failed: {e}", flush=True)
                errors.append(e)
                continue
            if self.answering(t):
                t.last_live = self.clock()
        # on while any host answers; off only once none has for --down-after
        now = self.clock()
        if any(self.answering(t) for t in self.targets):
            self.route_unless_limited(self.args.on_value)
        elif all(now - t.last_live > self.args.down_after for t in self.targets):
            self.route_unless_limited(self.args.off_value)
        for t in self.targets:
            if t.status is None or self.budget.blocked():
                continue
            try:
                self.feed(t)
            except RateLimited:
                pass
            except Exception as e:
                print(f"feeder: host {t.tag} round failed: {type(e).__name__}: {str(e)[:300]}",
                      flush=True)  # fmt: skip
                errors.append(e)
        if len(errors) == 1:
            raise errors[0]
        if errors:
            raise RuntimeError("; ".join(f"{type(e).__name__}: {str(e)[:100]}" for e in errors))

    def answering(self, t: Target) -> bool:
        """A golden image, and at least one slot the main repository may use: with every slot in
        ``--reserve`` its jobs would be routed here and wait for ever."""
        st = t.status
        return bool(st and st.get("golden") and st.get("slots_total", 0) > self.reserve)

    def feed(self, t: Target) -> None:
        st = t.status
        if st.get("golden"):
            room = wanted(st, self.args.buffer)
            unmet = 0  # queued jobs of the other repositories no registration covers yet
            # another repository's registrations only against its queued jobs, first: its jobs
            # wait for them, where the main repository's buffer is only a head start
            for i, (forge, labels, tag) in enumerate(self.extras):
                xtag = t.extra_tag(tag)
                asked, _, queued = self.demand(i)
                if queued is None:
                    continue
                have = supply(st, xtag)
                before, covered = t.covered.get(i, (asked, 0))
                covered = covered if before == asked else 0
                # an answer used again still counts the jobs that registrations of this host have
                # taken since (they left the supply): never register a second time for those
                queued = max(0, queued - max(0, covered - have))
                covered = max(covered, have)
                need = queued - have
                # spooled registrations only cover a queue once a slot takes them
                unmet += max(0, queued - booting(st, xtag))
                for _ in range(
                    max(0, min(need, st.get("slots_total", 0) - len(st.get("spooled", []))))
                ):
                    name = new_name(xtag)
                    t.host.put(name, forge.mint(name, labels))
                    st.setdefault("spooled", []).append(name)
                    room = max(0, room - 1)
                    covered += 1
                    t.covered[i] = (asked, covered)
                t.covered[i] = (asked, covered)
            if self.reserve:
                also = [t.extra_tag(tag) for _, _, tag in self.extras]
                share = st.get("slots_total", 0) - self.reserve - taken(st, also)
                room = max(0, min(room, share))
            if self.warm and room:
                also = [t.extra_tag(tag) for _, _, tag in self.extras]
                room = max(0, min(room, self.warm - unstarted(st, also, self.busy())))
            for _ in range(room):
                name = new_name(t.tag)
                t.host.put(name, self.forge.mint(name, self.args.labels))
                st.setdefault("spooled", []).append(name)
            self.reclaim(t, unmet)
        if self.rounds % self.args.reap_every == 1 or self.args.reap_every == 1:
            for forge in [self.forge, *(e[0] for e in self.extras)]:
                for r in orphans(forge.runners(), held(st), t.scope):
                    forge.delete_runner(r["id"])
                    print(f"feeder: removed orphan registration {r['name']}", flush=True)

    def reclaim(self, t: Target, unmet: int) -> None:
        """Free slots held by idle runners, so a repository's idle VMs never starve another's
        queued jobs: when queued jobs of an ``--also`` repository wait and no slot is free, the
        main repository's idle runners are deleted (their VMs power off) one for one; and every
        repository's runners idle longer than ``--idle-ttl`` go too (all but ``--buffer`` of the
        main repository's, which are its head start). Only this host's runners are considered.

        With ``--warm`` no runner of the main repository is released: the forge still hands jobs to
        a runner deleted less than a minute before, and such a job ends as cancelled, unstarted."""
        st, seen = t.status, t.seen
        now = self.clock()
        free = sum(1 for s in st.get("slots", {}).values() if s.get("state") in IDLE)
        ttl = getattr(self.args, "idle_ttl", 0)
        due = ttl > 0 and self.rounds % self.args.reap_every == 2 % self.args.reap_every
        if not ((unmet > 0 and free == 0 and not self.warm) or due):
            return
        main = [] if self.warm else [(self.forge, self.args.buffer, unmet)]
        for forge, keep, starving in main + [(e[0], 0, 0) for e in self.extras]:
            idle = idle_runners(forge.runners(), t.scope)
            ids = {r["id"] for r in idle}
            for rid in [k for k in seen if k not in ids]:
                del seen[rid]
            for r in idle:
                seen.setdefault(r["id"], now)
            idle.sort(key=lambda r: seen[r["id"]])  # oldest first
            kill = []
            if starving > 0 and free == 0:
                kill = idle[:starving]
            if due:
                old = [r for r in idle if now - seen[r["id"]] >= ttl]
                kill += [r for r in old[: max(0, len(idle) - keep)] if r not in kill]
            for r in kill:
                forge.delete_runner(r["id"])
                seen.pop(r["id"], None)
                print(f"feeder: released idle runner {r['name']}", flush=True)


def token_from(args) -> str:
    tok = os.environ.get("HNX_CI_FORGE_TOKEN", "")
    if not tok and args.token_command:
        tok = subprocess.run(args.token_command, capture_output=True, text=True, check=True).stdout
    tok = tok.strip()
    if not tok:
        raise SystemExit("hnx-ci-feeder: no forge token (HNX_CI_FORGE_TOKEN or --token-command)")
    return tok


def parse(argv: list[str]):
    p = argparse.ArgumentParser(prog="hnx-ci-feeder")
    p.add_argument("--repo", required=True, help="owner/name")
    p.add_argument(
        "--host",
        help="the slots' account on the runner host (its key is forced to feed): user@address; "
        "one host, named by --tag",
    )
    p.add_argument(
        "--pool",
        action="append",
        default=[],
        metavar="TAG=USER@ADDRESS",
        help="a runner host with its own tag (repeatable; instead of --host and --tag): one "
        "feeder serves them all with the one --ssh-key and --known-hosts, each host with its own "
        "buffer and its own hnx-ci-TAG- registrations; the switch stays on while any answers",
    )
    p.add_argument("--ssh-key", required=True)
    p.add_argument("--known-hosts")
    p.add_argument("--labels", default="self-hosted,linux,x64,hnx-ci")
    p.add_argument("--on-value", default="on", help="the variable's value while the pool answers")
    p.add_argument(
        "--off-value",
        default="off",
        help="its value once the pool has not answered for --down-after",
    )
    p.add_argument(
        "--selection-var",
        default="",
        help="the repository variable the workflow reads as the pool's on/off switch",
    )
    p.add_argument("--tag", help="a short word in every runner name (default: pool)")
    p.add_argument("--buffer", type=int, default=2)
    p.add_argument("--interval", type=float, default=15.0)
    p.add_argument("--reap-every", type=int, default=20)
    p.add_argument(
        "--demand-interval",
        type=float,
        default=15.0,
        help="ask for the --also repositories' queued jobs at most every so many seconds",
    )
    p.add_argument(
        "--idle-ttl",
        type=float,
        default=900.0,
        help="seconds a connected runner may sit without a job before its registration is "
        "deleted and its slot freed (0: never); its first sight is this process's own clock",
    )
    p.add_argument("--down-after", type=float, default=180.0)
    p.add_argument(
        "--also",
        action="append",
        default=[],
        metavar="OWNER/NAME=LABELS=TAG",
        help="a further repository the same slots serve (repeatable): registrations for it are "
        "minted only against its queued jobs that carry LABELS (comma separated), named with TAG",
    )
    p.add_argument(
        "--reserve",
        type=int,
        default=0,
        help="slots of every host the main repository never takes, free for the --also repositories",
    )
    p.add_argument(
        "--warm",
        type=int,
        default=0,
        help="at most so many runners of the main repository wait for a job on every host, and none "
        "of them is ever released (0: one for every idle slot, released when others need the slot)",
    )
    p.add_argument("--token-command", nargs="+", default=["gh", "auth", "token"])
    p.add_argument("--once", action="store_true")
    a = p.parse_args(argv)
    a.labels = [x for x in a.labels.split(",") if x]
    a.extras = []
    for spec in a.also:
        parts = spec.split("=")
        if len(parts) != 3 or "/" not in parts[0] or not parts[2].isalnum():
            p.error(f"bad --also {spec!r}: OWNER/NAME=LABEL,LABEL=TAG")
        a.extras.append((parts[0], [x for x in parts[1].split(",") if x], parts[2]))
    if a.pool:
        if a.host or a.tag:
            p.error("--pool replaces --host and --tag; give one form or the other")
        a.pools = []
        for spec in a.pool:
            tag, sep, target = spec.partition("=")
            if not sep or not tag.isalnum() or not target:
                p.error(f"bad --pool {spec!r}: TAG=USER@ADDRESS (TAG letters and digits)")
            if tag in [x[0] for x in a.pools]:
                p.error(f"--pool tag {tag!r} given twice")
            a.pools.append((tag, target))
    else:
        if not a.host:
            p.error("one of --host or --pool is required")
        a.tag = a.tag or "pool"
        a.pools = [(a.tag, a.host)]
        if a.tag in [x[2] for x in a.extras]:
            p.error(
                "an --also TAG must differ from --tag: runner names tell the repositories apart"
            )
    if not a.demand_interval >= 0:
        p.error("--demand-interval is 0 or more seconds")
    if a.warm < 0:
        p.error("--warm is 0 or more")
    if a.reserve < 0 or (a.reserve and not a.extras):
        p.error("--reserve is 0 or more, and needs an --also repository to keep slots for")
    if not a.labels or a.buffer < 0 or a.reap_every < 1 or not all(t.isalnum() for t, _ in a.pools):
        p.error("bad --labels, --buffer, --reap-every or --tag")
    return a


def main(argv: list[str]) -> int:
    args = parse(argv)
    token = token_from(args)
    budget = Budget()  # one token, one allowance
    args.extras = [
        (Forge(repo, token, budget=budget), labels, tag) for repo, labels, tag in args.extras
    ]
    hosts = [(t, Host(addr, args.ssh_key, args.known_hosts)) for t, addr in args.pools]
    feeder = Feeder(
        Forge(args.repo, token, budget=budget), hosts if args.pool else hosts[0][1], args
    )
    while True:
        try:
            feeder.round()
        except Exception as e:
            print(f"feeder: round failed: {type(e).__name__}: {str(e)[:300]}", flush=True)
            if args.once:
                return 1
        if args.once:
            return 1 if budget.until is not None else 0
        time.sleep(args.interval)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
