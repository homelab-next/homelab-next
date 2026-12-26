# SPDX-License-Identifier: Apache-2.0
"""``hnx exercise run``: one reviewed chain on tagged range guests (ADR-0064).

Order: guard the declared targets; read the group's agents and guard them; create the operation
PAUSED; read its agents again and guard again; only then start; watch with the step and run limits;
stop, and confirm from the server that every cleanup ran; write the run record.  There is no
parameter that skips any of these.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import os
import signal
import threading
import time
import uuid
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import guard
from .caldera import Caldera, ServerError
from .chain import RELEASE, Chain, Step
from .record import EXEC_NOT_RUN, RecordError, RunRecord, StepRecord, parse_time, write_record

__all__ = ["LOCK_PATH", "Result", "RunRefused", "run_chain"]

#: one run at a time on the host that runs the command, whoever starts it
LOCK_PATH = "/run/lock/hnx-exercise-run.lock"
POLL_SECONDS = 5
#: the server's planner looks for a state change every 15 s: silence up to this is not a hang
_PLANNER_LAG = 30
#: the server gives its own cleanup 180 s plus 30 s a link before it gives up
_CLEANUP_BASE, _CLEANUP_EACH = 210, 30
_DONE_STATES = ("finished", "out_of_time")
#: link statuses that will never run or report: discarded, untrusted agent, high visibility
_DROPPED = (-2, -4, -5)
_EXEC = {0: "success", 1: "failed", 124: "timeout"}


class RunRefused(Exception):
    """Refused before anything ran."""


class _Interrupted(Exception):
    pass


@dataclass
class Result:
    record: RunRecord
    record_path: Path
    #: what a person must still do by hand; empty when every cleanup was confirmed
    needs_hand: list[str] = field(default_factory=list)
    messages: list[str] = field(default_factory=list)
    #: a step may have run
    started: bool = False

    @property
    def exit_code(self) -> int:
        if self.needs_hand:
            return 3
        if not self.started:
            return 2
        return 0 if self.record.status == "finished" else 1


@contextlib.contextmanager
def _lock(path: str) -> Iterator[None]:
    flags = os.O_RDONLY | os.O_NOFOLLOW
    try:
        try:
            fd = os.open(path, flags | os.O_CREAT, 0o644)
        except PermissionError:  # another user made it (protected_regular)
            fd = os.open(path, flags)
    except OSError as exc:
        raise RunRefused(f"cannot open the run lock {path}: {exc.strerror}") from None
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EACCES):
                raise
            raise RunRefused("another exercise run is active on this host") from None
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def _signals(stop: threading.Event) -> Iterator[None]:
    """SIGINT, SIGTERM and SIGHUP only raise the flag, so cleanup is never cut short."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return
    wanted = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    old = {s: signal.signal(s, lambda *_: stop.set()) for s in wanted}
    try:
        yield
    finally:
        for s, handler in old.items():
            signal.signal(s, handler)


def _in_group(agents: Sequence[Mapping[str, Any]], group: str) -> list[Mapping[str, Any]]:
    return [a for a in agents if a.get("group") == group]


def _guard_agents(agents: Sequence[Mapping[str, Any]]) -> list[guard.Agent]:
    """One guard entry per address an agent reports: each must be its target's own."""
    out: list[guard.Agent] = []
    for a in agents:
        host = str(a.get("host") or "")
        addresses = a.get("host_ip_addrs") or [""]
        out += [guard.Agent(host, str(ip)) for ip in addresses]
    return out


def _guest_of(agent: Mapping[str, Any], targets: Sequence[str], inv: guard.Inventory) -> str:
    """The guest name of an agent the guard has passed."""
    ids = {t if t.startswith("guest:") else f"guest:{t}" for t in targets}
    host = str(agent.get("host", "")).strip().lower().split(".", 1)[0]
    return next((g.name for g in inv.guests if g.id in ids and g.name.lower() == host), host)


def _check_agents(
    group: Sequence[Mapping[str, Any]],
    everyone: Sequence[Mapping[str, Any]],
    targets: Sequence[str],
    inv: guard.Inventory,
    chain: Chain,
) -> None:
    """The guard on the group's real agents, rule 8 on every agent the server knows, and that the
    set is whole: each target has an agent that can run every step."""
    found = guard.agent_findings(_guard_agents(everyone), inv)
    if found:
        raise guard.TargetRefused(found)
    guard.assert_targets(targets, inv, _guard_agents(group))
    reasons: list[guard.Reason] = []
    paws = [str(a.get("paw") or "") for a in group]
    if not group or not all(paws) or len(set(paws)) != len(paws):
        reasons.append(
            guard.Reason(7, "", "the group has no agent, or an agent without its own id")
        )
    for a in group:
        host = str(a.get("host", ""))
        if a.get("trusted") is not True:
            reasons.append(guard.Reason(7, host, "the server does not trust this agent"))
        if "sh" not in (a.get("executors") or []) or any(
            a.get("platform") != s.platform for s in chain.steps
        ):
            reasons.append(guard.Reason(7, host, "the agent cannot run every step of the chain"))
    covered = {_guest_of(a, targets, inv) for a in group}
    for t in targets:
        if t.removeprefix("guest:") not in covered:
            reasons.append(
                guard.Reason(
                    7,
                    f"guest:{t.removeprefix('guest:')}",
                    "no agent of the group is on this target",
                )
            )
    if reasons:
        raise guard.TargetRefused(reasons)


def _ability_matches(doc: Mapping[str, Any], step: Step) -> bool:
    """The server's stock ability is still the reviewed one."""
    runs = [e for e in doc.get("executors") or [] if e.get("platform") == step.platform]
    return (
        doc.get("technique_id") == step.technique
        and not doc.get("requirements")
        and len(runs) == 1
        and runs[0].get("name") == "sh"
        and str(runs[0].get("command") or "").strip() == step.command
        and not any(runs[0].get(k) for k in ("cleanup", "payloads", "uploads", "code"))
    )


def _finished(link: Mapping[str, Any]) -> bool:
    return bool(link.get("finish")) or link.get("status") in _DROPPED


def _when(value: Any) -> datetime | None:
    try:
        return parse_time(value) if value else None
    except RecordError:
        return None


class _Run:
    def __init__(
        self,
        chain: Chain,
        targets: Sequence[str],
        group: str,
        inv: guard.Inventory,
        client: Caldera,
        result: Result,
        stop: threading.Event,
        clock: Callable[[], float],
        sleep: Callable[[float], None],
        report: Callable[[str], None] | None,
    ):
        self.report = report
        self.ran: set[tuple[str, int]] = set()  # (paw, step number) the server has shown
        self.shown: set[str] = set()  # links whose end was reported
        self.chain, self.targets, self.group, self.inv = chain, tuple(targets), group, inv
        self.client, self.result, self.stop = client, result, stop
        self.clock, self.sleep = clock, sleep
        self.ids: dict[int, str] = {}  # step number -> ability id on the server
        self.made: list[str] = []  # ability ids this run created
        self.adversary = ""
        self.op = ""
        self.agents: dict[str, str] = {}  # approved paw -> guest name
        self.may_run = False

    def say(self, text: str) -> None:
        """Tell the person now.  A closed terminal must never cut a cleanup short."""
        if self.report:
            with contextlib.suppress(Exception):
                self.report(text)

    def note(self, text: str) -> None:
        if text not in self.result.messages[-1:]:
            self.result.messages.append(text)
            self.say(text)

    def owe(self, text: str) -> None:
        self.result.needs_hand.append(text)
        self.say(f"NEEDS A HAND: {text}")

    def update(self, **changes: Any) -> None:
        data = self.result.record.as_dict() | changes
        self.result.record = RunRecord.from_dict(data)

    def check_stop(self) -> None:
        if self.stop.is_set():
            raise _Interrupted

    # -- before the start ----------------------------------------------------------------

    def prepare(self) -> None:
        if (version := self.client.version()) != RELEASE:
            raise RunRefused(f"the server is release {version[:20]!r}, not {RELEASE}")
        self.check_stop()
        for s in self.chain.steps:
            self.check_stop()
            if s.ability_id and not _ability_matches(self.client.ability(s.ability_id), s):
                raise RunRefused(
                    f"step {s.number}: the server's ability {s.ability_id} is not the reviewed one"
                )
        run_id = self.result.record.run_id
        for s in self.chain.steps:
            self.check_stop()
            ident = s.ability_id or f"hnx-{run_id}-{s.number}"
            if not s.ability_id:
                self.made.append(ident)
                self.client.create_ability(
                    {
                        "ability_id": ident,
                        "name": f"hnx {self.chain.id} {s.name}",
                        "description": "made by hnx exercise run",
                        "tactic": s.tactic,
                        "technique_id": s.technique,
                        "technique_name": s.technique,
                        "executors": [
                            {
                                "name": "sh",
                                "platform": s.platform,
                                "command": s.command,
                                "cleanup": [s.cleanup],
                                "timeout": self.chain.step_timeout,
                            }
                        ],
                    }
                )
            self.ids[s.number] = ident
        self.adversary = f"hnx-{run_id}"
        self.client.create_adversary(
            {
                "adversary_id": self.adversary,
                "name": f"hnx {self.chain.id} {run_id}",
                "description": "made by hnx exercise run",
                "atomic_ordering": [self.ids[s.number] for s in self.chain.steps],
            }
        )

    def create_and_recheck(self, first: Sequence[Mapping[str, Any]]) -> None:
        self.check_stop()
        run_id = self.result.record.run_id
        self.op = self.client.create_operation(
            f"hnx {self.chain.id} {run_id}", self.group, self.adversary
        )
        self.update(caldera_operation_id=self.op)
        self.say(f"operation {self.op} created paused")
        self.check_stop()
        op = self.client.operation(self.op)
        self.check_stop()
        adversary = op.get("adversary") or {}
        links = self.client.links(self.op)
        if op.get("state") != "paused" or links:
            self.may_run = True  # something may be running: stop it and look for cleanups
            raise RunRefused("the new operation is not paused and empty")
        if op.get("group") != self.group or adversary.get("atomic_ordering") != [
            self.ids[s.number] for s in self.chain.steps
        ]:
            raise RunRefused("the new operation is not the one that was asked for")
        self.check_stop()
        held = op.get("host_group") or []
        everyone = self.client.agents()
        current = _in_group(everyone, self.group)
        _check_agents(held, everyone, self.targets, self.inv, self.chain)
        _check_agents(current, everyone, self.targets, self.inv, self.chain)
        approved = {str(a["paw"]) for a in first}
        for a in [*held, *current]:
            if str(a.get("paw")) not in approved:
                raise guard.TargetRefused(
                    [
                        guard.Reason(
                            7, str(a.get("host", "")), "an agent joined after the first look"
                        )
                    ]
                )
        if {str(a["paw"]) for a in held} != approved:
            raise RunRefused("the operation does not hold the agents that were checked")

    # -- while it runs -------------------------------------------------------------------

    def _expected(self, link: Mapping[str, Any]) -> Step | None:
        ability = (link.get("ability") or {}).get("ability_id")
        return next((s for s in self.chain.steps if self.ids[s.number] == ability), None)

    def watch(self) -> str:
        """The run's status once it ends by itself, or has to be stopped."""
        started = changed = self.clock()
        first_seen: dict[str, float] = {}
        state: list[tuple[str, bool]] = []
        while True:
            self.check_stop()
            now = self.clock()
            if now - started > self.chain.run_timeout:
                self.note(f"run limit of {self.chain.run_timeout} s reached")
                return "timed_out"
            op = self.client.operation(self.op)
            self.check_stop()
            everyone = self.client.agents()
            self.check_stop()
            held = op.get("host_group")
            listed = [a for a in everyone if str(a.get("paw")) in self.agents]
            if not isinstance(held, list) or any(
                set(self.agents) - {str(a.get("paw")) for a in source} for source in (held, listed)
            ):
                self.note("an approved agent is gone from the operation or the server: stopping")
                return "failed"
            seen = [*held, *_in_group(everyone, self.group), *listed]
            strangers = [a for a in seen if str(a.get("paw")) not in self.agents]
            if strangers or guard.agent_findings(_guard_agents(everyone), self.inv):
                self.note("an agent that was not checked appeared: stopping")
                return "failed"
            try:
                guard.assert_targets(self.targets, self.inv, _guard_agents(seen))
            except guard.TargetRefused as exc:
                self.note(f"an agent changed: {exc}: stopping")
                return "failed"
            links = [x for x in self.client.links(self.op) if not x.get("cleanup")]
            self.check_stop()
            self.saw(links)
            for link in links:
                step = self._expected(link)
                if (
                    step is None
                    or link.get("paw") not in self.agents
                    or str(link.get("command") or "").strip() != step.command
                ):
                    self.note("the server queued something the chain does not hold: stopping")
                    return "failed"
                if not _finished(link):
                    since = first_seen.setdefault(str(link.get("id")), now)
                    if now - since > self.chain.step_timeout:
                        guest = self.agents[str(link.get("paw"))]
                        self.note(f"step {step.number} on {guest}: step limit reached")
                        return "timed_out"
            new_state = [(str(x.get("id")), _finished(x)) for x in links]
            if new_state != state:
                state, changed = new_state, now
            open_links = not all(done for _, done in state)
            if op.get("state") == "out_of_time":
                return "timed_out"
            if op.get("state") == "finished" and not open_links:
                ok = {
                    (x.get("paw"), (x.get("ability") or {}).get("ability_id"))
                    for x in links
                    if x.get("status") == 0
                }
                wanted = {(p, i) for p in self.agents for i in self.ids.values()}
                return "finished" if wanted <= ok else "failed"
            if not open_links and now - changed > self.chain.step_timeout + _PLANNER_LAG:
                self.note("the server queued nothing within the step limit")
                return "timed_out"
            self.sleep(POLL_SECONDS)

    # -- the end -------------------------------------------------------------------------

    def saw(self, links: Sequence[Mapping[str, Any]]) -> None:
        """Remember what the server has shown to have run, and report each step's end."""
        for x in links:
            step = None if x.get("cleanup") else self._expected(x)
            paw = str(x.get("paw"))
            if step is None or paw not in self.agents:
                continue
            self.ran.add((paw, step.number))
            if _finished(x) and str(x.get("id")) not in self.shown:
                self.shown.add(str(x.get("id")))
                how = _EXEC.get(x.get("status"), "did not run")
                self.say(f"step {step.number} on {self.agents[paw]}: {how}")

    def halt(self) -> None:
        """Ask the server to stop: that is also what makes it queue the cleanups.  Finished first,
        then drop the open steps, so the planner is not handed the next one."""
        self.say(f"stopping operation {self.op}")
        try:
            if self.client.operation(self.op).get("state") not in _DONE_STATES:
                self.client.set_state(self.op, "finished")
        except ServerError as exc:
            self.note(str(exc))
        try:
            links = self.client.links(self.op)
        except ServerError as exc:
            self.note(str(exc))
            return
        self.saw(links)
        for link in links:
            if not link.get("cleanup") and not _finished(link):
                try:
                    self.client.discard_link(self.op, str(link.get("id")))
                except ServerError as exc:
                    self.note(str(exc))

    def _left(self, links: Sequence[Mapping[str, Any]]) -> list[tuple[str, int, str, str]]:
        """``(paw, step number, technique, command)`` not confirmed.  The server queues one
        cleanup per agent and command, so a command is confirmed only when it has a cleanup link
        and every one of them succeeded.  A failed link of no known step has number 0."""
        done: dict[tuple[str, str], bool] = {}
        for x in links:
            if x.get("cleanup"):
                key = (str(x.get("paw")), str(x.get("command") or "").strip())
                ok = bool(x.get("finish")) and x.get("status") == 0
                done[key] = done.get(key, True) and ok
        left, owed = [], set()
        for paw, number in sorted(self.ran):
            step = self.chain.steps[number - 1]
            owed.add((paw, step.cleanup))
            if step.cleanup and not done.get((paw, step.cleanup), False):
                left.append((paw, number, step.technique, step.cleanup))
        left += [(p, 0, "", c) for (p, c), ok in done.items() if not ok and (p, c) not in owed]
        return left

    def confirm_cleanup(self) -> list[dict[str, Any]]:
        """Wait until the server shows the operation over and every cleanup done; otherwise say
        which machine and step still needs a hand.  Returns the last links read."""
        self.say("confirming cleanups")
        limit = _CLEANUP_BASE + _CLEANUP_EACH * len(self.chain.steps) * len(self.agents)
        deadline = self.clock() + limit
        # until the server shows otherwise, every planned cleanup is owed
        left = [
            (p, s.number, s.technique, s.cleanup)
            for p in self.agents
            for s in self.chain.steps
            if s.cleanup
        ]
        links: list[dict[str, Any]] = []
        over = False
        while True:
            try:
                over = self.client.operation(self.op).get("state") in _DONE_STATES
                answer = self.client.links(self.op)
            except ServerError as exc:
                self.note(str(exc))
                over = False
            else:
                if answer:  # an empty answer for a started operation proves nothing
                    links = answer
                    self.saw(links)
                    left = self._left(links)
                    for x in links:
                        if x.get("cleanup") and x.get("finish") and x.get("status") != 0:
                            guest = self.agents.get(str(x.get("paw")), "unknown host")
                            self.note(f"cleanup failed on {guest}: {x.get('command')}")
                    if over and not left and all(_finished(x) for x in links):
                        return links
                else:
                    self.note(f"the server shows no step of operation {self.op}")
                    over = False
            if self.clock() >= deadline:
                break
            self.sleep(POLL_SECONDS)
        for paw, number, technique, command in left:
            step = f"step {number} ({technique})" if number else "a cleanup of no known step"
            self.owe(
                f"{self.agents.get(paw, 'unknown host')}: {step}: cleanup not confirmed; "
                f"run by hand: {command}"
            )
        if not over or not left:
            self.owe(
                f"{', '.join(sorted(self.agents.values()))}: operation {self.op} is not confirmed "
                "over; look at it on the server"
            )
        return links

    def steps(self, links: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
        by_key = {
            (x.get("paw"), (x.get("ability") or {}).get("ability_id")): x
            for x in links
            if not x.get("cleanup")
        }
        out = []
        for s in self.chain.steps:
            for paw, guest in self.agents.items():
                link = by_key.get((paw, self.ids.get(s.number)), {})
                status, end = link.get("status"), _when(link.get("finish"))
                begin = _when(link.get("collect"))
                if not begin:
                    exec_status, end = EXEC_NOT_RUN, None
                elif end is None:
                    exec_status = "unfinished"
                else:
                    exec_status = _EXEC.get(status, "failed")
                if begin and end and end < begin:
                    end = begin  # the server's times have whole seconds
                out.append(
                    StepRecord(
                        len(out) + 1,
                        s.tactic,
                        s.technique,
                        self.ids.get(s.number, s.ability_id),
                        s.name,
                        guest,
                        begin,
                        end,
                        exec_status,
                        s.command,
                    ).as_dict()
                )
        return out

    def remove_definitions(self) -> None:
        """What this run added to the server's library, once nothing needs it."""
        if self.result.needs_hand:
            return
        calls = [(self.client.delete_adversary, self.adversary)] if self.adversary else []
        calls += [(self.client.delete_ability, i) for i in self.made]
        for call, ident in calls:
            try:
                call(ident)
            except ServerError as exc:
                self.note(f"left on the server: {ident} ({exc})")

    def drop_paused(self) -> None:
        if not self.op:
            return
        try:
            self.client.delete_operation(self.op)
        except ServerError as exc:
            self.note(f"delete the PAUSED operation {self.op} by hand: {exc}")

    def execute(self) -> str:
        """The run's status.  Whatever happens after the start, cleanup is confirmed."""
        status, links = "failed", []
        try:
            guard.assert_targets(self.targets, self.inv)
            everyone = self.client.agents()
            first = _in_group(everyone, self.group)
            _check_agents(first, everyone, self.targets, self.inv, self.chain)
            self.agents = {str(a["paw"]): _guest_of(a, self.targets, self.inv) for a in first}
            self.prepare()
            self.create_and_recheck(first)
            self.check_stop()
            self.update(guard="passed")
            self.may_run = True  # from here a step may have run, even if the call fails
            self.client.set_state(self.op, "running")
            self.say("started")
            status = self.watch()
        except guard.TargetRefused as exc:
            status = "refused"
            self.update(guard_reasons=[str(r) for r in exc.reasons])
            self.note(f"refused: {exc}")
        except RunRefused as exc:
            status = "refused"
            self.update(guard_reasons=[str(exc)])
            self.note(f"refused: {exc}")
        except _Interrupted:
            status = "stopped"
            self.note("interrupted")
        except BaseException as exc:  # cleanup comes first, whatever it was
            self.note(str(exc) if isinstance(exc, ServerError) else type(exc).__name__)
            status = "failed"
        if not self.may_run and not self.result.record.guard_reasons:
            self.update(guard_reasons=self.result.messages[-1:])
        try:
            if self.may_run:
                self.result.started = True
                if status != "finished":
                    self.halt()
                links = self.confirm_cleanup()
            else:
                self.drop_paused()
            self.remove_definitions()
        except BaseException as exc:
            status = "failed"
            self.owe(
                f"{', '.join(sorted(self.agents.values())) or 'no machine known'}: cleanup broke "
                f"off ({type(exc).__name__}); check operation {self.op or '-'}"
            )
        if self.may_run:
            self.update(
                steps=self.steps(links), steps_planned=len(self.chain.steps) * len(self.agents)
            )
        return status


def run_chain(
    chain: Chain,
    targets: Sequence[str],
    group: str,
    inventory: guard.Inventory,
    client: Caldera,
    state: str | Path,
    *,
    started_by: str,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    report: Callable[[str], None] | None = None,
) -> Result:
    """Run ``chain`` once.  Raises :class:`RunRefused` when no run could begin (lock, group);
    otherwise returns a :class:`Result` with its record written."""
    if not group.strip():  # the server reads an empty group as every agent it has
        raise RunRefused("the group is empty")
    with _lock(LOCK_PATH):
        run_id = f"{now():%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}"
        path = Path(state) / f"{run_id}.json"
        record = RunRecord(
            run_id=run_id,
            chain_id=chain.id,
            chain_sha256=chain.sha256,
            caldera_version=RELEASE,
            caldera_operation_id="",
            started_by=started_by,
            started_at=now(),
            finished_at=None,
            targets=tuple(targets),
            guard="refused",
            guard_reasons=(),
            status="failed",
            steps_planned=len(chain.steps),
        )
        try:  # a run that cannot be recorded does not begin
            path.parent.mkdir(parents=True, exist_ok=True)
            write_record(record, path)
        except OSError as exc:
            raise RunRefused(f"cannot write the run record: {exc.strerror}") from None
        result = Result(record, path)
        stop = threading.Event()
        with _signals(stop):
            run = _Run(chain, targets, group, inventory, client, result, stop, clock, sleep, report)
            run.say(f"run {run_id}, record {path}")
            status = run.execute()
            if status == "finished" and result.needs_hand:
                status = "failed"
            run.update(
                status=status,
                finished_at=now().isoformat(),
                cleanup=result.needs_hand,
            )
            try:  # what still needs a hand must reach the person even if the file cannot
                write_record(result.record, path)
            except OSError as exc:
                run.note(f"the final run record could not be written: {exc.strerror}")
        return result
