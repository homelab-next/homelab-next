# SPDX-License-Identifier: Apache-2.0
"""The runner: one chain against the guarded targets, started by a person, always cleaned up.

The order is fixed (detection-loop design, section 3):

1. a person's start command (:class:`StartCommand`) is required; without one nothing is read or
   sent;
2. one run at a time (a file lock); an earlier run that left work behind blocks the next until
   :func:`stop` has cleaned it;
3. **plan**: the guest records are read afresh, the server's agents are listed (a read), the
   target guard runs on the agents that touch the targets, and every target must have exactly one
   agent of the chain's platform.  A refusal here sends nothing that creates or changes anything;
4. the agents are moved into a group made for the run, the chain's own abilities and an adversary
   are created, and the operation is created **paused** on that group;
5. **guard again**: the guest records are read again, the agents *really in the group* are listed
   and the guard runs on them; the group must be exactly the planned agents and the operation
   exactly the planned one.  Any refusal or mismatch aborts: the operation is never started;
6. the operation is started, polled, and stopped at the step or minute limit or on a stop request;
7. **cleanup, on every exit path** (success, refusal, failure, limit, a stop, an interrupt): the
   operation is finished (or deleted when it never started), the agents go back to their groups,
   and the abilities and adversary the run made are deleted.  Whatever could not be undone is
   named in the result and kept in the journal (``current.json``) for ``hnx exercise stop``;
8. the run record is written whole or not at all, also for a refused run.

The guard's rules are not here: this module only calls :mod:`homelabnext.exercise.guard`, and
does not start anything when that module cannot be imported.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import secrets
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from homelabnext.state import StateLockBusy, atomic_write_text, file_lock

from . import guard
from .caldera import CalderaClient, CalderaError
from .chain import MAX_STEPS, Chain, OwnAbility
from .record import EXEC_NOT_RUN, RunRecord, StepRecord, write_record

__all__ = [
    "Limits",
    "Plan",
    "PlannedTarget",
    "RunBusy",
    "RunFailed",
    "RunRefused",
    "RunResult",
    "StartCommand",
    "StopResult",
    "plan",
    "run",
    "stop",
]

#: the server's own planner that runs one ability after another per agent
ATOMIC_PLANNER = "aaa7c857-37a0-4c4a-85f7-4e9f7f30e31a"
#: the server's default objective (an adversary needs one; this one never completes)
DEFAULT_OBJECTIVE = "495a9828-cab1-44dd-a0ca-66e58177d8cc"
_FINISHED_STATES = ("finished", "out_of_time", "cleanup")
_DONE = {0: "success", 1: "failed", 124: "timeout"}
_PENDING = -3
_MAX_COMMAND = 2000
_JOURNAL = "current.json"
_LOCK = "run.lock"
_STOP = "stop.request"


class RunRefused(Exception):
    """The run cannot start for a reason that is not the guard (no start command, bad limits, an
    earlier run's leftovers)."""


class RunBusy(Exception):
    """Another run holds the lock.  Nothing was done."""


class RunFailed(Exception):
    """The plan cannot be carried out although the guard passed (no agent, a wrong platform)."""


@dataclass(frozen=True)
class StartCommand:
    """A person's explicit start.  Nothing builds one but the code that was told to start by a
    person (the CLI's ``--start`` with ``--by NAME``)."""

    by: str

    def __post_init__(self) -> None:
        if not isinstance(self.by, str) or not self.by.strip() or not self.by.isprintable():
            raise RunRefused("a start command names the person who gives it")


@dataclass(frozen=True)
class Limits:
    """Defaults, not guarantees about cost: at most ``max_steps`` steps and ``max_minutes``
    minutes; ``cleanup_seconds`` bounds the wait for the server's own cleanup commands."""

    max_steps: int = MAX_STEPS
    max_minutes: float = 30.0
    poll_seconds: float = 5.0
    cleanup_seconds: float = 120.0

    def __post_init__(self) -> None:
        if not (1 <= self.max_steps <= MAX_STEPS):
            raise RunRefused(f"max_steps is from 1 to {MAX_STEPS}")
        if self.max_minutes <= 0 or self.poll_seconds <= 0 or self.cleanup_seconds < 0:
            raise RunRefused("the limits are positive")


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class PlannedTarget:
    guest_id: str
    paw: str
    host: str
    address: str
    group_before: str


@dataclass(frozen=True)
class Plan:
    targets: tuple[PlannedTarget, ...]
    caldera_version: str


@dataclass(frozen=True)
class RunResult:
    record: RunRecord
    record_path: Path
    cleanup_errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class StopResult:
    outcome: str  # "requested" (a live run will stop), "cleaned", "nothing"
    errors: tuple[str, ...] = ()


# -- agents as the guard sees them ---------------------------------------------------------------


def _short(host: str) -> str:
    return host.strip().lower().split(".", 1)[0]


def _name_match(host: str, g: Any) -> bool:
    return _short(host) == g.name.lower() or host.strip().lower() == g.name.lower()


def _ips(raw: dict[str, Any]) -> list[str]:
    return [str(i) for i in (raw.get("host_ip_addrs") or [])]


def _touches(raw: dict[str, Any], chosen: Sequence[Any]) -> bool:
    host = str(raw.get("host") or "")
    ips = _ips(raw)
    return any(_name_match(host, g) or any(ip in g.addresses for ip in ips) for g in chosen)


def _view(raw: dict[str, Any], chosen: Sequence[Any]) -> guard.Agent:
    host = str(raw.get("host") or "")
    ips = _ips(raw)
    for g in chosen:
        if _name_match(host, g):
            for ip in ips:
                if ip in g.addresses:
                    return guard.Agent(host, ip)
    return guard.Agent(host, ips[0] if ips else "")


def _guard_agents(
    raw_agents: Sequence[dict[str, Any]],
    inv: guard.Inventory,
    chosen: Sequence[Any],
    in_run: Callable[[dict[str, Any]], bool],
) -> list[guard.Agent]:
    """The agents the guard looks at: the run's own, and every other one that sits on a protected
    guest (rule 8 refuses every run)."""
    out: list[guard.Agent] = []
    for raw in raw_agents:
        if in_run(raw):
            out.append(_view(raw, chosen))
            continue
        host = str(raw.get("host") or "")
        for ip in _ips(raw) or [""]:
            view = guard.Agent(host, ip)
            if guard.agent_findings([view], inv):
                out.append(view)
    return out


def _chosen(targets: Sequence[str], inv: guard.Inventory) -> list[Any]:
    by_id = {g.id: g for g in inv.guests}
    out: list[Any] = []
    for t in targets:
        if isinstance(t, str):
            g = by_id.get(t if t.startswith("guest:") else f"guest:{t}")
            if g is not None and g not in out:
                out.append(g)
    return out


# -- plan ----------------------------------------------------------------------------------------


def plan(
    chain: Chain,
    targets: Sequence[str],
    inventory: Callable[[], guard.Inventory],
    client: CalderaClient,
    limits: Limits = DEFAULT_LIMITS,
) -> Plan:
    """Guard the targets against the live agents and say which agent will attack which target.

    Only reads from the server.  Raises :class:`guard.TargetRefused` (any rule),
    :class:`RunFailed` or :class:`CalderaError`."""
    inv = inventory()
    raw = client.agents()
    chosen = _chosen(targets, inv)
    agents = _guard_agents(raw, inv, chosen, lambda a: _touches(a, chosen))
    guard.assert_targets(list(targets), inv, agents)
    if len(chain.steps) > limits.max_steps:
        raise RunFailed(f"the chain has {len(chain.steps)} steps, more than max_steps")
    version = str(client.health().get("version", ""))
    if version != chain.caldera_version:
        raise RunFailed(
            f"the chain is written for server release {chain.caldera_version}, not {version or '?'}"
        )
    planned = []
    for g in chosen:
        mine = [a for a in raw if _touches(a, [g])]
        if len(mine) != 1:
            raise RunFailed(f"{g.id}: {len(mine)} agents, exactly one is needed")
        a = mine[0]
        if str(a.get("platform", "")).lower() != chain.platform:
            raise RunFailed(f"{g.id}: the agent's platform is not {chain.platform}")
        paw = str(a.get("paw") or "")
        if not paw:
            raise RunFailed(f"{g.id}: the agent has no id")
        planned.append(
            PlannedTarget(
                g.id, paw, str(a.get("host", "")), _view(a, [g]).address, str(a.get("group", ""))
            )
        )
    return Plan(tuple(planned), version)


# -- the journal and teardown --------------------------------------------------------------------


def _write_journal(state_dir: Path, journal: dict[str, Any]) -> None:
    atomic_write_text(state_dir / _JOURNAL, json.dumps(journal, indent=2, sort_keys=True) + "\n")


def _read_journal(state_dir: Path) -> dict[str, Any] | None:
    p = state_dir / _JOURNAL
    if not p.exists():
        return None
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"unreadable": True}
    return doc if isinstance(doc, dict) else {"unreadable": True}


def _try(errors: list[str], what: str, fn: Callable[..., Any], *args: Any) -> bool:
    """Call ``fn``; a missing object (404) is as good as done; any other error is named."""
    try:
        fn(*args)
        return True
    except CalderaError as exc:
        if exc.status == 404:
            return True
        errors.append(f"{what}: {exc}")
        return False


def _teardown(
    client: CalderaClient,
    journal: dict[str, Any],
    limits: Limits,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
) -> list[str]:
    """Undo what the journal says was made.  Idempotent; returns what could not be undone."""
    errors: list[str] = []
    op = journal.get("operation_id")
    if op:
        if journal.get("started"):
            if not journal.get("finish_sent"):
                journal["finish_sent"] = _try(
                    errors, "finishing the operation", client.set_operation_state, op, "finished"
                )
            if journal.get("finish_sent") and not journal.get("settle_done"):
                journal["settle_done"] = True
                _settle(client, op, limits, clock, sleep, errors)
        elif _try(errors, "deleting the operation", client.delete_operation, op):
            journal["operation_id"] = ""
    # agents go back after the server's own cleanup commands had their time
    for item in list(journal.get("moved", [])):
        if _try(errors, f"agent {item[0]} back to its group", client.set_agent_group, *item):
            journal["moved"].remove(item)
    if journal.get("adversary_id") and _try(
        errors, "deleting the adversary", client.delete_adversary, journal["adversary_id"]
    ):
        journal["adversary_id"] = ""
    for ability in list(journal.get("abilities", [])):
        if _try(errors, f"deleting ability {ability}", client.delete_ability, ability):
            journal["abilities"].remove(ability)
    return errors


def _settle(
    client: CalderaClient,
    op: str,
    limits: Limits,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    errors: list[str],
) -> bool:
    """Wait (bounded) until none of the server's own cleanup links is still waiting to run: they
    are added and run after the operation is finished.  A step that never ran stays as it is."""
    if limits.cleanup_seconds == 0:
        return True
    deadline = clock() + limits.cleanup_seconds
    while True:
        sleep(limits.poll_seconds)
        try:
            links = client.operation_links(op)
        except CalderaError as exc:
            errors.append(f"waiting for the server's cleanup: {exc}")
            return False
        if not any(
            link.get("cleanup") and _status(link) == _PENDING and not link.get("finish")
            for link in links
        ):
            return True
        if clock() >= deadline:
            errors.append("the server's own cleanup commands were not confirmed in time")
            return False


# -- links to steps ------------------------------------------------------------------------------


def _status(link: dict[str, Any]) -> int | None:
    value = link.get("status")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _ctime(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        t = datetime.fromisoformat(value)
    except ValueError:
        return None
    return t.replace(tzinfo=UTC) if t.tzinfo is None else t.astimezone(UTC)


def _command(link: dict[str, Any]) -> str:
    text = link.get("plaintext_command")
    if not isinstance(text, str) or not text:
        try:
            text = base64.b64decode(str(link.get("command", "")), validate=True).decode(
                "utf-8", "replace"
            )
        except (binascii.Error, ValueError):
            text = ""
    return text[:_MAX_COMMAND]


def _steps(
    chain: Chain, planned: Sequence[PlannedTarget], links: Sequence[dict[str, Any]]
) -> tuple[StepRecord, ...]:
    out = []
    no = 0
    for step in chain.steps:
        for t in planned:
            no += 1
            link = next(
                (
                    x
                    for x in links
                    if x.get("paw") == t.paw
                    and not x.get("cleanup")
                    and (x.get("ability") or {}).get("ability_id") == step.ability_id
                ),
                None,
            )
            status = None if link is None else _status(link)
            started = finished = None
            exec_status = EXEC_NOT_RUN
            command = ""
            if link is not None and status in _DONE:
                started = _ctime(link.get("collect")) or _ctime(link.get("decide"))
                finished = _ctime(link.get("finish"))
                if started and finished and finished < started:
                    finished = started
                exec_status = _DONE[status]
                command = _command(link)
            out.append(
                StepRecord(
                    step_no=no,
                    tactic=step.tactic,
                    technique=step.technique,
                    ability_id=step.ability_id,
                    ability_name=step.name,
                    target=t.host,
                    started_at=started,
                    finished_at=finished,
                    exec_status=exec_status,
                    command=command,
                )
            )
    return tuple(out)


# -- building what the server needs --------------------------------------------------------------


def _ability_doc(a: OwnAbility) -> dict[str, Any]:
    return {
        "ability_id": a.id,
        "name": a.name,
        "description": a.description,
        "tactic": a.tactic,
        "technique_id": a.technique,
        "technique_name": a.name,
        "repeatable": False,
        "executors": [
            {
                "name": a.executor,
                "platform": a.platform,
                "command": a.command,
                "cleanup": [a.cleanup],
                "timeout": 60,
            }
        ],
    }


def _chain_sha(chain: Chain) -> str:
    text = json.dumps(asdict(chain), sort_keys=True, default=str)
    return hashlib.sha256(text.encode()).hexdigest()


class _Mismatch(Exception):
    """What the server holds is not what was planned."""


# -- the run -------------------------------------------------------------------------------------


@dataclass
class _State:
    status: str = "failed"
    guard_state: str = "refused"
    reasons: list[str] = field(default_factory=list)
    version: str = ""
    op_id: str = ""
    finished_at: datetime | None = None
    steps: tuple[StepRecord, ...] = ()
    planned: tuple[PlannedTarget, ...] = ()
    interrupted: bool = False
    notes: list[str] = field(default_factory=list)


def run(
    chain: Chain,
    targets: Sequence[str],
    *,
    start: StartCommand | None,
    inventory: Callable[[], guard.Inventory],
    client: CalderaClient,
    state_dir: str | Path,
    records_dir: str | Path | None = None,
    limits: Limits = DEFAULT_LIMITS,
    notice: Callable[[str], None] | None = None,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
    run_id: str | None = None,
) -> RunResult:
    """Run ``chain`` on ``targets``.  Raises :class:`RunRefused` (no start command, leftovers of
    an earlier run) or :class:`RunBusy` before doing anything; otherwise returns a result whose
    record says what happened, a refusal included."""
    if not isinstance(start, StartCommand):
        raise RunRefused("a run starts only on a person's explicit start command")
    state = Path(state_dir)
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    records = Path(records_dir) if records_dir else state / "records"
    records.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        with file_lock(state / _LOCK, timeout=0):
            if _read_journal(state) is not None:
                raise RunRefused(
                    "an earlier run left work to clean up; run `hnx exercise stop` first"
                )
            (state / _STOP).unlink(missing_ok=True)
            return _locked_run(
                chain,
                targets,
                start,
                inventory,
                client,
                state,
                records,
                limits,
                notice,
                clock,
                sleep,
                run_id,
            )
    except StateLockBusy:
        raise RunBusy("another run is in progress; nothing was done") from None


def _locked_run(
    chain: Chain,
    targets: Sequence[str],
    start: StartCommand,
    inventory: Callable[[], guard.Inventory],
    client: CalderaClient,
    state_dir: Path,
    records_dir: Path,
    limits: Limits,
    notice: Callable[[str], None] | None,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    run_id: str | None,
) -> RunResult:
    t0 = datetime.fromtimestamp(clock(), UTC)
    rid = run_id or f"ex-{t0:%Y%m%dT%H%M%SZ}-{secrets.token_hex(2)}"
    group = f"hnx-exercise-{rid}"
    st = _State()
    journal: dict[str, Any] = {
        "run_id": rid,
        "group": group,
        "operation_id": "",
        "adversary_id": "",
        "abilities": [],
        "moved": [],
        "started": False,
    }
    warnings: list[str] = []
    cleanup_errors: list[str] = []

    def tell(text: str) -> None:
        if notice is None:
            return
        try:
            notice(text)
        except Exception as exc:  # a notice must never stop the run or its cleanup
            warnings.append(f"notice not sent: {type(exc).__name__}")

    try:
        try:
            _go(
                chain,
                targets,
                start,
                inventory,
                client,
                state_dir,
                limits,
                tell,
                clock,
                sleep,
                rid,
                group,
                st,
                journal,
                t0,
            )
        except guard.TargetRefused as exc:
            st.status, st.guard_state = "refused", "refused"
            st.reasons = [str(r) for r in exc.reasons]
        except _Mismatch as exc:
            st.status, st.guard_state = "refused", "refused"
            st.reasons = [f"mismatch between the plan and the server: {exc}"]
        except (RunFailed, CalderaError) as exc:
            st.status = "failed"
            st.reasons.append(str(exc))
            if st.guard_state != "passed":
                st.guard_state = "refused"
                st.reasons.insert(0, "the guard could not complete")
        except KeyboardInterrupt:
            st.status, st.interrupted = "stopped", True
            st.reasons.append("interrupted")
    finally:
        cleanup_errors = st.notes + _teardown(client, journal, limits, clock, sleep)
        if cleanup_errors:
            _write_journal(state_dir, journal)
        else:
            (state_dir / _JOURNAL).unlink(missing_ok=True)
        (state_dir / _STOP).unlink(missing_ok=True)
    end = datetime.fromtimestamp(clock(), UTC)
    record = RunRecord(
        run_id=rid,
        chain_id=chain.id,
        chain_sha256=_chain_sha(chain),
        caldera_version=st.version,
        caldera_operation_id=st.op_id,
        started_by=start.by,
        started_at=t0,
        finished_at=st.finished_at or end,
        targets=tuple(targets),
        guard=st.guard_state,
        guard_reasons=tuple(st.reasons),
        status=st.status,
        steps_planned=len(chain.steps) * max(len(targets), 0),
        steps=st.steps,
    )
    path = records_dir / f"{rid}.json"
    write_record(record, path)
    if st.planned:
        hosts = ", ".join(t.host for t in st.planned)
        tell(f"exercise {rid} ended ({st.status}) on {hosts}; started by {start.by}")
    if st.interrupted:
        raise KeyboardInterrupt
    return RunResult(record, path, tuple(cleanup_errors), tuple(warnings))


def _go(
    chain: Chain,
    targets: Sequence[str],
    start: StartCommand,
    inventory: Callable[[], guard.Inventory],
    client: CalderaClient,
    state_dir: Path,
    limits: Limits,
    tell: Callable[[str], None],
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    rid: str,
    group: str,
    st: _State,
    journal: dict[str, Any],
    t0: datetime,
) -> None:
    p = plan(chain, targets, inventory, client, limits)  # 1st guard; reads only
    st.guard_state, st.version, st.planned = "passed", p.caldera_version, p.targets
    # -- create (the journal is written before each thing exists, so a crash can be cleaned)
    _write_journal(state_dir, journal)
    for t in p.targets:
        journal["moved"].append([t.paw, t.group_before])
        _write_journal(state_dir, journal)
        client.set_agent_group(t.paw, group)
    for own in chain.abilities:
        journal["abilities"].append(own.id)
        _write_journal(state_dir, journal)
        client.put_ability(_ability_doc(own))
    order = [s.ability_id for s in chain.steps]
    adversary_id = str(uuid.uuid4())
    journal["adversary_id"] = adversary_id
    _write_journal(state_dir, journal)
    client.create_adversary(
        {
            "adversary_id": adversary_id,
            "name": f"hnx {chain.id} {rid}",
            "description": f"exercise run {rid}",
            "atomic_ordering": order,
            "objective": DEFAULT_OBJECTIVE,
        }
    )
    op = client.create_operation(
        {
            "name": f"hnx-{rid}",
            "adversary": {"adversary_id": adversary_id},
            "group": group,
            "planner": {"id": ATOMIC_PLANNER},
            "state": "paused",
            "autonomous": 1,
            "auto_close": True,
            "obfuscator": "plain-text",
            "jitter": "2/8",
            "visibility": 51,
            "use_learning_parsers": False,
        }
    )
    op_id = str(op["id"])
    journal["operation_id"], st.op_id = op_id, op_id
    _write_journal(state_dir, journal)
    # -- guard again, on what is really there
    _recheck(targets, inventory, client, p, group, op_id, adversary_id, order)
    if (state_dir / _STOP).exists():
        st.status, st.reasons = "stopped", ["a stop was requested before the start"]
        return
    # -- start
    client.set_operation_state(op_id, "running")
    journal["started"] = True
    _write_journal(state_dir, journal)
    started = clock()
    until = t0 + timedelta(minutes=limits.max_minutes)
    tell(
        f"exercise {rid} started by {start.by} on "
        f"{', '.join(t.host for t in p.targets)}; no later than {until:%H:%MZ}"
    )
    st.status = _poll(client, op_id, p, chain, limits, state_dir, clock, sleep, started, st)
    st.finished_at = datetime.fromtimestamp(clock(), UTC)
    # -- stop the operation, let the server's own cleanup run, then read the final links
    if not journal.get("finish_sent"):
        client.set_operation_state(op_id, "finished")
        journal["finish_sent"] = True
    journal["settle_done"] = True
    _settle(client, op_id, limits, clock, sleep, st.notes)
    try:
        st.steps = _steps(chain, p.targets, client.operation_links(op_id))
    except CalderaError as exc:
        st.reasons.append(f"the final links could not be read: {exc}")


def _recheck(
    targets: Sequence[str],
    inventory: Callable[[], guard.Inventory],
    client: CalderaClient,
    p: Plan,
    group: str,
    op_id: str,
    adversary_id: str,
    order: list[str],
) -> None:
    inv = inventory()
    raw = client.agents()
    chosen = _chosen(targets, inv)
    in_group = [a for a in raw if a.get("group") == group]
    guard.assert_targets(
        list(targets), inv, _guard_agents(raw, inv, chosen, lambda a: a.get("group") == group)
    )
    if sorted(str(a.get("paw")) for a in in_group) != sorted(t.paw for t in p.targets):
        raise _Mismatch("the agents in the run's group are not the planned agents")
    op = client.operation(op_id)
    if op.get("state") != "paused":
        raise _Mismatch(f"the operation is {op.get('state')!r}, not paused")
    if op.get("group") != group:
        raise _Mismatch("the operation is on another group")
    adversary = op.get("adversary") or {}
    if adversary.get("adversary_id") != adversary_id:
        raise _Mismatch("the operation has another adversary")
    if "atomic_ordering" in adversary and list(adversary["atomic_ordering"]) != order:
        raise _Mismatch("the adversary's abilities are not the chain's")


def _poll(
    client: CalderaClient,
    op_id: str,
    p: Plan,
    chain: Chain,
    limits: Limits,
    state_dir: Path,
    clock: Callable[[], float],
    sleep: Callable[[float], None],
    started: float,
    st: _State,
) -> str:
    planned_ids = {s.ability_id for s in chain.steps}
    expected = len(chain.steps) * len(p.targets)
    while True:
        if (state_dir / _STOP).exists():
            st.reasons.append("a stop was requested")
            return "stopped"
        op = client.operation(op_id)
        links = [x for x in client.operation_links(op_id) if not x.get("cleanup")]
        if any((x.get("ability") or {}).get("ability_id") not in planned_ids for x in links):
            st.reasons.append("the server ran an ability that is not in the chain")
            return "failed"
        per_paw: dict[str, int] = {}
        for x in links:
            per_paw[str(x.get("paw"))] = per_paw.get(str(x.get("paw")), 0) + 1
        if any(n > limits.max_steps for n in per_paw.values()):
            st.reasons.append("the step limit was reached")
            return "stopped"
        done = sum(1 for x in links if _status(x) in _DONE)
        if op.get("state") in _FINISHED_STATES or done >= expected:
            return "finished"
        if clock() - started >= limits.max_minutes * 60:
            st.reasons.append("the time limit was reached")
            return "timed_out"
        sleep(limits.poll_seconds)


# -- stop ----------------------------------------------------------------------------------------


def stop(
    state_dir: str | Path,
    client: CalderaClient,
    *,
    limits: Limits = DEFAULT_LIMITS,
    clock: Callable[[], float] = time.time,
    sleep: Callable[[float], None] = time.sleep,
) -> StopResult:
    """Stop the run in progress (it stops at its next look and cleans up), or, when no run is
    alive, clean what a run that died left behind."""
    state = Path(state_dir)
    if not state.is_dir():
        return StopResult("nothing")
    try:
        with file_lock(state / _LOCK, timeout=0):
            journal = _read_journal(state)
            if journal is None:
                return StopResult("nothing")
            if journal.get("unreadable"):
                return StopResult(
                    "cleaned", ("the journal cannot be read; clean the server by hand",)
                )
            errors = _teardown(client, journal, limits, clock, sleep)
            if errors:
                _write_journal(state, journal)
            else:
                (state / _JOURNAL).unlink(missing_ok=True)
            return StopResult("cleaned", tuple(errors))
    except StateLockBusy:
        atomic_write_text(state / _STOP, "stop\n")
        return StopResult("requested")
