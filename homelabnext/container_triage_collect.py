# SPDX-License-Identifier: Apache-2.0
"""Collect Docker facts for a crash-looping container and classify them, read-only.

:func:`triage_host` runs on the host where a container crash-loops.  It lists the host's
containers (``docker ps -a``), inspects them in one call (``docker inspect``), keeps the ones
that are restarting now or report ``unhealthy``, and those that restarted at least
``min_restarts`` times and either started within the last :data:`RECENT` or are down with a
non-zero exit code (given up, whenever that was).  Of those it leaves out a container that is not
running, never restarted and finished more than :data:`STOPPED_LONG` ago (Docker keeps marking such
a one ``unhealthy``), and counts them.  It reads a bounded tail of each remaining one's log (``docker logs
--tail``) and hands both to the deterministic classifier
(:func:`homelabnext.container_triage.diagnose_container`).  A log that cannot be read (a container
with logging switched off) costs that log only: its verdict comes from inspect alone and the
record says ``log_unreadable``.  It starts, stops, restarts and removes nothing: the only commands it builds are ``ps``, ``inspect`` and ``logs``, with
arguments in a list (never a shell), a time limit each and a byte limit on what it reads.

Nothing here takes text from an alert: a container name comes only from ``docker ps`` and must fit
a strict pattern.  Log text is untrusted (a container writes what it likes), so it only goes to
the classifier, which keeps matching lines and redacts credentials; the verdict never carries the
log tail itself.

The command prints ``{schema, left_out_long_stopped, verdicts}``; the second is the count above (0
when nothing was left out, and always 0 with ``--container``: a named container is diagnosed however
old).  A verdict is a record ``{schema, at, mode, host_label, container, diagnosis}``.  ``mode`` is
``shadow`` unless a caller says otherwise: the record is evidence for a promotion review, and
nothing reads it to act.  :func:`record_verdicts` appends records to a JSON-lines ledger.

Run it by hand: ``python -m homelabnext.container_triage_collect [--container NAME]
[--record LEDGER]`` prints the verdicts as JSON.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from homelabnext.container_triage import diagnose_container

SCHEMA = "homelabnext.container-triage.verdict/1"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
MIN_RESTARTS = 3
# RestartCount counts over the container's whole life; a loop is one that also started lately.
# The window is for a container that runs now; one that is down with a non-zero exit stays listed.
# The longer window of the alert this serves (ContainerRestartingRepeatedly: 3 restarts in 3 h).
RECENT = timedelta(hours=3)
# A container that stopped before this and never restarted is not part of a diagnosis of restarts.
STOPPED_LONG = timedelta(days=7)
LOG_LINES = 200
LOG_BYTES = 64 * 1024
MAX_CONTAINERS = 10
COMMAND_TIMEOUT_S = 30
MAX_OUTPUT_BYTES = 8 * 1024 * 1024

# argv -> (return code, stdout bytes); the seam tests replace
Runner = Callable[[Sequence[str], int], tuple[int, bytes]]


class CollectError(RuntimeError):
    """A docker call failed or answered something unreadable; nothing was classified."""


def run_command(argv: Sequence[str], timeout_s: int = COMMAND_TIMEOUT_S) -> tuple[int, bytes]:
    """Run one command without a shell and return its exit code and (bounded) stdout.

    stderr is merged into stdout, because ``docker logs`` writes the container's stderr to its
    own stderr and the classifier needs both.
    """
    try:
        proc = subprocess.run(
            list(argv),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise CollectError(f"{argv[0]} {argv[1] if len(argv) > 1 else ''}: {exc}") from exc
    return proc.returncode, proc.stdout[:MAX_OUTPUT_BYTES]


def _docker(runner: Runner, *args: str) -> bytes:
    code, out = runner(["docker", *args], COMMAND_TIMEOUT_S)
    if code != 0:
        raise CollectError(f"docker {args[0]} exited {code}")
    return out


def list_container_names(runner: Runner) -> list[str]:
    """Names of every container on the host, those that fit :data:`NAME_RE` only."""
    out = _docker(runner, "ps", "-a", "--format", "{{.Names}}")
    names = out.decode("utf-8", "replace").split()
    return sorted({n for n in names if NAME_RE.match(n)})


def _inspect(runner: Runner, names: Sequence[str]) -> list[Mapping[str, Any]]:
    if not names:
        return []
    out = _docker(runner, "inspect", *names)
    try:
        data = json.loads(out.decode("utf-8", "replace"))
    except ValueError as exc:
        raise CollectError("docker inspect did not answer JSON") from exc
    if not isinstance(data, list):
        raise CollectError("docker inspect did not answer a list")
    return [o for o in data if isinstance(o, Mapping)]


def _started_lately(state: Mapping[str, Any], now: datetime) -> bool:
    """Whether the current or last run began within :data:`RECENT`.  A start that cannot be read
    counts as lately: the container is then shown rather than left out."""
    try:
        return now - datetime.fromisoformat(state.get("StartedAt")) <= RECENT
    except (TypeError, ValueError):  # no time, or one without a zone
        return True


def is_candidate(
    obj: Mapping[str, Any], min_restarts: int = MIN_RESTARTS, now: datetime | None = None
) -> bool:
    """A container worth triaging: restarting now, unhealthy, or restarted often and then either
    started lately or down with a non-zero exit code (``on-failure:N`` that gave up)."""
    state = obj.get("State") if isinstance(obj.get("State"), Mapping) else {}
    if state.get("Restarting") is True:
        return True
    health = state.get("Health") if isinstance(state.get("Health"), Mapping) else {}
    if health.get("Status") == "unhealthy":
        return True
    count = obj.get("RestartCount")
    often = isinstance(count, int) and not isinstance(count, bool) and count >= min_restarts
    if not often:
        return False
    if state.get("Running") is not True and state.get("ExitCode") not in (0, None):
        return True
    return _started_lately(state, now or datetime.now(UTC))


def _stopped_long_ago(obj: Mapping[str, Any], now: datetime) -> bool:
    """Not running, never restarted and finished more than :data:`STOPPED_LONG` ago.  Anything that
    cannot be read, and Docker's zero time (never finished), says no: the container is shown."""
    state = obj.get("State") if isinstance(obj.get("State"), Mapping) else {}
    count = obj.get("RestartCount")
    if state.get("Running") is not False or type(count) is not int or count != 0:
        return False
    try:
        finished = datetime.fromisoformat(state.get("FinishedAt"))
        return finished.year > 1 and now - finished > STOPPED_LONG
    except (TypeError, ValueError):  # no time, or one without a zone
        return False


def read_log_tail(runner: Runner, name: str, lines: int = LOG_LINES) -> str:
    """The last ``lines`` lines of a container's log, cut to the last :data:`LOG_BYTES` bytes.

    A line the byte cut lands in is left out whole: its end alone may be a secret without the
    key or URL that would have marked it for redaction.
    """
    if not NAME_RE.match(name):
        raise CollectError("container name does not fit the allowed pattern")
    out = _docker(runner, "logs", "--tail", str(int(lines)), name)
    tail = out[-LOG_BYTES:]
    if len(out) > LOG_BYTES and out[-LOG_BYTES - 1 : -LOG_BYTES] != b"\n":
        tail = tail.partition(b"\n")[2]
    return tail.decode("utf-8", "replace")


def _restarts(obj: Mapping[str, Any]) -> int:
    count = obj.get("RestartCount")
    return count if isinstance(count, int) and not isinstance(count, bool) else 0


def triage_host(
    *,
    runner: Runner | None = None,
    only: str | None = None,
    min_restarts: int = MIN_RESTARTS,
    log_lines: int = LOG_LINES,
    max_containers: int = MAX_CONTAINERS,
    mode: str = "shadow",
    host_label: str | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
    counts: dict[str, int] | None = None,
) -> list[dict[str, Any]]:
    """Collect and classify every crash-looping container on this host; one record each.

    ``only`` names one container (it is classified even when it is not a candidate, so a person
    can ask about a stable one).  At most ``max_containers`` candidates are read, worst first.
    ``counts``, when given, gets ``left_out_long_stopped``: the candidates not diagnosed because
    they stopped long ago and never restarted.
    """
    runner = runner or run_command
    if only is not None:
        if not NAME_RE.match(only):
            raise CollectError("container name does not fit the allowed pattern")
        names = [only]
    else:
        names = list_container_names(runner)
    objects = _inspect(runner, names)
    moment = now()
    left_out = 0
    if only is None:
        candidates = [o for o in objects if is_candidate(o, min_restarts, moment)]
        objects = [o for o in candidates if not _stopped_long_ago(o, moment)]
        left_out = len(candidates) - len(objects)
    if counts is not None:
        counts["left_out_long_stopped"] = left_out
    objects.sort(key=_restarts, reverse=True)
    records = []
    stamp = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    for obj in objects[:max_containers]:
        name = str(obj.get("Name", "")).lstrip("/")
        if not NAME_RE.match(name):
            continue
        try:
            tail, unreadable = read_log_tail(runner, name, log_lines), False
        except CollectError:
            tail, unreadable = None, True  # not read is not the same as empty
        record = {
            "schema": SCHEMA,
            "at": stamp,
            "mode": mode,
            "host_label": host_label,
            "container": name,
            "diagnosis": diagnose_container(obj, tail),
        }
        if unreadable:
            record["log_unreadable"] = True
        records.append(record)
    return records


def record_verdicts(path: Path, records: Sequence[Mapping[str, Any]]) -> None:
    """Append one JSON line per verdict to the ledger (created 0600); nothing else is written."""
    if not records:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container", help="classify this one container whatever its restarts")
    parser.add_argument("--min-restarts", type=int, default=MIN_RESTARTS)
    parser.add_argument("--log-lines", type=int, default=LOG_LINES)
    parser.add_argument("--host-label", help="a label for the records (not read from the host)")
    parser.add_argument("--record", type=Path, help="append the verdicts to this JSON-lines file")
    args = parser.parse_args(argv)
    counts: dict[str, int] = {}
    try:
        records = triage_host(
            only=args.container,
            min_restarts=args.min_restarts,
            log_lines=max(1, min(args.log_lines, 2000)),
            host_label=args.host_label,
            counts=counts,
        )
        if args.record:
            record_verdicts(args.record, records)
    except CollectError as exc:
        print(f"container-triage-collect: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"schema": SCHEMA, **counts, "verdicts": records}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
