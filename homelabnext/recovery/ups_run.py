# SPDX-License-Identifier: Apache-2.0
"""What one host does when its UPS runs on battery (ADR-0042 decision 9).  It acts on itself
only: it reads its part of the plan (:mod:`.ups_plan`) and its UPS's state, and nothing else.

**Dry run is the default.**  Without ``"act": true`` in its settings the runner writes what it
would do and builds nothing that could stop the machine.

Triggers, each of which must hold on two polls, and none of which counts while on line:

* on battery for ``on_battery_s``;
* ``battery.runtime`` under ``runtime_below_s``, **if the number is evidence**: on battery it
  has counted down twice (the step away from the value read on line is not one of them), has
  moved within the last ``stale_polls`` polls and is not what it read on line;
* the low-battery flag (``LB``), **unless the charge contradicts it**: a reported
  ``battery.charge`` above ``battery.charge.low`` (30 when the unit names none);
* the monitor's forced shutdown (``FSD``).

Some units report a fixed nominal runtime while the battery lasts much longer, and raise ``LB``
from it.  What is not evidence is said in the log once.  During a self-test (``CAL``, ``TEST``)
only ``FSD`` counts.

A missing variable is unknown, never zero.  A poll that fails or cannot be read is not a
trigger, with one exception: once on battery has been read on two polls, the time on battery
goes on counting while upsd cannot be read.  One readable on-line reading clears the counts and
stops a shutdown under way, saying what was already done.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any, Protocol

from homelabnext._http import is_loopback
from homelabnext._secretfile import SecretFileError, read_secret_file
from homelabnext.status import nut
from homelabnext.status.mapping import MappingError

from . import ups_plan

#: polls in a row a trigger must hold
CONFIRM = 2
#: the charge under which ``LB`` is believed when the unit names no ``battery.charge.low``
CHARGE_LOW = 30
_TOO_LONG = "on battery too long"
BACK = (
    "Stop files, if any were created, keep the agents stopped until a person removes them. A "
    "host that halted while the UPS never dropped its output does not come back by itself: "
    "power it on."
)


class LoginRefused(Exception):
    """upsd will not let this user log in: a set-up fault, never a quiet "unreadable"."""


@dataclasses.dataclass(frozen=True)
class Settings:
    on_battery_s: float = 600
    runtime_below_s: float = 300
    stale_polls: int = 24
    poll_s: float = 5
    wave_wait_s: float = 60
    guest_stop_wait_s: float = 30
    monitor_wait_s: float = 300


@dataclasses.dataclass(frozen=True)
class Reading:
    on_battery: bool
    flags: frozenset[str]
    runtime: float | None  # None: the UPS does not say
    charge: float | None = None
    charge_low: float | None = None

    @property
    def testing(self) -> bool:
        return bool(self.flags & {"CAL", "TEST"})

    @property
    def low_battery(self) -> bool:
        """``LB`` that the reported charge does not contradict."""
        if "LB" not in self.flags or self.testing:
            return False
        low = CHARGE_LOW if self.charge_low is None else self.charge_low
        return self.charge is None or self.charge <= low


def _number(var: Mapping[str, str], key: str) -> float | None:
    try:
        value = float(var[key])
    except (KeyError, ValueError):
        return None
    return value if 0 <= value < float("inf") else None


def reading(var: Mapping[str, str]) -> Reading | None:
    """``LIST VAR`` -> what the triggers judge, or None when the status says nothing about
    where the power comes from.  On line wins over on battery."""
    flags = frozenset(f.upper() for f in (var.get("ups.status") or "").split())
    if "OL" not in flags and "OB" not in flags:
        return None
    return Reading(
        "OL" not in flags,
        flags,
        _number(var, "battery.runtime"),
        _number(var, "battery.charge"),
        _number(var, "battery.charge.low"),
    )


class Watch:
    """The debounce over readings.  :meth:`poll` returns why to shut down, or None."""

    def __init__(self, settings: Settings, log: Callable[[str], None]):
        self.s, self.log = settings, log
        self.line_runtime: float | None = None
        self.failed = 0
        self.low_battery = False
        self._clear()

    def _clear(self) -> None:
        self.since: float | None = None
        #: readable on-battery polls since then
        self.seen = 0
        self.counts: dict[str, int] = {}
        self.low_battery = False
        self._said: set[str] = set()
        self._forget_runtime()

    def _forget_runtime(self) -> None:
        self._runtime: float | None = None
        self._drops = 0
        self._same = 0

    def _once(self, what: str, line: str) -> None:
        if what not in self._said:
            self._said.add(what)
            self.log(line)

    def poll(self, r: Reading | None, now: float) -> str | None:
        if r is None:
            return self._unread(now)
        self.failed = 0
        if not r.on_battery:
            if self.since is not None:
                self.log(f"line power is back: the counts start again. {BACK}")
            self._clear()
            self.line_runtime = r.runtime
            return None
        self.low_battery = r.low_battery
        if r.testing:
            self.since, self.seen = None, 0
            self._forget_runtime()
            self._once("test", "self-test: only the monitor's forced shutdown counts")
        else:
            if self.since is None:
                self.since = now
                self.log("on battery")
            self.seen += 1
            if "LB" in r.flags and not r.low_battery:
                self._once(
                    "lb",
                    f"LB with battery.charge {r.charge:g} above its low mark: not evidence; "
                    "waiting on the time on battery",
                )
        held = {
            _TOO_LONG: self.since is not None and now - self.since >= self.s.on_battery_s,
            "runtime below the threshold": not r.testing and self._runtime_low(r.runtime),
            "low battery": self.low_battery,
            "forced shutdown from the monitor": "FSD" in r.flags,
        }
        for why, holds in held.items():
            self.counts[why] = self.counts.get(why, 0) + 1 if holds else 0
        return next((why for why in held if self.counts[why] >= CONFIRM), None)

    def _unread(self, now: float) -> str | None:
        self.failed += 1
        running = self.since is not None and self.seen >= CONFIRM
        if self.failed == 1 or self.failed % 12 == 0:
            clock = "the time on battery goes on" if running else "nothing is counted from it"
            self.log(f"the UPS could not be read ({self.failed} polls): {clock}")
        if not running or now - self.since < self.s.on_battery_s:
            return None
        self.counts[_TOO_LONG] = self.counts.get(_TOO_LONG, 0) + 1
        return _TOO_LONG if self.counts[_TOO_LONG] >= CONFIRM else None

    def _runtime_low(self, value: float | None) -> bool:
        if value is None:
            return False
        if self._runtime is not None and value != self._runtime:
            if value < self._runtime and self._runtime != self.line_runtime:
                self._drops += 1
            self._same = 0
        else:
            self._same += 1
        self._runtime = value
        live = self._drops >= 2 and self._same < self.s.stale_polls and value != self.line_runtime
        low = value < self.s.runtime_below_s
        if not live and (low or self._same >= self.s.stale_polls):
            self._once(
                "runtime",
                f"battery.runtime {value:g} has not counted down on battery: not evidence; "
                "waiting on the time on battery and the low-battery flag",
            )
        return live and low


class Commands(Protocol):
    """What acting means.  Built only when the settings say ``act``."""

    def stop_file(self, path: str) -> None: ...

    def guests(self) -> bool | None:
        """Stop the guests; False when there is no command for it (the host's shutdown does)."""

    def halt(self) -> None: ...


class SystemCommands:
    def __init__(self, halt: Sequence[str], guests: Sequence[str]):
        self._halt, self._guests = list(halt), list(guests)

    def stop_file(self, path: str) -> None:
        """Present means stopped; an existing one is left as it is."""
        p = Path(path)
        p.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
        except FileExistsError:
            return
        os.close(fd)

    def guests(self) -> bool:
        if not self._guests:
            return False
        subprocess.run(self._guests, check=True, timeout=900)
        return True

    def halt(self) -> None:
        subprocess.run(self._halt, check=True, timeout=60)


class Runner:
    """One host's steps.  ``read``: a poll of the UPS (None: not readable); ``others``: how
    many other hosts are still logged in to upsd (None: unknown); ``commands``: None is a dry
    run."""

    def __init__(
        self,
        entry: Mapping[str, Any],
        settings: Settings,
        *,
        read: Callable[[], Reading | None],
        others: Callable[[], int | None],
        commands: Commands | None,
        log: Callable[[str], None],
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.entry, self.s = entry, settings
        self.read, self.others, self.commands = read, others, commands
        self.log, self.clock, self.sleep = log, clock, sleep
        self.watch = Watch(settings, log)

    def step_once(self) -> str | None:
        """Poll, and shut down when a trigger holds: ``"done"``, ``"aborted"``, ``"failed"``,
        or None when nothing was triggered."""
        why = self.watch.poll(self.read(), self.clock())
        if why is None:
            return None
        mode = "" if self.commands else " (dry run: nothing is done)"
        self.log(f"shutting down: {why}{mode}")
        return self._shut_down()

    def run(self) -> int:
        while True:
            outcome = self.step_once()
            if outcome == "failed":
                return 1
            if outcome == "done" and self.commands and self._halts():
                # the host is going down: stay logged in until systemd stops this unit, after
                # the guests, so the monitor goes on waiting for this host
                while True:
                    self.read()
                    self.sleep(self.s.poll_s)
            if outcome == "done":
                self.log("done: watching again once line power returns")
                while (r := self.read()) is None or r.on_battery:
                    self.sleep(self.s.poll_s)
                self.watch.poll(r, self.clock())
            self.sleep(self.s.poll_s)

    def _halts(self) -> bool:
        return any(step["do"] == "self" for step in self.entry["steps"])

    def _power_back(self) -> bool:
        r = self.read()
        if r is None:
            return False  # not readable is not line power
        if r.on_battery:
            self.watch.low_battery = r.low_battery
            return False
        self.watch.poll(r, self.clock())
        return True

    def _wait(self, seconds: float, done: Callable[[], bool] | None = None) -> bool:
        """Wait up to ``seconds`` (less when ``done``), polling; False when line power
        returned.  A low battery ends a timed wait, but not the monitor's wait for the other
        hosts: they read their trigger from its upsd."""
        end = self.clock() + seconds
        while self.clock() < end and not (done and done()):
            if done is None and self.watch.low_battery:
                self.log("low battery: not waiting")
                return True
            self.sleep(min(self.s.poll_s, end - self.clock()))
            if self._power_back():
                return False
        return True

    def _shut_down(self) -> str:
        done: list[str] = []
        steps = self.entry["steps"]
        for i, step in enumerate(steps):
            left = ", ".join(s["do"] for s in steps[i:])
            # the stop files come first and at once; every later step looks at the power again
            if step["do"] != "stop-files" and self._power_back():
                return self._abort(done, left)
            kind = step["do"]
            if kind == "stop-files":
                for path in step["paths"]:
                    done.append(self._do(f"create {path}", "stop_file", path))
            elif kind == "wait-secondaries":
                if not self._wait(self.s.monitor_wait_s, lambda: self.others() == 0):
                    return self._abort(done, left)
                done.append(f"waited for the other hosts (still logged in: {self.others()})")
            elif kind == "wait":
                seconds = step["wave"] * self.s.wave_wait_s
                if step["for_guest_stop_files"]:
                    seconds += self.s.guest_stop_wait_s
                if not self._wait(seconds):
                    return self._abort(done, left)
            elif kind == "guests":
                done.append(self._do("stop the guests", "guests"))
            elif kind == "self":
                said = self._do("shut down this host", "halt")
                if said.startswith("FAILED"):
                    return "failed"
                done.append(said)
            else:
                raise ups_plan.PlanError(f"the plan has a step this runner does not know: {kind!r}")
        self.log("done: " + "; ".join(done))
        return "done"

    def _do(self, what: str, command: str, *args: str) -> str:
        if self.commands is None:
            self.log(f"would {what}")
            return f"would {what}"
        try:
            did = getattr(self.commands, command)(*args)
        except (OSError, subprocess.SubprocessError) as exc:
            # the power is still going: say it and go on to the next step
            self.log(f"FAILED to {what}: {exc}")
            return f"FAILED to {what}"
        if did is False:
            what = "left the guests to the host's own shutdown"
        self.log(what)
        return what

    def _abort(self, done: list[str], left: str) -> str:
        self.log(
            "line power is back: stopped. Already done: "
            f"{'; '.join(done) or 'nothing'}. Not done: {left}. {BACK} Nothing is started "
            "again by itself."
        )
        return "aborted"


# ---------------------------------------------------------------- upsd
class UpsdLink:
    """One held connection to upsd: TLS (but to loopback), the host's own user, and for a
    secondary a ``LOGIN``, so the monitor can see who is still up."""

    def __init__(
        self,
        server: str,
        ups: str,
        user: str,
        password: str,
        *,
        login: bool,
        ca_file: str | None = None,
        timeout: float = 4,
    ):
        host, _, port = server.partition(":")
        self.host, self.port = host, int(port or nut.DEFAULT_PORT)
        self.ups, self.user, self.password = ups, user, password
        self.login, self.ca_file, self.timeout = login, ca_file, timeout
        self._session: nut.NutSession | None = None
        self._logged_in = False

    def _log_in(self, session: nut.NutSession) -> None:
        try:
            reply = session.command("LOGIN", self.ups)
        except nut.NutError as exc:
            reply = [exc.code]
        if reply != ["OK"]:
            raise LoginRefused(
                f"upsd {self.host} refuses the login of {self.user!r} to {self.ups!r} "
                f"({' '.join(reply)}): the monitor cannot wait for this host"
            )
        self._logged_in = True

    def _open(self) -> nut.NutSession:
        if self._session is None:
            session = nut.NutSession(self.host, self.port, self.timeout)
            try:
                if not is_loopback(self.host):
                    import ssl

                    context = ssl.create_default_context(cafile=self.ca_file)
                    context.minimum_version = ssl.TLSVersion.TLSv1_2
                    session.starttls(context)
                session.login(self.user, self.password)
                if self.login:
                    self._log_in(session)
            except BaseException:
                session.close()
                raise
            self._session = session
        self._session.renew(self.timeout)
        return self._session

    def _ask(self, ask: Callable[[nut.NutSession], Any]) -> Any:
        try:
            return ask(self._open())
        except LoginRefused as exc:
            # before any login it is a set-up fault and ends the runner; later, mid-outage,
            # the runner must not die on it
            if not self._logged_in:
                raise
            _log(str(exc))
            self.close()
            return None
        except (OSError, ValueError, MappingError, nut.NutError, TimeoutError):
            self.close()
            return None

    def read(self) -> Reading | None:
        var = self._ask(lambda s: s.list_var(self.ups))
        return None if var is None else reading(var)

    def others(self) -> int | None:
        """Hosts logged in from elsewhere (upsmon on the monitor itself is on loopback)."""
        lines = self._ask(lambda s: s.command("LIST", "CLIENT", self.ups))
        if lines is None:
            return None
        return sum(1 for w in map(nut.split_words, lines) if len(w) == 3 and not is_loopback(w[2]))

    def close(self) -> None:
        session, self._session = self._session, None
        if session is not None:
            session.close()


# ---------------------------------------------------------------- the command
_NUMBERS = {f.name for f in dataclasses.fields(Settings)}
_KEYS = _NUMBERS | {
    "host",
    "plan",
    "upsd",
    "user",
    "password_file",
    "ca_file",
    "act",
    "halt_command",
    "guests_command",
}


def load_config(path: str) -> tuple[dict[str, Any], Settings]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or set(doc) - _KEYS:
        raise ups_plan.PlanError(f"{path}: unknown settings")
    for key in ("host", "plan", "upsd", "user", "password_file"):
        if not isinstance(doc.get(key), str) or not doc[key]:
            raise ups_plan.PlanError(f"{path}: {key} is required")
    if not isinstance(doc.get("act", False), bool):
        raise ups_plan.PlanError(f"{path}: act is true or false")
    for key in ("halt_command", "guests_command"):
        value = doc.get(key, [])
        if not isinstance(value, list) or not all(isinstance(a, str) and a for a in value):
            raise ups_plan.PlanError(f"{path}: {key} is a list of arguments")
    for key in _NUMBERS & set(doc):
        v = doc[key]
        if isinstance(v, bool) or not isinstance(v, int | float) or v < 0:
            raise ups_plan.PlanError(f"{path}: {key} is a number, 0 or more")
    settings = Settings(**{k: doc[k] for k in _NUMBERS & set(doc)})
    if settings.poll_s <= 0 or settings.stale_polls < 1:
        raise ups_plan.PlanError(f"{path}: poll_s and stale_polls are above 0")
    return doc, settings


def commands_for(doc: Mapping[str, Any]) -> Commands | None:
    """None, a dry run, unless the settings say ``act: true``."""
    if doc.get("act") is not True:
        return None
    halt = doc.get("halt_command") or ["/sbin/shutdown", "-h", "+0"]
    return SystemCommands(halt, doc.get("guests_command") or [])


def _log(line: str) -> None:
    print(f"ups: {line}", flush=True)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(
        prog="hnx recovery ups run", description="This host's part of the UPS plan."
    )
    ap.add_argument("--config", required=True, help="the runner's settings (JSON)")
    ap.add_argument(
        "--check",
        action="store_true",
        help="read the UPS once and say whether this host is in the plan; do nothing else",
    )
    try:
        a = ap.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code or 0)
    try:
        doc, settings = load_config(a.config)
        plan = json.loads(Path(doc["plan"]).read_text(encoding="utf-8"))
        found = ups_plan.find(plan, doc["host"])
        if found is None:
            raise ups_plan.PlanError(f"{doc['host']} is in no UPS plan: nothing to do")
        ups, entry = found
        password = read_secret_file(doc["password_file"], "password_file", one_token=True)
        link = UpsdLink(
            doc["upsd"],
            ups["nut_name"],
            doc["user"],
            password,
            login=entry["role"] == "secondary",
            ca_file=doc.get("ca_file"),
        )
    except (ups_plan.PlanError, SecretFileError, OSError, ValueError, KeyError) as exc:
        print(f"hnx recovery ups run: {exc}", file=sys.stderr)
        return 2
    if a.check:
        try:
            r = link.read()
        except LoginRefused as exc:
            print(f"hnx recovery ups run: {exc}", file=sys.stderr)
            return 1
        finally:
            link.close()
        _log(f"{doc['host']}: {entry['role']} on {ups['id']}; UPS readable: {r is not None}")
        return 0 if r is not None else 1
    commands = commands_for(doc)
    _log(
        f"{doc['host']}: {entry['role']} on {ups['id']}; "
        + ("ACTING on a trigger" if commands else "dry run (act is off)")
    )
    runner = Runner(
        entry, settings, read=link.read, others=link.others, commands=commands, log=_log
    )
    try:
        return runner.run()
    except (ups_plan.PlanError, LoginRefused) as exc:
        print(f"hnx recovery ups run: {exc}", file=sys.stderr)
        return 2
    finally:
        link.close()
