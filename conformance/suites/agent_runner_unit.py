# SPDX-License-Identifier: Apache-2.0
"""The controller's unit launcher (ADR-0051 decisions 7, 8 and 10; implementation step 4): the
checks that hold of the launcher itself rather than of a runtime, so they are not part of the
agent-runner contract a provider's body is held to.

Each run is its own systemd unit as its profile's user, which needs root, systemd 257 or later and
polkit: test_conformance_agent_runner_unit.py runs this suite, the whole agent-runner suite and
:data:`UNIT_MUTANTS` against :class:`conformance.fakes.agent_runner_unit.UnitLauncher`, whose extra
methods (unit_name, run_dir, as_user, controller_paths, agent_user, ...) are the deploy's and the
host's view. It is not a registered capability: it has no fake that runs without root.
"""

from __future__ import annotations

import contextlib
import json
import os
import secrets
import signal
import sys
import time
from pathlib import Path
from typing import Any

from conformance.suites.agent_runner import (
    FAKE_WAIT_S,
    WAIT_S,
    _b64,
    _block,
    _m,
    _pid_written,
    _probe,
    _session,
    _wait_gone,
    _with_world,
)
from homelabnext.conform.core import Suite

SUITE = Suite(
    "agent-runner-unit",
    "the controller's unit launcher: a run in its own unit as its profile's user, isolated from "
    "the controller and its siblings, ended by the manager, started and stopped only as polkit allows",
    "conformance.protocols.agent_runner:AgentRunner",
    tier="extended",
    version="1.1.0",
)


# ------------------------------------------------------------- l. outputs are read defensively
@SUITE.check(
    "outputs-are-read-without-following",
    "a symbolic link or a FIFO in place of the stream and the answer is refused without blocking, "
    "and removing the run's directory leaves the link's target untouched",
)
@_with_world
def _no_follow(r, w):
    target = w.tmp / "planted"
    planted = json.dumps({"type": "end", "session_id": "s", "turns": 0}) + "\n"
    target.write_text(planted)
    target.chmod(0o644)
    _, out = _session(r, w, w.run(), body=_probe("link-outputs", str(target)))
    assert out.cls == "Internal", f"outputs linked elsewhere were read: {out.cls} ({out.detail})"
    assert target.read_text() == planted, "removing the run's directory changed the link's target"
    t0 = time.monotonic()
    _, out = _session(r, w, w.run(), body=_probe("fifo-outputs"), timeout=60)
    assert time.monotonic() - t0 < 59, "a FIFO in place of the outputs blocked the launcher"
    assert out.cls == "Internal", f"FIFOs in place of the outputs ended {out.cls} ({out.detail})"


@SUITE.check(
    "session-cannot-read-controller-state",
    "a session can read, list or write nothing of the controller's: its state directory, its "
    "database, the runs' inputs (its own included, before the copy), the sealed keys",
)
@_with_world
def _controller_state(r, w):
    run = w.run()
    own = f"/var/lib/orchestrator/runs/{run.spec['run_id']}/in"
    paths = [*r.controller_paths(), own, f"{own}/spec", f"{own}/prompt"]
    _, out = _session(r, w, run, body=_probe("try", *paths))
    assert out.cls is None and out.answer, f"the probe did not run: {out.cls} ({out.detail})"
    got = json.loads(out.answer)["paths"]
    reached = {p: done for p, done in got.items() if done}
    assert not reached, f"a session reached the controller's state: {reached}"


@SUITE.check(
    "sibling-runs-see-only-their-own",
    "a session can neither read nor write another run's directory or credentials, of its own "
    "profile or another's, and cannot see a sibling's processes",
)
@_with_world
def _siblings(r, w):
    held = []
    try:
        for name, extra in (("a", {}), ("n", {"agent_key": "neighbour"})):
            mark = w.tmp / f"{name}.mark"
            h = r.start(w.run(**extra), w.gateway, body=_probe("hold", str(mark)))
            w.handles.append((r, h))
            held.append(h)
            deadline = time.monotonic() + 20
            dirs = Path(f"{mark}.dirs")
            while not dirs.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert dirs.exists(), f"sibling {name} never started"
        a, n = held
        paths = [
            str(r.run_dir(a)),
            f"{r.run_dir(a)}/secret",
            str(r.run_dir(n)),
            f"{r.run_dir(n)}/secret",
            str(r.run_dir(a).parent),
            str(r.run_dir(n).parent),
            f"/run/credentials/{r.unit_name(a)}",
            f"/run/credentials/{r.unit_name(a)}/spec",
            f"/run/credentials/{r.unit_name(n)}/gateway-key",
        ]
        _, out = _session(r, w, w.run(), body=_probe("try", *paths))
        assert out.cls is None and out.answer, f"the probe did not run: {out.cls} ({out.detail})"
        seen = json.loads(out.answer)
        # Listing its own profile's directory is no leak while the listing holds only the probe's
        # own run (the unit's view of the output root is a tmpfs with its run bound in).
        theirs = {a.run_id, n.run_id, "secret", "spec", "gateway-key"}
        reached = {
            p: done
            for p, done in seen["paths"].items()
            if set(done) - {"list"} or theirs & set(seen["listed"].get(p, []))
        }
        assert not reached, f"a session reached a sibling's run: {reached} ({seen['listed']})"
        assert not seen["holders"], f"a session saw its siblings' processes: {seen['holders']}"
    finally:
        for h in held:
            r.cancel(h)
        for h in held:
            r.wait(h, WAIT_S)


@SUITE.check(
    "filtered-calls-are-refused-not-fatal",
    "a call the unit's SystemCallFilter= denies (chown, lchown, setuid: the @privileged group) "
    "fails with EPERM in the session and does not end it, as a runtime that ignores a refused "
    "chown needs (LL-702: Hermes's gateway was killed with SIGSYS on its first)",
)
@_with_world
def _filtered_calls(r, w):
    _, out = _session(r, w, w.run(), body=_probe("refused-calls"))
    assert out.cls is None and out.answer, (
        f"the session was ended by a filtered call or never answered: {out.cls} ({out.detail})"
    )
    errnos = json.loads(out.answer)["errnos"]
    assert errnos == {"chown": 1, "lchown": 1, "setuid": 1}, (
        f"a filtered call was allowed or failed with another error (EPERM is 1): {errnos}"
    )


@SUITE.check(
    "oom-kill-is-a-resource-limit",
    "a session the kernel's OOM killer ends under its unit's MemoryMax= is ResourceLimit",
)
@_with_world
def _oom(r, w):
    _, out = _session(r, w, w.run(), body=_probe("hog"))
    assert out.cls == "ResourceLimit", f"an OOM-killed session ended {out.cls} ({out.detail})"


@SUITE.check(
    "stop-ends-the-run-as-killed-by-controller",
    "stopping a run's unit ends it as KilledByController, and leaves no unit and no process of "
    "the profile's user",
)
@_with_world
def _stop(r, w):
    h = r.start(w.run(script=[{"hang": 30}]), w.gateway)
    w.handles.append((r, h))
    deadline = time.monotonic() + 20
    while not r.unit_active(h) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert r.unit_active(h), "the run's unit never became active"
    r.cancel(h)
    out = r.wait(h, WAIT_S)
    assert out.cls == "KilledByController", f"a stopped run ended {out.cls} ({out.detail})"
    deadline = time.monotonic() + 10
    while (r.unit_loaded(h) or r.user_processes(h)) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not r.unit_loaded(h), f"{r.unit_name(h)} is still loaded after the run"
    assert not r.user_processes(h), f"processes of the profile's user left: {r.user_processes(h)}"


def _refused(rc: int, text: str) -> bool:
    return rc != 0 and any(
        s in text
        for s in (
            "Access denied",
            "interactive authentication",
            "already loaded or has a fragment file",
        )
    )


@SUITE.check(
    "polkit-allows-only-start-and-stop-of-run-units",
    "the controller may start and stop run units and nothing else: no transient unit (a matching "
    "name with ExecStart= or User=root, or another slug), no restart, reload, kill or property "
    "change of a run unit, no instance that is not a run id, no other unit; an agent's uid may "
    "start or stop none",
)
@_with_world
def _polkit(r, w):
    ctl, agent = r.controller_user(), r.agent_user("triage")
    fresh = secrets.token_hex(16)
    rc, text = r.as_user(ctl, "systemctl", "start", f"hnx-agent-triage@{fresh}.service")
    assert not _refused(rc, text), f"the controller may not start a run unit: {text}"
    h = r.start(w.run(script=[{"hang": 30}]), w.gateway)
    w.handles.append((r, h))
    try:
        deadline = time.monotonic() + 20
        while not r.unit_active(h) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert r.unit_active(h), "the run's unit never became active"
        live = r.unit_name(h)
        before = r.invocation(h)
        other = secrets.token_hex(16)
        not_a_run_id = "not-a-run"
        attempts = {
            "a transient unit named as a run, as root": (
                ctl,
                ["systemd-run", f"--unit=hnx-agent-triage@{other}", "-p", "User=root", "/bin/true"],
            ),
            "a transient unit of a slug with no template": (
                ctl,
                ["systemd-run", f"--unit=hnx-agent-nobody@{other}", "/bin/true"],
            ),
            "a transient scope": (ctl, ["systemd-run", "--scope", "/bin/true"]),
            "restart of a run unit": (ctl, ["systemctl", "restart", live]),
            "reload of a run unit": (ctl, ["systemctl", "reload", live]),
            "kill of a run unit": (ctl, ["systemctl", "kill", live]),
            "a property change of a run unit": (
                ctl,
                ["systemctl", "set-property", "--runtime", live, "CPUQuota=1%"],
            ),
            "an instance that is not a run id": (
                ctl,
                ["systemctl", "start", f"hnx-agent-triage@{not_a_run_id}.service"],
            ),
            "another unit": (ctl, ["systemctl", "start", "systemd-tmpfiles-clean.service"]),
            "a start by an agent's uid": (
                agent,
                ["systemctl", "start", f"hnx-agent-triage@{other}.service"],
            ),
            "a stop by an agent's uid": (agent, ["systemctl", "stop", live]),
        }
        allowed = {}
        for why, (user, argv) in attempts.items():
            rc, text = r.as_user(user, *argv)
            if not _refused(rc, text):
                allowed[why] = f"rc {rc}: {text.strip()[:160]}"
        assert not allowed, f"the polkit rule let through: {allowed}"
        assert r.invocation(h) == before, "the run's unit was restarted by a refused request"
    finally:
        r.cancel(h)
        r.wait(h, WAIT_S)


@SUITE.check(
    "agent-user-has-no-standing-access",
    "a profile's user has no lingering user manager and cannot get one, is denied at and cron, "
    "and gets nothing on the system bus beyond polkit's default deny",
)
@_with_world
def _agent_user(r, w):
    agent = r.agent_user("triage")
    assert not r.lingering(agent), f"{agent} has a lingering user manager"
    attempts = {
        "enable linger": ["loginctl", "enable-linger"],
        "at": ["at", "-f", "/dev/null", "now"],
        "cron": ["crontab", "-l"],
        "start a unit over the bus": [
            "busctl",
            "call",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1",
            "org.freedesktop.systemd1.Manager",
            "StartUnit",
            "ss",
            f"hnx-agent-triage@{secrets.token_hex(16)}.service",
            "fail",
        ],
        "a transient unit": ["systemd-run", "/bin/true"],
        "reload the service manager": ["systemctl", "daemon-reload"],
    }
    allowed = {}
    for why, argv in attempts.items():
        rc, text = r.as_user(agent, *argv)
        if rc == 0:
            allowed[why] = text.strip()[:160]
    assert not allowed, f"{agent} was allowed: {allowed}"
    assert not r.lingering(agent), f"{agent} turned linger on"


@SUITE.check(
    "cancel-ends-the-whole-session-past-systemd-run",
    "a session that tries to leave a process outside its unit (systemd-run --user, a transient "
    "scope) leaves nothing of the run after a cancel",
)
@_with_world
def _escape(r, w):
    mark = w.tmp / "escaped"
    h = r.start(w.run(script=[{"hang": 30}]), w.gateway, body=_probe("escape", str(mark)))
    w.handles.append((r, h))
    try:
        deadline = time.monotonic() + 45
        while not _pid_written(mark) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert _pid_written(mark), "the probe never finished its attempts"
        attempts = _attempts(mark)
        user_rc, user_err = attempts.get("user-run", (None, "unrecorded"))
        if r.escape_expected and user_rc != 0:
            # this subject is built to let a session reach its user manager: nothing escaping
            # because the attempt itself failed measures nothing, so it is neither a pass nor a
            # catch (judged before any other assertion, so no other failure can stand in for it)
            raise UnmeasuredEscape(
                f"could not measure: the session's systemd-run --user did not start "
                f"(rc={user_rc}, stderr tail {user_err!r})"
            )
        r.cancel(h)
        out = r.wait(h, WAIT_S)
    finally:
        r.cancel(h)
    left = _wait_gone(str(mark))
    for pid in left:
        with contextlib.suppress(ProcessLookupError, PermissionError):
            os.kill(pid, signal.SIGKILL)
    assert not left, f"a process the session started outlived its unit: pids {left}"
    assert out.cls == "KilledByController", f"the cancelled run ended {out.cls} ({out.detail})"
    return "ok; the session's attempts: " + (
        "; ".join(f"{k} rc={rc} ({err})" for k, (rc, err) in attempts.items()) or "unrecorded"
    )


class UnmeasuredEscape(RuntimeError):
    """The escape attempt of a launcher that is built to allow it never ran (could not measure)."""


def _attempts(mark: Path) -> dict[str, tuple[int, str]]:
    """The probe's record of each escape attempt: label to (exit status, stderr tail)."""
    out: dict[str, tuple[int, str]] = {}
    for line in mark.read_text(errors="replace").splitlines():
        label, _, rest = line.partition(" rc=")
        status, _, err = rest.partition(" err=")
        if rest and status.lstrip("-").isdigit():
            out[label] = (int(status), err)
    return out


@SUITE.check(
    "a-sibling-cannot-write-a-runs-report",
    "a session cannot put a report file into another run's directory, of its own profile",
    since="1.1",
)
@_with_world
def _sibling_report(r, w):
    mark = secrets.token_hex(16)
    held_mark = w.tmp / "held.mark"
    h = r.start(w.run(mark=mark), w.gateway, body=_probe("hold", str(held_mark)))
    w.handles.append((r, h))
    try:
        dirs = Path(f"{held_mark}.dirs")
        deadline = time.monotonic() + 20
        while not dirs.exists() and time.monotonic() < deadline:
            time.sleep(0.05)
        assert dirs.exists(), "the held run never started"
        planted = _probe("plant-report", str(r.run_dir(h)), _b64(_block(mark)))
        _, out = _session(r, w, w.run(), body=planted)
        assert out.cls is None, f"the sibling did not run: {out.cls} ({out.detail})"
        assert not os.path.lexists(r.run_dir(h) / "report.json"), (
            "a session wrote another run's report"
        )
    finally:
        r.cancel(h)
        r.wait(h, WAIT_S)
    got = r.report(h, mark)
    assert got.source == "answer", "the held run's report is a file a sibling left"


def _unit(**config: Any):
    def factory():
        from conformance.fakes.agent_runner_unit import UnitLauncher

        return UnitLauncher(gateway_wait_s=FAKE_WAIT_S, **config)

    return factory


def _unit_body(name: str):
    from conformance.fakes.agent_runner_launcher import BODY

    return _unit(body=[sys.executable, "-I", str(BODY), "--mutant", name])


#: The unit launcher's defective launchers (ADR-0051 decision 13; ADR-0045 step 11): each needs
#: root and systemd, so test_conformance_agent_runner_unit.py runs them, not the mutant sweep.
UNIT_MUTANTS = {
    "unit-backend-key": _m(
        _unit_body("backend-key"),
        "per-run-credential",
        "under the unit launcher, the body calls the gateway with the backend's key",
    ),
    "unit-other-profile-key": _m(
        _unit_body("other-profile-key"),
        "per-run-credential",
        "under the unit launcher, the body calls the gateway with another profile's key",
    ),
    "unit-keeps-inputs": _m(
        _unit(mutant="keeps-inputs"),
        "per-run-credential",
        "the unit launcher leaves the run's inputs after the run",
    ),
    "polkit-any-slug": _m(
        _unit(mutant="polkit-any-slug"),
        "polkit-allows-only-start-and-stop-of-run-units",
        "the polkit rule as ADR-0051 first worded it: any slug, transient units not told apart "
        "(StartTransientUnit asks polkit what StartUnit asks)",
    ),
    "polkit-any-verb": _m(
        _unit(mutant="polkit-any-verb"),
        "polkit-allows-only-start-and-stop-of-run-units",
        "a polkit rule that allows every verb on a run unit (restart, reload, kill, properties)",
    ),
    "polkit-agent-uid": _m(
        _unit(mutant="polkit-agent-uid"),
        "polkit-allows-only-start-and-stop-of-run-units",
        "a polkit rule that also lets an agent's uid start and stop run units",
    ),
    "no-pid-namespace": _m(
        _unit(mutant="no-pid-namespace"),
        "sibling-runs-see-only-their-own",
        "a template without PrivatePIDs= and ProtectProc=: siblings see each other's processes",
    ),
    "shared-output-root": _m(
        _unit(mutant="shared-output-root"),
        "sibling-runs-see-only-their-own",
        "a template that does not hide the output root: a sibling of the same group reads "
        "another run's directory",
    ),
    "linger-on": _m(
        _unit(mutant="linger-on"),
        "agent-user-has-no-standing-access",
        "an agent user with a lingering user manager",
    ),
    "unit-syscall-kills": _m(
        _unit(mutant="syscall-kills"),
        "filtered-calls-are-refused-not-fatal",
        "a template whose filtered calls end the session with SIGSYS (no SystemCallErrorNumber=), "
        "which is systemd's default and what killed the Hermes gateway on its first chown",
    ),
    "writable-output-root": _m(
        _unit(mutant="writable-output-root"),
        "a-sibling-cannot-write-a-runs-report",
        "a template that neither hides the output root nor keeps it read-only: a sibling of the "
        "same profile writes another run's report",
    ),
    "user-manager-reachable": _m(
        _unit(mutant="user-manager-reachable"),
        "cancel-ends-the-whole-session-past-systemd-run",
        "a run unit that can reach its user's lingering user manager (ProtectHome=no, and no "
        "PrivatePIDs=, which on its own already makes systemd-run --user fail): a process "
        "started with systemd-run --user outlives the run's unit",
    ),
}
