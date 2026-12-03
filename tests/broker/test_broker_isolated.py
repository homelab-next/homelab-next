# SPDX-License-Identifier: Apache-2.0
"""Exec handlers behind their own socket (homelabnext/broker/isolated.py): a real Unix socket
and the real ``hnx broker handler-exec`` started with the connection as its stdin and stdout, as
a systemd socket unit with ``Accept=yes`` starts it.  The switch of user is systemd's and is
exercised on a real host by tests/roles/test_broker_handler_units_live.py."""

from __future__ import annotations

import json
import os
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

import pytest

from conformance.protocols.broker import BrokerError
from homelabnext.broker import execute, isolated
from homelabnext.broker.service import BrokerService

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = ROOT / "examples" / "broker"
ME = pwd.getpwuid(os.getuid()).pw_name
TOKEN = "-".join(["fake", "handler", "token", "91c2"])
ENV = {"HNX_BROKER_ACTION": "demo.run", "HNX_BROKER_REQUEST_ID": "req-1"}


@pytest.fixture
def sockets():
    """A socket directory short enough for ``sun_path`` (pytest's tmp_path is not)."""
    path = Path(tempfile.mkdtemp(prefix="hnx-s-"))
    yield path
    shutil.rmtree(path)


class Unit:
    """What the socket unit does: for each connection, start ``command`` on it."""

    def __init__(self, path: Path, command: list[str], env: dict[str, str] | None = None) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.bind(str(path))
        self.sock.listen(4)
        self.command, self.env, self.runs = command, env, []
        self.thread = threading.Thread(target=self._accept, daemon=True)
        self.thread.start()

    def _accept(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                self.runs.append(
                    subprocess.run(
                        self.command,
                        stdin=conn.fileno(),
                        stdout=conn.fileno(),
                        stderr=subprocess.PIPE,
                        env={**os.environ, "PYTHONPATH": str(ROOT), **(self.env or {})},
                        timeout=60,
                    )
                )

    def close(self) -> None:
        self.sock.shutdown(socket.SHUT_RDWR)
        self.sock.close()
        self.thread.join(timeout=60)


def _shim(doc: Path, program: Path, user: str = ME) -> list[str]:
    return [sys.executable, "-m", "homelabnext.cli", "broker", "handler-exec",
            "--doc", str(doc), "--program", str(program), "--broker-user", user]  # fmt: skip


def _handler(tmp_path: Path, body: str, **doc) -> tuple[Path, Path, str]:
    program = tmp_path / "demo.sh"
    program.write_text("#!/bin/sh\n" + body)
    program.chmod(0o700)
    digest = execute.file_digest(program)
    path = tmp_path / "demo.handler.json"
    path.write_text(
        json.dumps({"action": "demo.run", "handler_digest": digest, "timeout_s": 20, **doc})
    )
    return path, program, digest


def _call(tmp_path, sockets, digest, env=None, timeout_s=20, **kw):
    run = tmp_path / "run"
    run.mkdir(exist_ok=True)
    return isolated.run_isolated(
        isolated.socket_path(sockets, "demo.run"),
        digest=digest, params={"n": 1}, env=env or ENV, run_dir=run, timeout_s=timeout_s, **kw,
    )  # fmt: skip


def test_the_handler_runs_in_the_unit_with_its_secret_and_the_output_redacted(tmp_path, sockets):
    doc, program, digest = _handler(
        tmp_path,
        'cat; echo; echo "$DEMO_TOKEN"; echo "$HNX_BROKER_REQUEST_ID ${OTHER:-unset}" >&2\n',
        secrets=["DEMO_TOKEN"],
    )
    unit = Unit(
        isolated.socket_path(sockets, "demo.run"),
        _shim(doc, program),
        # the unit's environment file; nothing else of the shim's environment reaches the handler
        {"HNX_BROKER_SECRET_DEMO_TOKEN": TOKEN, "OTHER": "x"},
    )
    try:
        res = _call(tmp_path, sockets, digest)
    finally:
        unit.close()
    assert (res.exit_code, res.timed_out) == (0, False)
    assert res.stdout == b'{"n": 1}\n<redacted>\n'
    assert res.stderr == b"req-1 unset\n"
    assert (tmp_path / "run" / "stdout").read_bytes() == res.stdout
    assert unit.runs[0].returncode == 0, unit.runs[0].stderr


def test_without_its_socket_nothing_runs(tmp_path, sockets):
    _, _, digest = _handler(tmp_path, f"touch {tmp_path}/ran\n")
    with pytest.raises(execute.ExecError) as info:
        _call(tmp_path, sockets, digest)
    assert (info.value.reason, info.value.outcome) == ("handler-unit-unavailable", "error")
    assert not (tmp_path / "ran").exists()


@pytest.mark.parametrize(
    "case, reason",
    [
        ("peer", "handler-unit-failed"),
        ("digest", "handler-digest-mismatch"),
        ("program-changed", "handler-digest-mismatch"),
        ("secret", "secret-unavailable"),
        ("action", "handler-unit-failed"),
        ("environment", "handler-unit-failed"),
    ],
)
def test_the_unit_refuses_and_runs_nothing(tmp_path, sockets, case, reason):
    doc, program, digest = _handler(
        tmp_path, f"touch {tmp_path}/ran\n", **({"secrets": ["ABSENT"]} if case == "secret" else {})
    )
    # "peer": the unit answers another user than the one connecting
    other = next(u.pw_name for u in pwd.getpwall() if u.pw_uid != os.getuid())
    unit = Unit(
        isolated.socket_path(sockets, "demo.run"),
        _shim(doc, program, other if case == "peer" else ME),
    )
    env = dict(ENV)
    if case == "digest":
        digest = "sha256:" + "0" * 64
    if case == "program-changed":
        program.write_text(program.read_text() + "true\n")
    if case == "action":
        env["HNX_BROKER_ACTION"] = "other.run"
    if case == "environment":
        env["LD_PRELOAD"] = "/tmp/x.so"
    try:
        with pytest.raises(execute.ExecError) as info:
            _call(tmp_path, sockets, digest, env=env)
    finally:
        unit.close()
    assert info.value.reason == reason
    assert not (tmp_path / "ran").exists()


@pytest.mark.parametrize(
    "answer",
    [
        "",
        "not json",
        '{"v": 1, "ok": false, "reason": "made-up-by-the-handler"}',
        '{"v": 1, "ok": true, "exit_code": "0"}',
    ],
)
def test_an_unusable_answer_is_a_failure_never_a_result(tmp_path, sockets, answer):
    unit = Unit(
        isolated.socket_path(sockets, "demo.run"),
        [sys.executable, "-c", f"import sys; sys.stdin.read(); sys.stdout.write({answer!r})"],
    )
    try:
        with pytest.raises(execute.ExecError) as info:
            _call(tmp_path, sockets, "sha256:" + "0" * 64)
    finally:
        unit.close()
    assert info.value.reason == "handler-unit-failed"


def test_a_unit_that_never_answers_is_given_up_on(tmp_path, sockets):
    unit = Unit(
        isolated.socket_path(sockets, "demo.run"),
        [sys.executable, "-c", "import time; time.sleep(3)"],
    )
    try:
        with pytest.raises(execute.ExecError) as info:
            _call(tmp_path, sockets, "sha256:" + "0" * 64, timeout_s=0.2, grace_s=0.2)
    finally:
        unit.close()
    assert info.value.reason == "handler-unit-failed"


def test_the_service_runs_through_the_socket_and_never_in_process(tmp_path, sockets):
    """``serve --handler-sockets``: the example's read-only action answers through its unit, and
    with the unit gone the broker refuses instead of running the file it holds itself."""
    svc = BrokerService.from_manifest(
        EXAMPLE / "manifest.yml", tmp_path / "state", data_root=tmp_path / "data",
        handler_sockets=sockets,
    )  # fmt: skip
    path = isolated.socket_path(sockets, "service.status")
    unit = Unit(
        path,
        _shim(
            EXAMPLE / "handlers/service-status.handler.json",
            EXAMPLE / "handlers/service-status.sh",
        ),
    )
    try:
        out = svc.call("profile:reader", "service.status", {}, target="svc:queue")
    finally:
        unit.close()
    assert out["output"]["service"] == "svc:queue" and len(unit.runs) == 1
    path.unlink()
    with pytest.raises(BrokerError) as info:
        svc.call("profile:reader", "service.status", {}, target="svc:queue")
    assert info.value.reason == "handler-unit-unavailable"
    assert list(svc.state.audit_records())[-1]["reason"] == "handler-unit-unavailable"


def test_handler_exec_without_a_socket_on_stdin_is_refused(tmp_path):
    doc, program, _ = _handler(tmp_path, f"touch {tmp_path}/ran\n")
    r = subprocess.run(
        _shim(doc, program),
        input=b"{}",
        capture_output=True,
        env={**os.environ, "PYTHONPATH": str(ROOT)},
        timeout=60,
    )
    assert r.returncode == 2 and not (tmp_path / "ran").exists()
