# SPDX-License-Identifier: Apache-2.0
"""The runner as a service (CM-8a): the broker reference service on two real Unix sockets (the
runner's login and the sandbox's), the runner service on a third, and the client, with the forking
test executor (not an isolation boundary).  A server is told its peer's uid, as the broker's own
socket tests do, because every process here is one user."""

from __future__ import annotations

import copy
import io
import json
import os
import socket
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path

import pytest

from conformance.fakes.code_executor import ForkingExecutor
from conformance.protocols.broker import CODEMODE_EXECUTE
from homelabnext.broker.client import BrokerClient
from homelabnext.broker.server import BrokerServer, PeerMap
from homelabnext.broker.service import BrokerService, load_manifest
from homelabnext.broker.validation import named_errors
from homelabnext.codemode import cli, service
from homelabnext.codemode.client import ClientError, execute
from homelabnext.codemode.service import (
    ServiceError,
    check_broker_socket,
    check_state_dir,
    make_executor,
    open_service,
    read_only_actions_for,
)
from tests import plain_broker_example

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = plain_broker_example.directory() / "manifest.yml"
INDEX = plain_broker_example.index()
AGENT = "profile:triage"
RUNNER = "svc:codemode-runner"
AGENT_UID, RUNNER_UID, SANDBOX_UID = 2001, 3001, 3102
READS = ["dhcp.leases", "dns.lookup", "hypervisor.guests", "service.status"]
STATUS = "result = broker.call('service.status', {}, target='svc:queue')\n"

pytestmark = pytest.mark.skipif(not service.supported(), reason="needs SO_PEERCRED")


def _clock() -> datetime:
    return datetime(2026, 1, 15, 10, 0, tzinfo=UTC)


class World:
    """The broker, its two sockets, and whatever runner services a test opens over them."""

    def __init__(self, tmp_path: Path, max_calls: int | None = None) -> None:
        self.tmp = tmp_path
        manifest, docs = load_manifest(EXAMPLE)
        manifest = copy.deepcopy(manifest)
        manifest["callers"] = [{"uid": AGENT_UID, "profile": AGENT}]
        manifest["codemode"] = {
            "runners": [{"uid": RUNNER_UID, "service": RUNNER}],
            "sandboxes": [{"uid": SANDBOX_UID}],
            **({"max_calls": max_calls} if max_calls else {}),
        }
        self.svc = BrokerService(
            tmp_path / "state",
            manifest,
            handler_docs=docs,
            base_dir=EXAMPLE.parent,
            data_root=tmp_path / "data",
            clock=_clock,
            resolve_secret={"DEMO_API_TOKEN": "fake-demo-token-4b1d"}.__getitem__,
            page_timers=False,
        )
        self.svc.allow(AGENT, [CODEMODE_EXECUTE])
        peers = PeerMap(self.svc.manifest)
        self.servers = []
        for name, uid in (("runner", RUNNER_UID), ("sandbox", SANDBOX_UID)):
            srv = BrokerServer(self.svc, tmp_path / "run" / f"{name}.sock", peers=peers)
            srv.credentials = lambda _conn, uid=uid: (0, uid, 0)
            self.servers.append(srv.start())
        self.services = []
        self.executors = []

    def open(self, name="listen", *, uids=None, **kw):
        """A runner service (journal ``runner``) with its own executor; ``kw`` goes to
        :func:`open_service`."""
        ex = ForkingExecutor()
        self.executors.append(ex)
        kw.setdefault("read_tier_only", "allow" not in kw)
        svc = open_service(
            self.tmp / "runner",
            INDEX,
            self.tmp / "run" / "runner.sock",
            self.tmp / "run" / "sandbox.sock",
            self.tmp / "listen" / f"{name}.sock",
            ex,
            allowed_uids=[os.getuid()] if uids is None else uids,
            group=os.getegid(),
            clock=_clock,
            **kw,
        )
        self.services.append(svc.start())
        # the in-process stand-in for the handler unit: the real client, over the real socket
        self.svc.register_runner(RUNNER, lambda req: execute(svc.path, req))
        return svc

    def run(self, code, *, eid="exec-0001", resume=False, **budget):
        params = {"execution_id": eid, "language": "python", "code": code}
        if budget:
            params["budget"] = budget
        if resume:
            params["resume"] = True
        res = self.svc.call(AGENT, CODEMODE_EXECUTE, params)
        assert named_errors("codemode/execution_result", res) == [], res
        return res

    def close(self):
        for s in self.services:
            s.close()
        for ex in self.executors:
            ex.close()
        for srv in self.servers:
            srv.close()


@pytest.fixture
def tmp_path(short_sock_dir):
    """The sockets here are under ``tmp_path``, and a Unix socket's path is limited."""
    return short_sock_dir


@pytest.fixture
def world(tmp_path):
    made = []

    def make(**kw):
        w = World(tmp_path, **kw)
        made.append(w)
        return w

    yield make
    for w in made:
        w.close()


# -- the full path ------------------------------------------------------------------------------


def test_a_program_runs_through_client_service_and_both_broker_sockets(world):
    w = world()
    w.open()
    res = w.run(STATUS)
    assert res["status"] == "ok", res
    assert res["value"]["service"] == "svc:queue"
    (call,) = res["calls"]
    assert (call["action"], call["outcome"]) == ("service.status", "ok")
    vias = {r.get("via") for r in w.svc.state.audit_records() if r.get("token_id")}
    assert {f"uid:{RUNNER_UID}", f"uid:{SANDBOX_UID}"} <= vias, vias


def test_a_denied_call_ends_the_run_denied(world):
    w = world()
    w.open()
    res = w.run("broker.call('memory.write', {'name': 'note', 'text': 'x'})\n")  # not in the token
    assert res["status"] == "denied", res
    assert [(c["action"], c["outcome"]) for c in res["calls"]] == [("memory.write", "denied")]


def test_a_paused_run_resumes_over_the_service(world):
    w = world()
    w.open(allow=["service.status", "service.restart"])
    code = (
        "s = broker.call('service.status', {}, target='svc:queue')\n"
        "r = broker.call('service.restart', {'grace_s': 5}, target='svc:queue')\n"
        "result = [s['state'], r['would_restart']]\n"
    )
    first = w.run(code)
    assert first["status"] == "paused", first
    rid = first["pending"][0]["request_id"]
    w.svc.approve(rid, "sso:operator-one")
    done = w.run(code, resume=True)
    assert done["status"] == "ok" and done["value"] == ["running", "svc:queue"], done


def test_a_call_cap_ends_the_run_limit(world):
    w = world(max_calls=3)
    w.open()
    code = "for _ in range(6):\n    broker.call('service.status', {}, target='svc:queue')\n"
    res = w.run(code)
    assert res["status"] == "limit", res


def test_a_restarted_service_resumes_a_paused_execution(world):
    w = world()
    first_service = w.open(allow=["service.status", "service.restart"])
    code = "r = broker.call('service.restart', {'grace_s': 5}, target='svc:queue')\nresult = 1\n"
    paused = w.run(code)
    assert paused["status"] == "paused", paused
    first_service.close()  # the process ends; its journal stays
    w.services.remove(first_service)
    w.open("second", allow=["service.status", "service.restart"])  # a new runner, same journal
    w.svc.approve(paused["pending"][0]["request_id"], "sso:operator-one")
    done = w.run(code, resume=True)
    assert done["status"] == "ok" and done["value"] == 1, done


# -- read-only tokens ---------------------------------------------------------------------------


def test_a_profile_with_a_write_grant_gets_a_token_without_it(world):
    w = world()
    runner = w.open().runner
    listed = []
    real = runner.broker.issue_token

    def spy(runner_id, request_id, **kw):
        listed.append(kw["actions"])
        return real(runner_id, request_id, **kw)

    runner.broker.issue_token = spy
    held = [row["action"] for row in w.svc.actions_for(AGENT)]
    assert {"memory.write", "service.restart"} <= set(held), "the profile holds write grants"
    code = (
        "try:\n"
        "    broker.call('memory.write', {'name': 'note', 'text': 'x'})\n"
        "    result = 'written'\n"
        "except broker.Denied as exc:\n"
        "    result = exc.reason\n"
    )
    res = w.run(code)
    assert listed == [READS], "the token lists only the read tier"
    assert res["value"] != "written" and res["calls"][0]["outcome"] == "denied", res


def test_the_action_list_is_explicit_or_the_read_tier_and_never_empty():
    index = {AGENT: {"a.read": {"tier": "read"}, "b.write": {"tier": "write"}, "codemode.x": {}}}
    assert read_only_actions_for(index, read_tier_only=True)(AGENT) == ["a.read"]
    assert read_only_actions_for(index, allow=["b.write"])(AGENT) == ["b.write"]
    assert read_only_actions_for(index, allow=["b.write"], read_tier_only=True)(AGENT) == []
    assert read_only_actions_for(index, allow=["codemode.x"])(AGENT) == []
    assert read_only_actions_for(index, read_tier_only=True)("profile:other") == []
    with pytest.raises(ServiceError, match="no action list"):
        read_only_actions_for(index)
    with pytest.raises(ServiceError, match="empty"):
        read_only_actions_for(index, allow=[])


def test_a_service_with_no_action_list_does_not_start(world, tmp_path):
    w = world()
    with pytest.raises(ServiceError, match="no action list"):
        w.open(read_tier_only=False)
    assert not (tmp_path / "listen" / "listen.sock").exists()


# -- who may talk to it -------------------------------------------------------------------------


def test_the_listen_socket_is_0660_and_in_the_inbound_group(world):
    w = world()
    svc = w.open()
    st = svc.path.stat()
    assert stat.S_IMODE(st.st_mode) == 0o660 and st.st_gid == os.getegid()
    assert stat.S_IMODE(svc.path.parent.stat().st_mode) & 0o027 == 0


def test_a_peer_with_the_wrong_uid_is_refused_and_not_read(world):
    w = world()
    svc = w.open(uids=[os.getuid() + 1])
    with pytest.raises(ClientError) as exc:
        execute(svc.path, {"request_id": "r-1", "actor": AGENT, "params": {}})
    assert exc.value.reason == "peer-refused"
    with socket.socket(socket.AF_UNIX) as s:  # it answers before reading a byte
        s.connect(str(svc.path))
        assert json.loads(s.makefile().readline())["reason"] == "peer-refused"


def test_the_service_serves_nobody_by_default(world):
    w = world()
    with pytest.raises(ServiceError, match="no allowed uid"):
        w.open(uids=[])


@pytest.mark.parametrize(
    "line",
    [
        b"not json\n",
        b"[1, 2]\n",
        b'{"request_id": "r"}\n',
        b'{"request_id": 1, "actor": "a", "params": {}}\n',
        b"\n",
    ],
)
def test_a_malformed_line_is_refused_and_the_service_goes_on(world, line):
    w = world()
    svc = w.open()
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(str(svc.path))
        s.sendall(line)
        s.shutdown(socket.SHUT_WR)
        assert json.loads(s.makefile().readline())["reason"] == "request-malformed"
    assert w.run(STATUS)["status"] == "ok"


def test_a_line_that_never_ends_is_dropped_and_the_service_goes_on(world):
    w = world()
    svc = w.open()
    svc.max_line_bytes = 1024
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(str(svc.path))
        s.sendall(b"x" * 4096)
        assert json.loads(s.makefile().readline())["reason"] == "request-malformed"
    assert w.run(STATUS)["status"] == "ok"


def test_the_runner_refuses_a_request_that_is_not_an_execution_request(world):
    w = world()
    svc = w.open()
    with pytest.raises(ClientError) as exc:
        execute(svc.path, {"request_id": "r-1", "actor": AGENT, "params": {"code": "x"}})
    assert exc.value.reason == "request-invalid"


def test_a_service_that_is_not_there_is_unreachable(tmp_path):
    with pytest.raises(ClientError) as exc:
        execute(tmp_path / "none.sock", {"request_id": "r", "actor": AGENT, "params": {}})
    assert exc.value.reason == "runner-unreachable" and exc.value.unreachable


# -- what it refuses to start on ----------------------------------------------------------------


def test_the_test_fake_starts_only_with_the_test_flag():
    with pytest.raises(ServiceError, match="--test-only-fake"):
        make_executor("test-fake")
    with pytest.raises(ServiceError, match="unknown executor"):
        make_executor("gvisor", test_only_fake=True)
    ex = make_executor("test-fake", test_only_fake=True)
    ex.close()
    assert [name for name, (_f, test_only) in service.EXECUTORS.items() if not test_only] == [
        "bubblewrap"
    ]


@pytest.mark.parametrize("mode", [0o770, 0o750, 0o701, 0o755])
def test_a_state_dir_open_to_group_or_others_is_refused(tmp_path, mode):
    d = tmp_path / "s"
    d.mkdir()
    d.chmod(mode)
    with pytest.raises(ServiceError, match="0700"):
        check_state_dir(d)
    d.chmod(0o700)
    assert check_state_dir(d) == d
    link = tmp_path / "link"
    link.symlink_to(d)
    with pytest.raises(ServiceError, match="real directory"):
        check_state_dir(link)


def test_a_state_dir_is_created_0700(tmp_path):
    d = check_state_dir(tmp_path / "new")
    assert stat.S_IMODE(d.stat().st_mode) == 0o700


@pytest.mark.parametrize("mode", [0o666, 0o602, 0o662])
def test_a_broker_socket_others_can_write_is_refused(world, mode):
    w = world()
    path = w.tmp / "run" / "runner.sock"
    check_broker_socket(path)
    path.chmod(mode)
    with pytest.raises(ServiceError, match="writable"):
        check_broker_socket(path)
    with pytest.raises(ServiceError, match="writable"):
        w.open()
    path.chmod(0o600)


def test_a_broker_socket_path_that_is_not_a_socket_or_absent_is_refused(tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    with pytest.raises(ServiceError, match="not a socket"):
        check_broker_socket(f)
    with pytest.raises(ServiceError, match="does not exist"):
        check_broker_socket(tmp_path / "none")


def test_a_broker_socket_in_a_directory_others_can_change_is_refused(world):
    w = world()
    d = w.tmp / "run"
    d.chmod(0o777)
    try:
        with pytest.raises(ServiceError, match="directory"):
            check_broker_socket(d / "runner.sock")
    finally:
        d.chmod(0o700)


def test_a_listen_directory_open_to_others_is_refused(world, tmp_path):
    w = world()
    d = tmp_path / "listen"
    d.mkdir()
    d.chmod(0o777)
    with pytest.raises(ServiceError, match="0700 or 0750"):
        w.open()
    d.chmod(0o750)
    w.open()


def test_a_listen_path_that_is_a_file_is_not_replaced(world, tmp_path):
    w = world()
    (tmp_path / "listen").mkdir(mode=0o700)
    (tmp_path / "listen" / "listen.sock").write_text("x")
    with pytest.raises(ServiceError, match="not a socket"):
        w.open()


# -- the command line ---------------------------------------------------------------------------


def _serve_argv(w, tmp_path, *extra):
    return [
        "serve",
        "--state-dir", str(tmp_path / "runner"),
        "--index", str(INDEX),
        "--broker-socket-runner", str(tmp_path / "run" / "runner.sock"),
        "--broker-socket-sandbox", str(tmp_path / "run" / "sandbox.sock"),
        "--listen-socket", str(tmp_path / "listen" / "l.sock"),
        "--listen-group", str(os.getegid()),
        "--allow-uid", str(os.getuid()),
        *extra,
    ]  # fmt: skip


def test_serve_refuses_the_fake_without_its_flag_and_a_missing_list(world, tmp_path, capsys):
    w = world()
    assert cli.main(_serve_argv(w, tmp_path, "--executor", "test-fake", "--read-tier-only")) == 2
    assert "--test-only-fake" in capsys.readouterr().err
    assert cli.main(_serve_argv(w, tmp_path, "--executor", "test-fake", "--test-only-fake")) == 2
    assert "no action list" in capsys.readouterr().err
    assert cli.main(_serve_argv(w, tmp_path, "--executor", "nothing")) == 2
    (tmp_path / "runner").chmod(0o770)
    argv = _serve_argv(
        w, tmp_path, "--executor", "test-fake", "--test-only-fake", "--read-tier-only"
    )
    assert cli.main(argv) == 2
    assert "0700" in capsys.readouterr().err


def test_the_execute_client_is_the_handlers_program(world, tmp_path, monkeypatch, capsys):
    w = world()
    svc = w.open()
    params = {"execution_id": "exec-0007", "language": "python", "code": STATUS}
    monkeypatch.setenv("HNX_BROKER_REQUEST_ID", "req-direct")
    monkeypatch.setenv("HNX_BROKER_ACTOR", AGENT)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(params)))
    # without a broker request in flight the runner cannot get a token: a result, not a crash
    assert cli.main(["execute-client", "--socket", str(svc.path)]) == 0
    result = json.loads(capsys.readouterr().out)
    assert named_errors("codemode/execution_result", result) == []
    assert result["status"] == "error"
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({})))
    assert cli.main(["execute-client", "--socket", str(svc.path)]) == 1
    assert "request-invalid" in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(params)))
    assert cli.main(["execute-client", "--socket", str(tmp_path / "none.sock")]) == 100
    monkeypatch.delenv("HNX_BROKER_ACTOR")
    assert cli.main(["execute-client", "--socket", str(svc.path)]) == 2
    monkeypatch.setenv("HNX_BROKER_ACTOR", AGENT)
    monkeypatch.setattr("sys.stdin", io.StringIO("nope"))
    assert cli.main(["execute-client", "--socket", str(svc.path)]) == 2


def test_the_broker_client_class_is_the_one_the_runner_service_uses(world):
    w = world()
    svc = w.open()
    assert isinstance(svc.runner.broker.client, BrokerClient)
    assert svc.runner.broker.client.socket_path.endswith("runner.sock")
    assert svc.runner.sandbox_broker.client.socket_path.endswith("sandbox.sock")


@pytest.mark.static
def test_the_runner_suite_passes_over_the_service_socket(short_sock_dir, monkeypatch):
    monkeypatch.setattr(tempfile, "tempdir", str(short_sock_dir))  # where the subject's sockets go
    from homelabnext.conform.runner import run_capability

    run = run_capability("codemode-runner", "codemode-runner-service", ROOT)
    assert run.error is None and run.too_few is None, run.error
    assert [r.status for r in run.results] == ["pass"] * 9, [r.evidence for r in run.results]
