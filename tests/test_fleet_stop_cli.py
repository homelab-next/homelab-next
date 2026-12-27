# SPDX-License-Identifier: Apache-2.0
"""``hnx fleet`` (ADR-0047 decision 11) against a stand-in controller or gateway on loopback."""

from __future__ import annotations

import contextlib
import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import yaml

from homelabnext import fleet_stop

STOP, ADMIN = "stop-token-for-tests", "admin-token-for-tests"


class Stub:
    def __init__(self) -> None:
        self.flag = False
        self.stop_file = False
        self.broken_stop = False
        self.unstored = False
        self.scope = ""  # a gateway's; "" as the controller, which reports none
        self.narrow = False
        self.old = False  # a release, or a set-up, with no fleet stop
        self.requests: list[tuple[str, str]] = []

    def state(self) -> dict:
        if self.old:
            return {"status": "ok"}
        held = [{"switch": "stop-file", "reason": "set"}] if self.stop_file else []
        if self.flag:
            held.append({"switch": "stop-flag", "reason": "set"})
        elif self.unstored:
            held.append({"switch": "stop-flag", "reason": "the stop could not be stored"})
        scope = {"scope": self.scope} if self.scope and held else {}
        return {"status": "ok", "fleet_stopped": bool(held), "held_by": held, **scope}


@contextlib.contextmanager
def serve(stub: Stub) -> Iterator[str]:
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a: object) -> None:
            pass

        def _answer(self, code: int) -> None:
            data = json.dumps(stub.state()).encode()
            self.send_response(code)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            stub.requests.append((self.command, self.path))
            self._answer(200)

        def do_POST(self) -> None:
            stub.requests.append((self.command, self.path))
            if stub.old:
                return self._answer(404)
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            path, _, query = self.path.partition("?")
            start = path == "/admin/fleet/start"
            if token not in ((ADMIN,) if start else (ADMIN, STOP)):
                return self._answer(403)
            if stub.broken_stop:
                return self._answer(500)
            stub.flag = not start
            if stub.scope and not stub.narrow:
                stub.scope = "all" if query == "scope=all" else "agents"
            return self._answer(200)

    server = ThreadingHTTPServer(("127.0.0" + ".1", 0), H)
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        yield "http://127.0.0" + f".1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def config(tmp_path, url: str, **points: dict) -> str:
    admin = tmp_path / "admin-token"
    admin.write_text(ADMIN + "\n", encoding="ascii")
    controller = {"url": url, "token_env": "T_STOP", "start_token_file": str(admin)}
    path = tmp_path / "fleet.yml"
    path.write_text(yaml.safe_dump({"points": {"controller": controller, **points}}))
    return str(path)


@pytest.fixture(autouse=True)
def token(monkeypatch):
    monkeypatch.setenv("T_STOP", STOP)


def run(capsys, *args: str) -> tuple[int, str]:
    code = fleet_stop.main(list(args))
    out = capsys.readouterr()
    text = out.out + out.err
    assert STOP not in text and ADMIN not in text
    return code, text


def test_stop_start_status(tmp_path, capsys):
    stub = Stub()
    with serve(stub) as url:
        cfg = config(tmp_path, url)
        code, text = run(capsys, "status", "--config", cfg)
        assert code == 0 and "controller: running" in text
        code, text = run(capsys, "stop", "--config", cfg)
        assert code == 0 and "controller: stopped (stop-flag: set)" in text and stub.flag
        assert "gateway: not listed" in text and "broker: not covered yet" in text
        assert "fleet as a whole is not covered" in text
        code, text = run(capsys, "start", "--config", cfg)
        assert code == 0 and "controller: running" in text and not stub.flag


def test_start_names_the_stop_file_that_still_holds(tmp_path, capsys):
    stub = Stub()
    stub.flag = stub.stop_file = True
    with serve(stub) as url:
        code, text = run(capsys, "start", "--config", config(tmp_path, url))
    assert code == 1 and "sudo rm /etc/hnx-fleet-stop/stop" in text


@pytest.mark.parametrize("break_it", ["refused", "wrong-token", "unreachable", "no-token"])
def test_a_stop_that_did_not_happen_exits_non_zero_with_the_hand_way(
    tmp_path, capsys, monkeypatch, break_it
):
    stub = Stub()
    with serve(stub) as url:
        if break_it == "refused":
            stub.broken_stop = True
        if break_it == "wrong-token":
            monkeypatch.setenv("T_STOP", "another-token")
        if break_it == "no-token":
            monkeypatch.delenv("T_STOP")
        if break_it != "unreachable":
            code, text = run(capsys, "stop", "--config", config(tmp_path, url))
    if break_it == "unreachable":  # the server is closed now
        code, text = run(capsys, "stop", "--config", config(tmp_path, url))
    assert code == 1 and "NOT STOPPED" in text
    assert "sudo touch /etc/hnx-fleet-stop/stop" in text


def test_a_listed_point_with_no_stop_is_never_reported_stopped(tmp_path, capsys):
    stub = Stub()
    with serve(stub) as url:
        cfg = config(tmp_path, url, broker={"url": "https://broker.example.com"})
        code, text = run(capsys, "stop", "--config", cfg)
        assert code == 1 and "broker: not covered yet: it has no stop (listed)" in text
        code, text = run(capsys, "stop", "--scope", "all", "--config", config(tmp_path, url))
        assert code == 1 and "--scope all NOT DONE" in text and stub.flag


def both(tmp_path, controller_url: str, gateway_url: str) -> str:
    admin = tmp_path / "admin-token"
    return config(
        tmp_path,
        controller_url,
        gateway={"url": gateway_url, "token_env": "T_STOP", "start_token_file": str(admin)},
    )


@pytest.mark.parametrize("scope", ["agents", "all"])
def test_the_gateway_is_stopped_and_started_with_the_controller(tmp_path, capsys, scope):
    controller, gateway = Stub(), Stub()
    gateway.scope = "agents"
    with serve(controller) as c_url, serve(gateway) as g_url:
        cfg = both(tmp_path, c_url, g_url)
        code, text = run(capsys, "stop", "--scope", scope, "--config", cfg)
        assert code == 0 and f"gateway: stopped (stop-flag: set), scope {scope}" in text
        assert ("GET", "/healthz") in gateway.requests and ("GET", "/health") in controller.requests
        query = "?scope=all" if scope == "all" else ""
        assert ("POST", "/admin/fleet/stop" + query) in gateway.requests
        assert ("POST", "/admin/fleet/stop") in controller.requests
        code, text = run(capsys, "start", "--config", cfg)
        assert code == 0 and "gateway: running" in text and not gateway.flag


def test_a_gateway_that_kept_the_narrow_scope_is_not_stopped(tmp_path, capsys):
    controller, gateway = Stub(), Stub()
    gateway.scope, gateway.narrow = "agents", True
    with serve(controller) as c_url, serve(gateway) as g_url:
        cfg = both(tmp_path, c_url, g_url)
        code, text = run(capsys, "stop", "--scope", "all", "--config", cfg)
    assert code == 1 and "gateway: NOT STOPPED for every key" in text
    assert "agents' keys only" in text


def test_an_unreachable_gateway_fails_the_stop_with_the_hand_way(tmp_path, capsys):
    controller, gateway = Stub(), Stub()
    with serve(gateway) as g_url:
        pass
    with serve(controller) as c_url:
        code, text = run(capsys, "stop", "--config", both(tmp_path, c_url, g_url))
    assert code == 1 and "gateway: NOT STOPPED" in text and controller.flag
    assert "sudo touch /etc/hnx-fleet-stop/stop" in text


def test_no_credential_goes_over_plaintext_to_another_host(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(fleet_stop, "_health", lambda point: (None, "not asked"))
    code, text = run(
        capsys, "stop", "--config", config(tmp_path, "http://orchestrator.example.com")
    )
    assert code == 1 and "NOT STOPPED" in text and "plaintext" in text


@pytest.mark.parametrize(
    "doc",
    [
        "points: {}",
        "points: {broker: {url: 'https://broker.example.com'}}",
        "points: {controler: {url: 'https://orchestrator.example.com'}}",
        "points: {controller: {url: 'https://orchestrator.example.com', token: abc}}",
        "points: {controller: {url: 'ftp://orchestrator.example.com'}}",
    ],
)
def test_a_configuration_that_could_drop_a_point_is_refused(tmp_path, capsys, doc):
    path = tmp_path / "fleet.yml"
    path.write_text(doc, encoding="utf-8")
    code, text = run(capsys, "stop", "--config", str(path))
    assert code == 2 and "sudo touch" in text


@pytest.mark.parametrize("file_too", [False, True])
def test_a_stop_that_was_not_stored_fails_unless_another_switch_is_set(tmp_path, capsys, file_too):
    """A full disk: the POST answers 500 and the point is stopped until it restarts."""
    stub = Stub()
    stub.broken_stop = True
    stub.unstored = True
    stub.stop_file = file_too
    with serve(stub) as url:
        code, text = run(capsys, "stop", "--config", config(tmp_path, url))
    if file_too:
        assert code == 0 and "stop-file: set" in text
    else:
        assert code == 1 and "NOT STORED" in text
        assert "sudo touch /etc/hnx-fleet-stop/stop" in text


def test_a_wider_scope_that_was_not_stored_fails_beside_a_stop_file(tmp_path, capsys):
    """The stop file keeps the agents' keys over a restart, not a service's."""
    controller, gateway = Stub(), Stub()
    gateway.scope, gateway.broken_stop, gateway.stop_file = "all", True, True
    gateway.unstored = True
    with serve(controller) as c_url, serve(gateway) as g_url:
        code, text = run(capsys, "stop", "--scope", "all", "--config", both(tmp_path, c_url, g_url))
    assert code == 1 and "gateway: NOT STORED" in text


@pytest.mark.parametrize("cmd", ["stop", "start", "status"])
def test_a_gateway_with_no_fleet_stop_is_told_apart(tmp_path, capsys, cmd):
    controller, gateway = Stub(), Stub()
    gateway.old = True
    with serve(controller) as c_url, serve(gateway) as g_url:
        code, text = run(capsys, cmd, "--config", both(tmp_path, c_url, g_url))
    assert code == 1 and "this gateway has no fleet stop" in text
    gateway_text = text[text.index("gateway:") :]
    assert "sudo touch" not in gateway_text
    assert ("stop its service" in gateway_text) == (cmd == "stop")
