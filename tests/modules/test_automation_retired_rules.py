# SPDX-License-Identifier: Apache-2.0
"""A rule the rendered pack no longer has leaves StackStorm too (``tasks/retired_rules.yml``).

The role's own tasks run against a small local server that plays the sign-in and the rules API. It
holds rules of two packs and ignores the ``pack`` query, so the role's own filter is what protects
the other pack."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from homelabnext.registry.model import secret_env_name
from tests.modules.test_automation_module import DEFAULTS, ID, MODULE
from tests.roles.rolerun import run_role

# the role's variables are named after the module (which fills the automation slot)
P = f"{ID}_"
TOKEN = "t" * 32
PACK = "homelabnext"


class Api(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, doc=None):
        body = b"" if doc is None else json.dumps(doc).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        self._send(201, {"token": TOKEN})

    def do_GET(self):
        self.server.reads.append(self.path)
        if self.headers["X-Auth-Token"] != TOKEN:
            return self._send(401)
        self._send(200, list(self.server.rules.values()))

    def do_DELETE(self):
        if self.headers["X-Auth-Token"] != TOKEN:
            return self._send(401)
        rule = self.server.rules.pop(self.path.rsplit("/", 1)[1])
        self.server.deleted.append(f"{rule['pack']}.{rule['name']}")
        self._send(204)


@pytest.fixture
def api():
    server = ThreadingHTTPServer(("localhost", 0), Api)
    held = [(PACK, "on_kept"), (PACK, "on_retired"), ("chatops", "notify"), ("core", "on_retired")]
    server.rules = {
        f"id{n}": {"id": f"id{n}", "pack": pack, "name": name}
        for n, (pack, name) in enumerate(held)
    }
    server.reads, server.deleted = [], []
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    yield server
    server.shutdown()
    thread.join()
    server.server_close()


def _run(tmp_path: Path, api, rules=("on_kept",), check=False):
    folder = tmp_path / "src" / PACK / "rules"
    folder.mkdir(parents=True, exist_ok=True)
    for name in rules:
        (folder / f"{name}.yaml").write_text(f"---\nname: {name}\npack: {PACK}\n")
    return run_role(
        tmp_path,
        ID,
        "retired_rules",
        {
            P + "pack_src": str(tmp_path / "src"),
            P + "port": api.server_address[1],
            P + "ready_timeout": 5,
            P + "bind": "localhost",
        },
        env={
            "ANSIBLE_ROLES_PATH": str(MODULE / "roles"),
            secret_env_name(DEFAULTS[P + "admin_login_ref"]): "p" * 32,
            "no_proxy": "localhost",
        },
        check=check,
    )


def _changed(out: str) -> int:
    return int(out.split("changed=")[1].split()[0])


@pytest.mark.requires_tool("ansible-playbook")
def test_only_the_retired_rule_of_this_pack_is_deleted_and_only_once(tmp_path, api):
    first = _run(tmp_path, api)
    assert first.returncode == 0, first.stdout + first.stderr
    assert api.deleted == [f"{PACK}.on_retired"]
    assert "no longer has: on_retired" in first.stdout
    assert _changed(first.stdout) == 1
    assert TOKEN not in first.stdout
    assert api.reads == [f"/api/v1/rules?pack={PACK}"]

    second = _run(tmp_path, api)
    assert second.returncode == 0, second.stdout + second.stderr
    assert api.deleted == [f"{PACK}.on_retired"]
    assert _changed(second.stdout) == 0


@pytest.mark.requires_tool("ansible-playbook")
def test_a_rendered_pack_without_a_rule_deletes_nothing_and_fails(tmp_path, api):
    run = _run(tmp_path, api, rules=())
    assert run.returncode != 0
    assert "lists no rule, so no rule is deleted" in " ".join(run.stdout.split())
    assert api.deleted == [] and api.reads == []


@pytest.mark.requires_tool("ansible-playbook")
def test_check_mode_names_the_rule_and_deletes_nothing(tmp_path, api):
    run = _run(tmp_path, api, check=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "a real run would delete" in run.stdout and "on_retired" in run.stdout
    assert api.deleted == [] and _changed(run.stdout) == 0


@pytest.mark.requires_tool("ansible-playbook")
def test_check_mode_without_an_api_says_so(tmp_path, api):
    api.RequestHandlerClass = type("Down", (Api,), {"do_POST": lambda self: self._send(503)})
    run = _run(tmp_path, api, check=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "check mode cannot say which rules" in run.stdout
    assert api.deleted == []
