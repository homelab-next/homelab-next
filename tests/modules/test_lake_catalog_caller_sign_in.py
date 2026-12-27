# SPDX-License-Identifier: Apache-2.0
"""The lake-table probes of ``lab-checks`` can carry an OpenID provider's token to the lake's catalog: off by
default; with a client set, the token goes over https (or to this machine) only and neither it nor the secret
is printed. (The dataflow module's sign-in is tested beside its other tests.)"""

from __future__ import annotations

import http.server
import importlib.machinery
import importlib.util
import json
import os
import subprocess
import threading
import urllib.parse
from pathlib import Path
from typing import ClassVar

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
CHECKS = ROOT / "modules" / "lab-checks" / "roles" / "lab_checks"
LOOP = ".".join(["127", "0", "0", "1"])
CLIENT_VALUE = "synthetic-client-value-0001"
TOKEN = "synthetic.access.token"


def _load(name: str, path: Path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


probe = _load("hnx_lab_probe_signin", CHECKS / "files" / "hnx-lab-probe")


class _Handler(http.server.BaseHTTPRequestHandler):
    log: ClassVar[list] = []
    routes: ClassVar[dict] = {}

    def log_message(self, *a):
        pass

    def _answer(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        _Handler.log.append((self.command, self.path, dict(self.headers), body))
        status, text = _Handler.routes.get(self.path.split("?")[0], (404, b""))
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/elsewhere")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(text)))
        self.end_headers()
        self.wfile.write(text)

    do_GET = do_POST = _answer


@pytest.fixture
def server(monkeypatch):
    monkeypatch.delenv("HNX_LAB_CATALOG_SIGNIN", raising=False)
    _Handler.log = []
    _Handler.routes = {
        "/token": (200, json.dumps({"access_token": TOKEN, "expires_in": 60}).encode()),
        "/v1/namespaces/soc/tables/t": (
            200,
            json.dumps(
                {
                    "metadata": {
                        "current-snapshot-id": 1,
                        "statistics": [{"snapshot-id": 1, "statistics-path": "s3://w/s.puffin"}],
                    }
                }
            ).encode(),
        ),
        "/catalog/v1/config": (200, b"{}"),
    }
    srv = http.server.ThreadingHTTPServer((LOOP, 0), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://{LOOP}:{srv.server_address[1]}"
    srv.shutdown()


def _settings(tmp_path: Path, token_url: str, **extra) -> str:
    (tmp_path / "secret").write_text(CLIENT_VALUE + "\n")
    cfg = {"token_url": token_url, "client_id": "checks", "secret_file": str(tmp_path / "secret"),
           "scope": "lake-catalog", "audience": "", "ca_file": ""} | extra  # fmt: skip
    (tmp_path / "signin.json").write_text(json.dumps(cfg))
    return str(tmp_path / "signin.json")


def _stats(base: str, *more: str) -> int:
    return probe.main(["lake-table-stats", base + "/v1", "soc", "t", *more])


@pytest.mark.parametrize("by", ["argument", "environment"])
def test_the_probe_signs_in_and_sends_the_token(server, tmp_path, monkeypatch, capsys, by):
    settings = _settings(tmp_path, server + "/token")
    if by == "environment":
        monkeypatch.setenv("HNX_LAB_CATALOG_SIGNIN", settings)
        assert _stats(server) == 0
    else:
        assert _stats(server, "--sign-in", settings) == 0
    (_, path, _, body), (_, _, headers, _) = _Handler.log
    assert path == "/token"
    assert dict(urllib.parse.parse_qsl(body.decode())) == {
        "grant_type": "client_credentials", "client_id": "checks", "client_secret": CLIENT_VALUE, "scope": "lake-catalog"}  # fmt: skip
    assert headers["Authorization"] == "Bearer " + TOKEN
    out = "".join(capsys.readouterr())
    assert CLIENT_VALUE not in out and TOKEN not in out


def test_without_settings_the_probe_sends_no_token(server):
    assert _stats(server) == 0
    assert len(_Handler.log) == 1 and "Authorization" not in _Handler.log[0][2]


@pytest.mark.parametrize(
    "answer",
    [(401, json.dumps({"error": "invalid_client", "echo": CLIENT_VALUE}).encode()), (302, b""),
     (200, b"not json " + TOKEN.encode()), (200, json.dumps({"access_token": "a\nb"}).encode()), (200, b"{}")],
    ids=["refused", "redirect", "not-json", "header-splitting", "no-token"],
)  # fmt: skip
def test_no_token_means_cannot_measure_and_nothing_is_printed(server, tmp_path, capsys, answer):
    _Handler.routes["/token"] = answer
    assert _stats(server, "--sign-in", _settings(tmp_path, server + "/token")) == 100
    assert [p for _, p, _, _ in _Handler.log] == [
        "/token"
    ]  # no redirect followed, the catalog not asked
    out = "".join(capsys.readouterr())
    assert "catalog sign-in" in out and CLIENT_VALUE not in out and TOKEN not in out


def test_neither_the_secret_nor_the_token_goes_over_plain_http(server, tmp_path, capsys):
    assert _stats(server, "--sign-in", _settings(tmp_path, "http://idp.example.com/token")) == 100
    assert "https" in "".join(capsys.readouterr())
    settings = _settings(tmp_path, server + "/token")
    assert (
        probe.main(
            ["lake-table-stats", "http://catalog.example.com/v1", "soc", "t", "--sign-in", settings]
        )
        == 100
    )
    assert "not https" in "".join(capsys.readouterr()) and _Handler.log == []


def test_settings_that_cannot_be_read_are_cannot_measure(server, tmp_path):
    assert _stats(server, "--sign-in", str(tmp_path / "absent.json")) == 100
    assert _Handler.log == []


# ------------------------------------------------------------------------------------------- the roles
def _play(tmp_path: Path, tasks: list, variables: dict, *, env: dict | None = None):
    play = [
        {
            "hosts": "localhost",
            "connection": "local",
            "gather_facts": False,
            "vars": variables,
            "tasks": tasks,
        }
    ]
    (tmp_path / "p.yml").write_text(yaml.safe_dump(play, sort_keys=False))
    return subprocess.run(
        ["ansible-playbook", "-i", "localhost,", str(tmp_path / "p.yml")],
        capture_output=True, text=True, cwd=tmp_path, check=False,
        env=os.environ | {"ANSIBLE_LOOKUP_PLUGINS": str(ROOT / "ansible" / "plugins" / "lookup"), "BAO_ADDR": ""} | (env or {}),
    )  # fmt: skip


def _yaml(path: Path):
    return yaml.safe_load(path.read_text())


def _named(tasks: list, *names: str) -> list:
    found = {t.get("name"): t for top in tasks for t in [top, *top.get("block", [])]}
    return [found[n] for n in names]


def _dump(tmp_path: Path, expr: str) -> dict:
    return {
        "name": "dump",
        "ansible.builtin.copy": {"dest": str(tmp_path / "out.json"), "content": expr},
    }


GOOD = {
    "token_url": "https://idp.example.com/token",
    "client_id": "flows",
    "client_secret_ref": "secret:x/y",
}


def role_refusals(tmp_path: Path, path: Path, task_name: str, prefix: str, values: dict):
    """The role's own catalog sign-in conditions over ``values``, as a play."""
    [task] = _named(_yaml(path / "tasks" / "validate.yml"), task_name)
    that = [
        c
        for c in task["ansible.builtin.assert"]["that"]
        if "catalog_client" in c or "catalog_token" in c
    ]
    that = [c for c in that if "extra_parameters" not in c]
    variables = _yaml(path / "defaults" / "main.yml") | _yaml(path / "vars" / "main.yml")
    variables |= {f"{prefix}_catalog_{k}": v for k, v in values.items()}
    return _play(tmp_path, [{"name": "check", "ansible.builtin.assert": {"that": that}}], variables)


SETTINGS = [
    ({}, True), (GOOD, True), (GOOD | {"token_url": f"http://{LOOP}:8080/token"}, True),
    ({"client_id": "flows"}, False), (GOOD | {"client_secret_ref": ""}, False),
    (GOOD | {"token_url": "http://idp.example.com/token"}, False),
    (GOOD | {"token_url": f"http://{LOOP}.example.com/token"}, False),
    (GOOD | {"client_secret_ref": "a-value-not-a-reference"}, False)]  # fmt: skip
IDS = ["off", "on", "loopback", "id-alone", "no-secret", "plain-http", "look-alike", "a-value"]


@pytest.mark.static
@pytest.mark.parametrize(("values", "ok"), SETTINGS, ids=IDS)
def test_the_checks_role_takes_all_three_settings_or_none_and_https(tmp_path, values, ok):
    r = role_refusals(tmp_path, CHECKS, "Validate the inputs", "lab_checks", values)
    assert (r.returncode == 0) is ok, r.stdout + r.stderr


@pytest.mark.static
def test_the_runners_unit_names_the_settings_only_with_a_client():
    import jinja2

    env = jinja2.Environment(
        autoescape=jinja2.select_autoescape(default_for_string=False),  # a unit file, not HTML
        trim_blocks=True,
        keep_trailing_newline=True,
        undefined=jinja2.ChainableUndefined,
    )
    env.filters["regex_replace"] = lambda v, *a: v
    text = (CHECKS / "templates" / "lab-checks.service.j2").read_text()
    base = _yaml(CHECKS / "defaults" / "main.yml") | {"lab_checks_signin_config": "/etc/x.json"}
    off = env.from_string(text).render(base | {"lab_checks_catalog_client_id": ""})
    on = env.from_string(text).render(base | {"lab_checks_catalog_client_id": "checks"})
    added = [ln for ln in on.splitlines() if ln not in off.splitlines()]
    assert added == ["# the lake-table probes sign in to the catalog with these settings (no secret here)",
                     "Environment=HNX_LAB_CATALOG_SIGNIN=/etc/x.json"]  # fmt: skip
    assert "SIGNIN" not in off and on.replace("\n".join(added) + "\n", "") == off
