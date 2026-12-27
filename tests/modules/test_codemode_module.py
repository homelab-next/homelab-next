# SPDX-License-Identifier: Apache-2.0
"""``modules/codemode``: the Code Mode sandbox host (docs/codemode.md, CM-8c).

* The public tree loads clean with it; it provides no slot and has no egress.
* Off by default: no action list, no inbound key.
* The unit is the real ``hnx codemode serve`` command line, and keeps the hardening with exactly the
  listed exceptions; the probe tells a listed peer from a stranger and reads a closed port.
"""

from __future__ import annotations

import importlib.util
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from homelabnext.codemode import cli as codemode_cli
from homelabnext.codemode.service import RunnerService
from homelabnext.modules import cli as mcli
from homelabnext.modules import loader as ld
from tests.codemode.test_service import World

ROOT = Path(__file__).resolve().parents[2]
MODULE = ROOT / "modules" / "codemode"
DOC = ld.load_yaml(MODULE / "module.yml")
ROLE = MODULE / "roles" / "codemode"
DEFAULTS = yaml.safe_load((ROLE / "defaults" / "main.yml").read_text())
UNIT = (ROLE / "templates" / "codemode.service.j2").read_text()
PROBE = ROLE / "files" / "probe.py"


def _directives() -> list[str]:
    return [line for line in UNIT.splitlines() if line and not line.startswith(("#", "{"))]


def test_the_module_provides_no_slot_and_has_no_egress():
    assert DOC["kind"] == "feature" and DOC["id"] == "codemode" and "provides" not in DOC
    assert {r["cap"] for r in DOC["requires"]["capabilities"]} == {"cap:broker", "cap:secrets"}
    assert DOC["egress"] == "none"


@pytest.mark.static
def test_the_public_tree_loads_clean_with_it(capsys):
    assert mcli.main(["check", "--root", str(ROOT)]) == 0
    assert " 0 problem(s)" in capsys.readouterr().out


def test_it_is_off_by_default():
    assert DEFAULTS["codemode_allow_actions"] == []
    assert DEFAULTS["codemode_read_tier_only"] is False
    assert DEFAULTS["codemode_inbound_keys"] == []


def test_the_secrets_are_the_modules_declared_ones():
    assert DOC["config"]["runner_key"]["default"] == DEFAULTS["codemode_runner_key_ref"]
    assert DOC["config"]["sandbox_key"]["default"] == DEFAULTS["codemode_sandbox_key_ref"]


def test_the_unit_starts_the_real_command_with_the_bubblewrap_executor(monkeypatch):
    start = UNIT.index("ExecStart=")
    block = UNIT[start : UNIT.index("Restart=", start)]
    lines = [w for w in block.splitlines() if not w.startswith("{%")]
    words = " ".join(w.rstrip("\\") for w in lines).split("{{ codemode_hnx_bin }} codemode ")[1]
    for name in ("state_dir", "index_dir", "listen_socket", "inbound_group"):
        words = words.replace(f"{{{{ codemode_{name} }}}}", "x")
    for name in ("runner_link_dir", "sandbox_link_dir"):
        words = words.replace(f"{{{{ codemode_{name} }}}}", "x")
    words = words.replace("{{ codemode_inbound_uid }}", "1").replace("{{ codemode_uid }}", "2")
    argv = words.replace("{{ action }}", "a.b").split()
    seen = {}
    monkeypatch.setattr(codemode_cli, "_serve", lambda a: seen.update(vars(a)) or 0)
    assert codemode_cli.main(argv) == 0  # argparse refuses an option the command does not have
    assert seen["executor"] == "bubblewrap" and seen["test_only_fake"] is False
    assert seen["allow_uid"] == [1] and seen["relay_uid"] == [2]
    assert seen["allow_action"] == ["a.b"] and seen["read_tier_only"] is True


def test_the_unit_is_hardened_with_exactly_the_exceptions_bubblewrap_needs():
    d = _directives()
    for line in (
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "PrivateNetwork=yes",
        "ProtectSystem=strict",
        "ProtectHome=tmpfs",
        "RestrictNamespaces=user mnt pid net ipc uts cgroup",
        "SystemCallFilter=@system-service @mount sethostname",
        "RestrictAddressFamilies=AF_UNIX AF_INET AF_NETLINK",
    ):
        assert line in d, line
    keys = {line.split("=")[0] for line in d}
    for off in (  # each makes bwrap fail, or the executor's kill (the unit says why)
        "RestrictSUIDSGID",
        "ProtectHostname",
        "ProtectKernelTunables",
        "ProtectKernelLogs",
        "ProtectControlGroups",
    ):
        assert off not in keys, off
        assert off in UNIT, f"{off}: left out with no reason"


@pytest.mark.static
def test_the_readme_says_it_is_no_boundary_yet_and_off():
    text = (MODULE / "README.md").read_text()
    for needle in ("not yet called an isolation boundary", "CM-13 to CM-15", "Off by default"):
        assert needle in text, needle


def _probe(*args: str) -> str:
    out = subprocess.run(
        [sys.executable, "-I", str(PROBE), *args], capture_output=True, text=True, timeout=30
    )
    return out.stdout.strip()


@pytest.mark.parametrize("uid_offset, said", [(0, "request-malformed"), (1, "peer-refused")])
def test_the_probe_reads_the_services_own_answer(short_sock_dir, uid_offset, said):
    path = short_sock_dir / "r.sock"
    with RunnerService(
        _NoRunner(), path, allowed_uids=[os.getuid() + uid_offset], group=os.getgid()
    ):
        assert _probe("ask", str(path)) == said


class _NoRunner:
    executor = None

    def sweep(self) -> None:
        pass


def test_the_probe_reads_a_closed_port_as_refused_by_the_port():
    with socket.socket() as s:
        s.bind(("localhost", 0))  # bound, never listening: a connection is refused
        assert _probe("tcp", str(s.getsockname()[1])) == "ECONNREFUSED"


@pytest.mark.parametrize("role, says", [("runner", "unknown-token"), ("sandbox", "token-invalid")])
def test_the_probe_reaches_the_broker_as_each_login(short_sock_dir, role, says):
    spec = importlib.util.spec_from_file_location("codemode_probe", PROBE)
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    w = World(short_sock_dir)
    try:
        other = {"runner": "sandbox", "sandbox": "runner"}[role]
        assert probe.link(role, str(short_sock_dir / "run" / f"{role}.sock")) == says
        assert probe.link(role, str(short_sock_dir / "run" / f"{other}.sock")) != says
        assert probe.link(role, str(short_sock_dir / "absent.sock")) != says
    finally:
        w.close()
