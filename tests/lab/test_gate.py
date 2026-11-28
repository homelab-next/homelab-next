# SPDX-License-Identifier: Apache-2.0
"""``hnx lab gate``: the post-deploy health gate. Every exit code is held, in particular the two a
deploy script must not confuse: a red (1) and a check that could not be made (100), and neither is
a pass. SSH is a fake: no network, no host."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from homelabnext import cli
from homelabnext.lab import gate

SHA = "a" * 64
OLD = "b" * 64


def register(tmp_path: Path, *criteria: tuple[str, str]) -> Path:
    body = "version: 1\ncriteria:\n"
    for cid, obs in criteria:
        body += (
            f"- id: {cid}\n  statement: A check for {cid}.\n  evidence: auto\n  observable: {obs!r}\n"
            f"  expected: exit 0\n  remediation: Fix {cid} by doing the one thing that fixes it.\n"
        )
    p = tmp_path / "invariants.yml"
    p.write_text(body)
    return p


def run_gate(tmp_path, *args):
    return gate.main([*map(str, args), "--root", str(tmp_path)])


def test_all_green_exits_zero_and_writes_the_results(tmp_path, capsys):
    reg = register(tmp_path, ("N-01", "true"), ("N-02", "echo fine"))
    out = tmp_path / "r.json"
    assert run_gate(tmp_path, reg, "--json", out) == 0
    text = capsys.readouterr().out
    assert "GATE GREEN: 2 check(s), 0 red" in text
    assert json.loads(out.read_text())["results"]["N-02"]["status"] == "pass"


def test_a_red_exits_one_and_prints_the_criterions_remediation(tmp_path, capsys):
    reg = register(tmp_path, ("N-01", "true"), ("N-02", "echo broken; exit 1"))
    assert run_gate(tmp_path, reg) == 1
    text = capsys.readouterr().out
    assert "GATE RED" in text and "fail  N-02" in text
    assert "-> Fix N-02 by doing the one thing" in text and "Fix N-01" not in text


def test_could_not_measure_is_100_never_a_pass(tmp_path, capsys):
    reg = register(tmp_path, ("N-01", "true"), ("N-02", "exit 100"))
    assert run_gate(tmp_path, reg) == 100
    assert "GATE NOT MEASURED" in capsys.readouterr().out


def test_a_red_beats_could_not_measure(tmp_path):
    reg = register(tmp_path, ("N-01", "exit 100"), ("N-02", "exit 1"))
    assert run_gate(tmp_path, reg) == 1


def test_only_and_skip_choose_the_criteria_and_an_unknown_id_is_refused(tmp_path, capsys):
    reg = register(tmp_path, ("N-01", "true"), ("N-02", "exit 1"))
    assert run_gate(tmp_path, reg, "--only", "N-01") == 0
    assert run_gate(tmp_path, reg, "--skip", "N-02") == 0
    assert run_gate(tmp_path, reg, "--only", "N-09") == 2
    assert "not in the register: N-09" in capsys.readouterr().err
    # a gate that checks nothing is not green
    assert run_gate(tmp_path, reg, "--skip", "N-01,N-02") == 2


def test_a_register_that_does_not_parse_is_a_usage_error_not_a_red(tmp_path):
    bad = tmp_path / "bad.yml"
    bad.write_text("criteria: [not a mapping")
    assert run_gate(tmp_path, bad) == 2
    assert run_gate(tmp_path, tmp_path / "missing.yml") == 2


# ------------------------------------------------------------------ over SSH


class FakeSSH:
    """subprocess.run for ``ssh ... user@host <remote>``: per-host answers for the wheel hash, and a record of every call."""

    def __init__(self, wheels: dict[str, tuple[int, str]], observable_rc: int = 0):
        self.wheels, self.calls, self.observable_rc = wheels, [], observable_rc

    real = staticmethod(subprocess.run)

    def __call__(self, cmd, **kw):
        if cmd[0] != "ssh":  # a local observable runs for real
            return self.real(cmd, **kw)
        assert "BatchMode=yes" in cmd
        target, remote = cmd[-2], cmd[-1]
        host = target.split("@", 1)[1]
        self.calls.append((target, remote))
        if "sha256sum" in remote:
            rc, out = self.wheels.get(host, (255, "ssh: connect to host: No route"))
            return subprocess.CompletedProcess(cmd, rc, out, "")
        return subprocess.CompletedProcess(cmd, self.observable_rc, "ran remotely\n", "")


def line(sha):
    return f"{sha}  /opt/hnx/releases/r1/dist/homelabnext-0.1.0-py3-none-any.whl\n"


def test_ssh_runs_each_observable_on_the_runner_as_sudo(tmp_path, monkeypatch):
    fake = FakeSSH({})
    monkeypatch.setattr(subprocess, "run", fake)
    reg = register(tmp_path, ("N-01", "hnx-lab-probe http http://x/health && true"))
    assert run_gate(tmp_path, reg, "--ssh", "runner-1", "--ssh-user", "ops") == 0
    ((target, remote),) = fake.calls
    assert target == "ops@runner-1"
    assert remote.startswith("sudo -n bash -o pipefail -c ")
    assert "hnx-lab-probe http http://x/health && true" in remote
    fake.observable_rc = 255  # ssh itself failed: could not measure
    assert run_gate(tmp_path, reg, "--ssh", "runner-1") == 100


def test_runtime_freshness_passes_only_when_every_host_runs_the_pinned_wheel(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(subprocess, "run", FakeSSH({"h1": (0, line(SHA)), "h2": (0, line(SHA))}))
    reg = register(tmp_path, ("N-01", "true"))
    args = [reg, "--runtime-sha", SHA, "--runtime-hosts", "h1,h2"]
    assert run_gate(tmp_path, *args) == 0
    assert "2 host(s) run the pinned wheel aaaaaaaaaaaa" in capsys.readouterr().out


def test_a_host_on_an_old_wheel_is_red_and_named_with_its_remediation(
    tmp_path, monkeypatch, capsys
):
    monkeypatch.setattr(subprocess, "run", FakeSSH({"h1": (0, line(SHA)), "h2": (0, line(OLD))}))
    reg = register(tmp_path, ("N-01", "true"))
    assert run_gate(tmp_path, reg, "--runtime-sha", SHA, "--runtime-hosts", "h1,h2") == 1
    text = capsys.readouterr().out
    assert "h2: bbbbbbbbbbbb" in text and "h1:" not in text.split("runtime-freshness")[1]
    assert "--tags runtime" in text and "LL-605" in text


def test_an_unreachable_host_is_100_and_does_not_hide_a_stale_one(tmp_path, monkeypatch):
    fake = FakeSSH({"h1": (0, line(SHA))})  # h2 unknown: ssh exits 255
    monkeypatch.setattr(subprocess, "run", fake)
    reg = register(tmp_path, ("N-01", "true"))
    args = [reg, "--runtime-sha", SHA, "--runtime-hosts", "h1,h2"]
    assert run_gate(tmp_path, *args) == 100
    fake.wheels["h3"] = (0, line(OLD))
    assert run_gate(tmp_path, reg, "--runtime-sha", SHA, "--runtime-hosts", "h1,h2,h3") == 1


def test_a_host_with_no_runtime_is_red_and_two_wheels_never_pass(tmp_path, monkeypatch):
    monkeypatch.setattr(
        subprocess, "run", FakeSSH({"h1": (1, "sha256sum: ...whl: No such file or directory")})
    )
    reg = register(tmp_path, ("N-01", "true"))
    assert run_gate(tmp_path, reg, "--runtime-sha", SHA, "--runtime-hosts", "h1") == 1
    monkeypatch.setattr(subprocess, "run", FakeSSH({"h1": (0, line(SHA) + line(OLD))}))
    assert run_gate(tmp_path, reg, "--runtime-sha", SHA, "--runtime-hosts", "h1") == 1


def test_the_runtime_check_needs_its_pin_and_its_hosts_and_an_empty_host_list_is_not_a_pass(
    tmp_path, monkeypatch
):
    reg = register(tmp_path, ("N-01", "true"))
    assert run_gate(tmp_path, reg, "--runtime-hosts", "h1") == 2  # no pin
    assert run_gate(tmp_path, reg, "--runtime-sha", "short", "--runtime-hosts", "h1") == 2
    assert run_gate(tmp_path, reg, "--runtime-sha", SHA) == 2  # no hosts
    inv = tmp_path / "hosts.yml"
    inv.write_text("all:\n  children:\n    modhost_a:\n      hosts: {}\n")
    gv = tmp_path / "gv"
    gv.mkdir()
    (gv / "modhost_a.yml").write_text(f"hnx_runtime_wheel_sha256: {SHA}\n")
    # the group carries the runtime but has no host: nothing was checked, so nothing passed
    assert (
        run_gate(
            tmp_path,
            reg,
            "--runtime-sha",
            SHA,
            "--runtime-inventory",
            inv,
            "--runtime-group-vars",
            gv,
        )
        == 100
    )


def test_runtime_hosts_come_from_the_modhost_groups_that_set_the_runtime(tmp_path):
    inv = tmp_path / "hosts.yml"
    inv.write_text(
        "all:\n  children:\n"
        "    guests: {hosts: {g1: , g2: }}\n"
        "    modhost_a: {hosts: {g1: }}\n"
        "    modhost_b: {hosts: {g2: }}\n"
        "    modhost_c: {hosts: {g3: }}\n"
    )
    gv = tmp_path / "gv"
    gv.mkdir()
    (gv / "modhost_a.yml").write_text(f"hnx_runtime_wheel_sha256: {SHA}\nother: 1\n")
    (gv / "modhost_b.yml").write_text("something_else: 1\n")  # no runtime on g2
    # modhost_c has no group_vars file at all
    assert gate.runtime_hosts(inv, gv) == ["g1"]


def test_the_pin_is_read_from_the_control_plane_group_vars(tmp_path, monkeypatch):
    pin = tmp_path / "hnx_control_plane.yml"
    pin.write_text(f"hnx_runtime_wheel_sha256: {SHA}\nhnx_runtime_source_commit: abc\n")
    assert gate.pinned_sha(pin) == SHA
    pin.write_text("hnx_runtime_wheel_sha256: nope\n")
    with pytest.raises(ValueError):
        gate.pinned_sha(pin)
    pin.write_text(f"hnx_runtime_wheel_sha256: {SHA}\n")
    monkeypatch.setattr(subprocess, "run", FakeSSH({"h1": (0, line(SHA))}))
    assert (
        run_gate(
            tmp_path,
            register(tmp_path, ("N-01", "true")),
            "--runtime-pin",
            pin,
            "--runtime-hosts",
            "h1",
        )
        == 0
    )


@pytest.mark.static
def test_the_command_is_wired_into_the_cli(tmp_path, capsys):
    assert "lab" in cli.COMMANDS
    reg = register(tmp_path, ("N-01", "true"))
    assert cli.main(["lab", "gate", str(reg), "--root", str(tmp_path)]) == 0
    assert cli.main(["lab"]) == 2
