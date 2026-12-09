# SPDX-License-Identifier: Apache-2.0
"""``hnx gen agent-units`` hands the render to the controller (its own render, so a deploy installs
exactly what the controller checks runs against): the arguments, the exit status, the binary."""

import json
import sys

import pytest

from homelabnext.cli import main as hnx


@pytest.fixture
def controller(tmp_path):
    """A stand-in controller that records its argv and exits with $FAKE_EXIT."""
    log = tmp_path / "argv.json"
    script = tmp_path / "controller"
    script.write_text(
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        f"open({str(log)!r}, 'w').write(json.dumps(sys.argv[1:]))\n"
        "sys.exit(int(os.environ.get('FAKE_EXIT', '0')))\n"
    )
    script.chmod(0o755)
    return script, log


def test_it_runs_the_controllers_render(controller, monkeypatch):
    script, log = controller
    monkeypatch.setenv("HNX_CONTROLLER_BIN", str(script))
    assert hnx(["gen", "agent-units", "--config", "/etc/c.yaml", "--out", "/"]) == 0
    assert json.loads(log.read_text()) == ["agent-units", "--config", "/etc/c.yaml", "--out", "/"]
    monkeypatch.setenv("FAKE_EXIT", "1")
    assert hnx(["gen", "agent-units", "--config", "c", "--out", "o", "--check"]) == 1
    assert json.loads(log.read_text())[-1] == "--check"


def test_the_flag_wins_and_a_relative_binary_is_refused(controller, monkeypatch, capsys):
    script, log = controller
    monkeypatch.setenv("HNX_CONTROLLER_BIN", "/nonexistent/controller")
    assert (
        hnx(["gen", "agent-units", "--config", "c", "--out", "o", "--controller", str(script)]) == 0
    )
    assert log.exists()
    assert (
        hnx(["gen", "agent-units", "--config", "c", "--out", "o", "--controller", "controller"])
        == 2
    )
    assert "absolute" in capsys.readouterr().err
    assert hnx(["gen", "agent-units", "--config", "c", "--out", "o"]) == 2
    assert "cannot run the controller" in capsys.readouterr().err


def test_usage(capsys):
    assert hnx(["gen", "agent-units", "--out", "o"]) == 2
    assert "agent-units" in capsys.readouterr().err
