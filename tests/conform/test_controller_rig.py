# SPDX-License-Identifier: Apache-2.0
"""``live_controller`` chooses its ports before anything listens on them: a port that another process
takes in between costs one more start, and any other fault stops what was started."""

import errno

import pytest

from tests.conform import controller_rig as rig


@pytest.fixture
def started(monkeypatch):
    log = []

    def write_config(work, port):
        (work / "endpoint").write_text(f"http://{rig.LOOPBACK}:{port}\n")

    monkeypatch.setattr(rig.harness, "write_config", write_config)
    monkeypatch.setattr(rig.harness, "start", lambda work: log.append("start"))
    monkeypatch.setattr(rig.harness, "stop", lambda work: log.append("stop"))
    return log


def _controller(monkeypatch, *faults):
    left = list(faults)

    class Controller:
        def __init__(self, url, **kw):
            if left:
                raise left.pop(0)

        def close(self):
            pass

    monkeypatch.setattr(rig.adapter, "Controller", Controller)


def test_a_taken_port_costs_one_more_start(monkeypatch, tmp_path, started):
    _controller(monkeypatch, OSError(errno.EADDRINUSE, "taken"))
    with rig.live_controller(tmp_path / "controller", tmp_path / "work"):
        assert started == ["start", "stop", "start"]
    assert started == ["start", "stop", "start", "stop"]


@pytest.mark.parametrize(
    ("faults", "starts"),
    [([OSError(errno.EADDRINUSE, "taken")] * 3, 3), ([OSError(errno.EACCES, "no")], 1)],
)
def test_what_was_started_is_stopped_when_it_does_not_come_up(
    monkeypatch, tmp_path, started, faults, starts
):
    _controller(monkeypatch, *faults)
    with pytest.raises(OSError), rig.live_controller(tmp_path / "controller", tmp_path / "work"):
        pytest.fail("not reached")
    assert started == ["start", "stop"] * starts
