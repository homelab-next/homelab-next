# SPDX-License-Identifier: Apache-2.0
"""The ``codemode-executor`` suite against the bubblewrap executor, on a machine that can make its
box (``HNX_CODEMODE_BWRAP`` or ``bwrap`` on ``PATH``, user namespaces, a user systemd).

Passing it does **not** show the executor is an isolation boundary: the probes of CM-13 and CM-14
have not run, and nothing here tries to get out of the box.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from conformance.protocols.codemode_executor import (
    DEFAULT_BROKER_BIND,
    BrokerEndpoint,
    Limits,
)
from homelabnext.codemode.bwrap_executor import BwrapExecutor, ExecutorUnavailable

ROOT = Path(__file__).resolve().parents[2]
NOBODY = BrokerEndpoint(*DEFAULT_BROKER_BIND, token="t")  # never called


@pytest.fixture(scope="module")
def box():
    try:
        return BwrapExecutor()
    except ExecutorUnavailable as exc:
        pytest.skip(f"the bubblewrap box is not available: {exc}")


def test_the_contract_suite_passes(box):
    from homelabnext.conform.runner import run_capability

    run = run_capability("codemode-executor", "codemode-executor-bubblewrap", ROOT)
    assert run.error is None and run.too_few is None, run.error
    failed = [(r.check_id, r.evidence) for r in run.results if r.status != "pass"]
    assert not failed and len(run.results) == 18, failed


@pytest.mark.parametrize(
    ("program", "limits", "cap"),
    [
        # the suite's own wall case is shorter than the box takes to start: here the program runs
        ("import time\nprint('started')\ntime.sleep(30)", Limits(wall_s=2.0), "wall"),
        ("print('started')\nwhile True:\n    pass", Limits(cpu_s=0.3), "cpu"),
        ("print('started')\nx = bytearray(512 << 20)", Limits(memory_bytes=96 << 20), "memory"),
    ],
)
def test_a_cap_ends_a_program_that_has_started(box, program, limits, cap):
    res = box.run(program, language="python", broker=NOBODY, limits=limits)
    assert (res.status, res.limit, res.output) == ("limit", cap, "started\n"), res


def test_a_value_far_over_its_cap_and_one_after_a_thread(box):
    limits = Limits(result_bytes=1000)
    res = box.run("result = 'x' * (8 << 20)", language="python", broker=NOBODY, limits=limits)
    assert (res.status, res.truncated, res.value) == ("ok", True, '"' + "x" * 999), res.status
    program = "import threading, time\nthreading.Thread(target=time.sleep, args=(30,)).start()"
    res = box.run(program + "\nresult = 2", language="python", broker=NOBODY, limits=limits)
    assert (res.status, res.value) == ("ok", 2), res
