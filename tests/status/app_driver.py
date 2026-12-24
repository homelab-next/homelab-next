# SPDX-License-Identifier: Apache-2.0
"""Runs the scenarios of the phone app's tests in ``fixtures/app_drive.js``.  One node process per
pytest worker loads jsdom once and takes one scenario per line; every scenario has its own window
and state there.  A scenario that breaks, hangs or leaves a timer fails alone: its process is ended
and the next one starts a new one.  :func:`alone` is the same driver in a process of its own.
The Approvals page's script has a driver of the same kind (``fixtures/approvals_outcome_smoke.js``),
whose scenarios talk to a live hub: :data:`OUTCOME`."""

from __future__ import annotations

import contextlib
import json
import os
import selectors
import subprocess
import tempfile
import time
from pathlib import Path

from test_approvals_inplace import _jsdom_dir

DRIVER = Path(__file__).with_name("fixtures") / "app_drive.js"
OUTCOME_DRIVER = DRIVER.with_name("approvals_outcome_smoke.js")
LIMIT_S = 60.0  # for one scenario, the start of node and jsdom included


def _env() -> dict[str, str]:
    return {**os.environ, "NODE_PATH": _jsdom_dir() or ""}


def alone(given: dict) -> str:
    run = subprocess.run(["node", str(DRIVER)], env=_env(), input=json.dumps(given),
                         capture_output=True, text=True, timeout=LIMIT_S)  # fmt: skip
    assert run.returncode == 0, run.stderr
    return run.stdout


class Driver:
    def __init__(self, script: Path = DRIVER) -> None:
        self.script = script
        self.proc: subprocess.Popen[bytes] | None = None
        self.said = None  # what node wrote to stderr

    def _start(self) -> subprocess.Popen[bytes]:
        self.said = tempfile.TemporaryFile()  # noqa: SIM115 - closed with the process
        self.proc = subprocess.Popen(["node", str(self.script), "--serve"], env=_env(),
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=self.said)  # fmt: skip
        return self.proc

    def ask(self, given: dict, limit: float = LIMIT_S) -> str:
        """The driver's answer to one scenario, as it wrote it."""
        proc = self.proc or self._start()
        try:
            proc.stdin.write(json.dumps(given).encode() + b"\n")
            proc.stdin.flush()
            line, why = self._line(proc, time.monotonic() + limit)
        except OSError as exc:
            line, why = b"", f"the driver is gone: {exc}"
        except BaseException:  # its answer may still come, and would be the next one's
            self._end()
            raise
        if not why and line.startswith(b'{"broke":'):
            why = json.loads(line)["broke"]
        if why:
            self.said.seek(0)
            why += "\n" + self.said.read().decode(errors="replace")[-4000:]
            self._end()
            raise AssertionError(why)
        return line.decode()

    @staticmethod
    def _line(proc: subprocess.Popen[bytes], until: float) -> tuple[bytes, str]:
        parts = []
        with selectors.DefaultSelector() as ready:
            ready.register(proc.stdout, selectors.EVENT_READ)
            while True:
                left = until - time.monotonic()
                if left <= 0 or not ready.select(left):
                    return b"", "the scenario did not end in time"
                part = os.read(proc.stdout.fileno(), 1 << 16)
                if not part:
                    return b"", "the driver ended without an answer"
                parts.append(part)
                if part.endswith(b"\n"):  # one line for one scenario
                    return b"".join(parts)[:-1], ""

    def _end(self) -> None:
        proc, self.proc = self.proc, None
        proc.kill()
        proc.wait()
        for pipe in (proc.stdin, proc.stdout, self.said):
            with contextlib.suppress(OSError):  # what was not written is of no use any more
                pipe.close()

    def close(self) -> None:
        """End of input: the process must end by itself, and well."""
        proc = self.proc
        if proc is None:
            return
        proc.stdin.close()
        try:
            code = proc.wait(timeout=10)
        finally:
            self._end()
        assert code == 0, f"{self.script.name} ended with {code}"


SHARED = Driver()
OUTCOME = Driver(OUTCOME_DRIVER)
