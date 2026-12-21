# SPDX-License-Identifier: Apache-2.0
"""Subject for the ``codemode-runner`` suite over the runner **service** (ADR-0031 CM-8a).

The suite asks a broker, as an agent, to run programs through ``codemode.execute``.  Here that
request leaves the broker through the path the lab uses: the handler's client
(:func:`homelabnext.codemode.client.execute`) over the service's Unix socket
(:class:`homelabnext.codemode.service.RunnerService`), whose runner speaks to the reference
broker over two broker sockets, once as its runner peer and once as the sandbox peer.  What is
fake is the test-only forking executor (**not an isolation boundary**) and the peers' uids (every
process here is one user, so each broker socket is told its peer's uid, as the broker's own socket
tests do).  Token lists are the broker's own view of what the actor holds (the suite's commands
are in no search index; a deployment passes a read-only list instead, ``serve``).  Everything lives in one
private temporary directory, removed by ``close``.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from conformance.fakes.code_executor import ForkingExecutor
from conformance.fakes.codemode_runner import _granted
from homelabnext.broker.server import BrokerServer, PeerMap
from homelabnext.broker.service import make as make_broker
from homelabnext.codemode.client import execute
from homelabnext.codemode.runner import DEFAULT_RUNNER_ID, Runner
from homelabnext.codemode.service import RunnerService, open_service

__all__ = ["ServiceRunner", "make"]

RUNNER_UID, SANDBOX_UID = 3001, 3102


class ServiceRunner:
    """The runner service behind its socket, as a ``codemode-runner`` subject."""

    def __init__(self) -> None:
        self.broker = make_broker()
        self.features = frozenset(getattr(self.broker, "features", ()))
        self.runner_id = DEFAULT_RUNNER_ID
        self._tmp = Path(tempfile.mkdtemp(prefix="hnx-cm-svc-"))
        peers = PeerMap(
            {
                "codemode": {
                    "runners": [{"uid": RUNNER_UID, "service": self.runner_id}],
                    "sandboxes": [{"uid": SANDBOX_UID}],
                }
            }
        )
        self._servers: list[BrokerServer] = []
        for name, uid in (("runner", RUNNER_UID), ("sandbox", SANDBOX_UID)):
            srv = BrokerServer(self.broker, self._tmp / "run" / f"{name}.sock", peers=peers)
            srv.credentials = lambda _conn, uid=uid: (0, uid, 0)
            self._servers.append(srv.start())
        self._executor = ForkingExecutor()
        self.languages = frozenset(self._executor.languages)
        self.service: RunnerService = open_service(
            self._tmp / "state",
            self._tmp / "no-index",
            self._tmp / "run" / "runner.sock",
            self._tmp / "run" / "sandbox.sock",
            self._tmp / "listen" / "runner.sock",
            self._executor,
            allowed_uids=[os.getuid()],
            group=os.getegid(),
            actions_for=_granted(self.broker),
        ).start()
        self.broker.register_runner(self.runner_id, self.handle)

    def handle(self, request: Any) -> Any:
        return execute(self.service.path, request)

    def journal(self, actor: str, execution_id: str) -> Any:
        runner: Runner = self.service.runner
        return runner.journal(actor, execution_id)

    def close(self) -> None:
        self.service.close()  # also closes the executor
        for srv in self._servers:
            srv.close()
        close = getattr(self.broker, "close", None)
        if callable(close):
            close()
        shutil.rmtree(self._tmp, ignore_errors=True)


def make(**config: Any) -> ServiceRunner:
    """Conformance factory: the service over a private reference broker."""
    if config:
        raise ValueError(f"no options: {sorted(config)}")
    return ServiceRunner()
