# SPDX-License-Identifier: Apache-2.0
"""The service's commands.

* ``serve``: load the configuration (``CONTEXT_CONFIG``, default :data:`DEFAULT_CONFIG`), start
  the HTTP server, and index in the background: fetch every source, or, when a fetch fails at
  start, index the checkouts already on disk (``/ready`` stays 503 until one index succeeded).
* ``reindex``: ask the running server to fetch and index now (``POST /v1/reindex`` on loopback,
  with the admin token from the environment): what the timer runs inside the container. While
  another run is at work (the one at the server's own start) it asks again until its time is up,
  and for the first minutes while the server does not listen yet.
  Exit 0 on a successful run, 1 on a failed one, 2 when the server is unreachable or still busy.
* ``check``: ask the running server for its self-check (``POST /v1/check``): exit 0 when the
  canned query found its item (and the judge, when on, cleared it), else 1. Prints the JSON answer.
"""

from __future__ import annotations

import json
import os
import signal
import sys
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping, Sequence

from .config import ADMIN_ENV, Config, ConfigError, load

__all__ = ["DEFAULT_CONFIG", "main"]

DEFAULT_CONFIG = "/etc/hnx-context/config.json"
#: seconds between two asks while another reindex runs
BUSY_PAUSE_S = 5.0
#: how long a server that starts may refuse the connection (it listens once its model is loaded)
START_WAIT_S = 300.0


def _post(cfg: Config, path: str, env: Mapping[str, str], timeout: float) -> tuple[int, dict]:
    url = f"http://localhost:{cfg.port}{path}"
    req = urllib.request.Request(
        url,
        data=b"{}",
        headers={
            "Authorization": f"Bearer {env.get(ADMIN_ENV, '')}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, json.loads(exc.read().decode("utf-8"))
        except (ValueError, RecursionError):
            return exc.code, {}


def _reindex(
    cfg: Config,
    env: Mapping[str, str],
    timeout: float,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[int, dict]:
    """A run of our own, after the one at work.  Busy is no success: a run that hangs keeps every
    later one from its turn, and that has to fail the job."""
    began = clock()
    deadline = began + timeout
    while True:
        try:
            got = _post(cfg, "/v1/reindex", env, max(deadline - clock(), 1.0))
        except urllib.error.URLError as exc:
            starting = isinstance(exc.reason, ConnectionRefusedError)
            if not starting or clock() + BUSY_PAUSE_S >= min(deadline, began + START_WAIT_S):
                raise
        else:
            if got[0] != 409 or clock() + BUSY_PAUSE_S >= deadline:
                return got
        sleep(BUSY_PAUSE_S)


def initial_index(service) -> None:
    """Fetch and index; when the fetch fails, index what is already on disk."""
    report = service.reindex(fetch=True)
    if not report.get("ok"):
        service.reindex(fetch=False)


def serve(cfg: Config, env: Mapping[str, str]) -> int:
    from .server import Routes, make_server
    from .service import ContextService

    service = ContextService(cfg, env=env)
    srv = make_server(Routes(service, env), cfg.bind, cfg.port)
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=srv.shutdown).start())
    threading.Thread(target=initial_index, args=(service,), daemon=True).start()
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
    return 0


def main(argv: Sequence[str], env: Mapping[str, str] | None = None) -> int:
    env = dict(os.environ if env is None else env)
    if len(argv) < 1 or argv[0] not in ("serve", "reindex", "check"):
        print("usage: python -m homelabnext.context_service serve | reindex | check",
              file=sys.stderr)  # fmt: skip
        return 2
    try:
        cfg = load(env.get("CONTEXT_CONFIG", DEFAULT_CONFIG))
    except ConfigError as exc:
        print(f"context: {exc}", file=sys.stderr)
        return 2
    if argv[0] == "serve":
        return serve(cfg, env)
    timeout = float(argv[1]) if len(argv) > 1 else 3600.0
    try:
        if argv[0] == "reindex":
            status, doc = _reindex(cfg, env, timeout)
        else:
            status, doc = _post(cfg, "/v1/check", env, timeout)
    except (OSError, ValueError, RecursionError) as exc:
        print(json.dumps({"ok": False, "error": f"unreachable ({type(exc).__name__})"}))
        return 2
    print(json.dumps(doc, sort_keys=True))
    if status == 200 and doc.get("ok"):
        return 0
    return 1 if status in (500, 503) else 2
