# SPDX-License-Identifier: Apache-2.0
"""The service plumbing shared by the lake feeders' receivers (modules ``audit-trail`` and
``vulnerability-intake``): the settings every receiver reads from its unit's environment, the HTTP
handler that checks the key and the body's size before a receiver's own parser sees it, the flusher
thread and the start/stop of the service.  What a receiver turns a body into (one event, one scan)
stays in its own script; the spool it fills is :class:`homelabnext.lake_staging.StagingSpool`.

The handler answers ``GET /healthz`` with ``{"status": "ok"}`` and no credential, ``404`` for any other
path, ``401`` for a missing or wrong ``X-API-Key`` (compared in constant time, before the body is read)
and ``400`` for a body that is empty or over the receiver's bound; the rest is the receiver's ``process``.
"""

from __future__ import annotations

import hmac
import http.server
import logging
import os
import signal
import threading
from collections.abc import Callable, Mapping
from typing import Any

from homelabnext import tlp as tlp_labels
from homelabnext._http import send_json

__all__ = [
    "Process",
    "ReceiverConfig",
    "Refused",
    "flusher",
    "ingest_handler",
    "int_setting",
    "open_store",
    "run",
]

LOG = logging.getLogger("lake-receiver")
HEALTH_PATH = "/healthz"

#: ``process(body, headers)`` -> ``(status, document)``: a receiver's answer to a body that passed the key
#: and size checks
Process = Callable[[bytes, Any], "tuple[int, dict[str, Any]]"]


class Refused(Exception):
    """A setting is missing or malformed (the service does not start)."""


def int_setting(text: str, name: str, low: int, high: int) -> int:
    try:
        value = int(text)
    except ValueError:
        raise Refused(f"{name} must be a whole number") from None
    if not low <= value <= high:
        raise Refused(f"{name} must be between {low} and {high}")
    return value


class ReceiverConfig:
    """The settings every receiver has, read from ``env`` under ``prefix`` (``HNX_AA_``, ``HNX_VI_``):
    ``LISTEN_HOST``, ``LISTEN_PORT``, ``SPOOL_DIR``, ``STAGING_BUCKET``, ``STAGING_PREFIX``, ``TLP``,
    ``FLUSH_S``, ``FLUSH_ROWS``, ``INGEST_KEY`` and the object store's variable names."""

    def __init__(self, env: Mapping[str, str], prefix: str):
        self.env = env
        self.prefix_name = prefix

        self.host = self.need("LISTEN_HOST")
        self.port = int_setting(self.need("LISTEN_PORT"), f"{prefix}LISTEN_PORT", 1024, 65535)
        self.spool_dir = self.need("SPOOL_DIR")
        self.bucket = self.need("STAGING_BUCKET")
        self.prefix = env.get(f"{prefix}STAGING_PREFIX", "")
        self.tlp = self.need("TLP")
        try:
            tlp_labels.parse_stored(self.tlp)
        except ValueError as exc:
            raise Refused(f"{prefix}TLP: {exc}") from None
        self.flush_s = int_setting(self.need("FLUSH_S"), f"{prefix}FLUSH_S", 1, 86400)
        self.flush_rows = int_setting(self.need("FLUSH_ROWS"), f"{prefix}FLUSH_ROWS", 1, 1_000_000)
        self.api_key = self.need("INGEST_KEY")
        self.s3_region_env = env.get(f"{prefix}S3_REGION_VAR", f"{prefix}S3_REGION")
        self.s3_access_env = env.get(f"{prefix}S3_ACCESS_VAR", f"{prefix}S3_ACCESS_KEY")
        self.s3_secret_env = env.get(f"{prefix}S3_SECRET_VAR", f"{prefix}S3_SECRET_KEY")
        self.s3_allow_plaintext = env.get(f"{prefix}S3_ALLOW_PLAINTEXT", "") == "true"

    def need(self, name: str) -> str:
        """The setting ``<prefix><name>``; a missing or empty one refuses the start."""
        full = f"{self.prefix_name}{name}"
        value = self.env.get(full, "")
        if not value:
            raise Refused(f"{full} is not set")
        return value


def open_store(cfg: ReceiverConfig) -> Any:
    from homelabnext.conform.adapters.s3 import make_object_store

    # the endpoint is HNX_ENDPOINT_OBJECT_STORE, always set by the role; the resolver only wants a domain
    return make_object_store(
        domain="unused",
        bucket_prefix="",
        access_key_env=cfg.s3_access_env,
        secret_key_env=cfg.s3_secret_env,
        region_env=cfg.s3_region_env,
        allow_plaintext=cfg.s3_allow_plaintext,
    )


def ingest_handler(
    *, name: str, path: str, key: str, max_body: int, process: Process
) -> type[http.server.BaseHTTPRequestHandler]:
    expected = key.encode("utf-8")

    class H(http.server.BaseHTTPRequestHandler):
        server_version = name
        sys_version = ""

        def _send(self, status: int, doc: dict[str, Any]) -> None:
            send_json(self, status, doc)

        def _declared_length(self) -> int:
            """The body's declared size; -1 when the header is not a whole number."""
            text = self.headers.get("Content-Length") or "0"
            return int(text) if text.strip().isdigit() else -1

        def _drain(self, length: int) -> None:
            """Read (and discard) a refused body, up to a bound, so the sender sees the 400 and not a
            reset connection; a body larger than the bound is left unread and the connection closes."""
            self.close_connection = True
            left = min(max(length, 0), 2 * max_body)
            while left > 0:
                chunk = self.rfile.read(min(left, 65536))
                if not chunk:
                    return
                left -= len(chunk)

        def do_GET(self) -> None:
            if self.path == HEALTH_PATH:
                self._send(200, {"status": "ok"})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:
            if self.path != path:
                self._send(404, {"error": "not found"})
                return
            given = (self.headers.get("X-API-Key") or "").encode("utf-8")
            if not hmac.compare_digest(given, expected):  # constant time for an equal-length guess
                self._send(401, {"error": "unauthorised"})
                return
            length = self._declared_length()
            if not 0 < length <= max_body:
                self._drain(length)
                self._send(400, {"error": f"the body must be 1 to {max_body} bytes"})
                return
            status, doc = process(self.rfile.read(length), self.headers)
            self._send(status, doc)

        def log_message(self, fmt: str, *args: Any) -> None:
            LOG.info("%s %s", self.address_string(), fmt % args)

    return H


def flusher(spool: Any, every: int, stop: threading.Event) -> None:
    while not stop.is_set():
        spool.wake.wait(every)
        if stop.is_set():
            return
        try:
            spool.flush()
        except Exception as exc:  # the loop must survive anything a flush raises
            LOG.error("flush failed: %s", type(exc).__name__)


def run(
    build: Callable[[Mapping[str, str]], tuple[Any, http.server.ThreadingHTTPServer, Any]],
    env: Mapping[str, str] | None = None,
) -> int:
    """Build the service from ``env`` (the process environment when ``None``) and serve until SIGTERM;
    ``2`` when it was refused to start, ``0`` after the last flush."""
    logging.basicConfig(level=logging.INFO, format="%(name)s %(levelname)s %(message)s")
    try:
        spool, server, cfg = build(os.environ if env is None else env)
    except (Refused, ValueError, OSError, ImportError) as exc:
        LOG.error("cannot start: %s", exc if isinstance(exc, Refused) else type(exc).__name__)
        return 2
    stop = threading.Event()
    thread = threading.Thread(target=flusher, args=(spool, cfg.flush_s, stop), daemon=True)
    thread.start()

    def _stop(*_: Any) -> None:
        stop.set()
        spool.wake.set()
        threading.Thread(target=server.shutdown).start()

    signal.signal(signal.SIGTERM, _stop)
    LOG.info("listening on %s:%s", *server.server_address[:2])
    server.serve_forever()
    stop.set()
    thread.join(timeout=5)
    spool.flush()  # one last try; whatever fails stays in the spool for the next start
    return 0
