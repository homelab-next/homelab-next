#!/opt/hnx/current/bin/python
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: agent-audit
#   kind: service
#   purpose: Receive AI-agent tool-call audit events over an authenticated HTTP endpoint, tag each with its MITRE ATT&CK tactic and technique, keep it in a local spool and stage the spool as gzip NDJSON batches in the object store for the lake writer's agent_audit table.
#   owner: operator
#   trigger: [role:agent_audit]
#   inputs: canonical agent audit events (JSON objects) posted to /api/v1/audit/ingest with an X-API-Key header, the spool directory, the object store endpoint HNX_ENDPOINT_OBJECT_STORE and the object store key pair in the root-only credentials file; runs under the hnx runtime release python
#   outputs: one spool line per accepted event (fsynced before the 202), one gzip NDJSON object per flush under <prefix>agent_audit/dt=YYYY-MM-DD/hour=HH/ in the staging bucket, and journal lines
#   installs_to: /usr/local/libexec/homelabnext/hnx-agent-audit
#   exit:
#     "0": stopped on SIGTERM (the spool was flushed when the store answered)
#     "2": refused to start (a setting is missing or malformed)
"""agent-audit: the agent audit trail's receiver (module ``agent-audit``).

A sender (an AI agent's hook, a proxy, a sensor) posts one canonical audit event, a JSON object, to
``POST /api/v1/audit/ingest`` with the header ``X-API-Key``.  The answers:

* ``202 {"status": "accepted", "uid": ...}``: the event is a row (ATT&CK tag included) on disk, fsynced;
* ``400``: the body is not a JSON object, or is empty or over ``MAX_BODY`` bytes;
* ``401``: the key is missing or wrong (compared in constant time, before the body is read);
* ``GET /healthz`` answers ``{"status": "ok"}`` without a credential.

An accepted row is appended to ``current.ndjson`` in the spool directory.  Every ``flush_s`` seconds,
or when ``flush_rows`` rows wait, the spool is closed into one batch file and every batch file is
uploaded, oldest first, as one gzip NDJSON object to
``<bucket>/<prefix>agent_audit/dt=YYYY-MM-DD/hour=HH/<id>.ndjson.gz`` (the lake writer's
``STAGING_LAYOUT``), each line carrying ``labels.hnx_tlp``.  The object's name is fixed when the
batch file is made, so a retry after a failed upload writes the same content under the same key and
a key is never given to different content; the batch file is deleted only after the store accepted
it.  Nothing is dropped: a failed upload keeps the spool for the next try, and a spool left by a
crash is picked up at start.  The lake writer's content key (``uid``) absorbs a resent event.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import http.server
import json
import logging
import os
import re
import signal
import sys
import threading
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from homelabnext import tlp as tlp_labels
from homelabnext._http import send_json
from homelabnext.agent_audit import row_from_event

LOG = logging.getLogger("agent-audit")
TABLE = "agent_audit"
INGEST_PATH = "/api/v1/audit/ingest"
HEALTH_PATH = "/healthz"
MAX_BODY = 1024 * 1024
CURRENT = "current.ndjson"
BATCH_RE = re.compile(r"^batch-(\d{8}T\d{6}Z)-([0-9a-f]{32})\.ndjson$")
#: the line of a staged object is the row without its own ``tlp`` plus ``labels.hnx_tlp`` (the lake
#: writer takes the row's label from the label alone)
LABELS = "labels"
LABEL_KEY = "hnx_tlp"


class Refused(Exception):
    """A setting is missing or malformed (the service does not start)."""


def staging_key(prefix: str, table: str, when: datetime, name: str, gz: bool = True) -> str:
    """The key of a staged object in the lake writer's ``STAGING_LAYOUT``
    (``<prefix><table>/dt=YYYY-MM-DD/hour=HH/<id>.ndjson.gz``), ``when`` in UTC.  The same text as
    ``staging_key`` of ``hnx_lake_writer.py``, which lives in another role's script and cannot be
    imported on this guest; a test runs both and compares them."""
    stamp = when.strftime("dt=%Y-%m-%d/hour=%H")
    return f"{prefix}{table}/{stamp}/{name}.ndjson" + (".gz" if gz else "")


def staged_line(row: Mapping[str, Any], tlp: str) -> str:
    line = {k: v for k, v in row.items() if k != "tlp"}
    line[LABELS] = {LABEL_KEY: tlp}
    return json.dumps(line, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


class Spool:
    """The local spool and its flush to the object store.  One lock orders the appends and the
    rotation; an upload runs outside it, so a slow store never blocks the receiver."""

    def __init__(
        self,
        directory: str | Path,
        store: Any,
        *,
        bucket: str,
        prefix: str,
        tlp: str,
        flush_rows: int,
        clock: Callable[[], datetime] | None = None,
    ):
        self.dir = Path(directory)
        self.store = store
        self.bucket = bucket
        self.prefix = prefix
        self.tlp = str(tlp_labels.parse_stored(tlp))
        self.flush_rows = flush_rows
        self.clock = clock or (lambda: datetime.now(UTC))
        self._lock = threading.Lock()
        self._upload = threading.Lock()
        self.dir.mkdir(parents=True, exist_ok=True)
        self.rows = 0
        self.wake = threading.Event()
        with self._lock:
            self._rotate()  # what a crashed run left becomes a batch of its own
            self.rows = 0

    # ----------------------------------------------------------------- append
    def append(self, event: Mapping[str, Any]) -> str:
        """Make the event a row and put it on disk (fsynced); the row's uid."""
        row = row_from_event(event, self.tlp, now=self.clock())
        data = (staged_line(row, self.tlp) + "\n").encode("utf-8")
        with self._lock:
            path = self.dir / CURRENT
            fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
            try:
                size = os.fstat(fd).st_size
                try:
                    written = os.write(fd, data)
                    if written != len(data):
                        raise OSError("short write to the spool")
                    os.fsync(fd)
                except OSError:
                    os.ftruncate(fd, size)  # a half line must not lead the next one
                    raise
            finally:
                os.close(fd)
            self.rows += 1
            if self.rows >= self.flush_rows:
                self.wake.set()
        return row["uid"]

    # ----------------------------------------------------------------- flush
    def _rotate(self) -> Path | None:
        """Close ``current.ndjson`` into a named batch file (the caller holds the lock)."""
        cur = self.dir / CURRENT
        try:
            if cur.stat().st_size == 0:
                cur.unlink()
                return None
        except FileNotFoundError:
            return None
        now = self.clock().astimezone(UTC)
        name = f"batch-{now.strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex}.ndjson"
        target = self.dir / name
        os.rename(cur, target)
        _fsync_dir(self.dir)
        return target

    def batches(self) -> list[Path]:
        found = [p for p in self.dir.iterdir() if BATCH_RE.match(p.name)]
        return sorted(found, key=lambda p: p.name)

    def pending(self) -> int:
        return len(self.batches())

    def flush(self) -> tuple[int, int]:
        """Close the spool and upload every batch file; ``(objects uploaded, files still waiting)``.
        A failure stops the run and leaves the file and every later one for the next try."""
        with self._upload:
            with self._lock:
                self._rotate()
                self.rows = 0
                self.wake.clear()
            done = 0
            for path in self.batches():
                try:
                    self._put(path)
                except Exception as exc:  # the store, the network, a full disk: keep it, try again
                    LOG.error("upload of %s failed, kept for the next try: %s", path.name, exc)
                    break
                path.unlink()
                done += 1
            return done, len(self.batches())

    def _put(self, path: Path) -> None:
        match = BATCH_RE.match(path.name)
        assert match is not None
        when = datetime.strptime(match.group(1), "%Y%m%dT%H%M%SZ").replace(tzinfo=UTC)
        body = gzip.compress(path.read_bytes(), mtime=0)
        key = staging_key(self.prefix, TABLE, when, match.group(2))
        self.store.put(self.bucket, key, body)
        LOG.info("staged %s (%d bytes)", key, len(body))


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _handler(spool: Spool, key: str) -> type[http.server.BaseHTTPRequestHandler]:
    expected = hashlib.sha256(key.encode("utf-8")).digest()

    class H(http.server.BaseHTTPRequestHandler):
        server_version = "agent-audit"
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
            left = min(max(length, 0), 2 * MAX_BODY)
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
            if self.path != INGEST_PATH:
                self._send(404, {"error": "not found"})
                return
            given = hashlib.sha256((self.headers.get("X-API-Key") or "").encode("utf-8")).digest()
            if not hmac.compare_digest(given, expected):  # digests: the same length, constant time
                self._send(401, {"error": "unauthorised"})
                return
            length = self._declared_length()
            if not 0 < length <= MAX_BODY:
                self._drain(length)
                self._send(400, {"error": f"the body must be 1 to {MAX_BODY} bytes"})
                return
            try:
                event = json.loads(self.rfile.read(length))
            except (ValueError, RecursionError):
                self._send(400, {"error": "not JSON"})
                return
            if not isinstance(event, dict):
                self._send(400, {"error": "an audit event is a JSON object"})
                return
            try:
                uid = spool.append(event)
            except OSError as exc:  # nothing was kept: the sender must retry
                LOG.error("the spool refused an event: %s", exc)
                self._send(503, {"error": "the spool could not keep the event, retry"})
                return
            self._send(202, {"status": "accepted", "uid": uid})

        def log_message(self, fmt: str, *args: Any) -> None:
            LOG.info("%s %s", self.address_string(), fmt % args)

    return H


class Config:
    def __init__(self, env: Mapping[str, str]):
        def need(name: str) -> str:
            value = env.get(name, "")
            if not value:
                raise Refused(f"{name} is not set")
            return value

        self.host = need("HNX_AA_LISTEN_HOST")
        self.port = _int(need("HNX_AA_LISTEN_PORT"), "HNX_AA_LISTEN_PORT", 1024, 65535)
        self.spool_dir = need("HNX_AA_SPOOL_DIR")
        self.bucket = need("HNX_AA_STAGING_BUCKET")
        self.prefix = env.get("HNX_AA_STAGING_PREFIX", "")
        self.tlp = need("HNX_AA_TLP")
        try:
            tlp_labels.parse_stored(self.tlp)
        except ValueError as exc:
            raise Refused(f"HNX_AA_TLP: {exc}") from None
        self.flush_s = _int(need("HNX_AA_FLUSH_S"), "HNX_AA_FLUSH_S", 1, 86400)
        self.flush_rows = _int(need("HNX_AA_FLUSH_ROWS"), "HNX_AA_FLUSH_ROWS", 1, 1_000_000)
        self.api_key = need("HNX_AA_INGEST_KEY")
        self.s3_region_env = env.get("HNX_AA_S3_REGION_VAR", "HNX_AA_S3_REGION")
        self.s3_access_env = env.get("HNX_AA_S3_ACCESS_VAR", "HNX_AA_S3_ACCESS_KEY")
        self.s3_secret_env = env.get("HNX_AA_S3_SECRET_VAR", "HNX_AA_S3_SECRET_KEY")
        self.s3_allow_plaintext = env.get("HNX_AA_S3_ALLOW_PLAINTEXT", "") == "true"


def _int(text: str, name: str, low: int, high: int) -> int:
    try:
        value = int(text)
    except ValueError:
        raise Refused(f"{name} must be a whole number") from None
    if not low <= value <= high:
        raise Refused(f"{name} must be between {low} and {high}")
    return value


def open_store(cfg: Config) -> Any:
    from homelabnext.conform.adapters.s3 import make_object_store

    return make_object_store(
        bucket_prefix="",
        access_key_env=cfg.s3_access_env,
        secret_key_env=cfg.s3_secret_env,
        region_env=cfg.s3_region_env,
        allow_plaintext=cfg.s3_allow_plaintext,
    )


def build(
    env: Mapping[str, str], store: Any = None
) -> tuple[Spool, http.server.ThreadingHTTPServer, Config]:
    cfg = Config(env)
    spool = Spool(
        cfg.spool_dir,
        store if store is not None else open_store(cfg),
        bucket=cfg.bucket,
        prefix=cfg.prefix,
        tlp=cfg.tlp,
        flush_rows=cfg.flush_rows,
    )
    server = http.server.ThreadingHTTPServer((cfg.host, cfg.port), _handler(spool, cfg.api_key))
    return spool, server, cfg


def flusher(spool: Spool, every: int, stop: threading.Event) -> None:
    while not stop.is_set():
        spool.wake.wait(every)
        if stop.is_set():
            return
        try:
            spool.flush()
        except Exception as exc:  # the loop must survive anything a flush raises
            LOG.error("flush failed: %s", type(exc).__name__)


def main(env: Mapping[str, str] | None = None) -> int:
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


if __name__ == "__main__":
    sys.exit(main())
