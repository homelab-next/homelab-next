#!/opt/hnx/current/bin/python
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: audit-trail
#   kind: service
#   purpose: Receive AI-agent tool-call audit events over an authenticated HTTP endpoint, tag each with its MITRE ATT&CK tactic and technique, keep it in a local spool and stage the spool as gzip NDJSON batches in the object store for the lake writer's agent_audit table.
#   owner: operator
#   trigger: [role:audit_trail]
#   inputs: canonical agent audit events (JSON objects) posted to /api/v1/audit/ingest with an X-API-Key header, the spool directory, the object store endpoint HNX_ENDPOINT_OBJECT_STORE and the object store key pair in the root-only credentials file; runs under the hnx runtime release python
#   outputs: one spool line per accepted event (fsynced before the 202), one gzip NDJSON object per flush under <prefix>agent_audit/dt=YYYY-MM-DD/hour=HH/ in the staging bucket, and journal lines
#   installs_to: /usr/local/libexec/homelabnext/hnx-audit-trail
#   exit:
#     "0": stopped on SIGTERM (the spool was flushed when the store answered)
#     "2": refused to start (a setting is missing or malformed)
"""audit-trail: the agent audit trail's receiver (module ``audit-trail``).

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

import functools
import http.server
import json
import logging
import sys
from collections.abc import Callable, Mapping
from datetime import datetime
from pathlib import Path
from typing import Any

from homelabnext.agent_audit import from_adapter, row_from_event
from homelabnext.agent_audit.staging import TABLE
from homelabnext.lake_receiver import ReceiverConfig, ingest_handler, open_store, run
from homelabnext.lake_staging import StagingSpool

LOG = logging.getLogger("audit-trail")
INGEST_PATH = "/api/v1/audit/ingest"
MAX_BODY = 1024 * 1024


class Spool(StagingSpool):
    """The audit trail's spool (:class:`homelabnext.lake_staging.StagingSpool` for the table
    ``agent_audit``): an event becomes a row on disk before the 202."""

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
        super().__init__(
            directory, store, table=TABLE, bucket=bucket, prefix=prefix, tlp=tlp,
            flush_rows=flush_rows, clock=clock,
        )  # fmt: skip

    def append(self, event: Mapping[str, Any]) -> str:
        """Make the event a row and put it on disk (fsynced); the row's uid."""
        row = row_from_event(from_adapter(event), self.tlp, now=self.clock())
        self.append_rows([row])
        return row["uid"]


def _handler(spool: Spool, key: str) -> type[http.server.BaseHTTPRequestHandler]:
    def process(body: bytes, _headers: Any) -> tuple[int, dict[str, Any]]:
        try:
            try:
                event = json.loads(body)
            except UnicodeDecodeError:  # a byte that is not UTF-8 does not lose the record
                event = json.loads(body.decode("utf-8", "surrogateescape"))
        except (ValueError, RecursionError):
            return 400, {"error": "not JSON"}
        if not isinstance(event, dict):
            return 400, {"error": "an audit event is a JSON object"}
        try:
            uid = spool.append(event)
        except OSError as exc:  # nothing was kept: the sender must retry
            LOG.error("the spool refused an event: %s", exc)
            return 503, {"error": "the spool could not keep the event, retry"}
        return 202, {"status": "accepted", "uid": uid}

    return ingest_handler(
        name="audit-trail", path=INGEST_PATH, key=key, max_body=MAX_BODY, process=process
    )


class Config(ReceiverConfig):
    def __init__(self, env: Mapping[str, str]):
        super().__init__(env, "HNX_AA_")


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


main = functools.partial(run, build)


if __name__ == "__main__":
    sys.exit(main())
