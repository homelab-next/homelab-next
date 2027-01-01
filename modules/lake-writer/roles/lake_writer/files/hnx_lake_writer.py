#!/opt/hnx/current/bin/python
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: lake-writer
#   kind: job
#   purpose: Commit the log pipeline's staged OCSF batches to the fresh tables of the soc lake namespace, one writer per table, commit then checkpoint, refusing any namespace but soc and any event without its pipeline TLP label.
#   owner: platform
#   trigger: [timer:lake_writer/lake-writer, timer:lake_writer/lake-writer-health, role:lake_writer]
#   inputs: "commit [--table T] | ensure-tables | schema-check | status [--max-pending N] [--max-age-s S] [--max-oldest-age-s S] [--not-due T] | verify-metadata | export-metrics --out FILE [--owner USER]; environment HNX_LW_*, the endpoints HNX_ENDPOINT_LAKE_QUERY, HNX_ENDPOINT_LAKE_CATALOG and HNX_ENDPOINT_OBJECT_STORE, the lake login and the object store key pair in the root-only credentials file; staged batches in the staging bucket; runs under the hnx runtime release python"
#   outputs: rows committed through LakeClient.write_batch; export-metrics writes node-exporter textfile metrics (staged backlog, oldest pending age and its limit, metadata integrity) atomically; per table a checkpoint and a last-run record under the state directory; staged objects deleted once committed; refused rows under <prefix><table>/_rejected/ in the staging bucket; one JSON line per table on stdout
#   installs_to: /usr/local/libexec/homelabnext/hnx-lake-writer
#   exit:
#     "0": every table committed (or had nothing new), or the check passed
#     "1": a table failed (the lake or the store refused, a batch could not be read), or a run in which every row was refused, or status found a problem
#     "2": refused before anything was read or written (a namespace that is not soc, an unknown table, a missing setting)
"""The lake writer: staged OCSF batches into the ``soc`` namespace, one writer per table.

The log pipeline (the ``log-pipeline`` slot) stages batches of events in the object store, one
newline-delimited JSON object per batch under ``<prefix><table>/<name>``. Every event already carries its
TLP label in ``labels.hnx_tlp``, set by the pipeline from the route's declaration and never from
the event. This script, run once per table by its own unit, lists the table's staged objects,
turns every event into a row with :func:`homelabnext.lake.rows.row_from_event` (the row's ``tlp``
is that label and nothing else; an event without a canonical one is **refused**, never given a
label here), and commits each object through :class:`homelabnext.lake.checkpoint.Ingestor`:

1. the batch is committed with its object key as the idempotency key (``write_batch``), then
2. the checkpoint is saved, then
3. the staged object is deleted.

A crash between any two of these leaves the staged object in place, and the next run replays it:
the lake's batch ledger answers ``replayed`` (nothing is written), and where the ledger has been
expired the rows' content key (``uid``) skips every row already stored. A replay after a crash adds
no row (tests/modules/test_lake_writer_script.py).

Two guards stand before everything else:

* **Only the ``soc`` namespace.** ``require_namespace`` refuses any other, and names the lake's
  protected ones. The old lab's imported and migrated namespaces (the CTI, risk, sandbox,
  honeypot, archive, OCSF and observability ones) hold data that cannot be re-created; this writer
  does not take their names as input, builds no client for them, and checks the namespace the
  client reports about itself. The tables are the module's own: ``require_table`` refuses any name
  outside them (never a dotted, qualified one).
* **One writer per table.** A per-table lock is taken without waiting; a run that finds it held
  exits 0 having done nothing (the timer's next run continues), so two units can never write one
  table at once. The checkpoint's source is ``lake-writer/<table>``.

A row the lake would refuse (a field outside the pinned schema, a bad type, no label) is written to
``<prefix><table>/_rejected/`` beside its reason, counted, and never blocks the rest of its batch; a run in
which every row was refused exits 1, so a pipeline shipping unlabelled events is loud and not a
green unit with an empty table (LL-008's shape). A lake that is down is retried a bounded number of
times (the write is replay-safe, so a retry cannot duplicate), and one that does not answer at all is
asked again for about two and a half minutes first (a guest that restarts); then the table's run stops and exits
1 with the objects still staged. A LIST of the object store that times out, loses the connection or
is answered 5xx is retried too (:class:`ListRetry`: a read, three minutes at most for a whole run);
any other refusal (a permission, a missing bucket) is raised at once.
"""

import argparse
import contextlib
import dataclasses
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import signal
import socket
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

from conformance.protocols.object_store import ObjectStoreError
from homelabnext.lake.checkpoint import Checkpoint, Ingestor
from homelabnext.lake.errors import (
    BatchSourceMismatch,
    CheckpointError,
    LakeError,
    RowRejected,
    SchemaMismatch,
    UnknownTable,
)
from homelabnext.lake.rows import row_from_event
from homelabnext.lake.tables import load_schemas
from homelabnext.lake.validate import normalize_rows, parse_timestamp
from homelabnext.state import StateError, StateStore
from homelabnext.state.store import StateLockBusy, file_lock

#: the one namespace this writer writes
NAMESPACE = "soc"
#: namespaces that hold imported or migrated data (or the core's own tables): named in the refusal so
#: the reader sees which kind of mistake it was; every namespace but NAMESPACE is refused alike
PROTECTED = ("cti", "rba", "cape", "honeypot", "archive", "ocsf", "obs")
#: the OCSF classes pinned in the core's schemas/ocsf, and the ones this module pins itself
CORE_TABLES = (
    "authentication",
    "detection_finding",
    "dns_activity",
    "network_activity",
    "vulnerability_finding",
)
OWN_TABLES = (
    "agent_audit",
    "compliance_finding",
    "deployment",
    "file_activity",
    "github_audit",
    "http_activity",
    "process_activity",
    "raw_archive",
)
#: a core class's columns under a name of its own, for the rows of a product on trial: nothing that reads
#: the real table sees them
TRIAL_TABLES = {"detection_finding_trial": "detection_finding"}
ALL_TABLES = tuple(sorted((*CORE_TABLES, *OWN_TABLES, *TRIAL_TABLES)))
REJECTED = "_rejected"
#: THE staging layout, the contract with the log pipeline (one definition: build keys with
#: :func:`staging_key`). Objects are gzip (or plain) newline-delimited JSON, one flat OCSF event per
#: line with ``labels.hnx_tlp``; the writer lists everything under ``<prefix><table>/`` recursively.
STAGING_LAYOUT = "<prefix><table>/dt=YYYY-MM-DD/hour=HH/<id>.ndjson.gz"
#: a staged object that inflates past this many bytes is refused whole (a decompression bomb)
MAX_INFLATED = 256 * 1024 * 1024
#: a row stamped further ahead than this (a wrong clock at its source) never counts as the table's newest
NEWEST_ROW_AHEAD_S = 300


def staging_key(prefix, table, when, name, gz=True):
    """The key of a staged object in :data:`STAGING_LAYOUT` (``when``: its write time, UTC)."""
    stamp = when.strftime("dt=%Y-%m-%d/hour=%H")
    return f"{prefix}{table}/{stamp}/{name}.ndjson" + (".gz" if gz else "")


#: one commit carries at most this many rows (the staged objects of a run are committed together,
#: in as few Iceberg snapshots as this allows; the cap bounds the writer's memory)
DEFAULT_MAX_COMMIT_ROWS = 25_000
#: snapshot retention defaults: the newest N and the age in hours (0 turns a limit off)
DEFAULT_SNAPSHOT_KEEP = 500
DEFAULT_SNAPSHOT_MAX_AGE_HOURS = 168
#: the catalog reply cap (a table's metadata grows with its snapshots)
DEFAULT_CATALOG_MAX_BYTES = 64 * 1024 * 1024

EXIT_OK, EXIT_FAILED, EXIT_REFUSED = 0, 1, 2
#: a reason or an original line is cut to this many characters in a rejected record
CUT = 4000


class Refused(Exception):
    """Something this writer will not do: nothing was read or written."""


class NamespaceRefused(Refused):
    """A namespace that is not the writer's own."""


class TableRefused(Refused):
    """A table that is not one of the writer's own."""


def require_namespace(namespace):
    """``namespace`` when it is exactly ``soc``; anything else (a protected namespace, another
    case, padded, qualified, not text) raises :class:`NamespaceRefused`."""
    if namespace == NAMESPACE and isinstance(namespace, str):
        return namespace
    shown = repr(namespace)[:60]
    kind = (
        "a protected namespace: imported or migrated data, never this writer's"
        if isinstance(namespace, str) and namespace in PROTECTED
        else f"not {NAMESPACE!r}"
    )
    raise NamespaceRefused(
        f"namespace {shown} refused ({kind}): lake-writer writes only the fresh {NAMESPACE!r} "
        "tables and never takes another namespace as input"
    )


def table_schemas(schema_dir=None, core=None):
    """``{table: TableSchema}`` for every table this writer owns: the core's pinned classes and
    the module's own (``schema_dir``). A pinned schema that is missing is an error, not a smaller
    set of tables."""
    core_all = load_schemas() if core is None else core
    own_all = load_schemas(schema_dir) if schema_dir else {}
    out = {}
    for name in ALL_TABLES:
        pinned = TRIAL_TABLES.get(name, name)
        schema = (core_all if pinned in CORE_TABLES else own_all).get(pinned)
        if schema is None:
            raise Refused(f"the pinned schema of table {name!r} is not installed")
        out[name] = schema if pinned == name else dataclasses.replace(schema, name=name)
    return out


def require_table(name, schemas):
    """``name`` when it is one of the writer's own tables (a bare name, never ``ns.table``)."""
    if not isinstance(name, str) or name not in schemas:
        raise TableRefused(
            f"table {str(name)[:60]!r} refused: lake-writer's tables are {', '.join(sorted(schemas))}"
        )
    return name


def lake_namespace(lake):
    """The namespace a lake client reports it works in (the adapters keep it as ``_ns``), or None
    when it reports none (the in-memory fake has no namespaces)."""
    return getattr(lake, "_ns", None)


# ----------------------------------------------------------------------------- batches


def _cut(text, n=CUT):
    text = str(text)
    return text if len(text) <= n else text[: n - 1] + "…"


def prepare(schema, data):
    """``(rows, rejects)`` of one staged object: a row for every event the lake would take, and a
    ``{"line", "reason", "text"}`` for every line it would not (not UTF-8, not JSON, not an object,
    no canonical pipeline label, a field the pinned schema does not hold). Nothing here writes."""
    rows, rejects = [], []
    if data[:2] == b"\x1f\x8b":  # gzip
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
                data = fh.read(MAX_INFLATED + 1)
        except (OSError, EOFError):
            return [], [{"line": 0, "reason": "the object is not valid gzip", "text": ""}]
        if len(data) > MAX_INFLATED:
            return [], [{"line": 0, "reason": "the object inflates past the limit", "text": ""}]
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return [], [{"line": 0, "reason": "the object is not UTF-8 text", "text": ""}]
    # "\n" alone ends a line: str.splitlines also cuts at U+2028, U+2029 and U+0085, which JSON
    # allows inside a string
    for n, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError:
            rejects.append({"line": n, "reason": "not JSON", "text": _cut(line)})
            continue
        try:
            row = row_from_event(event, schema)
            normalize_rows(schema, [row])  # exactly what write_batch will check, for this row alone
        except RowRejected as exc:
            rejects.append({"line": n, "reason": _cut("; ".join(exc.problems)), "text": _cut(line)})
            continue
        rows.append(row)
    return rows, rejects


#: the pauses before the retries of one LIST, and the most seconds one run spends on failed
#: attempts and pauses together (LL-769: the store can stall for a minute or more, in its daily pass or under a full table scan)
LIST_RETRY_DELAYS_S = (2, 5, 10, 20, 30, 30)
LIST_RETRY_BUDGET_S = 180
#: the S3 adapter's words for "the store did not answer" and for a server-side failure; anything else
#: (403, NoSuchBucket, a reply that is not XML) would fail the same way again
_LIST_TRANSIENT = re.compile(r"\Atransport error |: HTTP 5\d\d ")


#: the pauses before a run asks a lake that does not answer again (155 s: a guest that restarts
#: brings its catalog back within that), once per run and over all of its lake calls
LAKE_AWAY_DELAYS_S = (5, 10, 20, 30, 30, 30, 30)
#: the clients' words for "the lake did not answer": no connection, or 502, 503 or 504 from what
#: stands in front of it. A refused sign-in, bad data and a commit conflict are none of these.
_LAKE_AWAY = re.compile(
    r"\A(cannot reach [\w ]+: "
    r"|catalog sign-in: no token from the token endpoint \((?!\w*(Decode|Value)Error)"
    r"|catalog sign-in: the token endpoint answered HTTP 50[234]\b"
    r"|catalog \S+ \S+: HTTP 50[234]\b"
    r"|\w+ HTTP 50[234]:)"
)


class ListRetry:
    """Bounded retry of the object store's LIST, a read; nothing that writes goes through here. One
    instance per run, so the budget covers all of the run's LISTs: a retry starts only when the
    seconds already lost, the pause and one more attempt as slow as the last still fit in it.
    ``retries`` and ``lost_s`` are what the run records."""

    def __init__(self, *, sleep=time.sleep, monotonic=time.monotonic):
        self._sleep, self._monotonic = sleep, monotonic
        self.retries, self.lost_s = 0, 0.0

    def call(self, fn):
        for attempt in range(len(LIST_RETRY_DELAYS_S) + 1):
            began = self._monotonic()
            try:
                return fn()
            except ObjectStoreError as exc:
                took = self._monotonic() - began
                self.lost_s += took
                if attempt >= len(LIST_RETRY_DELAYS_S) or not _LIST_TRANSIENT.search(str(exc)):
                    raise
                delay = LIST_RETRY_DELAYS_S[attempt]
                if self.lost_s + delay + took > LIST_RETRY_BUDGET_S:
                    raise
                print(
                    f"lake-writer: object store LIST failed after {took:.1f} s "
                    f"({_cut(str(exc), 200)}); retry {attempt + 1} in {delay} s",
                    file=sys.stderr,
                    flush=True,
                )
                self._sleep(delay)
                self.lost_s += delay
                self.retries += 1


def list_keys(store, bucket, prefix, retry=None):
    """Every key under ``prefix`` (all pages); a page the store did not answer is asked again."""
    retry = retry or ListRetry()
    keys, token = [], None
    while True:
        page = retry.call(lambda after=token: store.list(bucket, prefix, limit=1000, after=after))
        keys.extend(page.keys)
        token = page.next
        if token is None:
            return keys


def pending_keys(store, bucket, prefix, table, retry=None):
    """The table's staged object keys (``<prefix><table>/<name>``), oldest name first, never the
    rejected ones."""
    head = f"{prefix}{table}/"
    return sorted(
        k
        for k in list_keys(store, bucket, head, retry)
        if not k[len(head) :].startswith(REJECTED + "/")
    )


def rejected_keys(store, bucket, prefix, table, retry=None):
    return list_keys(store, bucket, f"{prefix}{table}/{REJECTED}/", retry)


class RuntimeTooOld(Exception):
    """The homelab-next runtime release predates what this script needs (a read-only StateStore)."""


#: the state tree is group-readable by the module's group (the health unit joins it as a supplementary
#: group, with no capability): the table directory 0750, the last-run record 0640. Nothing else is opened up.
STATE_DIR_MODE = 0o750
LAST_RUN_MODE = 0o640


def last_run(state_dir, table):
    """The table's last-run record, or None; reads only: no lock sidecar, no directory, no
    quarantine (the health unit has read access to the state and nothing else)."""
    path = Path(state_dir) / table / "last-run.json"
    # no is_file() pre-check: it answers False on ANY stat error, so an EACCES on a still-0700 table
    # directory would read as "never ran". Only a missing file is None; every other OSError propagates
    # (the caller records the table as unreadable).
    try:
        store = StateStore(path, read_only=True)
    except TypeError as exc:  # an older runtime release: no read_only mode
        raise RuntimeTooOld(
            f"runtime too old: StateStore has no read_only mode ({_cut(str(exc), 120)}); "
            "apply the runtime release before the module"
        ) from exc
    try:
        return store.get("last")
    except FileNotFoundError:
        return None


#: the write hour the log pipeline puts in every staged key (:data:`STAGING_LAYOUT`)
_STAGED_HOUR = re.compile(r"/dt=(\d{4})-(\d{2})-(\d{2})/hour=(\d{2})/")
#: a table's staged backlog may wait this long before it is a finding (6 h), unless the table says otherwise
DEFAULT_MAX_OLDEST_AGE_S = 6 * 3600
#: the query service's own default ``query.max-length``: a larger writer cap needs the site's acknowledgement
ENGINE_DEFAULT_QUERY_LENGTH = 1_000_000


def staged_hour(key):
    """The UTC hour a staged key says it was written in (the start of that hour), or None for a key
    that does not follow :data:`STAGING_LAYOUT`."""
    m = _STAGED_HOUR.search(key)
    if not m:
        return None
    try:
        y, mo, d, h = (int(x) for x in m.groups())
        return datetime(y, mo, d, h, tzinfo=UTC)
    except ValueError:
        return None


def oldest_pending(keys, now):
    """``(age_s, unparsed)``: the age in seconds of the oldest staged object (from the hour in its
    key, so up to an hour OVER its real age: it never hides a stall) or None when nothing is
    pending, and how many pending keys carry no write hour (their age cannot be judged)."""
    ages, unparsed = [], 0
    for k in keys:
        when = staged_hour(k)
        if when is None:
            unparsed += 1
        else:
            ages.append(max(0, int((now - when).total_seconds())))
    return (max(ages) if ages else None), unparsed


def parse_age_limits(text):
    """``"raw_archive=3600,dns_activity=7200"`` as a dict of table -> seconds (a bad entry is a
    refusal: a limit that silently did not apply is a limit nobody has)."""
    out = {}
    for part in (p.strip() for p in (text or "").split(",") if p.strip()):
        name, sep, value = part.partition("=")
        if not sep or not name.strip() or not value.strip().isdigit():
            raise Refused(f"HNX_LW_MAX_OLDEST_AGE_OVERRIDES: {part!r} is not <table>=<seconds>")
        out[name.strip()] = int(value)
    return out


# ----------------------------------------------------------------------------- the writer


class Writer:
    """One table's writer: the staged objects of ``<prefix><table>/`` into ``<namespace>.<table>``."""

    def __init__(
        self,
        lake,
        store,
        schema,
        *,
        namespace,
        bucket,
        state_dir,
        prefix="",
        max_attempts=5,
        max_batches=0,
        max_commit_rows=DEFAULT_MAX_COMMIT_ROWS,
        snapshot_keep=0,
        snapshot_max_age_hours=0,
        sleep=time.sleep,
        max_run_s=0,
        record_every=0,
        monotonic=time.monotonic,
        before_checkpoint=None,
        before_delete=None,
        clock=lambda: datetime.now(UTC),
    ):
        require_namespace(namespace)
        reported = lake_namespace(lake)
        if reported is not None:
            require_namespace(reported)  # a client built for another namespace is refused too
        self.lake, self.store, self.schema = lake, store, schema
        self.table = schema.name
        self.bucket, self.prefix = bucket, prefix
        self.dir = Path(state_dir) / self.table
        self.source = f"lake-writer/{self.table}"
        self.max_attempts, self.max_batches = max_attempts, max_batches
        self.max_commit_rows = max_commit_rows
        self.snapshot_keep, self.snapshot_max_age_hours = snapshot_keep, snapshot_max_age_hours
        self._sleep, self._clock = sleep, clock
        self.list_retry = ListRetry(sleep=sleep)
        self._away_delays = list(LAKE_AWAY_DELAYS_S)
        # per-run safety: stop starting objects after ``max_run_s`` seconds (0: no budget), record the
        # run's progress every ``record_every`` committed objects (0: only at the end), and stop at the
        # next object boundary once :meth:`stop` was called (SIGTERM)
        self.max_run_s, self.record_every = max_run_s, record_every
        self._monotonic = monotonic
        self._stop = None
        self._before_delete = before_delete
        self.checkpoint = Checkpoint(self.dir / "checkpoint.json")
        self.ingestor = Ingestor(
            lake,
            self.checkpoint,
            table=self.table,
            source=self.source,
            before_checkpoint=before_checkpoint,
        )
        # a NEW record is created group-readable from the start (no 0600 window for the health export)
        self.record = StateStore(self.dir / "last-run.json", new_file_mode=LAST_RUN_MODE)

    def stop(self, reason="signal"):
        """Ask the run to end at the next object boundary (what the service's SIGTERM does): the
        object in flight is finished and committed, none is started, and the run is recorded."""
        self._stop = reason

    def _stop_reason(self, started):
        if self._stop:
            return self._stop
        if self.max_run_s and self._monotonic() - started >= self.max_run_s:
            return "time-budget"
        return None

    def _progress(self, res, mark):
        """Record the run so far (every ``record_every`` committed objects) as a partial last run: a
        run killed by the unit's timeout still leaves a record whose ``at`` is its latest progress,
        so the health export sees the table moving. The final record of a run replaces it.
        ``ok`` here means *no error so far*; a partial record is never a finished run, so the health
        export reports ``last_run_ok`` 0 and ``last_run_partial`` 1 for it."""
        if not self.record_every or res["batches"] - mark[0] < self.record_every:
            return
        mark[0] = res["batches"]
        snap = dict(res, partial=True, at=self._clock().strftime("%Y-%m-%dT%H:%M:%SZ"))
        snap["ok"] = res["error"] is None
        self._note_retries(snap)
        self._ensure_dir()
        self.record.put("last", snap)
        os.chmod(
            self.dir / "last-run.json", LAST_RUN_MODE
        )  # a partial record is group-readable too

    def pending(self):
        return pending_keys(self.store, self.bucket, self.prefix, self.table, self.list_retry)

    def rejected(self):
        return rejected_keys(self.store, self.bucket, self.prefix, self.table, self.list_retry)

    def _pending_or_note(self):
        """:meth:`pending`; a LIST that fails for good still leaves its retries in the counters (on
        the record as it stands, this run's partial one if it wrote one, otherwise untouched), so
        the worst stalls are not the invisible ones."""
        try:
            return self.pending()
        except ObjectStoreError:
            last = self.record.get("last")
            if isinstance(last, dict) and isinstance(last.get("totals"), dict):
                totals = dict(last["totals"])
                totals["list_retries"] = totals.get("list_retries", 0) + self.list_retry.retries
                totals["list_lost_s"] = round(
                    totals.get("list_lost_s", 0) + self.list_retry.lost_s, 1
                )
                self.record.put("last", dict(last, totals=totals))
                os.chmod(self.dir / "last-run.json", LAST_RUN_MODE)
            raise

    def _note_retries(self, res):
        res["list_retries"] = self.list_retry.retries
        res["list_lost_s"] = round(self.list_retry.lost_s, 1)

    def _rejected_key(self, key):
        rest = key[len(self.prefix) + len(self.table) + 1 :]
        return f"{self.prefix}{self.table}/{REJECTED}/{rest.replace('/', '__')}"

    # -- one object
    def _reach(self, fn):
        """``fn()``, asked again while the lake does not answer, until the run's pauses are used up
        (or it was told to stop). Both callers are replay-safe."""
        while True:
            try:
                return fn()
            except LakeError as exc:
                if self._stop or not self._away_delays or not _LAKE_AWAY.search(str(exc)):
                    raise
                delay = self._away_delays.pop(0)
                print(
                    f"lake-writer: the lake does not answer ({_cut(str(exc), 200)}); "
                    f"asking again in {delay} s",
                    file=sys.stderr,
                    flush=True,
                )
                self._sleep(delay)

    def _commit(self, rows, key, position=None):
        """Commit ``rows`` under ``key``, retrying only what a retry cannot duplicate."""
        last = None
        for attempt in range(1, self.max_attempts + 1):
            try:
                return self._reach(
                    lambda: self.ingestor.ingest(rows, batch_id=key, position=position or key)
                )
            except (
                RowRejected,
                SchemaMismatch,
                BatchSourceMismatch,
                UnknownTable,
                CheckpointError,
            ):
                raise
            except LakeError as exc:  # a commit conflict or a lake that is away: replay-safe
                last = exc
                if attempt < self.max_attempts:
                    self._sleep(min(2**attempt, 60))
        raise last

    def _read(self, key, res):
        """The rows of one staged object, its rejects dead-lettered and counted."""
        data = self.store.get(self.bucket, key)
        rows, rejects = prepare(self.schema, data)
        if rejects:
            body = "".join(json.dumps(r, sort_keys=True) + "\n" for r in rejects)
            self.store.put(self.bucket, self._rejected_key(key), body.encode("utf-8"))
        res["rows_rejected"] += len(rejects)
        return rows

    @staticmethod
    def _batch_id(keys):
        """The idempotency key of a commit of ``keys``: the object key itself for one object,
        else the first key and a digest of the whole set, so replaying the same set after a crash
        is answered ``replayed`` and a different set (a new object arrived) is judged by the rows'
        content key instead."""
        if len(keys) == 1:
            return keys[0]
        digest = hashlib.sha256("\n".join(keys).encode("utf-8")).hexdigest()[:24]
        return f"{keys[0]}+{len(keys) - 1}:{digest}"

    def _newest_row(self, rows):
        """The latest event time among ``rows`` in unix seconds, 0 when none can be told."""
        limit = self._clock().timestamp() + NEWEST_ROW_AHEAD_S
        newest = 0.0
        for row in rows:
            try:
                at = parse_timestamp(row.get(self.schema.time_column)).timestamp()
            except ValueError:
                continue
            if newest < at <= limit:
                newest = at
        return int(newest)

    def _commit_group(self, keys, rows, res):
        """ONE commit for every object of ``keys`` (their rows together), then the checkpoint,
        then the deletes: the order and the crash guarantees of one object, over a group."""
        if rows:
            out = self._commit(rows, self._batch_id(keys), position=keys[-1])
            res["rows_written"] += out.rows_written
            res["rows_skipped"] += out.rows_skipped
            res["replayed"] += 1 if out.replayed else 0
            res["counts_exact"] = res["counts_exact"] and getattr(out, "counts_exact", True)
            res["commits"] += 1
            res["newest_row_ts"] = max(res.get("newest_row_ts", 0), self._newest_row(rows))
        for key in keys:
            if self._before_delete is not None:
                self._before_delete()  # test seam: raise here to simulate a crash after the checkpoint
            try:
                self.store.delete(self.bucket, key)
            except Exception as exc:  # the store: this object stays staged and replays next run
                res["failed"].append(key)
                res["error"] = _cut(f"{type(exc).__name__}: {exc} (delete)", 400)
                continue
            res["batches"] += 1

    def _expire(self, res):
        """Snapshot retention, after a run whose commits all succeeded. A failure here is
        recorded, never raised: the rows are in, and the next run tries again."""
        expire = getattr(self.lake, "expire_snapshots", None)
        if expire is None or not (self.snapshot_keep or self.snapshot_max_age_hours):
            return
        try:
            out = expire(
                self.table,
                keep=self.snapshot_keep,
                max_age_ms=int(self.snapshot_max_age_hours * 3600 * 1000),
            )
        except LakeError as exc:
            res["expire_error"] = _cut(f"{type(exc).__name__}: {exc}", 400)
            return
        res["expired"] = out.get("expired", 0)
        res["snapshots"] = out.get("kept")
        if out.get("skipped"):
            res["expire_skipped"] = _cut(out["skipped"], 200)

    def run(self):
        """Commit every staged object (up to ``max_batches``), as few commits as the row cap
        allows, then record the run."""
        res = {
            "table": self.table,
            "at": self._clock().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "ok": True,
            "batches": 0,
            "commits": 0,
            "rows_written": 0,
            "rows_skipped": 0,
            "rows_rejected": 0,
            "replayed": 0,
            "expired": 0,
            "snapshots": None,
            "failed": [],
            "error": None,
            "stopped": None,
            "counts_exact": True,
        }
        prev = self.record.get("last")
        before = prev.get("totals") if isinstance(prev, dict) else None
        before = before if isinstance(before, dict) else {}
        res["totals"] = dict(before)  # carried, so a partial record keeps them too
        n_before = None
        self.list_retry = ListRetry(sleep=self._sleep)
        self._away_delays = list(LAKE_AWAY_DELAYS_S)
        started, mark = self._monotonic(), [0]
        try:
            # the run's first lake call; a crash window: the lake is ahead of the checkpoint
            self._reach(self.ingestor.start)
            keys = self._pending_or_note()
            n_before = len(keys)
            if self.max_batches:
                keys = keys[: self.max_batches]
            group, rows, healthy = [], [], True
            for key in keys:
                reason = self._stop_reason(started)
                if reason:  # no new object is started; what was read is still committed below
                    res["stopped"] = reason
                    break
                try:
                    got = self._read(key, res)
                except Exception as exc:  # the store: this object only
                    res["failed"].append(key)
                    res["error"] = _cut(f"{type(exc).__name__}: {exc}", 400)
                    continue
                group.append(key)
                rows.extend(got)
                if len(rows) >= self.max_commit_rows:
                    if not self._flush(group, rows, res):
                        healthy = False
                        break
                    group, rows = [], []
                    self._progress(res, mark)
            if healthy and group:
                self._flush(group, rows, res)
        except LakeError as exc:
            res["error"] = _cut(f"{type(exc).__name__}: {exc}", 400)
        foreign = getattr(self.lake, "foreign_batches", 0)
        if (
            foreign
        ):  # another host committed this table's newest batch within the hour (observation only)
            res["foreign_batches"] = foreign
        cut = getattr(self.lake, "query_cap_reductions", None)
        if cut:  # the engine refused a statement as too long: the cap was halved for this run
            res["query_cap_reductions"] = [list(c) for c in cut]
        res["pending_after"] = len(self._pending_or_note()) if res["error"] is None else None
        res["ok"] = res["error"] is None and not (
            res["rows_rejected"] and not (res["rows_written"] or res["rows_skipped"])
        )
        self._note_retries(res)
        res["totals"] = _count_rows(before, res, n_before)
        if res["error"] is None and res["commits"]:
            self._expire(res)
        self._ensure_dir()
        self.record.put("last", res)
        # put() keeps an existing file's mode: open the record to the group the health export joins
        os.chmod(self.dir / "last-run.json", LAST_RUN_MODE)  # an EXISTING record keeps its old mode
        return res

    def _ensure_dir(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, STATE_DIR_MODE)  # heals a 0700 dir from before the group-read layout

    def _flush(self, group, rows, res):
        """Commit one group; False when the lake refused it (the objects stay staged and the
        table's run stops)."""
        try:
            self._commit_group(group, rows, res)
            return True
        except LakeError as exc:
            # the lake refused after its retries, or the batch cannot be accepted as is
            res["failed"].extend(group)
            res["error"] = _cut(
                f"{type(exc).__name__}: {exc} (commit of {len(group)} objects)", 400
            )
            return False


def _count_rows(before, res, n_before):
    """The table's cumulative row counters after this run (LL-661): ``rows_committed`` (written plus
    skipped: rows now in the lake), ``rows_rejected`` and ``rows_staged``, so a rule can compare the
    rate rows arrive in staging with the rate they leave it.  Rows are only counted once an object
    is read, so the staged figure is an estimate for objects not read yet: the objects that arrived
    since the previous run ended (this run's deletes, plus what is pending now, less what was pending
    then) times the mean rows of the objects read.  Both figures move in the same record, so their
    rates over a window agree whatever the cadence.  A run that could not list its staging (error)
    adds no arrivals; the next one counts them.  The first run counts none of the backlog it finds."""
    pending = res.get("pending_after")
    base = before.get("pending_after")
    if base is None:
        base = n_before if n_before is not None else pending
    read_objects = res["batches"]
    read_rows = res["rows_written"] + res["rows_skipped"] + res["rows_rejected"]
    mean = round(read_rows / read_objects, 2) if read_objects else before.get("mean_rows", 0)
    arrivals = (
        max(0, read_objects + pending - base) if pending is not None and base is not None else 0
    )
    return {
        "rows_staged": int(before.get("rows_staged", 0)) + round(arrivals * mean),
        "rows_committed": int(before.get("rows_committed", 0))
        + res["rows_written"]
        + res["rows_skipped"],
        "rows_rejected": int(before.get("rows_rejected", 0)) + res["rows_rejected"],
        # cumulative: the next run replaces this record before the health export need have read it
        "list_retries": int(before.get("list_retries", 0)) + res.get("list_retries", 0),
        "list_lost_s": round(before.get("list_lost_s", 0) + res.get("list_lost_s", 0), 1),
        "pending_after": pending if pending is not None else before.get("pending_after"),
        "mean_rows": mean,
        # the newest event time ever committed: it only moves forward, so a late batch of old rows leaves it
        "newest_row_ts": max(int(before.get("newest_row_ts", 0)), res.get("newest_row_ts", 0)),
    }


#: the writer a SIGTERM should tell to stop at its next object boundary (set by :func:`run_table`)
_ACTIVE = []


def run_table(lake, store, schema, **kw):
    """:meth:`Writer.run` under the table's own lock; None when another run holds it."""
    w = Writer(lake, store, schema, **kw)
    _ACTIVE[:] = [w]
    w._ensure_dir()
    try:
        with file_lock(w.dir / "lock", timeout=0):
            return w.run()
    except StateLockBusy:
        return None


# ----------------------------------------------------------------------------- status


def status(
    lake_store,
    schemas,
    tables,
    *,
    bucket,
    state_dir,
    max_pending,
    max_age_s,
    prefix="",
    now=None,
    max_oldest_age_s=0,
    oldest_limits=None,
    not_due=(),
    tolerate_unreadable_state=False,
    retry=None,
):
    """``{"tables": {...}, "problems": [...]}``: per table the staged and rejected counts, the age
    of the oldest staged object and the last run; a problem for a table that never ran, whose last
    run failed or is too old, whose backlog is over ``max_pending``, or whose oldest staged object
    has waited over its limit (``max_oldest_age_s``, or the table's own in ``oldest_limits``; 0 is
    off), or has a staged key whose age cannot be read (never a pass). A table of ``not_due`` (its
    timer was armed and has not fired yet) may have no run: it carries ``first_run_due`` instead. A
    table whose state cannot be read (a permission error) raises, unless
    ``tolerate_unreadable_state``: then it carries ``state_unreadable`` (the error), its other fields
    are still filled from the object store, and it is a problem, so one unreadable table never hides
    the rest."""
    now = now or datetime.now(UTC)
    limits = oldest_limits or {}
    retry = retry or ListRetry()
    out, problems = {}, []
    for t in tables:
        unreadable = None
        try:
            last = last_run(state_dir, t)
        except RuntimeTooOld as exc:
            if not tolerate_unreadable_state:
                raise
            last, unreadable = None, str(exc)
        except (OSError, StateError) as exc:
            if not tolerate_unreadable_state:
                raise
            last, unreadable = None, f"{type(exc).__name__}: {_cut(str(exc), 200)}"
        keys = pending_keys(lake_store, bucket, prefix, t, retry)
        pending = len(keys)
        rejected = len(rejected_keys(lake_store, bucket, prefix, t, retry))
        oldest, unparsed = oldest_pending(keys, now)
        limit = limits.get(t, max_oldest_age_s)
        out[t] = {
            "pending": pending,
            "rejected_objects": rejected,
            "oldest_pending_age_s": oldest,
            "oldest_pending_unparsed": unparsed,
            "oldest_pending_limit_s": limit,
            "last": last,
        }
        if unreadable is not None:
            out[t]["state_unreadable"] = unreadable
        if limit and oldest is not None and oldest > limit:
            problems.append(
                f"{t}: the oldest staged object has waited {oldest} s (over {limit}): "
                f"{pending} staged, the writer is not draining it"
            )
        if limit and unparsed:
            problems.append(f"{t}: {unparsed} staged key(s) carry no write hour, age unknown")
        if unreadable is not None:
            problems.append(f"{t}: the state cannot be read ({unreadable})")
            continue
        if last is None:
            if t in not_due:
                out[t]["first_run_due"] = True
            else:
                problems.append(f"{t}: has never run")
            continue
        if not last.get("ok"):
            problems.append(
                f"{t}: the last run failed ({last.get('error') or 'every row refused'})"
            )
        age = (
            now - datetime.strptime(last["at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        ).total_seconds()
        if max_age_s and age > max_age_s:
            note = " (a partial record: the run did not finish)" if last.get("partial") else ""
            problems.append(f"{t}: the last run was {int(age)} s ago (over {max_age_s}){note}")
        if max_pending and pending > max_pending:
            problems.append(f"{t}: {pending} staged objects wait (over {max_pending})")
    return {"tables": out, "problems": problems}


# ----------------------------------------------------------------------------- environment


class Config:
    def __init__(self, env=None):
        e = os.environ if env is None else env

        def get(name, default=None):
            v = e.get(name, default)
            if v is None or v == "":
                raise Refused(f"{name} is not set")
            return v

        self.namespace = require_namespace(e.get("HNX_LW_NAMESPACE", NAMESPACE))
        self.bucket = get("HNX_LW_STAGING_BUCKET")
        self.prefix = e.get("HNX_LW_STAGING_PREFIX", "")
        if self.prefix and not (self.prefix.endswith("/") and not self.prefix.startswith("/")):
            raise Refused("HNX_LW_STAGING_PREFIX is empty or a relative prefix ending in /")
        self.state_dir = get("HNX_LW_STATE_DIR")
        self.schema_dir = get("HNX_LW_SCHEMA_DIR")
        listed = [t for t in e.get("HNX_LW_TABLES", "").split(",") if t.strip()]
        self.tables = [t.strip() for t in listed] or list(ALL_TABLES)
        self.user = get("HNX_LW_LAKE_USER")
        self.warehouse = get("HNX_LW_LAKE_WAREHOUSE")
        self.credential = get("HNX_LW_LAKE_CREDENTIAL")
        self.catalog_credential = e.get("HNX_LW_CATALOG_CREDENTIAL") or None
        # a catalog with a sign-in: the client fetches its own token (empty unless a client is set,
        # so an older runtime's lake client is passed nothing new)
        client = e.get("HNX_LW_CATALOG_CLIENT_ID")
        self.catalog_client = (
            {
                "catalog_client_id": client,
                "catalog_token_url": get("HNX_LW_CATALOG_TOKEN_URL"),
                "catalog_client_secret": get("HNX_LW_CATALOG_CLIENT_CREDENTIAL"),
                "catalog_client_scope": e.get("HNX_LW_CATALOG_SCOPE", ""),
                "catalog_client_audience": e.get("HNX_LW_CATALOG_AUDIENCE", ""),
            }
            if client
            else {}
        )
        self.ca_file = e.get("HNX_LW_LAKE_CA_FILE") or None
        self.domain = e.get("HNX_LW_DOMAIN") or "unused"
        self.max_attempts = int(e.get("HNX_LW_MAX_ATTEMPTS", "5"))
        self.max_batches = int(e.get("HNX_LW_MAX_BATCHES", "0"))
        self.max_commit_rows = int(e.get("HNX_LW_MAX_COMMIT_ROWS", str(DEFAULT_MAX_COMMIT_ROWS)))
        self.snapshot_keep = int(e.get("HNX_LW_SNAPSHOT_KEEP", str(DEFAULT_SNAPSHOT_KEEP)))
        self.snapshot_max_age_hours = float(
            e.get("HNX_LW_SNAPSHOT_MAX_AGE_HOURS", str(DEFAULT_SNAPSHOT_MAX_AGE_HOURS))
        )
        self.catalog_max_bytes = int(
            e.get("HNX_LW_CATALOG_MAX_BYTES", str(DEFAULT_CATALOG_MAX_BYTES))
        )
        if min(self.max_commit_rows, self.snapshot_keep, self.snapshot_max_age_hours) < 0 or (
            self.max_commit_rows < 1 or self.catalog_max_bytes < 1024
        ):
            raise Refused(
                "HNX_LW_MAX_COMMIT_ROWS must be >= 1, HNX_LW_CATALOG_MAX_BYTES >= 1024, "
                "the snapshot retention settings >= 0 (0 turns a limit off)"
            )
        # the lake client's write path: the tables written WITHOUT the content-key lookup (default none:
        # every table looks its keys up first; each listed table must have exactly ONE writer host, see
        # ADR-0053) and the longest query text it sends (0: the client's own, below the engine's default
        # max length); TRINO_QUERY_MAX_LENGTH is the site's acknowledgement of the engine's own cap
        self.dedupe_lookup_off = tuple(
            t.strip() for t in e.get("HNX_LW_DEDUPE_LOOKUP_OFF_TABLES", "").split(",") if t.strip()
        )
        # recorded in each batch ledger entry, so a second writer host is observed (never refused)
        self.host = socket.gethostname()
        self.max_query_length = int(e.get("HNX_LW_MAX_QUERY_LENGTH", "0"))
        self.query_service_max_length = int(e.get("HNX_LW_QUERY_SERVICE_MAX_LENGTH", "0"))
        if self.query_service_max_length < 0:
            raise Refused("HNX_LW_QUERY_SERVICE_MAX_LENGTH must be >= 0")
        if self.max_query_length > ENGINE_DEFAULT_QUERY_LENGTH and (
            self.max_query_length >= self.query_service_max_length
        ):
            raise Refused(
                f"HNX_LW_MAX_QUERY_LENGTH {self.max_query_length} is over the engine's default "
                f"query.max-length ({ENGINE_DEFAULT_QUERY_LENGTH}) and HNX_LW_QUERY_SERVICE_MAX_LENGTH "
                f"({self.query_service_max_length}) does not acknowledge a larger one: raise the "
                "query service's setting first, then name it"
            )
        # per-run safety: stop starting objects after this many seconds (0: no budget); record the run
        # every N committed objects (0: only at the end)
        self.max_run_s = int(e.get("HNX_LW_MAX_RUN_S", "0"))
        self.record_every = int(e.get("HNX_LW_RECORD_EVERY", "0"))
        if min(self.max_query_length, self.max_run_s, self.record_every) < 0 or (
            0 < self.max_query_length < 1024
        ):
            raise Refused(
                "HNX_LW_MAX_QUERY_LENGTH must be 0 or >= 1024, HNX_LW_MAX_RUN_S and "
                "HNX_LW_RECORD_EVERY >= 0 (0 turns them off)"
            )
        self.max_oldest_age_s = int(e.get("HNX_LW_MAX_OLDEST_AGE_S", str(DEFAULT_MAX_OLDEST_AGE_S)))
        self.oldest_limits = parse_age_limits(e.get("HNX_LW_MAX_OLDEST_AGE_OVERRIDES", ""))
        if self.max_oldest_age_s < 0 or any(v < 0 for v in self.oldest_limits.values()):
            raise Refused("the oldest-pending age limits must be >= 0 (0 turns a limit off)")
        self.s3_region_env = e.get("HNX_LW_S3_REGION_VAR", "HNX_LW_S3_REGION")
        self.s3_access_env = e.get(
            "HNX_LW_S3_ACCESS_VAR", "_".join(["HNX", "LW", "S3", "ACCESS", "KEY"])
        )
        self.s3_secret_env = e.get(
            "HNX_LW_S3_SECRET_VAR", "_".join(["HNX", "LW", "S3", "SECRET", "KEY"])
        )
        # an object store on plain http (signed requests: the secret key itself is never sent), only
        # when the site says so (lake_writer_object_store_allow_plaintext)
        self.s3_allow_plaintext = e.get("HNX_LW_S3_ALLOW_PLAINTEXT", "") == "true"


def open_lake(cfg, schemas, *, ensure):
    """The soc lake: the platform's lake client for the query service and the catalog, signed in as
    the writer's account. ``ensure`` creates the namespace and any missing table (and refuses one
    that differs); without it nothing is created or altered."""
    require_namespace(cfg.namespace)
    unknown = [t for t in cfg.dedupe_lookup_off if t not in cfg.tables]
    if unknown:  # the same rule as the role: only a table this instance writes
        raise Refused(
            f"HNX_LW_DEDUPE_LOOKUP_OFF_TABLES names a table not in HNX_LW_TABLES: {unknown}"
        )
    from homelabnext.conform.adapters.lake import make_lake

    lake = make_lake(
        namespace=cfg.namespace,
        schemas=[schemas[t] for t in cfg.tables],
        ensure=ensure,
        # its own fresh soc tables only: a pinned column added later reaches an existing table
        evolve_additive=ensure,
        domain=cfg.domain,
        warehouse=cfg.warehouse,
        user=cfg.user,
        credential=cfg.credential,
        catalog_credential=cfg.catalog_credential,
        ca_file=cfg.ca_file,
        catalog_max_bytes=cfg.catalog_max_bytes,
        dedupe_lookup_off=cfg.dedupe_lookup_off,
        host=cfg.host,
        max_query_length=cfg.max_query_length or None,
        **cfg.catalog_client,
    )
    require_namespace(lake_namespace(lake))
    return lake


def open_store(cfg):
    from homelabnext.conform.adapters.s3 import make_object_store

    return make_object_store(
        domain=cfg.domain,
        bucket_prefix="",
        access_key_env=cfg.s3_access_env,
        secret_key_env=cfg.s3_secret_env,
        region_env=cfg.s3_region_env,
        allow_plaintext=cfg.s3_allow_plaintext,
    )


# ----------------------------------------------------------------------------- commands


def _say(doc):
    print(json.dumps(doc, sort_keys=True))


def cmd_commit(cfg, tables, schemas, lake=None, store=None):
    tables = [require_table(t, schemas) for t in (tables or cfg.tables)]
    lake = lake or open_lake(cfg, schemas, ensure=False)
    store = store or open_store(cfg)
    terminated = []

    def on_term(signum, frame):  # systemd's stop: finish the object in flight, record, exit
        terminated.append(signum)
        for w in _ACTIVE:
            w.stop("sigterm")

    try:
        previous = signal.signal(signal.SIGTERM, on_term)
    except ValueError:  # not the main thread (a test harness): no handler, no harm
        previous = None
    try:
        return _commit_tables(cfg, tables, schemas, lake, store, terminated)
    finally:
        if previous is not None:
            signal.signal(signal.SIGTERM, previous)


def _commit_tables(cfg, tables, schemas, lake, store, terminated):
    code = EXIT_OK
    for t in tables:  # one table's failure never stops the others' turn, but fails the run (LL-008)
        if terminated:
            break
        res = run_table(
            lake,
            store,
            schemas[t],
            namespace=cfg.namespace,
            bucket=cfg.bucket,
            prefix=cfg.prefix,
            state_dir=cfg.state_dir,
            max_attempts=cfg.max_attempts,
            max_batches=cfg.max_batches,
            max_commit_rows=cfg.max_commit_rows,
            snapshot_keep=cfg.snapshot_keep,
            snapshot_max_age_hours=cfg.snapshot_max_age_hours,
            max_run_s=cfg.max_run_s,
            record_every=cfg.record_every,
        )
        if res is None:
            _say({"table": t, "skipped": "another run holds the table's lock"})
            continue
        _say(res)
        if not res["ok"]:
            code = EXIT_FAILED
    return code


def cmd_ensure(cfg, schemas):
    try:  # what exists before (nothing, on a fresh lake): the run reports what it created
        before = set(open_lake(cfg, schemas, ensure=False).list_tables())
    except (LakeError, KeyError):
        before = set()
    lake = open_lake(cfg, schemas, ensure=True)
    after = sorted(lake.list_tables())
    _say({"namespace": cfg.namespace, "tables": after, "created": sorted(set(after) - before)})
    return EXIT_OK


def cmd_schema_check(cfg, schemas, lake=None):
    lake = lake or open_lake(cfg, schemas, ensure=False)
    bad = 0
    for t in cfg.tables:
        try:
            lake.describe(t)  # the table exists and its columns are the pinned ones, or it raises
            ok, why = True, None
        except (LakeError, KeyError) as exc:
            ok, why = False, _cut(f"{type(exc).__name__}: {exc}", 300)
        _say({"table": t, "ok": ok, "problem": None if ok else why})
        bad += 0 if ok else 1
    return EXIT_FAILED if bad else EXIT_OK


def cmd_status(cfg, schemas, max_pending, max_age_s, store=None, max_oldest_age_s=None, not_due=()):
    store = store or open_store(cfg)
    doc = status(
        store,
        schemas,
        [require_table(t, schemas) for t in cfg.tables],
        bucket=cfg.bucket,
        prefix=cfg.prefix,
        state_dir=cfg.state_dir,
        max_pending=max_pending,
        max_age_s=max_age_s,
        max_oldest_age_s=cfg.max_oldest_age_s if max_oldest_age_s is None else max_oldest_age_s,
        oldest_limits=cfg.oldest_limits,
        not_due=[require_table(t, schemas) for t in not_due],
    )
    _say(doc)
    for p in doc["problems"]:
        print(p, file=sys.stderr)
    return EXIT_FAILED if doc["problems"] else EXIT_OK


# ----------------------------------------------------------------------------- metadata integrity


def _object_key(uri, bucket):
    """The key of ``s3://<bucket>/<key>`` (or s3a), or None when the URI is not in ``bucket``."""
    m = re.match(r"s3a?://([^/]+)/(.+)\Z", uri or "")
    return m.group(2) if m and m.group(1) == bucket else None


def verify_table_metadata(catalog, store, namespace, table, *, warehouse_bucket=None):
    """``(ok, detail)`` for one table: the catalog's current metadata file and the current
    snapshot's manifest list both EXIST in the object store (LL-604: a catalog pointing at a file a
    hard reset lost). Read-only: one catalog GET, then a HEAD per file (the metadata JSON is
    fetched once to find the manifest list). A snapshotless table has only its metadata file. A
    catalog or store that does not answer raises: that is "could not measure", never a result."""
    doc = catalog.load_table_doc(namespace, table)
    location = doc.get("metadata-location")
    if not location:
        return False, "the catalog names no metadata-location"
    meta = doc.get("metadata") or {}
    wanted = [("metadata file", location)]
    sid = meta.get("current-snapshot-id")
    if sid not in (None, -1):
        snap = next((x for x in meta.get("snapshots") or [] if x.get("snapshot-id") == sid), None)
        if snap is None or not snap.get("manifest-list"):
            return False, f"current snapshot {sid} has no manifest list in the metadata"
        wanted.append(("manifest list", snap["manifest-list"]))
    for what, uri in wanted:
        m = re.match(r"s3a?://([^/]+)/(.+)\Z", uri)
        if not m:
            return False, f"the {what} {uri!r} is not an object store URI"
        bucket, key = (m.group(1), m.group(2))
        try:
            store.head(bucket, key)
        except Exception as exc:
            if type(exc).__name__ == "NoSuchKey":
                return False, f"the {what} is missing from the object store: {uri}"
            raise
    return True, "metadata file and current manifest list exist"


def open_catalog(cfg, schemas):
    from homelabnext.conform.adapters.lake import make_clients

    _engine, catalog = make_clients(
        domain=cfg.domain,
        warehouse=cfg.warehouse,
        user=cfg.user,
        credential=cfg.credential,
        catalog_credential=cfg.catalog_credential,
        ca_file=cfg.ca_file,
        catalog_max_bytes=cfg.catalog_max_bytes,
        **cfg.catalog_client,
    )
    return catalog


def metadata_report(catalog, store, cfg, tables):
    """``{table: {"ok": bool|None, "detail": str}}``; ``ok`` None is "could not measure"."""
    out = {}
    for t in tables:
        try:
            ok, detail = verify_table_metadata(catalog, store, cfg.namespace, t)
        except Exception as exc:  # the lake or the store did not answer: not a verdict on the table
            ok, detail = None, _cut(f"{type(exc).__name__}: {exc}", 300)
        out[t] = {"ok": ok, "detail": detail}
    return out


def cmd_verify_metadata(cfg, schemas, catalog=None, store=None):
    store = store or open_store(cfg)
    catalog = catalog or open_catalog(cfg, schemas)
    rep = metadata_report(catalog, store, cfg, [require_table(t, schemas) for t in cfg.tables])
    _say({"namespace": cfg.namespace, "tables": rep})
    bad = {t: r for t, r in rep.items() if r["ok"] is not True}
    for t, r in sorted(bad.items()):
        print(
            f"{t}: {'could not measure' if r['ok'] is None else 'BROKEN'}: {r['detail']}",
            file=sys.stderr,
        )
    return EXIT_FAILED if bad else EXIT_OK


# ----------------------------------------------------------------------------- metrics


def _label(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def render_metrics(tables, lag, meta, now, run_budget_s=0, export_list_retries=0):
    """The Prometheus text of a run. ``lag`` is :func:`status`'s ``tables`` (or None when the object
    store could not be asked) and ``meta`` :func:`metadata_report`'s (or None); a measurement that
    could not be made is ``*_measured 0`` and exports NO value for its series, so no rule reads a
    stale or invented number: absence plus ``measured 0`` is "could not measure"."""
    L = []

    def fam(name, help_, kind="gauge"):
        L.append(f"# HELP {name} {help_}")
        L.append(f"# TYPE {name} {kind}")

    fam(
        "hnx_lake_writer_measured",
        "1 when the check could be made this run, 0 when the object store or the lake did not answer",
    )
    L.append(f'hnx_lake_writer_measured{{check="lag"}} {1 if lag is not None else 0}')
    L.append(f'hnx_lake_writer_measured{{check="metadata"}} {1 if meta is not None else 0}')
    # the per-table state (last run) is its own check: one unreadable table makes it 0 and only that
    # table loses its last_run_ok series; every other metric is still exported
    reasons = [r["state_unreadable"] for r in (lag or {}).values() if "state_unreadable" in r]
    state_ok = lag is not None and not reasons
    L.append(f'hnx_lake_writer_measured{{check="state"}} {1 if state_ok else 0}')
    # the runtime release is too old to read the state read-only: its own check, its own alert text
    runtime_ok = not any(x.startswith("runtime too old") for x in reasons)
    L.append(f'hnx_lake_writer_measured{{check="runtime"}} {1 if runtime_ok else 0}')
    fam("hnx_lake_writer_export_timestamp_seconds", "unix time of the last export run")
    L.append(f"hnx_lake_writer_export_timestamp_seconds {int(now.timestamp())}")
    fam(
        "hnx_lake_writer_export_list_retries",
        "object store LIST retries this export needed (a store that stalls)",
    )
    L.append(f"hnx_lake_writer_export_list_retries {int(export_list_retries)}")
    if lag is not None:
        fam("hnx_lake_writer_pending_objects", "staged objects waiting for the table's writer")
        fam(
            "hnx_lake_writer_oldest_pending_age_seconds",
            "age of the oldest staged object (from its write hour, at most an hour over); absent when none is waiting",
        )
        fam(
            "hnx_lake_writer_oldest_pending_limit_seconds",
            "the table's limit for the oldest pending age (0: no limit)",
        )
        fam(
            "hnx_lake_writer_oldest_pending_unparsed_objects",
            "staged objects whose key carries no write hour",
        )
        fam(
            "hnx_lake_writer_last_run_ok",
            "1 when the table's last run finished without an error; 0 for a failed run and for a partial record (a run that has not finished); absent when the table has no readable record",
        )
        fam(
            "hnx_lake_writer_last_run_present",
            "1 when the table has a last-run record, 0 when it has never run (absent when its state is unreadable)",
        )
        fam(
            "hnx_lake_writer_state_readable",
            "0 when the table's state could not be read (its last_run_ok is then absent)",
        )
        fam(
            "hnx_lake_writer_last_run_age_seconds",
            "seconds since the table's last run record was written (a partial record: its latest progress)",
        )
        fam(
            "hnx_lake_writer_run_budget_seconds",
            "the run time budget (lake_writer_max_run_s; 0: none): a partial record older than twice this is a killed run",
        )
        fam(
            "hnx_lake_writer_foreign_batch_total",
            "batches the last run found newly committed by another host (one writer host per table); observation only",
        )
        fam(
            "hnx_lake_writer_last_run_partial",
            "1 when the table's last record is a run's progress (the run was killed or is still running), 0 for a finished run",
        )
        # A partial-reject run is ``ok=True`` (one row through is enough): rows_rejected stayed off the
        # dashboard, so 1,623 process_activity nulls and 775 raw_archive unknown-column rows piled up
        # under <table>/_rejected/ without an alert (LL-186: a check that is not scheduled is not a
        # control). The exporter now surfaces both the last run's reject count and the standing
        # _rejected/ backlog so a Prometheus rule can page on either.
        fam(
            "hnx_lake_writer_rows_rejected",
            "rows refused by the table's last run and dead-lettered to the staging bucket's <table>/_rejected/ lane; a non-zero reading is data that never reached the lake",
        )
        fam(
            "hnx_lake_writer_rejected_objects",
            "objects accumulated in the table's <table>/_rejected/ lane in the staging bucket (standing backlog of refused batches)",
        )
        # LL-661: cumulative rows per table, so "committing slower than staging" has a rate to read.
        # The staged figure is an estimate for objects the writer has not read yet (_count_rows).
        fam(
            "hnx_lake_writer_newest_row_timestamp_seconds",
            "event time of the newest row the writer has committed to the table",
        )
        fam(
            "hnx_lake_writer_rows_staged_total",
            "rows that arrived in the table's staging since the writer first recorded totals (an estimate: arrivals times the mean rows of the objects read)",
            "counter",
        )
        fam(
            "hnx_lake_writer_rows_committed_total",
            "rows the table's writer committed (written plus already stored), since it first recorded totals",
            "counter",
        )
        fam(
            "hnx_lake_writer_rows_rejected_total",
            "rows the table's writer dead-lettered to <table>/_rejected/, since it first recorded totals",
            "counter",
        )
        fam(
            "hnx_lake_writer_list_retries_total",
            "object store LIST retries of the table's writer runs, since it first recorded totals",
            "counter",
        )
        fam(
            "hnx_lake_writer_list_lost_seconds_total",
            "seconds the table's writer runs lost to failed LISTs and the pauses before their retries",
            "counter",
        )
        for t in tables:
            r = lag[t]
            lab = f'table="{_label(t)}"'
            L.append(f"hnx_lake_writer_pending_objects{{{lab}}} {r['pending']}")
            L.append(f"hnx_lake_writer_rejected_objects{{{lab}}} {r['rejected_objects']}")
            if r["oldest_pending_age_s"] is not None:
                L.append(
                    f"hnx_lake_writer_oldest_pending_age_seconds{{{lab}}} {r['oldest_pending_age_s']}"
                )
            L.append(
                f"hnx_lake_writer_oldest_pending_limit_seconds{{{lab}}} {r['oldest_pending_limit_s']}"
            )
            L.append(
                f"hnx_lake_writer_oldest_pending_unparsed_objects{{{lab}}} {r['oldest_pending_unparsed']}"
            )
            last = r["last"]
            if "state_unreadable" in r:
                L.append(f"hnx_lake_writer_state_readable{{{lab}}} 0")
            else:
                L.append(f"hnx_lake_writer_state_readable{{{lab}}} 1")
            if "state_unreadable" not in r:
                L.append(
                    f"hnx_lake_writer_last_run_present{{{lab}}} {1 if last is not None else 0}"
                )
            if last is not None:
                partial = bool(last.get("partial"))
                L.append(
                    f"hnx_lake_writer_last_run_ok{{{lab}}} {1 if last.get('ok') and not partial else 0}"
                )
                L.append(f"hnx_lake_writer_last_run_partial{{{lab}}} {1 if partial else 0}")
                L.append(
                    f"hnx_lake_writer_rows_rejected{{{lab}}} {int(last.get('rows_rejected') or 0)}"
                )
                try:
                    at = datetime.strptime(last["at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
                    L.append(
                        f"hnx_lake_writer_last_run_age_seconds{{{lab}}} {max(0, int((now - at).total_seconds()))}"
                    )
                except (KeyError, ValueError, TypeError):
                    pass  # no readable time: no age series, never an invented one
                L.append(f"hnx_lake_writer_run_budget_seconds{{{lab}}} {int(run_budget_s)}")
                totals = last.get("totals")
                if isinstance(totals, dict):
                    for name, key in (
                        ("staged", "rows_staged"),
                        ("committed", "rows_committed"),
                        ("rejected", "rows_rejected"),
                    ):
                        v = totals.get(key)
                        if isinstance(v, int) and not isinstance(v, bool) and v >= 0:
                            L.append(f"hnx_lake_writer_rows_{name}_total{{{lab}}} {v}")
                    newest = totals.get("newest_row_ts")
                    if isinstance(newest, int) and newest > 0:  # none committed yet: no series
                        L.append(f"hnx_lake_writer_newest_row_timestamp_seconds{{{lab}}} {newest}")
                    for name, key in (("retries", "list_retries"), ("lost_seconds", "list_lost_s")):
                        v = totals.get(key)
                        if isinstance(v, int | float) and not isinstance(v, bool) and v >= 0:
                            L.append(f"hnx_lake_writer_list_{name}_total{{{lab}}} {v}")
                L.append(
                    f"hnx_lake_writer_foreign_batch_total{{{lab}}} {int(last.get('foreign_batches') or 0)}"
                )
    if meta is not None:
        fam(
            "hnx_lake_table_metadata_ok",
            "1 when the catalog's current metadata file and current manifest list exist in the object store, 0 when one is missing; absent when it could not be checked",
        )
        for t in tables:
            if meta[t]["ok"] is not None:
                L.append(
                    f'hnx_lake_table_metadata_ok{{table="{_label(t)}"}} {1 if meta[t]["ok"] else 0}'
                )
    return "\n".join(L) + "\n"


def cmd_export_metrics(cfg, schemas, out, store=None, catalog=None, now=None, owner=None):
    """Write the lag and metadata-integrity metrics to ``out`` (a node-exporter textfile), by
    rename. Exits 0 when both checks could be made (even if they found a problem: the metrics and
    the alert carry that), 1 when one could not be (the file says so, ``measured 0``)."""
    now = now or datetime.now(UTC)
    tables = [require_table(t, schemas) for t in cfg.tables]
    lag = meta = None
    retry = ListRetry()
    try:
        store = store or open_store(cfg)
        lag = status(
            store,
            schemas,
            tables,
            bucket=cfg.bucket,
            prefix=cfg.prefix,
            state_dir=cfg.state_dir,
            max_pending=0,
            max_age_s=0,
            now=now,
            max_oldest_age_s=cfg.max_oldest_age_s,
            oldest_limits=cfg.oldest_limits,
            tolerate_unreadable_state=True,
            retry=retry,
        )["tables"]
    except Exception as exc:
        print(
            f"lake-writer: lag not measured: {type(exc).__name__}: {_cut(str(exc), 200)}",
            file=sys.stderr,
        )
    if store is not None and lag is not None:
        try:
            meta = metadata_report(catalog or open_catalog(cfg, schemas), store, cfg, tables)
        except Exception as exc:
            print(
                f"lake-writer: metadata not measured: {type(exc).__name__}: {_cut(str(exc), 200)}",
                file=sys.stderr,
            )
    text = render_metrics(tables, lag, meta, now, cfg.max_run_s, retry.retries)
    dest = Path(out)
    tmp = dest.with_name(dest.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    # 0600 and owned by the exporter's user (the other textfile writers' convention): never world-readable
    os.chmod(tmp, 0o600)
    if owner:
        shutil.chown(tmp, user=owner)
    os.replace(tmp, dest)
    for t, r in (lag or {}).items():
        if "state_unreadable" in r:
            print(f"lake-writer: state not measured: {t}: {r['state_unreadable']}", file=sys.stderr)
    unmeasured = (
        lag is None
        or meta is None
        or any(r["ok"] is None for r in (meta or {}).values())
        or any("state_unreadable" in r for r in lag.values())
    )
    return EXIT_FAILED if unmeasured else EXIT_OK


def main(argv=None, env=None):
    ap = argparse.ArgumentParser(prog="hnx-lake-writer")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("commit")
    c.add_argument("--table", action="append", default=[])
    sub.add_parser("ensure-tables")
    sub.add_parser("schema-check")
    s = sub.add_parser("status")
    s.add_argument("--max-pending", type=int, default=0)
    s.add_argument("--max-age-s", type=int, default=0)
    s.add_argument("--max-oldest-age-s", type=int, default=None)
    s.add_argument("--not-due", action="append", default=[], metavar="TABLE",
                   help="its timer has not fired yet, so no run is no problem")  # fmt: skip
    sub.add_parser("verify-metadata")
    x = sub.add_parser("export-metrics")
    x.add_argument("--out", required=True)
    x.add_argument(
        "--owner", default=None, help="the user the file is chowned to (the node exporter's)"
    )
    args = ap.parse_args(argv)
    try:
        cfg = Config(env)
        schemas = table_schemas(cfg.schema_dir)
        for t in cfg.tables:
            require_table(t, schemas)
        if args.cmd == "commit":
            return cmd_commit(cfg, args.table, schemas)
        if args.cmd == "ensure-tables":
            return cmd_ensure(cfg, schemas)
        if args.cmd == "schema-check":
            return cmd_schema_check(cfg, schemas)
        if args.cmd == "verify-metadata":
            return cmd_verify_metadata(cfg, schemas)
        if args.cmd == "export-metrics":
            return cmd_export_metrics(cfg, schemas, args.out, owner=args.owner)
        return cmd_status(cfg, schemas, args.max_pending, args.max_age_s,
                          max_oldest_age_s=args.max_oldest_age_s, not_due=args.not_due)  # fmt: skip
    except Refused as exc:
        print(f"lake-writer: refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except LakeError as exc:
        print(f"lake-writer: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_FAILED


if __name__ == "__main__":
    with contextlib.suppress(BrokenPipeError):
        sys.exit(main())
