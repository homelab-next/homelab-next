

https://github.com/user-attachments/assets/03d2c9be-0cfe-4c79-a77b-64e416bd5ea1

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `lake-writer`: the log pipeline's lake writer

A feature module ([module manifest](../../docs/modules.md), draft; [ADR-0049](../../docs/adr/0049-the-soc-data-plane-and-the-lab-checks-move-as-modules.md)
decision 3). The `log-pipeline` slot stages labelled OCSF batches in the object store
([log pipeline](../../docs/log-pipeline.md)); this module commits each batch to a **fresh table of the
lake's `soc` namespace**, one writer per table, through `LakeClient.write_batch` with the
commit-then-checkpoint rule of `homelabnext/lake/checkpoint.py`. It names no product: the object
store, catalog and query service are the site's selection.

| | |
|---|---|
| Needs | `cap:secrets`, `cap:object-store`, `cap:lake-catalog`, `cap:lake-query`; prefers `cap:log-pipeline` (the producer of the batches) |
| Host role | `writer`: kind `vm`, baseline `base`, 2 vCPU, 2 GB, 10 GB. Place it where the object store and the lake answer |
| Role | `lake_writer`: one script, one template service and one template timer (an instance is a table) |
| Config secrets | the lake password and the object store key pair (names in `module.yml`); an optional catalog token or catalog client, and CA, by role variable |
| Egress | none declared |
| Registry rows | none: the module listens on nothing (like `honeypot` and `intel-ingest`) |
| Host precondition | the homelab-next runtime release (`hnx_runtime`), whose interpreter the script runs under |

## The tables

Fourteen tables, eleven of them written by default, all in the namespace **`soc`**, all created fresh (nothing is imported or backfilled: the
old lab's SIEM archive, `ocsf` and `obs` data was dropped, decision D-12, and stays in the archive):

| Table | Class | Pinned in |
|---|---|---|
| `authentication`, `detection_finding`, `dns_activity`, `network_activity`, `vulnerability_finding` | OCSF 3002, 2004, 4003, 4001, 2002 | the core's `schemas/ocsf` |
| `compliance_finding`, `file_activity`, `http_activity`, `process_activity` | OCSF 2003, 1001, 4002, 1007 | this module, `roles/lake_writer/files/schemas/` |
| `raw_archive` | none (the platform's own, class uid 0): every event the SIEM manager archived, before the remap | this module |
| `agent_audit` | none (the platform's own, class uid 0): one AI-agent tool call per row, tagged with its ATT&CK tactic and technique; staged by the [`audit-trail`](../audit-trail/README.md) module's receiver | this module |
| `github_audit` | none (the platform's own, class uid 0): one event of an organization's GitHub audit log, a closed list of fields; staged by the [`github-audit`](../github-audit/README.md) module. Not in the default table list: a site that runs that module adds it to `lake_writer_tables` | this module |
| `deployment` | none (the platform's own, class uid 0): one configuration run on one host, a closed list of fields (when, playbooks, tags, commits, result; no task, variable or command line). No module stages it: a site that keeps a record of its runs turns it into rows. Not in the default table list | this module |
| `detection_finding_trial` | OCSF 2004, the columns of `detection_finding` under a name of its own: the findings of a SIEM on trial, which nothing that reads `detection_finding` sees. Not in the default table list | the core's `schemas/ocsf` |

`vulnerability_finding` (schema 1.2) is also fed by the [`vulnerability-intake`](../vulnerability-intake/README.md)
module's receiver, which stages the Trivy scans of the guests (one row per host, image, CVE, package and version).

`raw_archive` is the table the source census reads (`location` and `decoder_name` are its source
key, `time` the manager's event time). Every table has the `uid` content key, a `tlp` column and
`day(time)` partitioning, and a `platform/lake_table` record in `lake/` (owner `lake-writer`, retention,
snapshot expiry, freshness). The records are in namespace `soc`, which is not the module id's
(`lake_writer`): the operator's decision D1 fixed the name, so a site lists `soc` in its selection's
`lab_table_namespaces` (`why`: the SOC's fresh tables, written by lake-writer only).

## The staged batch (the contract with the pipeline)

```
<bucket>/<prefix><table>/dt=YYYY-MM-DD/hour=HH/<id>.ndjson.gz     bucket: soc-staging   prefix: lake-writer/staging/
```

This is `STAGING_LAYOUT` in the script (keys are built with `staging_key`), the layout the log-pipeline
module writes. An object is gzip (or plain) newline-delimited JSON, one flat OCSF event per line of the
table's pinned shape plus **`labels.hnx_tlp`**. The writer lists everything under `<prefix><table>/`
recursively, oldest key first; the object key is the batch's idempotency key, so a producer must never
reuse a key for different content. An object that inflates past 256 MiB or is not valid gzip is refused
whole.

## What a run does (per table, `hnx-lake-writer commit --table T`)

1. List `<prefix>T/` (never `_rejected/`), oldest name first.
2. For each object: turn every line into a row with `homelabnext.lake.rows.row_from_event` (the row's
   `tlp` is `labels.hnx_tlp`, the event's own `tlp` is dropped) and validate it exactly as the lake will.
   A line the lake would refuse (not JSON, not an object, a field outside the pinned schema, **no
   canonical label**) is written with its reason under `<prefix>T/_rejected/` and counted; it never
   blocks the rest of its batch and is never given a label.
3. Commit the good rows of **all the run's objects in one `write_batch`** (up to
   `lake_writer_max_commit_rows`, default 25000: one Iceberg snapshot per INSERT, and `write_batch`
   splits a large group into several INSERTs by the engine's query-length limit, so a small group is
   one snapshot and a large one a few, never one per object), with
   `idempotency_key=<the object key>` for a single object or `<first key>+<n>:<digest of the key set>`
   for several, `source=lake-writer/T`, `high_water=<the last key>`, **then** save the checkpoint
   (`Ingestor`), **then** delete the objects. A replay of the same set is answered `replayed`; a replay
   of a different set (an object arrived since) adds no row, the rows' `uid` skips what is stored.

A crash between any two steps leaves the object staged and the replay adds no row: the lake's batch
ledger answers `replayed`; where the ledger was expired, the rows' `uid` skips every row already stored;
and `Ingestor.start` fast-forwards a checkpoint that is behind the lake's own mark
(`tests/modules/test_lake_writer_script.py`: crash before the checkpoint, after the checkpoint,
lost checkpoint, the same events under another batch name).

## Guards

* **Only `soc`.** The namespace is not an input of the role (derived, asserted in `validate`) and the
  script refuses any other, at four places: configuration, the writer, the client it was handed
  (`_ns`), and `open_lake` before a client is built. The refusal names the protected namespaces (the
  imported and migrated ones: CTI, risk, sandbox, honeypot, archive, OCSF, observability); every
  other namespace, case, padding or qualified name is refused alike. Exit 2, nothing read or written.
* **Only its own tables.** A table name outside the list above, or any qualified name, is refused.
* **One writer per table.** One timer per table, a per-table lock taken without waiting (a run that
  finds it held does nothing and exits 0), one checkpoint and source (`lake-writer/<table>`) per table.
  Split the tables over guests with `lake_writer_tables`; the loader refuses a second owner of a table.
* **No label, no row.** Pass-through (no pipeline) means no label, so nothing lands: it is loud
  (every row refused makes the run fail), never a silent `red`.

## Failure behaviour (from the old writers' lessons)

* A lake that does not answer (no connection, or 502, 503 or 504 at sign-in, catalog or engine) is
  asked again inside the run after 5, 10, 20, 30, 30, 30 and 30 s (155 s of pauses, once per run), so
  a restart of the lake's guest fails no unit. A refused sign-in, bad data and a conflict are not
  waited for. Each pause is one journal line.
* A lake that is away or a commit conflict is retried `lake_writer_max_attempts` times with backoff
  (replay-safe, so a retry cannot duplicate; LL-007), then the table's run stops, exits 1 and keeps
  its objects. One table's failure never stops another table's turn but fails the run (LL-008).
* A run in which every row was refused exits 1 (a pipeline shipping unlabelled events is not a green
  unit over an empty table).
* A store that cannot read one object fails that object only.
* A LIST that times out, loses the connection or is answered 5xx is retried after 2, 5, 10, 20, 30 and 30 s,
  for as long as the run's lost time stays under 180 s (with the client's 15 s timeout: six attempts, about
  two and a half minutes). The object store can stall for that long in its daily pass at 00:00 UTC, or
  while something scans its tables (`garage stats` on a running server, LL-769). A permission
  or missing-bucket answer is not retried, and neither is anything that writes. Each retry is one
  journal line; the run record carries `list_retries` and `list_lost_s`.
* Timers are on the calendar (`*-*-* *:0/10:00 UTC`), never an interval (LL-041).

## Throughput and per-run safety (ADR-0053)

* **`lake_writer_dedupe_lookup_off_tables`** (default `[]`: every table keeps its lookup, no change on
  upgrade). A table not listed first looks up the stored content keys (500 per query, each reading the
  schema's whole window) and sends only the rest: `rows_skipped` is exact and a stored copy is found
  whatever its `time`. A listed table makes no lookup; the INSERT's own `NOT EXISTS` guard, bounded to the
  statement's own time range (+/- 1 s), keeps duplicates out and the counts come from the engine's update
  count. **List a table only when (1) a re-delivered row has the same `time` as its first copy and (2) the
  table has one writer.** (1) holds for `raw_archive` events that carry a timestamp (its `uid` is a hash of
  the whole event, the timestamp included); an event with no timestamp takes the receive time, which the
  `uid` does not include, so its re-delivery more than a second later is stored twice: accepted for the forensic archive, bounded (one
  row per re-delivery) and measurable (`count(*) - count(DISTINCT uid)`); the bound is not widened (ADR-0053,
  decision 3). (2) is a requirement, only observed (next bullet). Replay after a crash at any point adds no row for a listed table under (1) and
  (2): proof in ADR-0053, tests `tests/lake/test_trino_rest.py`. A site lists `raw_archive` in its overlay:
  `lake_writer_dedupe_lookup_off_tables: [raw_archive]`.
* **One writer HOST per table.** This is a requirement, not something the module enforces: the writer's
  flock (state dir) keeps two runs on one host apart, nothing keeps two hosts apart, and the `INSERT`
  guard is **not a uniqueness guarantee across writers**. A second writer host can store duplicates in a
  listed table. One cheap detector: each batch ledger entry records the writer's host name and time (in
  the commit made anyway), and a run that finds the table's newest batch from another host within the last
  hour counts it: `foreign_batches` in `last-run.json`, `hnx_lake_writer_foreign_batch_total{table}` in the
  health export, a warning in the journal. Observation only: nothing is refused or delayed (a replacement
  host shows one count). Table maintenance (`lake_optimize`, compaction, snapshot expiry) rewrites files
  and inserts no rows, so it is not a second writer.
* **Statements and files.** Each INSERT is one Iceberg commit and writes at least one new data file, so
  the files per object equal the INSERTs per object. At the default 900,000 characters a statement
  carries about 1.7k raw-archive rows (the per-row `CAST(? AS type)` template is about a third of its
  text); a 12k-37k row object is 8-22 INSERTs. `lake_writer_max_query_length` (0: 900,000) raises the
  cap; it must stay **below** the query service's `query.max-length` (`trino_query_max_length` in the trino module,
  engine default 1,000,000, which that module writes only when changed; another host, so the two are not
  compared at deploy time). Above 1,000,000 validation requires `lake_writer_query_service_max_length` (your
  acknowledgement of the raised engine cap) to be larger; raise the engine first. If the engine still refuses
  a statement as too long, the writer halves its cap for that run, cuts the same rows again and records
  `query_cap_reductions` in the run record (never blocked forever). At 8,000,000 a 37k row object is
  about 3 statements. Compaction (the nightly settled-day one, and any hourly hot-table one) is still
  needed; a larger limit only makes it a smaller job. Raising the limit is untested against a live engine
  (a very large VALUES list costs the engine parse and plan time): raise it in steps and watch the
  statement time.
* **`lake_writer_max_run_s`** (default 1200, at most 1500; the unit's `TimeoutStartSec` is 30 min): a run
  stops starting objects after this many seconds, commits what it read and ends cleanly; the next timer
  run continues. **`lake_writer_record_every`** (default 10): the run is recorded as a partial
  `last-run.json` (`"partial": true`, `at` = latest progress, `ok` = no error **so far**) every N
  committed objects; the final record replaces it. A finished run's `ok` = no error and not every row
  refused. The health export therefore reports `hnx_lake_writer_last_run_ok` 1 only for a finished run and
  `hnx_lake_writer_last_run_partial` 1 for a record that is a run's progress; the alerts `LakeWriterRunFailing`
  (a finished failed run for 30 minutes) and `LakeWriterRunKilled` (a partial record older than twice
  `hnx_lake_writer_run_budget_seconds`) read them. On SIGTERM the object in flight is finished, no new one starts,
  and the run is recorded (`"stopped": "sigterm"`; a time-budget stop is `"stopped": "time-budget"`).
  A run killed with SIGKILL or by the timeout still leaves its last partial record, so the
  `hnx_lake_writer_*` health export and the staleness check see progress.

## Snapshot retention

Every commit is an Iceberg snapshot and nothing removes one, so a table's metadata grows without bound
(LL-604: `raw_archive` held 5,070 snapshots after 19 h, its metadata passed the catalog reply cap and
the catalog ran out of memory). After a run whose every commit succeeded (never after a failed one, never
when nothing was committed) the writer expires, through the catalog's REST `remove-snapshots`:

* snapshots beyond the newest `lake_writer_snapshot_keep` (default 500; 0: no count limit), and
* snapshots older than `lake_writer_snapshot_max_age_hours` (default 168, seven days of rollback points; 0: no age limit).

Guards: the snapshot `main` points at is never expired; only a table whose refs are exactly `{main}` is
touched (a tag or branch pins history the writer does not judge: the run says `expire_skipped`); the
commit asserts the table's uuid and that `main` is unchanged, and retries on fresh metadata after a race.
It is **metadata only**: no data, manifest or metadata file is deleted (orphan-file cleanup is the lake
maintenance's job, not this writer's), and expired snapshots can no longer be time-travelled to. An
expiry that fails is recorded (`expire_error`) and never fails the run; the next run tries again.

The first run on a table that already holds thousands of snapshots expires most of them at once (one
commit). Verified on the live catalog (Lakekeeper 0.15.1): `remove-snapshots` commits queued no
file-deletion task, so on that catalog the expiry is metadata only; recheck after a catalog upgrade.

The run's JSON line carries `expired` (snapshots removed this run), `snapshots` (left afterwards, `null`
when no expiry ran) and, when they apply, `expire_skipped` / `expire_error`.

The catalog reply cap is `lake_writer_catalog_max_bytes` (default 64 MiB, was a fixed 16 MiB). A reply
over it fails with the cap and the number of snapshots seen in the part read, so the table that outgrew it
is named; trim it once with the catalog's `remove-snapshots` (or temporarily raise the cap), then the
retention above keeps it small.

## Health metrics (delivery pipeline, Stage 4)

A table whose writer runs green every ten minutes can still be stalled (the staged batches pile up and nothing
alerts, LL-608), and a catalog can point at a metadata file the object store no longer has (LL-604). Neither shows
in a unit's exit code, so a second timer, `hnx-<id>-health.timer` (every 15 minutes, a calendar), runs
`hnx-lake-writer export-metrics` and writes `hnx_lake_writer.prom` into the host exporter's textfile directory
(`lake_writer_textfile_dir`, empty turns it off). Read-only: one LIST per table, one catalog GET per table and a HEAD
per file. The unit runs as root with an EMPTY capability set (no DAC override: it holds the lake and object-store credentials and must not read arbitrary files). It reads the writer's state through ordinary group permission: the module's group is a supplementary group of the unit, `state/` and each table directory are 0750 and each `last-run.json` 0640 (the writer sets this on every run, so an existing 0700/0600 tree is healed by the next run of each table). The state tree is `ReadOnlyPaths`, and the export reads it with a read-only `StateStore` (no lock, no write), so nothing can be written but the textfile directory. A POSIX ACL was rejected: guests may lack the acl tools, and the writer's `fchmod(0600)` on each new file would reset the ACL mask and hide the entry. **Apply order: the runtime release first, then this module** (readiness checks that `StateStore` has `read_only`; an old runtime is reported as `measured{check="runtime"} 0`, never a traceback).

| Series | Meaning |
|---|---|
| `hnx_lake_writer_oldest_pending_age_seconds{table}` | age of the oldest staged batch, from the write hour in its key (at most an hour over, never under); absent when nothing waits |
| `hnx_lake_writer_oldest_pending_limit_seconds{table}` | that table's bound: `lake_writer_max_oldest_age_s` (default 21600, 6 h) or its entry in `lake_writer_max_oldest_age_overrides` |
| `hnx_lake_writer_pending_objects{table}`, `..._unparsed_objects{table}` | staged objects, and those whose key carries no write hour (their age cannot be judged: a finding when a bound is set) |
| `hnx_lake_writer_newest_row_timestamp_seconds{table}` | the latest event time among the rows the writer has committed (a row more than 5 minutes ahead of the clock is not counted); it only moves forward, so `time()` minus it is how old the table's newest row is, without a query of the lake. Absent until the first commit after the writer learned it |
| `hnx_lake_writer_list_retries_total{table}`, `..._list_lost_seconds_total{table}` | counters like the row ones: the writer's LIST retries and the seconds they cost; a rising rate is a store that stalls more |
| `hnx_lake_writer_export_list_retries` | LIST retries the last export itself needed |
| `hnx_lake_table_metadata_ok{table}` | 1: the catalog's current metadata file and the current snapshot's manifest list exist in the object store; 0: one is missing; absent: could not be checked |
| `hnx_lake_writer_measured{check="lag"|"metadata"}` | 0 when the object store or the catalog did not answer: **could not measure is its own state**, the command exits 1 and the metrics service alerts `LakeHealthExportBlind` |
| `hnx_lake_writer_rows_committed_total{table}`, `..._rows_rejected_total{table}`, `..._rows_staged_total{table}` | counters, kept in the table's last-run record (`totals`) and carried from run to run: rows committed (written plus already stored), rows dead-lettered, and rows that arrived in staging. Arrivals are counted when the writer sees them as objects (the objects deleted this run plus those pending now, less those pending after the previous run) times the mean rows of the objects it read, so the staged figure is an estimate, and the first run counts no backlog it finds. `LakeWriterCommitSlowerThanStaging` fires when committed plus rejected rows per second stay under 90 % of staged rows per second for 30 minutes (LL-661), or nothing is committed at all, and a backlog is growing with it (the hourly low of pending objects up by 3 or more, or the oldest object past half its limit); it only says so, it changes no batch or dedupe setting and suppresses nothing. A record from before the counters exports none |
| `hnx_lake_writer_last_run_present{table}` | 0: the table has no last-run record (never ran); NOT "unreadable", so `measured{check="state"}` stays 1, but it is not healthy: `LakeWriterNeverRan` fires after 2 h; absent when the state is unreadable |
| `hnx_lake_writer_measured{check="state"\|"runtime"}`, `hnx_lake_writer_state_readable{table}` | (`runtime` 0: the runtime release is too old for the read-only state read; `LakeWriterStateNotMeasured`, not `LakeHealthExportBlind`) 0 when a table's state (its last-run record) could not be read: only that table loses `hnx_lake_writer_last_run_ok`, every other series is still exported, and the command exits 1 |

The metrics module's rules turn them into pages: `LakeWriterBacklogOld` (age over the table's own limit for 10 minutes),
`LakeTableMetadataBroken`, `LakeHealthExportBlind` and `LakeWriterCommitSlowerThanStaging`. `hnx-lake-writer status` judges the same bound (also in the health
hook), and `hnx-lake-writer verify-metadata` runs the integrity check by hand (exit 1 on a broken or an unmeasured table).

## Hooks

**raw_archive dedupe window (2026-11-28).** `raw_archive.v1.json` sets `x-lake.dedupe_window_hours: 48`: a write looks for a row's `uid` only among rows within 48 hours of its batch's time range (homelabnext/lake/README.md, "Content-key lookup"), instead of the whole table, so the cost of a write stays flat as the archive grows. The accepted cost: an event redelivered more than 48 hours after its first copy is stored twice (an event without a parseable time takes its receive time, which the uid does not include). The in-statement guard still prevents a duplicate within a write.

| Hook | What it checks or does |
|---|---|
| `readiness` (the module's preflight) | systemd, the inputs, every secret in its form (a missing one is named), the three services' registry rows, the runtime release importing the lake library and clients |
| `main` | validates, writes the script, the schemas, the environment (no secret), the root-only logins file and the template units, arms one timer per table, creates the `soc` namespace and tables (`lake_writer_ensure_tables`, an existing table is checked against its pinned schema, never altered) |
| `health` | files present, every timer active, `schema-check` (the soc tables exist with exactly the pinned columns), `status` (every table has run, its last run succeeded and is no older than `lake_writer_health_max_age_s`, its backlog is at most `lake_writer_health_max_pending`). Nothing is written |
| `export` / `backup` | every table's checkpoint and last-run record under `export/<stamp>/state/`, built beside and renamed into place |
| `restore` | checks each exported checkpoint, stops the timers, waits for a running writer, replaces the checkpoints, arms the timers |
| `upgrade` | no pinned artefact: refuses when a live table is not its pinned columns; the converge is the install |

## Variables

Required: `lake_writer_logical_id`, `lake_writer_lake_user`, `lake_writer_lake_warehouse`, `lake_writer_s3_region`, and for each
of the lake query service, the catalog and the object store either its registry id or its URL. Everything
else has a default in `defaults/main.yml`. The query service is reached over https only and verified; the catalog too when a catalog token or client is set (a catalog without sign-in, network-only, may be plain http: it is sent no credential).

## A catalog with a sign-in (off by default)

A fixed token (`lake_writer_catalog_bearer_ref`) ends. With the writer's own client at the OpenID
provider instead, the writer fetches a token (client credentials), keeps it in memory only, renews it
before it ends and once after a 401, and never logs it. No token, no commit: the batches wait staged,
as when the catalog is away.

```yaml
lake_writer_catalog_token_url: https://idp.example.com/realms/lab/protocol/openid-connect/token
lake_writer_catalog_client_id: lake-writer-siem
lake_writer_catalog_client_secret_ref: secret:lake-writer/catalog-client-secret
lake_writer_catalog_client_scope: lake-catalog       # optional
lake_writer_catalog_client_audience: lake-catalog    # optional, for a provider that takes the parameter
lake_writer_lake_catalog_url: https://lake-catalog.example.com   # https: required with a client
```

The token endpoint and the catalog are https. `lake_writer_lake_ca_ref`, when set, is the only CA the
catalog is verified with; the token endpoint is verified with it and the guest's own roots, so a
provider with a public certificate needs nothing more. The guest's runtime release must be current
(`readiness` checks it). With the catalog's sign-in on, every accepted token may do everything
([lakekeeper, "Sign-in"](../lakekeeper/README.md#sign-in-off-by-default)).

## What the overlay must add

The selection places `writer` on a guest and lists `soc` in `lab_table_namespaces`; the lab registry
holds the three services; the secrets exist (the lake password, the object store key pair: a key that
may read, list and delete in the staging bucket and nothing else); the lake guest's firewall admits the
writer's host on the lake query and catalog ports and the object store's; the log-pipeline provider's
output (its S3 sink) points at `soc-staging` / `lake-writer/staging/<table>/`.

## Cutover

The tables are fresh and the writer is the first to write them, so there is no old writer to hand
over from within the lake. When the old SIEM keeps running beside it, the old and new paths write
different namespaces. For each source's cutover, check the **boundary** on the new table, not the old
one: a bounded `min/max/count` across the moment the old sender stopped and the new path started
(LL-067: neither side errors, a gap is invisible to both).

## Limits

* Snapshot expiry is the writer's (above); row retention and orphan-file cleanup are declared in the
  table records and run by the lake maintenance, not this writer.
* A staged object is read whole (the object store client's limit applies); a pipeline stages batches
  of a few MiB, not gigabytes.
* The writer trusts the pipeline's label. It cannot tell a pipeline that mislabelled an event from one
  that labelled it right: the route's declaration is reviewed where it is made
  ([log pipeline](../../docs/log-pipeline.md#limits)).
