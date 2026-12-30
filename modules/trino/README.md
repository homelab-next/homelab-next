

https://github.com/user-attachments/assets/fb4972f0-d73f-4a07-9291-06fa91e35c3a

<!-- SPDX-License-Identifier: Apache-2.0 -->
# Module `trino`: the lake-query provider

A provider module ([module manifest](../../docs/modules.md)) that fills the `lake-query` slot with
[Trino](https://trino.io), a single-node SQL engine (coordinator and worker in one JVM) with one
Iceberg catalog named `iceberg`. It is the third of the three modules that carry the lake (`garage`,
`iceberg-rest`, `trino`) and installs the lake's maintenance timer. Nothing in this directory names
a real host, address, VM id or secret value.

| | |
|---|---|
| Slot | `lake-query` (contract `conformance/protocols/lake.py`), stateless |
| Adapter | the shared `homelabnext.conform.adapters.lake:make_lake` |
| Product | Trino 484, `docker.io/trinodb/trino` pinned by tag and digest |
| Host role | `server`: kind `vm`, baseline `base`, 4 vCPU, 24 GB, 20 GB |
| Role | `trino` (role interface v1), a wrapper of the core `compose_app` plus the maintenance timer |
| Requires | `cap:secrets`, `cap:lake-catalog`, `cap:object-store`, `cap:notify` |
| Egress | none |
| Public route | none |

## What the role does

- **One container**, as `trino_uid:trino_gid` (61003), every capability dropped, `no-new-privileges`,
  a memory limit, the image's own healthcheck. **Only HTTPS is published** (`trino_bind`:
  `trino_port`, 8443); the engine's plain listener serves its internal communication inside the
  container and is not published. A certificate and key from the lab's internal CA (one PEM,
  group-readable by the container's gid: a key owned `root:root` 0600 crash-loops the engine,
  LL-500).
- **Every reader signs in** with a password: the file authenticator over a password file
  (`secret:trino/password-db`, one `user:bcrypt` line per reader, the maintenance user included,
  reloaded every 5 s), the internal-communication shared secret (`secret:trino/internal-secret`).
  **Access rules are required**: the role refuses an empty `trino_access_rules_src` unless the site
  sets `trino_access_unrestricted: true` on purpose (otherwise every signed-in user may drop and
  alter tables). `files/lake-access.example.json` is the shape to start from: the `maintenance`
  user owns the lake's schemas and tables (it creates and drops them; the file rules do not
  check a table procedure at all, see below) and every other user is `SELECT` only on the `iceberg` catalog, with
  no access to `system`. The maintenance user alone also reads the `system` catalog and may `CALL
  system.runtime.kill_query` (a `procedures` rule): the timer's cancel path needs both (next section but
  one). Without a `procedures` section the engine runs only `system.builtin` procedures, so a catalog
  procedure such as `CALL iceberg.system.rollback_to_snapshot` is refused for everyone; roll a table back
  with the table procedure instead (`ALTER TABLE <t> EXECUTE rollback_to_snapshot(snapshot_id => <id>)`,
  which the table's owner may run: measured on the live lake 2026-12-06, a throwaway `soc` table owned by
  the writer user rolled back while the `CALL` form was `Access Denied`). Add a rule for each writer user (INSERT, DELETE; UPDATE if it needs it)
  before it writes. Checked against the real engine: a reader is refused INSERT and DROP and the
  `system` catalog. The file rules do **not** cover table procedures: see the next section.
- **The `iceberg` catalog** (the name is fixed: the lake's writers say `iceberg.<schema>.<table>`)
  is the REST catalog (`iceberg_rest` row) over the S3 object store, path-style, region `garage`,
  warehouse `s3://iceberg-warehouse/`; the key pair is read from the container's environment
  (`${ENV:...}`), never from a rendered file. For a catalog that serves its API under a path and
  names its warehouses (the lake-catalog provider `lakekeeper`), set `trino_catalog_path`
  (`/catalog`) and `trino_warehouse` to the warehouse's **name**; the defaults keep the reference
  catalog's shape (no path, `s3://<bucket>/`).
- **A catalog with a sign-in** (off by default): with a client id set, the engine signs in to the
  catalog with OAuth2 client credentials. The secret reaches it through the 0600 env_file, never the
  catalog file. The provider puts the audience the catalog asks for into the client's token (the engine
  cannot ask for one). An empty scope makes the engine ask for the scope `catalog`, which the provider
  must know, or name another. A provider with a private CA must be in the engine's trust store, which
  this module does not change. `readiness` signs in and reads the catalog's config with the token.

  ```yaml
  trino_catalog_oauth2_token_url: https://idp.example.com/realms/lab/protocol/openid-connect/token
  trino_catalog_oauth2_client_id: lake-engine
  trino_catalog_oauth2_secret_ref: secret:trino/catalog-client-secret
  trino_catalog_oauth2_scope: lake-catalog
  ```
- **Pinned behaviour the old lake learned the hard way**: the session time zone is forced to UTC
  server-side (LL-392), a per-query memory bound keeps a runaway query from taking the JVM down
  (`ExitOnOutOfMemoryError` kills every in-flight query), and the retention floors below.

## Table procedures and readers

Measured on the real engine (Trino 484, a reader user with the shipped example rules, table in the
`iceberg` catalog): `ALTER TABLE ... EXECUTE` **succeeds** for a read-only user with `optimize`,
`optimize_manifests`, `expire_snapshots`, `remove_orphan_files` and `drop_extended_stats`.
`add_files` is refused ("disabled" in the engine) and `add_files_from_table` is refused (it needs
INSERT). The file rules never see a table procedure, so a reader can compact, expire (not below
the 7 day floor) and remove orphans (not below the 3 day floor) on any table. The floors bound the
damage; they do not make it zero.

The mechanism that does close it is the connector's own security mode: a catalog with
`iceberg.security=read-only` refuses every write **and every table procedure** (checked: all seven
above are `Access Denied` for the same reader, and for any user). `trino_reader_catalog: iceberg_ro`
renders such a second catalog over the same lake. Using it means readers say `iceberg_ro.<schema>.<table>`
(not the name the lake's readers use today) and the rules deny them the writable `iceberg`
(the writers and the maintenance user keep `iceberg`). Moving the readers is a follow-up
(docs/modules/follow-ups.md); the catalog is available now and is off by default.

## The maintenance timer (the lake's snapshot and orphan hygiene)

The old lake grew to 10.5k snapshots on one table and 1.6 TB of storage for 195 GB of live data,
because nothing expired snapshots or removed orphan files. `hnx-lake-maintenance.timer` (nightly,
`trino_maintenance_schedule`, an `OnCalendar` with `Persistent=true`, never a boot-relative timer)
runs `hnx-lake-maintenance`, which for **every Iceberg base table** the engine lists:

1. `ALTER TABLE ... EXECUTE expire_snapshots(retention_threshold => '7d', retain_last => 10,
   clean_expired_metadata => true)`: snapshots older than 7 days, **always keeping the last 10**;
2. `ALTER TABLE ... EXECUTE remove_orphan_files(retention_threshold => '3d')`: files no snapshot
   references and older than 3 days (a separate call: expiry never removes them, LL-052).

`retain_last` is spelled out on every call because the engine defaults it to 1. The values are
`trino_expire_retention`, `trino_retain_last` and `trino_orphan_retention`; the engine's own
floors under them (`iceberg.expire-snapshots.min-retention` 7d, `iceberg.remove-orphan-files.min-retention`
3d, set in the catalog properties from `trino_expire_min_retention` / `trino_orphan_min_retention`)
make it refuse a shorter retention from anyone, so a typo cannot delete live data (the engine's
default floor for orphans is 7 days, which would refuse the 3 asked for).

### Guards (RCA of the first run on a restored lake, 2026-11-17)

The first maintenance run on a lake restored from another one (a current-snapshot-only data copy under
a catalog that still lists every old snapshot) hung for hours, kept writing after it was stopped and
deleted history. The script now refuses each of those shapes:

- **Cancel, never abandon.** A statement past its deadline, or a stop (SIGTERM, `systemctl stop`), is
  cancelled on the engine: `DELETE` of the query's `nextUri`, then `CALL system.runtime.kill_query`, then
  the script polls `system.runtime.queries` (up to `trino_cancel_confirm_timeout`, default 45 s) until the
  query is no longer live. The maintenance user must be allowed to read the `system` catalog and to run
  `system.runtime.kill_query` (the example rules grant both): rules that deny it make every cancel
  unconfirmable, so any statement that reaches its deadline stops the whole run as if it had hung
  (measured on Trino 484, 2026-12-06). **If it is still live the whole run stops**: no further table is touched, the
  run is degraded, `run:aborted` is alerted once and the exit status is 1.
  **Unproven:** that a cancel also stops Iceberg's post-commit file cleanup (the retry loop over missing
  manifest lists that hung the first run) has only been exercised against a fake engine. Treat the first
  armed run on any real lake as attended (watch the Trino log and `system.runtime.queries`).
  Before, the client merely stopped polling and the engine kept running the query until its own client
  timeout, blocking the next table's statement. On SIGTERM the script also writes its state and sends
  ONE alert naming the unfinished tables (exit 143).
- **Preflight per table.** Before any procedure the script reads `"<t>$snapshots"` and
  `"<t>$all_manifests"` (each bounded by `trino_preflight_timeout`, default 300 s; `$all_manifests` reads
  every retained snapshot's manifest list and fails fast on a missing one). A table that cannot be read
  is logged `skipped: unreadable history`, **nothing is done to it**, and the run is **degraded**: the
  failing set includes `<table>:preflight` (so the alert fires and the `health` hook fails), the state
  file says `"degraded": true` and the exit status is 3 (the last-run record shows a failed run).
- **No orphan removal behind a failed expiry.** `remove_orphan_files` runs on a table only when its
  `expire_snapshots` succeeded in the same run (a timed-out expiry may still be committing); otherwise
  the step is recorded under `skipped` in the state file.
- **Allow and deny lists, per-schema retention.** Patterns and override keys are **lower case only**
  (the engine's names are; an upper-case pattern would validate and silently match nothing, which for the
  deny list means a table is maintained that was meant to be spared, so `main` refuses it). `trino_maintenance_schemas` (allow, default `["*"]`) and
  `trino_maintenance_skip` (deny; wins) take globs of a schema (`cti`) or a table (`cti.nrd_*`). 
  `trino_maintenance_overrides` is `{schema: {expire, retain_last, orphan_retention, orphan}}` (every key
  optional; `orphan: false` turns orphan removal off for the schema). `main` refuses a malformed glob, an
  unknown key, a duration under the engine's floor or a `retain_last` outside 1..1000.
- **No unattended arming on a restored lake.** The role cannot see how the lake got here, so arming is an
  explicit act: the timer is enabled and started only when `trino_maintenance_enabled` **and**
  (`trino_maintenance_acknowledged_restore` is true **OR** `trino_maintenance_schemas` is a flat literal
  list and every entry is in `trino_maintenance_safe_schemas`). Otherwise the script and units are
  installed and the timer is **stopped and disabled**, and `health` checks that it is not running.
  `trino_maintenance_safe_schemas` (default `[]`) is the operator's opt-in list of fresh schemas known
  safe without the whole-lake ack; an empty list keeps the pre-existing single-gate behaviour (the ack
  is required). A mixed lake whose fresh namespace is safe can be armed on it alone by narrowing
  `trino_maintenance_schemas` to that namespace and listing it in `trino_maintenance_safe_schemas`, while
  the restored namespaces stay gated until their reconciliation is acknowledged. An allow-list that
  contains a wildcard (`*`, `?`), a `schema.table` form, or any schema absent from the safe set **keeps
  the ack gate** in place, because the role cannot prove at render time which tables will be touched.
  **The timer does not catch up a missed run** (`trino_maintenance_catch_up: false`, i.e. `Persistent=false`),
  so arming never starts a run by itself: the first run is the next `OnCalendar` time. With `true`, a
  run missed while the host was off fires the moment the timer is started. To attend the first run:
  `hnx-lake-maintenance --dry-run` by hand, set the acknowledgement, then watch at the next scheduled time
  (or start the service by hand while watching).
  Set the acknowledgement only after `tools/migrate/lake_verify.py` (its all-history check) passes on the
  lake, or when the lake was never restored, and with the allow/skip lists and retention you want.
- **Off means off.** With `trino_maintenance_enabled: false` an already-installed timer is stopped and
  disabled (and a run in flight stopped); a host that never had one is left alone.

**Failure alert, state-diffed.** The script keeps an owner-only state file. When the **set** of
failing steps changes it posts one message to the notify channel (`trino_notify_*`, a publish token
by secret reference, `https` unless `trino_notify_allow_plain_http` opts a LAN endpoint in), one more
when the set empties, and nothing while it is unchanged. Exit status: 0 all steps ran, 1 some failed,
2 the tables could not be listed, 3 degraded (a table skipped as unreadable), 143 terminated. The `health` hook fails when the last run had a failing step.
`--dry-run` prints the preflight and procedure statements; `--test-notify` sends one low-priority message through the
alert path. The script, the units and the owner-only env file holding the maintenance password and
the notify token are the role's; `contributes.scheduler_jobs` names the timer.

### Compaction (opt-in, inside the maintenance run)

The SOC lake writers commit small groups often, so each `day(time)` partition of the `soc.*` tables
collects many small data files, which slows queries and the writers' own scans. With
`trino_compaction_enabled: true` the run also merges them, for each table named in
`trino_compaction_tables` (literal `schema.table` names, which must also be selected by the maintenance
allow/skip lists). The order per table is **preflight, `expire_snapshots`, `optimize`, `remove_orphan_files`**:
compaction runs only when that table's `expire_snapshots` succeeded in the same run (otherwise the step
is recorded as skipped), and the existing rule that orphan removal never follows a failed expire is
unchanged. A failed compaction query has ended by the time orphan removal starts; one that has to be
cancelled is cancelled and confirmed gone like the others, and a query still live stops the whole run.

For `soc.raw_archive` with the defaults, one statement per settled UTC day, newest first:

```sql
ALTER TABLE iceberg."soc"."raw_archive" EXECUTE optimize(file_size_threshold => '128MB')
WHERE "time" >= TIMESTAMP '<day> 00:00:00 UTC' AND "time" < TIMESTAMP '<day+1> 00:00:00 UTC'
```

- **Only settled days.** A day is eligible only when it is older than today minus
  `trino_compaction_settle_days`: with the default 1, **neither today's nor yesterday's partition is
  named**; with 0, yesterday's is. **Today's never is.** The range is a whole UTC day, aligned to the
  `day(time)` partition. The check is repeated where the statement is built, so a clock or configuration
  fault cannot name an unsettled day.
- **When to set 0.** Every query over the last two days opens each small file of both. If the writer's last
  rows for a day are in before the run starts (a run some hours after midnight UTC), 0 halves those files.
  Rows that come later still land in the day as small files; the day is merged again after
  `trino_compaction_recompact_days`. Look first when a finished day's files were written (`"$file_modified_time"`).
- **Bounded.** At most `trino_compaction_max_partitions` days per table per run (default 7), within
  `trino_compaction_lookback_days` (14); a day compacted successfully is left alone for
  `trino_compaction_recompact_days` (7, kept in the state file), so a run moves down the window rather
  than re-asking the same days; and the run starts no new compaction statement after
  `trino_compaction_budget` seconds (1800; a statement gets the smaller of `trino_compaction_timeout`
  and what is left). A partition with one file and no deletes is left alone by the engine itself.
- **Commit conflicts.** A conflict with a concurrent writer's commit is logged and recorded, compaction
  of that table stops for the run (no further days, no retry), and the next scheduled run tries again;
  it does not alert and does not fail the run. Three runs in a row ending in a conflict on one table are
  treated as a failure (`<table>:compact`, alerted state-diffed) because that is not contention. Any other
  compaction error fails the step `<table>:compact` the same way.
- **Recorded.** The state file has a `compaction` section (per table: days compacted, the conflict, the
  failure; totals; whether the budget ran out) next to `failed` and `skipped`; the summary line adds the
  counts; the `health` hook's "no failing step" check covers `:compact` failures.
- **Off by default** (`trino_compaction_enabled: false`), unlike the maintenance timer itself: it is the
  first step of the run that **rewrites data files** (the others drop metadata or unreferenced files), the
  lake is not disposable, and engine behaviour with a `day()`-aligned range in the `optimize` WHERE is not
  proven in this repository (below). It also runs only when the timer is armed. A compacted day holds its
  data twice until a later `expire_snapshots` drops the snapshot that still references the old small files
  (`trino_expire_retention`, 7d by default), so expect that day's storage to double for about a week.
- **A timestamp without zone**, or another column name, is `trino_compaction_time_tz: false` /
  `trino_compaction_time_column`; per-table values go in `trino_compaction_overrides`.

Verified against the engine's documentation: `optimize(file_size_threshold => ...)` (default 100MB)
merges files below the threshold, per selected partition, only where a partition has more than one file or
a file with deletes; a WHERE on the partition columns selects partitions. **Assumed, not verified (no
engine was touched):** that a range on `time` aligned to whole days is accepted as partition-aligned for a
`day(time)` partition (the documentation shows only identity-style partition columns), that the engine's
commit-conflict errors contain "commit", "conflict" or "concurrent" (the pattern the script uses), and that
`time` is `timestamp with time zone`. If the engine rejects the WHERE, the step fails once with its message
(`<table>:compact`) and nothing is rewritten; attend the first run (`--dry-run` prints the statements).

## Hooks

| Hook | What it checks or does |
|---|---|
| `main` | validates, writes the configuration, the PEM, the password file and the rules, renders and starts the engine, restarts it when its configuration changed, installs the timer |
| `readiness` | docker_engine ready; every credential in its form; the catalog and the object store answer |
| `health` | container healthy; `/v1/info` over HTTPS verified against the lab CA, started; an anonymous statement refused; the maintenance user signs in; the timer enabled and active (only when armed; when not armed, including `trino_maintenance_enabled: false`, it must be neither active nor enabled); the last run clean |
| `backup` | names the data root (the engine is stateless) |
| `export`, `restore` | nothing to do: stateless (the lake's data is the catalog's and the object store's) |
| `upgrade` | validates a tag@digest bump of the same repository and records it |

## Known limits

- Metaspace: `trino_max_metaspace_size` (default `1G`, was a fixed `256M`) caps the JVM's class
  metadata. The engine generates classes per query and the lake writers send a constant stream of
  statements, so the fixed 256M filled: on 2026-12-02 the lake host's engine exited with
  `OutOfMemoryError: Metaspace` six times in five hours (19:20, 20:10, 21:32, 22:38, 23:33, 00:15 UTC;
  `-XX:+ExitOnOutOfMemoryError` makes the exit clean and Docker restarts it; restart count 10). Memory
  arithmetic at the defaults: heap 14G + metaspace 1G + code cache 256M = 15.25G against the 20g
  container limit (`trino_mem_limit`), about 4.75G left for threads and direct buffers. The role
  refuses a limit below heap + metaspace + 1.5 GB.
- One engine, one JVM: a maintenance statement on a very large table is heavy (the old lake's
  honeypot table needed a 24 GB heap for `expire_snapshots` at 10k snapshots). The defaults assume
  the first run after the old lake's data is loaded finds the tables already compacted to the
  current snapshot.
- The timer runs on the same host as the engine; it shares the engine's CA file (`ca.pem`).
