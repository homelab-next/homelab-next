---
summary: A site may list tables that skip the key pre-lookup (the INSERT guard is replay-safe while a row keeps its time); runs end on a time budget.
summary_of: outline:sha256:e156bfe042011eeb
build: built
---
# ADR-0053: The lake writer relies on the INSERT guard, not a pre-lookup

- **Status:** accepted
- **Date:** 2026-12-01
- **Related:** `homelabnext/lake/trino_rest.py`, `modules/lake-writer/README.md` ("Throughput"),
  `homelabnext/lake/README.md` ("Content-key lookup")

## Context

One staged raw-archive object (about 0.5 MB compressed) expands to 12k-37k rows. `write_batch` made about
28 key lookups (`SELECT uid ... WHERE time BETWEEN ... AND uid IN (500 keys)`, 1.6-1.8 s each: random
content keys defeat min/max pruning, so each reads the whole window), then about 22 guarded INSERTs of
about 899 KB of statement text each (1.4-1.6 s, about 1.7k rows), then the ledger commit: about 85 s per
object against about 60 s between objects, so the backlog could never drain. Every INSERT also writes new
small data files (about 22 per object, about 31k a day for one table), which recreates the small-file
problem within hours of any compaction.

The lookups never carried correctness. Each INSERT is `INSERT ... SELECT ... FROM (VALUES ...) WHERE NOT
EXISTS (row with the same content key within the statement's own time range, one second either side)`.
The lookups only supplied the exact `rows_skipped` figure.

## Decision

1. **The lookup is off per table, never globally.** `TrinoRestLake` takes `dedupe_lookup_off`, the tables
   written without a lookup (default: none, so every table looks its keys up as before). The module
   setting is `lake_writer_dedupe_lookup_off_tables` (a list, default `[]`); the single boolean this
   change first had is gone, because a boolean and a list would be two ways to say one thing and the
   boolean cannot express "only where it is safe". For a listed table `write_batch` makes no lookup, still
   removes repeats inside the batch in memory, and takes `rows_written` from the engine's update count.
2. **When a table may be listed.** The guard finds a stored copy only within the statement's own time range
   (its rows' min and max time, one second either side). So a table may be listed only when a re-sent row
   has the same `time` as its first copy and the table has one writer (decision 4). With a stable `uid`
   and a *changed* `time` the guard does not see the stored copy and the row is stored twice; the lookup
   would find it. This is a documented limitation of a listed table, tested
   (`test_the_same_uid_replayed_with_a_changed_time_is_caught_by_the_lookup_not_by_the_guard`: lookup on
   catches it, listed table does not, the same time is skipped by both), not a property to hope for.
3. **What was verified for `raw_archive`, the only table the overlay lists.** Its `uid` is
   `sha256(table, route, the whole event minus its labels)[:40]` (`ocsf.uid_for`, `ocsf.seed_of`) and its
   `time` is the event's own timestamp (`ocsf.event_time`: the Wazuh `timestamp`, a CEF `rt`, a sensor
   `timestamp` or `ts`). The timestamp is part of the event, so it is part of the seed: the same `uid` has the
   same `time` for every event that has a timestamp, and the syslog path stamps its receive time into the
   event before the seed is built (`sidecar._parse`), so that is covered too. **The exception, accepted:**
   an event with no parseable timestamp (also the sidecar's unparsed-event fallback) takes the receive time
   as `time` (`parse_time`'s fallback), which the seed does not contain. Delivered again, whether by a
   staged-object replay or by a source that re-sends the event and is remapped with a new receive time, it has the
   same `uid` and a new `time`; if that is more than one second later the bounded guard does not see the
   stored copy and a listed table stores it twice. `raw_archive` is a forensic archive and a duplicate
   row of a timestamp-less event is accepted: it is bounded (one extra row per re-delivery, never a loss),
   and measurable (`count(*) - count(DISTINCT uid)` over a window). The time bound is NOT widened to
   catch it: the bound is what lets the engine read only the statements' own day partitions, and
   widening it brings back the full-window read this change removes. Pinned by
   `test_a_timestampless_event_redelivered_later_is_stored_twice_without_the_lookup`. A table that cannot
   accept such a duplicate stays off the list. `raw_archive` already accepted double storage beyond 48 h
   (`test_raw_archive_dedupe_window`).
4. **One writer host per table is a requirement; the guard is not a uniqueness guarantee across
   writers.** Two writers' statements each evaluate `NOT EXISTS` on the snapshot they read and both can
   append. The writer's flock (in its state directory) keeps two runs on one host apart; nothing keeps two
   hosts apart, and a lease or claim written after the INSERTs would only be detection after the fact (and
   could refuse a legitimate replacement host), so none is built. For a listed table a second writer
   host can store duplicates. The one detector is observational and cannot stall a run: each batch ledger
   entry records the writer's host name and the commit time (in the REST commit that is made anyway, no
   extra commit), and a write that finds the table's newest entry committed by another host within the last
   hour counts it (`foreign_batches` in the run record, `hnx_lake_writer_foreign_batch_total` in the
   health export) and logs a warning. It never refuses or raises. A replacement host or a renamed host
   shows one such count; two hosts alternating show a steady count. `hnx-lake` maintenance
   (`lake_optimize`, compaction, snapshot expiry) rewrites files and inserts no rows: it is not a
   second writer.
5. **The query cap.** `lake_writer_max_query_length` (default 0: the client's 900,000) lets a site send
   fewer, larger statements. It must stay below the query service's `query.max-length`
   (`trino_query_max_length` of the trino module, default 1,000,000), which lives on another host and
   role, so the two cannot be compared at deploy time. Three layers instead: (a) validation refuses a
   writer cap above 1,000,000 unless `lake_writer_query_service_max_length`, the site's acknowledgement of the
   engine's raised cap, is larger than it (the script refuses the same from its environment); (b) at run
   time an engine refusal `QUERY_TEXT_TOO_LARGE` halves the cap for the process (down to 1,024), cuts the
   same rows again (replay-safe) and records `query_cap_reductions` in the run record, so an object is
   never blocked forever by a mismatch; (c) the README says to raise the engine first.
6. **Replay safety at every crash point** holds for a listed table when re-sent rows keep their time (proof
   below) and is tested per point
   (`test_a_crash_after_statement_k_then_a_replay_leaves_every_row_once`: every k of n, with the next
   statement not run and with it run and its reply lost).
7. **Counts.** A returned update count outside 0..rows offered, or none, is clamped to the rows offered,
   logged, and the `WriteResult` carries `counts_exact=False` (new field, default true); the writer's run
   record carries `counts_exact`. After a cap-halving retry the totals of the attempts are added, capped at
   the rows sent, and the result is inexact (a refused statement may have landed without a reply). `rows_written + rows_skipped == rows_in` holds either way (the
   backfill's sum check), and `rows_skipped` is then only the rows known skipped before the engine.
8. **Run safety.** A run stops starting objects after `lake_writer_max_run_s` (default 1200 s, at most
   1500, under the unit's 30 minute `TimeoutStartSec`), records its progress as a partial last run every
   `lake_writer_record_every` objects (default 10), and on SIGTERM finishes the object in flight and
   records. `ok` is defined: a *finished* run's `ok` means no error and not every row refused; a partial
   record's `ok` means only "no error so far". The health export says so: `hnx_lake_writer_last_run_ok` is
   1 only for a finished, error-free run, and `hnx_lake_writer_last_run_partial` is 1 for a record that
   is a run's progress. Two alerts read them: `LakeWriterRunFailing` (a finished failed run for 30 minutes)
   and `LakeWriterRunKilled` (a partial record older than twice `hnx_lake_writer_run_budget_seconds`).
   A run killed before its first progress record (or with `lake_writer_record_every` 0) leaves the previous
   record in place; the backlog-age alert is what catches that.
9. **The overlay lists tables; this branch sets nothing for a site.** The module default is no table, so a
   site changes nothing on upgrade. The site's overlay (`group_vars` of the guest that runs the
   lake-writer, which must include `raw_archive` in `lake_writer_tables`; the script refuses a table
   outside its configured tables as the role does) carries exactly:

   ```yaml
   lake_writer_dedupe_lookup_off_tables:
     - raw_archive
   ```

   and, only after the trino role's `trino_query_max_length` was raised in the same overlay and applied,
   the optional pair `lake_writer_max_query_length: 4000000` and
   `lake_writer_query_service_max_length: 8000000`. No tracked overlay file sets any of these yet; the
   overlay change is a separate PR in that repository.

### Crash-point proof (listed table, no lookup)

Let a batch have rows R, cut into statements S1..Sn, and let each Si carry its rows' content keys and the
bound `[min time - 1 s, max time + 1 s]` of its own rows. Statements are atomic (one Iceberg commit each).
A crash leaves a prefix of statements stored, and possibly Sk+1 as well (the reply was lost); the ledger
entry is absent (it is written last, so no replay is ever answered from it wrongly). On replay the rows
are cut again, possibly at other boundaries. **Assume a re-sent row has the same time as its stored copy**
(decision 2). For any row r stored by an earlier statement, the replay statement that carries r has a
bound containing r's own time (the bound is built from its rows), and the stored copy has that same time,
so its guard finds the copy and skips r. A row not stored is appended once, because a statement's rows are
distinct (the batch is deduped in memory) and no two statements of a replay carry the same key.
Therefore, under the assumption and one writer host, the table holds each row exactly once whatever the
crash point and the boundaries. Without the same-time assumption (a stable key, a changed time) or with
two writer hosts, the proof does not hold, and the decisions above say what is accepted and what is observed.

## Consequences

- Per object: the 28 lookups (about 48 s) are gone; the INSERTs stay (about 22 x 1.5 s, about 33 s) unless
  the statement limit is raised (README, "Throughput"). With lookups off and the limit unchanged the
  expected cost falls from about 85 s to about 35-40 s per object, under the 60 s arrival interval.
- Files: the number of data files per object is the number of INSERTs; only larger statements reduce it.
  Compaction therefore stays necessary: the nightly settled-day compaction (#723) and, if the lead adds it,
  an hourly compaction of the hot day both operate on the same table, and the writer's guard reads see
  compacted or uncompacted files alike (the guard reads a snapshot, never a file list).
- `rows_skipped` of a listed table is the engine's count, not a lookup's: a metric reading it
  as "duplicates seen" must know which mode runs.
- A larger statement is only as safe as the engine's parse and plan of it, which this change did not
  measure live; the default stays at the engine's limit.

## Alternatives

- **Keep the lookup, make it cheaper** (one lookup per object, a Bloom filter, a smaller window): still a
  read of the whole window per object for a figure nobody needs to be exact. Rejected.
- **A compact statement form** (one `?` per cell with the casts moved to an outer SELECT, or a JSON array
  of rows parsed once): the per-row repeated `CAST(? AS type)` template is about a third of the statement
  text, so it would carry about 1.5 times the rows per statement. It changes how the engine types NULLs
  and structs in a VALUES list and could not be checked here against a real engine; the stand-in does not
  prove the engine's typing. Not adopted; the larger limit is the safe lever.
- **Make the default false**: correct per the proof, but it changes `rows_skipped` for every site on
  upgrade without a decision by that site. Rejected for the default; adopted per site.
