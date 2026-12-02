---
summary: The lake writer may skip the key pre-lookup (each INSERT's NOT EXISTS guard is replay-safe) and ends runs on a time budget with periodic records.
summary_of: outline:sha256:6564113caafc55cb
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

1. `TrinoRestLake` takes `dedupe_lookup` (default true). With it false, `write_batch` makes no lookup; it
   still removes repeats inside the batch in memory, and it takes `rows_written` from the engine's update
   count, so `rows_skipped` is the rest of the batch. It is exact only when the engine reports update
   counts (Trino does); without a count every offered row is counted written.
2. Replay safety at every crash point holds without the lookup (proof below) and is tested per point
   (`tests/lake/test_trino_rest.py::test_a_crash_after_statement_k_then_a_replay_leaves_every_row_once`:
   every k of n, with the next statement not run and with it run and its reply lost).
3. The module setting `lake_writer_dedupe_lookup` defaults to **true**: an upgrade changes no behaviour
   and no count. A site that wants the throughput sets it false (the overlay does).
4. `lake_writer_max_query_length` (default 0, the client's 900,000) lets a site send fewer, larger
   statements; it must stay below the query service's `query.max-length`, now the `trino_query_max_length`
   setting of the trino module (default 1,000,000, the engine's own, not written).
5. A run stops starting objects after `lake_writer_max_run_s` (default 1200 s, validated at most 1500, under
   the unit's 30 minute `TimeoutStartSec`), records its progress as a partial last run every
   `lake_writer_record_every` objects (default 10), and on SIGTERM finishes the object in flight and
   records. A killed run still leaves a record whose `at` is its latest progress.

### Crash-point proof (no lookup)

Let a batch have rows R, cut into statements S1..Sn, and let each Si carry its rows' content keys and the
bound `[min time - 1 s, max time + 1 s]` of its own rows. Statements are atomic (one Iceberg commit each).
A crash leaves a prefix of statements stored, and possibly Sk+1 as well (the reply was lost); the ledger
entry is absent (it is written last, so no replay is ever answered from it wrongly). On replay the rows
are cut again, possibly at other boundaries (another limit or order). For any row r stored by an earlier
statement, the replay statement that carries r has a bound containing r's own time (the bound is built
from its rows), and a stored copy of r has that same time, so its guard finds the copy and skips r. A row
not stored is appended once, because a statement's rows are distinct (the batch is deduped in memory) and
no two statements of a replay carry the same key. Therefore the final table holds each row exactly once,
whatever the crash point and the boundaries. The one place this stops being true is a content key whose
stored copy has a different time than the replayed row (the key does not contain the time column and a
source re-sends a changed event under one key): the lookup, bounded to the schema's
`dedupe_window_hours`, would catch that; the content key (`uid`) is a hash of the event, so it does not
occur for the raw archive. Two writers of one table at once remain outside the guarantee, as before.

## Consequences

- Per object: the 28 lookups (about 48 s) are gone; the INSERTs stay (about 22 x 1.5 s, about 33 s) unless
  the statement limit is raised (README, "Throughput"). With lookups off and the limit unchanged the
  expected cost falls from about 85 s to about 35-40 s per object, under the 60 s arrival interval.
- Files: the number of data files per object is the number of INSERTs; only larger statements reduce it.
  Compaction therefore stays necessary: the nightly settled-day compaction (#723) and, if the lead adds it,
  an hourly compaction of the hot day both operate on the same table, and the writer's guard reads see
  compacted or uncompacted files alike (the guard reads a snapshot, never a file list).
- `rows_skipped` on a site with the lookup off is the engine's count, not a lookup's: a metric reading it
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
