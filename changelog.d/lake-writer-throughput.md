- lake-writer: the content-key pre-lookup before each INSERT can be switched off PER TABLE
  (`lake_writer_dedupe_lookup_off_tables`, default empty: every table keeps its lookup, no change on upgrade). A listed
  table relies on the INSERT's `NOT EXISTS` guard, which is replay-safe at every crash point only while a re-sent row
  keeps its `time` and the table has one writer: a stable uid with a changed time is stored twice (documented, tested),
  and a second writer is detected (`hnx.writer` claim with a lease, `WriterConflict`), not excluded. A site's overlay
  lists tables: `lake_writer_dedupe_lookup_off_tables: [raw_archive]`.
  `lake_writer_max_query_length` allows fewer, larger INSERTs; above 1,000,000 it needs
  `lake_writer_query_service_max_length` (the raised `trino_query_max_length`) named, and an engine refusal halves the cap
  for the run. A run stops starting objects after `lake_writer_max_run_s` (default 1200 s), records partial progress
  every `lake_writer_record_every` objects (default 10) and records on SIGTERM; a partial record exports
  `hnx_lake_writer_last_run_ok 0` and `hnx_lake_writer_last_run_partial 1`. A missing or out-of-range engine update count
  gives `WriteResult.counts_exact = False`. ADR-0053.
