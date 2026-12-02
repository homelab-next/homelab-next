- lake-writer: the content-key pre-lookup before each INSERT is now optional (`lake_writer_dedupe_lookup`, default true:
  no change on upgrade; false relies on the INSERTs' own `NOT EXISTS` guard, which is replay-safe at every crash point,
  tested per point). `lake_writer_max_query_length` and the trino module's `trino_query_max_length` allow fewer, larger
  INSERTs. A run now stops starting objects after `lake_writer_max_run_s` (default 1200 s), records partial progress
  every `lake_writer_record_every` objects (default 10) and records on SIGTERM, so a run killed by the unit timeout still
  leaves a last-run record. ADR-0053.
