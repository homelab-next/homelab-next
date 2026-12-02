---
group: Fixed
---
module `lake-writer`: the health export unit failed every run reading the writer user's 0700/0600 state (root with an empty capability bounding set has no DAC override), blinding the oldest-pending-age and metadata-integrity checks. The unit keeps an EMPTY capability set and reads the state through group permission instead (module group as a supplementary group, state dirs 0750, last-run records 0640, set by the writer each run; apply the runtime release before the module), and `export-metrics` tolerates one unreadable table: it exports every other series, adds `hnx_lake_writer_measured{check="state"}` (0) and `hnx_lake_writer_state_readable{table}`, and still exits 1.

`homelabnext.state.StateStore` gains `read_only=True` (no directory creation, no `.lock` sidecar, no quarantine rename, mutators raise; lock-free reads are safe because writes are temp + fsync + rename); the export reads last-run records that way, since the old read opened the lock sidecar for writing, which the read-only unit cannot do.

A table with no last-run record exports `hnx_lake_writer_last_run_present 0` (alert `LakeWriterNeverRan`); a runtime too old for the read-only state read is `measured{check="runtime"} 0` with its own alert `LakeWriterStateNotMeasured`, and `LakeHealthExportBlind` no longer fires for the state check.

An EACCES on a table's state directory is now reported as unreadable (`state_readable 0`), no longer as "never ran" (the old `is_file()` pre-check hid it); a new `last-run.json` is created group-readable from the first byte (`StateStore(new_file_mode=...)`, mode set on the temp file before the rename); `LakeHealthExportMissing` pages when a host that exported within a day has no export series (the metrics file vanished).
