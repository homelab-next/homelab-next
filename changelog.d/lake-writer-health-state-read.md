---
group: Fixed
---
module `lake-writer`: the health export unit failed every run reading the writer user's 0700/0600 state (root with an empty capability bounding set has no DAC override), blinding the oldest-pending-age and metadata-integrity checks. The unit now keeps only `CAP_DAC_READ_SEARCH` (state stays read-only), and `export-metrics` tolerates one unreadable table: it exports every other series, adds `hnx_lake_writer_measured{check="state"}` (0) and `hnx_lake_writer_state_readable{table}`, and still exits 1.

`homelabnext.state.StateStore` gains `read_only=True` (no directory creation, no `.lock` sidecar, no quarantine rename, mutators raise; lock-free reads are safe because writes are temp + fsync + rename); the export reads last-run records that way, since the old read opened the lock sidecar for writing, which the read-only unit cannot do.
