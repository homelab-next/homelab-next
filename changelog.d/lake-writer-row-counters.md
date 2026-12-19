---
group: Added
---
The lake writer exports committed, rejected and staged rows per table as counters (`hnx_lake_writer_rows_{committed,rejected,staged}_total`, from a `totals` block in the last-run record), and the metrics service alerts `LakeWriterCommitSlowerThanStaging` when committed plus rejected rows per second stay under 90 % of staged rows per second for 30 minutes (LL-661). The staged figure is an estimate; no dedupe or batch setting changes and nothing is suppressed.
