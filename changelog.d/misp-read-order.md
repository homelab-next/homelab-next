---
group: Fixed
---
intel-ingest: after a type's first walk the job took nothing new (the platform ignores `sort`/`direction`, so every later run stopped on the first row and ended green). It now reads new and changed events instead of paging attributes, reads every event once (the old `state.json` is not read and stays for a rollback), and publishes backlog gauges (`intel_ingest_textfile_dir`, `intel_ingest_reread_s`); `modules/prometheus` alerts on them (`IntelIngestBehind`, `IntelIngestFirstPassStuck`, `IntelIngestStale`, `prometheus_alert_intel_ingest_expected`). retro hunt: the search is asked with `order` and a reply in another order is refused; watermarks stored before are replaced once by the current highest id.
