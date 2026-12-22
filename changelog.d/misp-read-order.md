---
group: Fixed
---
intel-ingest and retro hunt: the platform's attribute search orders only by `order`; `sort`/`direction` were ignored and replies came oldest first, so after a type's first walk the ingest took nothing new (and retro's starting id was the lowest). Both now send `order`, check each reply's order and fail the type on a wrong one; the ingest also steps back a page when rows were deleted under its walk, walks the small types first, publishes per-type backlog gauges (`intel_ingest_textfile_dir`) and `modules/prometheus` alerts on them (`IntelIngestBehind`, `IntelIngestWalkUnfinished`).
