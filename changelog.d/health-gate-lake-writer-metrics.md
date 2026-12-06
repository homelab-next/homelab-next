---
group: Added
---
lake-writer: a health export (`hnx-<id>-health.timer`, every 15 minutes) writes node-exporter textfile metrics for the age of each table's oldest staged batch (against a per-table limit, default 6 h: `lake_writer_max_oldest_age_s`, `lake_writer_max_oldest_age_overrides`), the staged backlog and the integrity of every table's catalog pointers (the current metadata file and manifest list exist in the object store, read-only); `hnx-lake-writer status` judges the same age bound, `verify-metadata` runs the integrity check by hand, and a check that could not be made exports `measured 0` and exits 1. The metrics module alerts `LakeWriterBacklogOld`, `LakeTableMetadataBroken` and `LakeHealthExportBlind`.
