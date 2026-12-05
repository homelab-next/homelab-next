---
group: Fixed
---
lake-writer: a partial-reject run reads `ok=True` the moment one row writes, so 1,623 process_activity null-name rows and 775 raw_archive unknown-column rows piled up under `<table>/_rejected/` in the staging bucket without an alert. The exporter now emits `hnx_lake_writer_rows_rejected` (the last run's reject count per table) and `hnx_lake_writer_rejected_objects` (the standing `_rejected/` backlog per table), and Prometheus pages on either (`LakeWriterRowsSilentlyRejected` and `LakeWriterRejectBacklogAccumulating`). The schema and the writer's reject policy are unchanged: the fix closes the scheduling gap (LL-186), not the policy decision.
