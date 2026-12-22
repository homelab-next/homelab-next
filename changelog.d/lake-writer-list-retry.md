---
group: Fixed
---
lake-writer: a LIST the object store does not answer (a timeout, a lost connection, a 5xx) is retried with backoff, three minutes at most per run, by the writers and the health export, so the store's stall of a minute or so (seen at midnight UTC) no longer fails every unit. A permission error is not retried and nothing that writes is. Retries are logged and counted (`hnx_lake_writer_list_retries_total`, `..._list_lost_seconds_total`, `hnx_lake_writer_export_list_retries`).
