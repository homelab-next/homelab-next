---
group: Added
---
Module `garage`: the server's data check as metrics. With `garage_scrub_metrics_dir` (the host exporter's textfile directory) a timer writes the corrupted-block count, the time of the last finished scrub and its own freshness, read with `garage worker get`. The admin API's `/metrics` is deliberately not used: it counts every row of the metadata database at each request. Off by default; turning it on does not touch the container.
