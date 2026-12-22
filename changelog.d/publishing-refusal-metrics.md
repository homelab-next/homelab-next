---
group: Changed
---
publishing: each run leaves counts for the node exporter (last run, last success, refused items by gate rule, technical failures, notices that could not be sent; no names, no text). The run now exits 3 when the only trouble is a refused item and keeps 1 for a technical failure; the unit still fails on both. Apply the module before re-rendering the unit: the unit now also writes `/var/lib/hnx-modules/publishing/metrics`.
