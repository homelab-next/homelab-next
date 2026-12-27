---
group: Added
---
modules/wazuh, modules/prometheus: an index reader for a manager release that writes no `alerts.json` and no `archives.json` (5.0). With `wazuh_index_reader_enabled` (default false, refused below version 5) a service writes both files again from the indexer under its own read-only account, keeps its place over a restart and renames a full file; `prometheus_alert_siem_index_reader` (default false) adds six `SiemIndexReader` alert rules.
