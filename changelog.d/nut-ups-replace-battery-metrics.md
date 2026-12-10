---
group: Added
---
Role `nut_ups`: the checker now also writes `nut_ups_replace_battery` (the UPS status carries RB), `nut_ups_battery_runtime_seconds` and `nut_ups_load_percent` (each only when the UPS reports it; a unit may report a fixed nominal runtime on mains) and `nut_ups_status_info{status=...}` (the raw `ups.status`). New `nut_ups_metrics_only` (default false) for a host whose NUT is configured by hand or by another tool: the role installs only the checker, its units and the last-run writer (no package, NUT configuration, monitor or forced shutdown). Module `prometheus`: default alert `UpsReplaceBattery` (`nut_ups_replace_battery == 1` for 2 hours, warning).
