---
group: Added
---
`hnx scripts run <component>/<script id>` runs one catalogued check, the script header gains `fixture_arg`, and `hnx invariants controls <register>` fails when a check passes on its bad fixture (ADR-0049 decision 7). `hnx scripts runner-lint` now refuses a scheduled criterion without a positive control (six module criteria are listed in `tools/positive_control.allow.yml`). `registers/invariant` is 1.1 and `platform/script_header` is 1.1, both additive.
