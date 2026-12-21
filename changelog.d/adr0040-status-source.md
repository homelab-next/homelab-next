---
group: Changed
---
The status hub reads orchestration telemetry through a status source (ADR-0040 decision 2): `hnx orchestration status-source` writes one read-only JSON file and `hnx status serve --orchestration-source FILE` serves the Orchestration page from it. `--orchestration DB` stays for one release as a deprecated alias that prints a note. A test fails if any status code path opens a SQLite file outside its own state directory.
