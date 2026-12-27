---
group: Added
---
An end-of-life table for the data engines the modules pin (`modules/core-recovery/data/end-of-life.yml`, `platform/end_of_life` 1.0) and the criterion `core-recovery/engines-supported`: a row per vendor release line, a warning 90 days before its end and red after it (a rolling line warns for 180 days first; a written, dated acceptance warns until its day), and red for a pinned image the table does not name (ADR-0042 decision 10). Today it fails on RabbitMQ 3.12; Elasticsearch 8.10 is accepted until 2027-03-31 (`modules/assemblyline/README.md`).
