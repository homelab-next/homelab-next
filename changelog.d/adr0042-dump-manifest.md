---
group: Added
---
`compose_app`: the dump manifest says what wrote each dump (image digest, engine version, a row-count fingerprint for PostgreSQL, MariaDB/MySQL and SQLite, and the owner, group and mode a restore sets), and the backup manifest resolves `./` bind sources against the compose directory and names every named volume (`named_volumes`). Manifests written before still read in the restore drill (ADR-0042 decision 2, ADR-0040 step 3).
