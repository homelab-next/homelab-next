---
group: Fixed
---
`hnx-export-run` (compose_app export timer) no longer refuses a sound copy of a SQLite database because its own SQLite computes an indexed expression differently from the writer's (`julianday` of a time ending in 00.99975 s gives 00.999 s from SQLite 3.49.0 on and 01.000 s in 3.46.1, so `integrity_check` reports a row as missing from the index). Only rows missing from an index on an expression are let through, only when the check is `ok` with that index built anew; the rebuild is rolled back, so the copy stays as written, and the journal says it happened. Every other finding refuses the copy as before.
