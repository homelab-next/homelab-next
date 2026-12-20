---
group: Added
---
ADR-0001 decision 2: `tools/table_name_lint.py` (in `make gates`) fails a lake table name written by hand outside `schemas/`; the names come from each live schema's `x-lake.table`. The seven test files that carry a literal are listed with their counts in `tools/table_name.allow.yml`, and the number of entries is held by `tools/allowlist_counts.yml`.
