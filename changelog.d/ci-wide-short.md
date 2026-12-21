---
group: Changed
---
- CI is wide and short: no job waits for `precheck` any more (it runs beside the matrix; it stays a required check, and `test-ok` and `go-ok` need it and fail unless it passed), a new `lane` job of a few seconds decides the docs-only lane that `precheck` used to decide, the suite runs in 48 shards instead of 12 (`test (3.13, n/48)`; `tools/pr_guard.py` waits for those names), `test-role-keyorder` in 40 instead of 8, and the coverage floor runs one job per group of units (`python tools/coverage_floor.py --part I/N`, job `coverage-part`) with `coverage` kept as the one required check name over them.
