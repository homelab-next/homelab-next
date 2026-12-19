---
group: Changed
---
- StackStorm is back in the blocking checks: its entry left `tools/experimental.yml`, `hnx workflows st2 check` runs as invariant R-09 in `make invariants`, and `tests/workflows/test_workflows_st2.py` and `tests/workflows/test_st2_bridge.py` run in the blocking test job (169 tests, all green).
