---
group: Changed
---
- Code Mode is back in the blocking checks: its entry left `tools/experimental.yml`, `hnx codemode gen --check` and `hnx golden codemode --check` run in `make gates`, `codemode-executor` and `codemode-runner` run in `make conform-check` and invariant X-10 again, and `tests/codemode` and `tests/golden/test_golden_codemode.py` run in the blocking test job (239 tests, about 13 seconds on two workers).
