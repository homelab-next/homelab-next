---
group: Changed
---
constraints: the `CONSTRAINTS_FRESH` exemption `filelock=2026-11-23` (#815) is dropped now that the 14-day cutoff covers filelock 4.3.1 (uploaded 2026-11-23); `tests/packaging/test_constraints_cooldown.py` fails on it from 2026-12-08. `constraints/ci.txt` is unchanged.
