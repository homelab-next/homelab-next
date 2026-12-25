---
group: Fixed
---
Tests: a test that leaves an `HNX_SECRET_*` variable set, changed or removed is now in error (`tests/env_guard.py`, the variable named, never its value); the lake tests that did so put it back.
