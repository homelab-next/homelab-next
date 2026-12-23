---
group: Added
---
`make precheck` refuses two test files with one name in different folders (`tests/a/test_x.py` and `tests/b/test_x.py`): pytest cannot import both, and until now only the full run in CI said so.
