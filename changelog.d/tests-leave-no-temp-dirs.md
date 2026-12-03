---
group: Fixed
---
the tests no longer leave temporary directories behind (the throwaway PKI of the forge and dataflow role tests, the log pipeline daemon's socket directory, two forge migration tests), and a test session that leaves a `tmp*` directory in its temporary directory now fails (`tests/tmp_guard.py`).
