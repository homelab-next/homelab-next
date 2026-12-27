---
group: Fixed
---
- **Tests: a test that leaves another copy of this repository's packages on the import path is now an error of that test**
  (`tests/path_guard.py`), and the module switch's tests leave none. Later tests of the same worker, and the processes they start,
  could import that copy instead of the repository.
