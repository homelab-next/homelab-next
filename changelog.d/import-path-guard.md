---
group: Fixed
---
- **Tests: a copy of this repository's packages that a test put on the import path is taken off again after it** (`tests/path_guard.py`).
  Later tests of the same worker, and the processes they start, could import that copy instead of the repository.
