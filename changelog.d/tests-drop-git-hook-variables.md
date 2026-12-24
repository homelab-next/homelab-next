---
group: Fixed
---
A test run started from a git hook no longer reaches the hook's repository: the top `conftest.py` and the installed pre-push hook drop git's repository variables (`GIT_DIR`, `GIT_INDEX_FILE` and friends). Run `tools/install-prepush-hook.sh` again to refresh an installed hook.
