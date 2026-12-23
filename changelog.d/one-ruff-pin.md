---
group: Fixed
---
One source for the ruff version: `constraints/ci-tools.in`. `tools/ci-venv`, `tools/ci-local` and its venv check read it there (`tools/ci_local.py --ruff-pin`; a missing or unreadable line is an error, not a default), so the local precheck lints with the ruff CI installs; before, they still held an older version than CI. `tools/tests/test_pin_consistency.py` now fails on any place in the tree that names another ruff version. A `.venv-ci` with another ruff is rebuilt by `tools/ci-venv`.
