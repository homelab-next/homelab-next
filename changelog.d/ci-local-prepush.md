---
group: Added
---
`tools/ci-local` (`tools/ci_local.py`, docs/ci-local.md): one command that runs the CI jobs a diff selects (it calls the base commit's `tools/test_selection.py` and `tools/docs_lane.py` as the lane job does, then `make precheck`, the selected tests with their suite time budgets, the coverage parts the diff touches, the key-order rerun and the orchestration conformance) and prints `ci-local: PASS|FAIL|INCOMPLETE <jobs> <seconds>s`. A job the host cannot run prints `SKIPPED-<job>` and makes the verdict `INCOMPLETE`, never `PASS`. `tools/install-prepush-hook.sh` now installs it (precheck stays inside it) as the pre-push hook.

`tools/ci-venv` makes the checkout's git-ignored `.venv-ci` (editable install of this checkout, CI's extras, CI's pinned ruff); `tools/ci-local` and the hook use it, refuse an interpreter that lacks the pinned ruff, pytest-xdist or this checkout's `homelabnext` (`pre-push: no CI venv for this checkout; run tools/ci-venv`), and put its `bin` first on the PATH of every job.

`tools/ci-local` also runs the commit step of CI's `leak-scan` job (commit messages, authors and added lines of `BASE..HEAD`), which `make precheck` does not. The pre-push hook now only checks `build/ci-local/stamp.json` (a verdict for the same tree, under 12 hours old): run `tools/ci-local` first, then push, so the push's SSH connection does not idle out while a long hook runs.
