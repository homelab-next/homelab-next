---
group: Fixed
---
`make precheck` runs that share a machine take their share of it. Where a machine takes more than one run at a time (32 CPUs or more, or `PRECHECK_SLOTS`), each run used every CPU for `make -j` and for `pytest -n auto`, so two at once overloaded it and tests hit their time limits. Each now uses the CPU count divided by the slots, passed to pytest-xdist as `PYTEST_XDIST_AUTO_NUM_WORKERS`. CI, a given `PRECHECK_JOBS` and a `PYTEST_XDIST_AUTO_NUM_WORKERS` of your own are left alone.
