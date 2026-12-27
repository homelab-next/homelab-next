# SPDX-License-Identifier: Apache-2.0
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# the role tests' own helpers, beside this file
from rolerun import prefetch_first_runs, workers


def pytest_addoption(parser):
    # LL-615: re-run the role suite with every ``extra_vars`` mapping sorted alphabetically
    # (what inventory rendering shows the role on a real apply).  A test that fails only with
    # the flag set is relying on its own dict insertion order and is hiding a key-order
    # dependency in the role it exercises.  CI's ``test-role-keyorder`` job runs it.
    parser.addoption(
        "--hnx-sort-role-inputs",
        action="store_true",
        default=False,
        help=(
            "LL-615: feed every role test the inventory-rendered form of its mapping inputs "
            "(sort extra_vars keys recursively); also HNX_SORT_ROLE_INPUTS=1"
        ),
    )


def pytest_configure(config):
    import rolerun

    # under pytest-xdist: this worker's share of the CPUs, and only its module's first runs
    given = getattr(config, "workerinput", {})
    rolerun.XDIST_WORKERS = max(1, int(given.get("workercount", 1)))
    rolerun.XDIST_WHOLE_FILES = given.get("hnx_dist", "loadfile") == "loadfile"
    # a bad HNX_ROLERUN_WORKERS fails the session once, here, not every first-run test later
    try:
        workers()
    except ValueError as exc:
        raise pytest.UsageError(str(exc)) from None
    # LL-615: the option sets it; the env var already did when rolerun was imported
    if config.getoption("--hnx-sort-role-inputs"):
        rolerun.SORT_MAPPINGS = True


@pytest.fixture
def first(request, tmp_path_factory):
    """The first run of a test marked ``rolerun.first_run``: ``(result, tmp)``."""
    return prefetch_first_runs(request, tmp_path_factory)
