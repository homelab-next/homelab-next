# SPDX-License-Identifier: Apache-2.0
"""The two Hypothesis profiles of the property tests (ADR-0048 decision 1).

A property test is a file named ``test_*_properties.py`` whose tests are decorated with
:data:`PROFILE`.  ``ci`` (the default) runs the same examples every time, so a red is
reproducible.  ``nightly`` (``HNX_HYPOTHESIS_PROFILE=nightly``, the ``fuzz`` workflow) searches ten
times as many new ones, keeps what fails in the example database
(``HNX_HYPOTHESIS_DATABASE``) and prints the line that runs it again.  Neither has a per-example
deadline: a slow runner is not a finding.

A failure is fixed with its input, committed as an ``@example``.
"""

from __future__ import annotations

import os
from pathlib import Path

from hypothesis import HealthCheck, settings
from hypothesis.configuration import set_hypothesis_home_dir
from hypothesis.database import DirectoryBasedExampleDatabase

# Hypothesis caches the constants of the code it reads, addresses among them: kept where the
# tree's scanners (no_raw_endpoints) do not look
_HOME = Path(__file__).resolve().parents[1] / ".pytest_cache" / "hypothesis"
set_hypothesis_home_dir(_HOME)

CI_EXAMPLES = 100
_COMMON = {"deadline": None, "suppress_health_check": [HealthCheck.too_slow], "print_blob": True}

PROFILES = {
    "ci": settings(max_examples=CI_EXAMPLES, derandomize=True, database=None, **_COMMON),
    "nightly": settings(
        max_examples=10 * CI_EXAMPLES,
        derandomize=False,
        database=DirectoryBasedExampleDatabase(
            os.environ.get("HNX_HYPOTHESIS_DATABASE") or _HOME / "examples"
        ),
        **_COMMON,
    ),
}

#: an unknown name is an error here, never a quiet run of the other profile
PROFILE = PROFILES[os.environ.get("HNX_HYPOTHESIS_PROFILE") or "ci"]
