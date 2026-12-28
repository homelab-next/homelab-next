#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: records-decisions
#   kind: check
#   purpose: Fail when a decision on a record did not come through a relay from an allowlisted person.
#   owner: platform
#   trigger: [manual]
#   invariant: [records-checks/records-decided-by-a-person]
#   inputs: the decided/ notes and their decision records; the broker's manifest
#   outputs: one line per fault, then a count
#   fixture_arg: --fixture
#   input_args: [--data-root, --manifest]
#   exit:
#     "0": it holds
#     "1": it does not
#     "100": could not measure (a source is missing or cannot be read, or the manifest has no records lane)
"""Fail when a decision on a record did not come through a relay from an allowlisted person.  See :mod:`homelabnext.broker.records_checks` (G-14)."""

import sys

from homelabnext.broker.records_checks import main

if __name__ == "__main__":
    sys.exit(main("decisions"))
