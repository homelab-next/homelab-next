#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: records-findings
#   kind: check
#   purpose: Fail when a finished run of a per-run caller left no finding.
#   owner: platform
#   trigger: [manual]
#   invariant: [records-checks/every-run-filed-a-finding]
#   inputs: the records tree, the broker's manifest and the controller's job list
#   outputs: one line per fault, then a count
#   fixture_arg: --fixture
#   input_args: [--data-root, --manifest, --jobs, --controller]
#   exit:
#     "0": it holds
#     "1": it does not
#     "100": could not measure (a source is missing or cannot be read, or the manifest has no records lane)
"""Fail when a finished run of a per-run caller left no finding.  See :mod:`homelabnext.broker.records_checks` (G-15)."""

import sys

from homelabnext.broker.records_checks import main

if __name__ == "__main__":
    sys.exit(main("findings"))
