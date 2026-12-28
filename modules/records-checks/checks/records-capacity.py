#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: records-capacity
#   kind: check
#   purpose: Fail when a records directory is at 80% of its lane's byte cap.
#   owner: platform
#   trigger: [manual]
#   invariant: [records-checks/records-have-room]
#   inputs: the records tree and the broker's manifest
#   outputs: one line per fault, then a count
#   fixture_arg: --fixture
#   input_args: [--data-root, --manifest, --ledger]
#   exit:
#     "0": it holds
#     "1": it does not
#     "100": could not measure (a source is missing or cannot be read, or the manifest has no records lane)
"""Fail when a records directory is at 80% of its lane's byte cap.  See :mod:`homelabnext.broker.records_checks` (G-16)."""

import sys

from homelabnext.broker.records_checks import main

if __name__ == "__main__":
    sys.exit(main("capacity"))
