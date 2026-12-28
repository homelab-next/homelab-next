#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: records-acks
#   kind: check
#   purpose: Fail when an addressed agent has not acked an active recall in time.
#   owner: platform
#   trigger: [manual]
#   invariant: [records-checks/every-addressed-agent-acked]
#   inputs: the records tree, the broker's manifest and its audit
#   outputs: one line per missing ack, then a count per recall
#   fixture_arg: --fixture
#   input_args: [--data-root, --manifest, --state, --within-s]
#   exit:
#     "0": it holds
#     "1": it does not
#     "100": could not measure (a source is missing or cannot be read, or nobody is addressed)
"""Fail when an addressed agent has not acked an active recall in time.  See
:mod:`homelabnext.broker.records_checks` (R-11)."""

import sys

from homelabnext.broker.records_checks import main

if __name__ == "__main__":
    sys.exit(main("acks"))
