#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: broker-example-codemode-execute
#   kind: tool
#   purpose: Broker handler for codemode.execute; hands the execution request to the Code Mode runner service and prints its execution result.
#   owner: broker
#   trigger: [manual]
#   inputs: the validated params as JSON on stdin; HNX_BROKER_REQUEST_ID and HNX_BROKER_ACTOR; the CODEMODE_RUNNER_SOCKET secret (the path of the runner service's listen socket)
#   outputs: the execution result (schemas/codemode/execution_result) as JSON on stdout
#   exit:
#     "0": the runner answered with a result (its status says whether the program succeeded)
#     "1": the runner service refused the request
#     "2": the request identity or the params are missing
#     "100": the runner service could not be reached
#
# The handler of codemode.execute (ADR-0031 CM-8a): a small client of the runner service
# (`hnx codemode serve`).  It holds no key; it connects to the socket path the broker resolves like
# a secret, so no path is in the tree.  When the runner is on another host, the unit that runs this
# handler reaches that socket through its own SSH login (one key) and needs `network: true`
# (docs/broker.md); that is the unit's, never this program's.  The broker keeps the request in
# flight while this runs, which is what lets the runner ask for the run's token.
set -eu
sock=${CODEMODE_RUNNER_SOCKET:?the broker did not hand over CODEMODE_RUNNER_SOCKET}
exec hnx codemode execute-client --socket "$sock"
