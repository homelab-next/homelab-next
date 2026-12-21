#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: workflow-broker-checks-run
#   kind: tool
#   purpose: Broker handler for checks.run and checks.probe; runs one allowlisted read-only check of the site's bin/checks and prints its JSON.
#   owner: broker
#   trigger: [manual]
#   inputs: the validated params as JSON on stdin (check, args); HNX_BROKER_ACTION; the site's allowlist file
#   outputs: one JSON document on stdout (check, status, exit, result, stderr, truncated)
#   exit:
#     "0": the check was judged and, when allowed, run; the status field says ok, problem, not-measured, usage-error, error or refused
#     "1": the handler cannot work (no allowlist, an action it does not serve)
#
# The workflow broker's handler for checks.run and checks.probe (workflows/broker.manifest.json).  All
# of the logic is in homelabnext.checks_run: the typed arguments, the allowlist, the argument list the
# script gets (never a shell), the exit-code mapping and the output cap.  The interpreter is
# HNX_TRIAGE_PYTHON when the site sets it, else the broker's python3, as container-triage's.
set -eu
exec "${HNX_TRIAGE_PYTHON:-python3}" -m homelabnext.checks_run
