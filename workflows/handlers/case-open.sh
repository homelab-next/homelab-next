#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: workflow-broker-case-open
#   kind: tool
#   purpose: Broker handler for case.open; adds one alert to the case store for a metrics alert that fires now, and closes one of a listed kind when it stopped firing and nobody touched it.
#   owner: broker
#   trigger: [manual]
#   inputs: the validated params as JSON on stdin (alert_ref and severity, or follow_up); the CASES_KEY secret (the case store's key); the site's settings file
#   outputs: one JSON document on stdout (status opened, already-open, waiting, refused or followed-up, and what it did)
#   exit:
#     "0": answered; status and reason say what happened, a refusal included
#     "1": it could not work (settings, key, the metrics service or the case store); nothing is known to have been opened
#
# The workflow broker's handler for case.open (workflows/broker.manifest.json).  All of the logic is in
# homelabnext.case_open.  The broker hands a handler PATH, LANG, HOME, TMPDIR, HNX_BROKER_* and its own
# secrets only, and the system python3 need not have homelabnext.  So the interpreter is the one the
# installed runtime's own command starts with (the role's broker_hnx_bin); HNX_TRIAGE_PYTHON overrides it
# where a caller can set it.
set -eu
runtime=/opt/hnx/bin/hnx
py=${HNX_TRIAGE_PYTHON:-}
[ -n "$py" ] || py=$(sed -n '1s/^#![[:space:]]*//p' "$runtime" 2>/dev/null) || py=
if [ -z "$py" ] || ! "$py" -c 'import homelabnext.case_open' >/dev/null 2>&1; then
  echo "case.open: homelabnext.case_open cannot be imported by ${py:-any interpreter ($runtime names none)}" >&2
  exit 1
fi
exec "$py" -m homelabnext.case_open
