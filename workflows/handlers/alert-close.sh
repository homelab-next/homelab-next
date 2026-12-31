#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: workflow-broker-alert-close
#   kind: tool
#   purpose: Broker handler for alert.close; reads one alert of the case store and closes it with the reason a person picked on the hub.
#   owner: broker
#   trigger: [manual]
#   inputs: the validated params as JSON on stdin (alert_id, digest, reason, person, note); the CLOSE_CASES_KEY secret (the closing account's key); the site's settings file
#   outputs: one JSON document on stdout (closed, or refused and why)
#   exit:
#     "0": answered; a refusal included, and then nothing was written
#     "1": it could not work (settings or key), or the write got no success and may have happened
#
# The workflow broker's handler for alert.close (workflows/broker.manifest.json).  All of the logic is
# in homelabnext.alert_close.  The broker hands a handler PATH, LANG, HOME, TMPDIR, HNX_BROKER_* and its
# own secrets only, and the system python3 need not have homelabnext.  So the interpreter is the one the
# installed runtime's own command starts with (the role's broker_hnx_bin); HNX_TRIAGE_PYTHON overrides it
# where a caller can set it.
set -eu
runtime=/opt/hnx/bin/hnx
py=${HNX_TRIAGE_PYTHON:-}
[ -n "$py" ] || py=$(sed -n '1s/^#![[:space:]]*//p' "$runtime" 2>/dev/null) || py=
if [ -z "$py" ] || ! "$py" -c 'import homelabnext.alert_close' >/dev/null 2>&1; then
  echo "alert.close: homelabnext.alert_close cannot be imported by ${py:-any interpreter ($runtime names none)}" >&2
  exit 1
fi
exec "$py" -m homelabnext.alert_close
