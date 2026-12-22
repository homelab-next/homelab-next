#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: workflow-broker-container-triage
#   kind: tool
#   purpose: Broker handler for container.triage; reads this host's crash-looping containers with docker ps, inspect and logs and prints the deterministic classifier's verdicts.
#   owner: broker
#   trigger: [manual]
#   inputs: the validated params as JSON on stdin (the alert's instance label, for the record only)
#   outputs: one JSON document on stdout, schema and a list of verdicts (container and diagnosis each)
#   exit:
#     "0": the host was read; verdicts is empty when no container loops
#     "1": docker could not be read, or the collector is not installed
#
# The workflow broker's handler for container.triage (workflows/broker.manifest.json), step 3 of
# PRJ-067.  It runs the collector of the homelabnext package on the host the broker handler runs
# on: `docker ps -a`, `docker inspect` and `docker logs --tail`, nothing else, then the classifier
# (homelabnext.container_triage).  It starts, stops and changes nothing, and it takes no
# container name from its params: the alert event names an instance, never text an attacker could
# choose, and the host decides which containers loop.  The instance only labels the records.  The
# collector is run through the installed runtime's interpreter (below), or HNX_TRIAGE_PYTHON where a
# caller can set it; a site whose containers run on other hosts runs this handler on those hosts'
# brokers (or replaces it with its own, same schema).
set -eu
params=$(cat)
# the schema restricts the instance to [A-Za-z0-9_.:/-], so it is safe as an argument as it stands
instance=$(printf '%s' "$params" | sed -n 's/.*"instance"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9_.:/-]*\)".*/\1/p')
# The broker hands a handler PATH, LANG, HOME, TMPDIR and HNX_BROKER_* only, and the system python3 need
# not have homelabnext: the interpreter is the one the installed runtime's own command starts with.
runtime=/opt/hnx/bin/hnx
py=${HNX_TRIAGE_PYTHON:-}
[ -n "$py" ] || py=$(sed -n '1s/^#![[:space:]]*//p' "$runtime" 2>/dev/null) || py=
if [ -z "$py" ] || ! "$py" -c 'import homelabnext.container_triage_collect' >/dev/null 2>&1; then
  echo "container.triage: homelabnext cannot be imported by ${py:-any interpreter ($runtime names none)}" >&2
  exit 1
fi
if [ -n "$instance" ]; then
  exec "$py" -m homelabnext.container_triage_collect --host-label "$instance"
fi
exec "$py" -m homelabnext.container_triage_collect
