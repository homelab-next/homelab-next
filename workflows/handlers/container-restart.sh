#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: workflow-broker-container-restart
#   kind: tool
#   purpose: Broker handler for container.restart; asks one guest's own restart program, over one SSH connection, to restart one container of that guest's list.
#   owner: broker
#   trigger: [manual]
#   inputs: the validated params as JSON on stdin (guest, container); HNX_BROKER_TARGET (svc:NAME, the service the container belongs to); the site's directory with guests, key and known_hosts
#   outputs: the guest program's answer, one JSON line, on stdout (status restarted, not-needed or refused; reason; the health it saw)
#   exit:
#     "0": the guest's program answered; its status says what happened, a refusal included
#     "1": nothing is known (a param, the target or the guest is not usable, the guest was not reached, or it gave no answer); look at the container before asking again
#
# The workflow broker's handler for container.restart (workflows/broker.manifest.json; docs/broker.md
# "Restarting a container").  It decides nothing: which containers may be restarted, and when, is the
# guest's own program's to say, from a list only root on that guest can change.  This side holds the
# guests' addresses, one key and their host keys.  The key opens that program and nothing else (a forced
# command), and the text sent is "restart CONTAINER SERVICE", three plain words.
#
# HNX_CONTAINER_RESTART_DIR is for the tests: the broker hands a handler no such variable.
set -eu
dir=${HNX_CONTAINER_RESTART_DIR:-/etc/hnx-container-restart}
fail() {
  echo "container.restart: $1" >&2
  exit 1
}
params=$(cat)
# the document's schema restricts both to these characters; a value of another form is simply not found here
guest=$(printf '%s' "$params" | sed -n 's/.*"guest"[[:space:]]*:[[:space:]]*"\([a-z0-9][a-z0-9-]*\)".*/\1/p')
container=$(printf '%s' "$params" | sed -n 's/.*"container"[[:space:]]*:[[:space:]]*"\([A-Za-z0-9][A-Za-z0-9_.-]*\)".*/\1/p')
service=$(printf '%s' "${HNX_BROKER_TARGET:-}" | sed -n 's/^svc:\([a-z][a-z0-9-]*\)$/\1/p')
[ -n "$guest" ] && [ -n "$container" ] || fail "no usable guest and container in the params"
[ -n "$service" ] || fail "the request names no target service (svc:NAME)"
# guests: one line per guest, "NAME ADDRESS"
address=$(awk -v name="$guest" '($1 "") == (name "") && NF == 2 { print $2; exit }' "$dir/guests") || fail "$dir/guests cannot be read"
case $address in
  '') fail "$guest is not in $dir/guests" ;;
  *[!A-Za-z0-9.:-]* | -*) fail "the address of $guest in $dir/guests is not one" ;;
esac
rc=0
out=$(ssh -T -F /dev/null -i "$dir/key" -l hnx-restart \
  -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$dir/known_hosts" \
  -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=4 \
  -- "$address" "restart $container $service" </dev/null) || rc=$?
[ "$rc" -ne 255 ] || fail "$guest was not reached, or refused the key"
[ "$rc" -eq 0 ] || fail "the restart program on $guest ended with exit $rc"
case $out in
  '{'*'"status"'*'}') printf '%s\n' "$out" ;;
  *) fail "the restart program on $guest gave no answer" ;;
esac
