#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# hnx-script:
#   id: llamacpp-sensenova-starter
#   kind: tool
#   purpose: Start the SenseNova-Decision program on a graphics card it may open, never on the CPU.
#   owner: platform
#   trigger: [manual]
#   inputs: SENSENOVA_DECISION_MODEL (the model file); /dev/dri/renderD*
#   outputs: the program's own answers on stdout
#   exit:
#     "0": the program stopped cleanly
#     "1": no render node this user may open
# Without a card it may open, the program would run on the CPU without a word: stop instead.
card=
for node in /dev/dri/renderD*; do [ -r "$node" ] && [ -w "$node" ] && card=$node; done
[ -n "$card" ] || { echo "no /dev/dri/renderD* that uid $(id -u) may open" >&2; exit 1; }
exec /opt/sensenova/bin/sensenova-decision-infer "$SENSENOVA_DECISION_MODEL" --worker
