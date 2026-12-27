<!-- SPDX-License-Identifier: Apache-2.0 -->
# agent-ops

Each agent run's trace in one lake table, `agent_ops.spans`, and two checks over it (ADR-0047).
Names and numbers only: a record that carries text is refused and counted.

A timer runs `hnx agent-ops collect` every ten minutes: finished runs from the bus, model calls from
the gateway's usage log, broker requests from the broker's audit. A call whose trace no listed job
has is held for the next pass; one held past half the look-back window fails the pass. Tool calls
are **not** in it: no read route gives the runner's entries.

| Check | Red when |
|---|---|
| `agent-ops/trace-complete` | a finished run has no run span, or made model calls and has no model-call span; an agent's call names a trace no run has; from `agent_ops_run_binding_required_from` on, one names none |
| `agent-ops/within-budget` | a run's recorded usage is past its budget by more than the controller allows for replies in flight |

A check answers pass, red or **could not measure**: a source it cannot read; no job at all (none
ran, or the controller token lacks the read scope and lists only its own); a usage log that is not
written up to the judged window's end, holds an unreadable line that may be of what was read, or
lost a record since the oldest one read (a restart of the gateway forgets an earlier loss); a run
with fewer usage records than API calls; a run older than `agent_ops_measure_from`. A run is judged
an hour after it finished, for a day. Left out and counted: a run that ran with another profile
revision than today's file (if that leaves no run judged: could not measure); a profile with no
budget (budget check), a profile with no `gateway_key_alias` (its records are unverified). Shadow
runs are judged like any other. A run with no API call and no usage record is within every budget. A
run with a cloud leg is red on what was recorded and otherwise not measured.

## What a site sets

* The guest for the `collector` role: the broker's, with `hnx_runtime` and `broker` applied first.
* The `agent_ops_*` settings without a default (`roles/agent_ops/defaults/main.yml`): the lake,
  gateway and controller addresses, `agent_ops_measure_from`, the controller's profile folder
  (`agent_ops_profiles_src`) and the secret values.
* On the bus, a durable `hnx-agent-ops` on the finished-run subject.

## Why it runs as the broker's user

Only that user may read the audit records. The unit hides the rest of the broker, as `agent-watch`
does, but keeps the network.

The two checks run as that user too, never as root: give the criteria units
`--user agent-ops=<the broker's user>` (`hnx invariants units`).

So **the broker's user can read this module's four secrets**, and one is wide: the controller's
read token reads every job's task and answer (`GET /jobs/{id}`), though the module asks for the
list alone. The other three are the gateway's telemetry reader key (usage records), and the lake
and bus accounts. Their limits are the site's to set; nothing here enforces them:

* lake: in the namespace `agent_ops` only, create it and its table (the install), read and insert;
* bus: on the durable `hnx-agent-ops` only, consumer info, fetch and ack; stream info of the event
  stream and its dead-letter stream; subscribe to its own inbox. No publish and no create.
