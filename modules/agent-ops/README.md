<!-- SPDX-License-Identifier: Apache-2.0 -->
# agent-ops

Each agent run's trace in one lake table, `agent_ops.spans`, and two checks over it (ADR-0047).
Names and numbers only: a record that carries text is refused and counted.

A timer runs `hnx agent-ops collect` every ten minutes: finished runs from the bus, model calls from
the gateway's usage log, broker requests from the broker's audit. A call whose trace no listed job
has is held for the next pass; one held past half the look-back window fails the pass.

Tool calls come from the controller (`GET /jobs/{id}/tool-calls`), for each run that reported some.
They are the runtime's own claim (the run's stream is a file the agent can write), so their rows are
never `verified`. A row holds the server (`component`), the tool, start, duration and outcome. The
controller keeps a tool's name only when the run was given its server and the server's `tools` in
the catalog, or the profile's `allowed_tools`, names it; any other reads `unknown`, and the
collector's output names the servers, so a site sees which list is missing
([tool names](../../docs/orchestration-controller.md)). At most 200 a
run; the rest are counted. A row's parent is the run's span: no entry says which model call asked.
Only the Hermes runtime reports entries, and of its MCP calls alone. `trace-complete` judges that
report: a call a runtime leaves out is not seen, and a refused entry is no finding. The collector's
output says the number refused, and next to the runtimes' count the gateway's `tool_calls` per model
call, which is the verified one (they differ: a built-in tool is no MCP call). A pass writes at most
500 runs' tool calls and reads at most 1000, the oldest first; after 50 failed reads in a row, or 500
that give no row, it goes on from the newest. The rest wait for the next.

## The runs file

With `agent_ops_runs_file` set (a path under `/var/lib`, in a folder of its own), each pass ends by
writing one JSON file there (`homelabnext.agent_ops.runs/1`), for a status page: the runs that
started in the last `agent_ops_runs_file_days` days (3; 1 to 14) and finished, newest first, each
with its steps. Names and numbers only. At most 3000 runs and 400 steps a run; the rest are counted.
`token_budget` is the profile's input and output limits together, null when the run ran with another
profile revision; it and `cloud_fallback` are null when unknown. The members of
`agent_ops_runs_file_group` (default: the module's group) can read it. If the file cannot be read
from the table or written, the pass fails and the old file stays. Unsetting the path stops the
writing and leaves the file; removing the module deletes it.

| Check | Red when |
|---|---|
| `agent-ops/trace-complete` | a finished run has no run span, or made model calls and has no model-call span, or reported tool calls and has no tool-call span; an agent's call names a trace no run has; from `agent_ops_run_binding_required_from` on, one names none |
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
  gateway and controller addresses, the bus address (`agent_ops_events_url`, `nats://host:port` or
  `tls://host:port`, no user in it), `agent_ops_measure_from`, the controller's profile folder
  (`agent_ops_profiles_src`) and the secret values.
* On the role `events_bus`, `agent_ops_events_api_prefix: JS.<account>.API` (a client account never
  reaches `$JS.API`).
* The lake's addresses come from the site's service records in `agent_ops_lake_domain`, or from
  `agent_ops_lake_query_url` and `agent_ops_lake_catalog_url`.
* Plain `http://` or `nats://` to another host is refused unless the site sets the one that applies:
  `agent_ops_gateway_allow_plaintext`, `agent_ops_controller_allow_plaintext`,
  `agent_ops_events_allow_plaintext`. The credential then crosses the network in clear. There is
  none for the lake: its password goes over `https` only, except to loopback.
* On the bus, a durable `hnx-agent-ops` on the finished-run subject. On the wire that is the stream's
  subject prefix and then the whole event type: `<prefix>.homelabnext.agent.job.finished`.

## The lake, two ways

By default the collector writes through the engine and the lake's catalog, and the install makes the
namespace and the table.

With `agent_ops_lake_engine_only: true` it reaches the query engine only: no catalog, no warehouse.
The install and `ensure-tables` make nothing. An administrator of the engine makes the schema
`agent_ops` and the table `spans` once, from
[roles/agent_ops/files/schemas/spans.v1.json](roles/agent_ops/files/schemas/spans.v1.json). This
prints the two statements (run it in the repository; `iceberg` is the engine's name for the lake
catalog, `agent_ops_lake_catalog`):

```
python -c 'from homelabnext.lake.ddl import trino_ddl; from homelabnext.lake.tables import load_schemas; print("CREATE SCHEMA IF NOT EXISTS iceberg.agent_ops;"); print(trino_ddl(load_schemas("modules/agent-ops/roles/agent_ops/files/schemas")["spans"], catalog="iceberg", schema_name="agent_ops"))'
```

There is then no record of a batch: a row is written once because its key is looked up first. It can
land twice if the answer to an `INSERT` is lost and the statement commits after the retry has looked.

## Why it runs as the broker's user

Only that user may read the audit records. The unit hides the rest of the broker, as `agent-watch`
does, but keeps the network.

The two checks ([checks/run-criteria.py](checks/run-criteria.py), which calls `hnx agent-ops check`)
run as that user too, never as root: give the criteria units
`--user agent-ops=<the broker's user>` (`hnx invariants units`).

So **the broker's user can read this module's four secrets**. The controller's token, of scope
`read` alone, is wide in runs: it lists every caller's jobs (`GET /jobs`: agent, state, times,
counts, ids) and reads any run's tool calls (`GET /jobs/{id}/tool-calls`), and the queue and fleet
state. It gets no task and no answer: `GET /jobs/{id}` is refused. A token that also holds `jobs`
or `admin` gets more, so give it `read` only. The other three are the gateway's telemetry reader key
(usage records), and the lake and bus accounts. Their limits are the site's to set; nothing here
enforces them:

* lake, by default: in the namespace `agent_ops` only, create it and its table (the install), read
  and insert;
* lake, engine only: `SELECT` and `INSERT` on `agent_ops.spans`, nothing else (it owns no schema and
  no table);
* bus: on the durable `hnx-agent-ops` only, consumer info, fetch and ack; stream info of the event
  stream and its dead-letter stream; subscribe to its own inbox. No publish and no create.
