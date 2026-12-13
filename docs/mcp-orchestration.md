---
summary: 'The read-only orchestrator-status MCP server (hnx orchestration mcp): queue now, running jobs, recent failures; settings and checks.'
summary_of: outline:sha256:0e9eb7ba1b98d888
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# The orchestrator-status server (`hnx orchestration mcp`)

`hnx orchestration mcp --config FILE [--check]` lets an agent (ADR-0059, PARLEY) read the agent job
controller's queue. Streamable HTTP like `hnx cases mcp` ([MCP server](mcp.md); standard library only; `POST` on one
path, default `/mcp`, a request carrying `Origin` refused, no batch, no session; one explicit bind
address, never `0.0.0.0` or `::`). **It is read-only: there is no write tool and no mode that adds
one.** The module that deploys it is `modules/orchestration-mcp`.

* `orch_queue_now()`: `GET /admin/queue-summary`: the counts of the four states a job can only be
  in *now* (`queued`, `admitted`, `running`, `awaiting_inference`), the active jobs by agent and the
  age of the oldest queued job. The controller's `by_state` also counts `done`, `failed`,
  `budget_killed` and `cancelled` since the store began: those are all-time totals, not "now", and
  are never returned.
* `orch_running(limit?)`: `GET /jobs?state=running` and `?state=awaiting_inference`: agent, state,
  start time, age, backend and attempts, longest first. `limit` is 1-50 (default 20); `truncated`
  says when more were running.
* `orch_recent_failures(window_minutes?, limit?)`: `GET /jobs?state=failed` and
  `?state=budget_killed` (newest first, at most 400 rows each), kept when `finished_at` is inside
  the window (`window_minutes` 1-1440, default 60), counted by agent and by `failure_class`.
  The controller lists by creation order, so a job created before the 400 newest failures that
  failed inside the window can be missed: `truncated` is true when the 400th row is still inside
  the window.

There is no job detail (`GET /jobs/{id}` returns the task and the answer): a failure is told by its
`failure_class` only, and no job text reaches a caller. Everything the controller answers is
untrusted: a result holds numbers, enumerated states and short printable words, each capped.

Why it cannot write: the code holds two constant paths and sends only `GET`; a call picks bounded
integers, never a path, a method or an id; an unknown argument or an out-of-range value is refused
before any request; no redirect is followed and no proxy is used. Beside that, the token is of scope
`read`, which the controller refuses every method but `GET`/`HEAD` and every path but those two
(this holds while the controller's authentication is on: with it off there is no scope and only the
code holds). `--check` proves it live: it reads the queue and then sends ONE `POST /jobs` with the
server's token and an empty object, which must be answered `403` (exit 100 otherwise). That probe is
the only request that is not a `GET`; no tool reaches it.

The settings (YAML) hold `url` (`https://host[:port]`; `http://` only where nothing but a local
network is crossed, as the controller itself serves plain HTTP behind a TLS proxy), `token_file`,
`ca_file?`, `server_name?`, `listen_host`, `listen_port`, `path`, `timeout_s` (20; also the whole time
one answer may take) and `max_bytes` (4 MiB); unknown keys are refused. The token is read once at
start from an owner-only file (mode `0600`) and sent only in an `Authorization: Bearer` header,
never in a URL, log, error or result. A malformed, over-large, slow or failing answer is a short
plain error, never an empty list.
