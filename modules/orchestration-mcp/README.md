

https://github.com/user-attachments/assets/0bf0aea1-4dd4-4325-b947-a61d165c6bdc

<!-- SPDX-License-Identifier: Apache-2.0 -->
# orchestration-mcp: the read-only orchestrator-status MCP server

`hnx orchestration mcp` (`homelabnext/orchestration_mcp.py`, documented in `docs/mcp-orchestration.md`) is how an
agent reads the orchestration controller's queue: what is waiting, what is running, what failed
lately (ADR-0059 decision 8; the first reader is the voice agent PARLEY). This module installs it
on a guest the site picks (ADR-0026 decision 6: a feature module deploys what the runtime release
carries, as `lake-mcp` does) and serves it over streamable HTTP to the declared clients only.

## What it serves

| Tool | Does |
|---|---|
| `orch_queue_now()` | `GET /admin/queue-summary`: the jobs queued, admitted, running and awaiting inference, the active jobs by agent, the oldest queued job's age. The controller's all-time `done`, `failed`, `budget_killed` and `cancelled` totals are never returned |
| `orch_running(limit?)` | `GET /jobs?state=running` and `?state=awaiting_inference`: agent, start, age, backend, attempts (`limit` 1-50) |
| `orch_recent_failures(window_minutes?, limit?)` | `GET /jobs?state=failed` and `?state=budget_killed`, at most 400 rows each, kept when `finished_at` is inside the window (1-1440 minutes), counted by agent and by `failure_class`; `truncated` says when an older-created job of the window may be missing |

Every tool is a read (`readOnlyHint`). Nothing a tool call carries picks the controller, a path, a
method, a header or a job id, and there is no job detail: no job text reaches a caller.

## Why it cannot write

1. **The code**: two constant paths, only `GET`, no redirect, no proxy; an unknown argument or an
   out-of-range value is refused before any request.
2. **The token**: the server signs in as its own controller caller with a token of scope `read`.
   The controller refuses that token every method but `GET`/`HEAD` and every path but
   `/jobs` and `/admin/queue-summary`. This holds while the controller's authentication is on.
3. **The check**: `--check` (run by `health`) reads the queue and sends one `POST /jobs` with the
   token and an empty object; it must be answered `403`, or the check fails.

## The listener

The listener has no login of its own, so **who may connect is the firewall's**: the role writes an
nftables table that accepts the declared clients to the port and drops every other source, loads
it before the server starts, and the server binds one plain address, never `0.0.0.0` or `::`. The
server unit runs as its own account with no new privilege, private `/tmp`, a read-only system and
home, no devices or kernel access, IP sockets only and a syscall filter. A request carrying
`Origin` (a browser) is refused.

## What the overlay adds

- a placement: `slots`/`features` selection of `orchestration-mcp` with its `server` role on a
  guest that can reach the controller and runs the runtime release (role `hnx_runtime`);
- `group_vars/mod_orchestration_mcp_server.yml`: `orchestration_mcp_listen_host`,
  `orchestration_mcp_listen_port` and `orchestration_mcp_clients` (all required, no defaults),
  `orchestration_mcp_endpoint` (when not resolved from the registry row `orchestration`) and
  `orchestration_mcp_ca_ref` (for a private CA);
- the secret `orchestration-mcp/read-token` and its sha256 in the controller's tokens file as a
  caller of scope `read` and no other.

## Health

`health` checks the files and modes and runs `hnx orchestration mcp --config <settings> --check`
as the service account (0 ok, 2 bad settings, 100 the queue could not be read or the write probe
was not refused), then that the server unit is active. The lab proof is the operator's: `--check`
answers and its `POST /jobs` is refused `403`.

## Lifecycle

No data of its own: `backup`, `export` and `restore` say so; `upgrade` proves the installed
release answers `hnx orchestration mcp` and records it; `remove` stops the units and the table,
then deletes the settings and the credential.
