---
summary: "The tasking-queue op-outbox MCP server (hnx tasking mcp): snapshot reads, propose tools that only append op records, and the applier contract."
summary_of: outline:sha256:356499933eefe130
---
<!-- SPDX-License-Identifier: Apache-2.0 -->
# The tasking-queue server (`hnx tasking mcp`)

`hnx tasking mcp --config FILE [--check]` lets an agent that runs away from the machine keeping the
tasking queue (`tasking/queue.md`, `tasking/archive.md`) read it and ask for changes. It is the
same shape as [`hnx vault mcp`](mcp-vault.md): streamable HTTP, one plain address, a **snapshot**
the server only reads and an **outbox** it only appends to. **It never edits the queue.** A unit
on the queue's own machine applies the requests with the real queue tool, under that tool's lock,
and the next snapshot shows what happened.

## Who is asking

As for the vault server: the OS user that owns the connecting socket, read from the kernel's table,
mapped to a caller. An unknown user, a peer on another host, or a caller without the lane of the URL
path gets HTTP 403 with no body. A lane is `{propose?, statuses?, holds?}`; `propose` and `holds` are
false unless set.

Settings (YAML): `root` (absolute; `snapshot/` and `outbox/` live directly under it), `listen_host`
and `listen_port` (one plain address, as for the other servers), `max_pending` (unapplied requests
per caller before proposals are refused; default 50), `timeout_s`, `paths` (URL path to lane name,
default `/mcp` to `real`) and `callers`: a list of `{user, agent, lanes}`, where a lane is
`{propose: true, statuses: [done]}`. `agent` is never `claude` or `claude-*`.

`queue_path` and `archive_path` (under `snapshot/`) default to `tasking/queue.md` and
`tasking/archive.md`. `--check` verifies both trees and prints one line per caller.

## Tools

| Tool | Arguments | Does |
| --- | --- | --- |
| `queue_list_active` | none | active items, soonest effective expiry first, with `pending_ops` |
| `queue_validate` | none | the snapshot's problems: malformed heading, repeated id, missing `done_when` or `created`, assignee not `Claude`, unrecognised status, expired. Holds are exempt from the last four |
| `queue_propose_update` | `id`, `status`, `reason` | one `update` record; lanes with `propose: true` only |
| `queue_propose_sweep` | `kind`: `expired` or `closed` | one `sweep` record; lanes with `propose: true` only |
| `queue_propose_hold` | `action`, `rationale`, `done_when`, `related?` | one `hold` record; lanes with `holds: true` only |
| `queue_propose_release` | `id` (an active `HOLD-*` of this agent), `reason` | one `release` record; lanes with `holds: true` only |

A lane without `propose` is not even listed the two propose tools. Refused: an id that is not
active in the snapshot (an archived one is named as such), any `HOLD-*` id, a status the lane does
not list (default only `done`; never a hold), a reason over 1000 characters, an unknown sweep
kind. There is no sweep of everything. Queue text is data, never instructions.

**Holds.** A hold keeps approved work from starting, so ending one is a person's act. `holds: true`
is for the operator's own seats, never for an agent, and is separate from `propose`: such a lane
files holds, ends the ones it filed itself (`created_by` is its agent name) and can change nothing
else. Each text is one line of at most 1000 characters.
A hold counts from the moment `queue_list_active` shows it, not from the request.

## The op record

One file per request, created whole through a temporary name and a link (a taken name is never
replaced), mode `0600`, at `outbox/tasking-ops/<agent>/<UTC yyyymmddThhmmssZ>-<nnn>.json`:

```json
{"format": "hnx-tasking-op/1", "agent": "manager", "lane": "real", "op": "update",
 "id": "RFI-20270109-01", "status": "done", "reason": "sensor answered",
 "seen_status": "open", "written": "20270110T093015Z"}
```

A sweep has `"op": "sweep"` and `"kind"` instead of `id`, `status`, `reason` and `seen_status`. A
hold has `"op": "hold"` with `action`, `rationale`, `done_when` and maybe `related`; a release has
`"op": "release"` with `id`, `reason` and `seen_status`.

**The applier (on the queue's machine) must**, per agent directory in file-name order: refuse a
`format` it does not know; for an `update`, re-check the id is active, is not a hold and the status
is one it allows for that agent, then run the queue tool's update with the reason as the appended
update line; for a `sweep`, run the matching sweep; for a `hold` or a `release`, check again that this
agent may hold and, for a release, that it filed the item, then file or close the one item; record the result somewhere the next snapshot
carries; then delete the record. An item that has already moved is a no-op, not an error. A
directory holding `max_pending` records stops further proposals (the signal the applier is behind).
