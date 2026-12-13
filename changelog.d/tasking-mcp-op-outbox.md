---
group: Added
---
`hnx tasking mcp`: a tasking-queue MCP server with an op-outbox. `queue_list_active` and `queue_validate` read a snapshot of `tasking/queue.md` and `archive.md`; `queue_propose_update(id, status, reason)` and `queue_propose_sweep(kind)` only append create-only op records to the caller's outbox for a unit on the queue's machine to apply. The caller is the socket owner, as for `hnx vault mcp`, whose tree helpers it reuses; holds, unknown ids and statuses, and a sweep of everything are refused, and unapplied requests are capped. Documented in `docs/mcp-tasking.md`.
