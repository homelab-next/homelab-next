---
group: Added
---
`hnx tasking mcp`: a lane may have `holds: true`, for an operator's own seat. It is then listed `queue_propose_hold(action, rationale, done_when, related?)` and `queue_propose_release(id, reason)`, which append a `hold` or `release` op record as the other propose tools do; a lane ends only holds that it filed itself. Without the setting nothing changes: holds stay refused everywhere. One-line texts of both servers refuse half of a surrogate pair, which could not be stored. The unit that applies the records must know the two new ops (docs/mcp-tasking.md).
