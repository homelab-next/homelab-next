---
group: Added
---
Lake MCP server: an `explain` tool says what a `SELECT` would read before it runs (tables, the value ranges that limit them, estimated rows and bytes) and hints when a large table has no condition on time. It names only tables and columns the caller is already shown. A `query` that runs out of time now names it. Settings: `explain_sizes` (off by default: the engine's estimates also count rows a row filter hides), `large_rows`.
