---
group: Added
---
`hnx prom mcp --config FILE [--check]`: a read-only Prometheus MCP server over streamable HTTP (standard library only, no `mcp` extra), tools `query`, `query_range` and `list_metrics`. The store's address and the three API paths are the settings' and constants (a tool call chooses only a URL-encoded query value), answers are cut at a series, point, byte and window limit, the listener binds one plain address and refuses a browser (`Origin`). It is the first network MCP server a run unit can be granted (ADR-0051 decision 7: a network kind with a declared address in the controller's catalog), so an agent reads a metric without a shell or the store's own address in its hands.
