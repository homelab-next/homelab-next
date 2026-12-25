---
group: Added
---
`hnx lake mcp --http` writes one JSON line per tool call to its log (event `lake_tool_call`): the caller's OS user, the tool, the outcome (`ok`, `refused`, `lake_error`, `failed`), a reason from a closed set (the engine's error name, the kind of refusal, `timeout`, `connection`), the duration and, for a query, the rows returned. It never holds the statement, a value, a name or a message. A log that cannot be written no longer fails a request on the package's read-only HTTP servers. See `docs/mcp-lake.md`, "The server's log".
