---
group: Changed
---
`hnx lake mcp --http` runs up to `concurrent_reads` tool calls at once (new setting, default 4, 1 to 16), each on its own engine client, so a slow query no longer holds up every other caller; with more than one place, one caller (its OS user with `callers`, else its client address) never holds them all. The row, byte and time limits stay per call, so the engine and the server's memory may now carry that many calls at once; `concurrent_reads: 1` runs them one at a time as before. The log line gains `wait_ms`, the part of `ms` a call waited for its place.
