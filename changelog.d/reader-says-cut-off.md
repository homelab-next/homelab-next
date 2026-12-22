---
group: Changed
---
agent tools: `hnx lake mcp` now says when a result was cut off, also by the statement's own `LIMIT` (`truncated` and `cut_off`, with the total for a sorted query); `append_state_file` stamps a review time only up to the given `read_until` (needs `rows_left`), refuses "no activity" after a partial read and a carried-over statement without the date it was last checked.
