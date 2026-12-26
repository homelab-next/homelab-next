---
group: Fixed
---
`hnx-al-export.py results` leaves out a row whose `max_score` is no whole number and counts it on stderr, instead of ending the run with a traceback that quotes the value.
The read servers and `hnx mcp call` refuse too deeply nested JSON as they refuse invalid JSON, instead of failing with a `RecursionError`.
`write_finding`: the refusal of a bad `measured_at` or `last_ok` says "or null" only when the caller's acceptance contract accepts null there.
