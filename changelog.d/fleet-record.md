---
group: Added
---
`hnx orchestration fleet-record` (the first step of ADR-0035, still proposed): one bounded file that says who works on what, what is blocked, by what and since when, what was handed over and what ended. `jobs` reads the controller's own database, fixed fields only; `fold` turns a site's sources into the record (new draft schema `status/fleet_record`) by code alone: the same sources give the same bytes, an id or a word of another form is replaced, `read_at` says when each source was read, so that a file nobody renews can be told, a source that could not be read is named with the time it was last read, and rows cut at the bound are counted.
