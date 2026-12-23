---
group: Fixed
---
The retro hunt reads the threat-intel platform by time instead of by attribute id. On a platform with
tens of millions of attributes the old search (ordered by id, over a whole type) did not finish; the
new one asks for what changed since a per-type mark, in bounded slices, and is answered from the
platform's index. Values that come again (an overlap of `retro_hunt_overlap_hours`, a feed that touches
everything daily) are known by kind and value and not searched twice. New settings:
`retro_hunt_first_days` (0), `retro_hunt_overlap_hours` (12), `retro_hunt_search_timeout_s` (60). After a
search that times out, the run starts no other, sweeps what it has and fails. A role that allows fewer
rows a search than a page, and a clock ahead of the platform's or behind a mark, fail the run with
that reason instead of leaving rows out. In the summary `intake.started_at` replaces
`started_at_id`, and `known` and `left` are new. Marks of an earlier version are ignored: each type
starts again at the time of the first run after the update. A page cap that was lowered because
pages took minutes can be raised again.
