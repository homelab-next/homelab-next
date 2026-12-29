---
group: Changed
---
`projects`: `blocks` and `precedes` links are now checked for cycles together, not each kind alone, so a link such as `b blocks a` after `a precedes b` is refused, and `hnx projects check` reports such a cycle in a store that already holds one (suite `projects` 1.1.4; `cases` and `records`, which share the code, have a patch with no change of what they check).
