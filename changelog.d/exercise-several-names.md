---
group: Added
---
`hnx exercise check`: `listed_dns` may hold several entries, each with an id, a name and the rules it claims; `--entry` takes one, and results are kept per entry. An entry may state its rule's `level`; above `max_level` it runs only with `--allow-high-level` (docs/detection-checks.md). Files with one `listed_dns` mapping and their results work as before.
