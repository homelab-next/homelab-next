---
group: Added
---
`hnx recovery dumps check` says for each registry `recovery` entry whether the export manifests handed to it hold a dump of the right method, younger than its `rpo`; service schema 2.20 adds the `dump: {app, job, image}` that ties them. `hnx recovery drills check` gains `--rto` and `--exports`, and records in which no guest was ever drilled now fail. F-10, F-14 and X-07 have these commands in the example invariants register (ADR-0042 steps 2 and 4). Role `restore_drill`: a play that runs drills no longer writes back the records it read before them, which dropped the export restores and the time the drill command had just recorded.
