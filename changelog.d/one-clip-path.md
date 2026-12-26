---
group: Changed
---
orchestrator: one function shortens a path for an error message (`pathin.ClipPath`), with a fuzz target. Of a path that is no UTF-8 the first 252 bytes stay; before, a long run of such bytes was cut away whole.
