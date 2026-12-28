---
group: Added
---
`hnx agent run report` checks a finished run's report against its stored pack and applies it
once; the store refuses a second batch from one run's pack; `memory purge --records` removes run
folders that hold a purged value; the consolidation dry run waits for a run's outcome.
