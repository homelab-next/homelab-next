---
group: Added
---
ADR-0041 step 6: `hnx conform matrix` lists every claimed contract version and the CI job that runs it, and `hnx conform run --claimed` runs a target at each version it claims. The CI jobs, the module tests and `make conform-check` run claimed versions; mutants must be caught at every live minor. Targets no job can run are named with the reason.
