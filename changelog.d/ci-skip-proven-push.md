---
group: Changed
---
CI: a push to main no longer runs the whole suite again when the merge queue ran every commit of the push green. It runs the lane job and the jobs that save caches (`go-modules`, `go`, `orchestration-conformance`, `agent-runtime-hermes`, `agent-runtime-hermes-install`); anything uncertain still runs everything.
