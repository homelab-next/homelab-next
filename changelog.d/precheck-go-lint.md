---
group: Changed
---
`make precheck` runs gofmt, `go vet` and the pinned staticcheck (`make go-lint`) when a change touches `orchestrator/` and a Go toolchain is present, so an unused function fails before the push and not first in CI. Without Go it says SKIPPED; CI leaves it to its `go` job.
