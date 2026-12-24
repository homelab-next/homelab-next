---
group: Changed
---
CodeQL analyses the Go code too, from a real build (`analyze (go)`; not a required check; on a pull request only when Go code, `go.mod`, `go.sum` or the workflow changed). The orchestration controller has one rule for whether a path stays inside a folder, `internal/pathin`, with its own random-input test; a test fails on a new hand-written copy. Two edges change: a unit launcher input or output root of `/` is refused (it holds the other root), and a control group path with `..` inside a name, not a `..` segment, is no longer refused.
