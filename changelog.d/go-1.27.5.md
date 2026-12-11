---
group: Security
---
Go 1.27.5 (was 1.27.4) in CI's `GO_VERSION`, `orchestrator/go.mod`, `orchestrator/tools/go.mod`, the lab-in-a-box orchestrator image and the gateway image (`golang:1.27.5-bookworm`, pinned by digest): govulncheck reports GO-2026-7039, GO-2026-7049, GO-2026-7051 and GO-2026-7052 (stdlib `net/http`, `net/http/internal/http2`) as reachable from `internal/scrape` and `cmd/gateway` at 1.27.4, fixed in 1.27.5. A security toolchain release, so the dependency cooldown is waived (CONTRIBUTING.md), as for 1.27.4.
