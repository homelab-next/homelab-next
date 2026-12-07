---
group: Changed
---
`dga-domain` adapter v2 results ([docs/decide/dga-domain-results.md](docs/decide/dga-domain-results.md)). v2 adds word-list DGA (suppobox, gozi) and hash-style benign shapes from a different generator; nymaim2 and every hard-test benign shape are held out. It passes the held-out goz test (dga recall 1.0, 1.15 % false positives) and gets all 12 held-out hex/CDN shapes right, but catches 8.4 % of the held-out nymaim2 family (hard-test macro-F1 0.785), so the question stays `draft`. Per-family and per-shape recall are recorded beside v1 and the zero-shot roles. No code change; no allowlist count rises.
