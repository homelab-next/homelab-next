---
group: Fixed
---
`modules/vulnerability-scanner/` feeds refresh: a feed image pull gets its own limit (`FEED_PULL_TIMEOUT`, 3600 s; a config's `pull_timeout` overrides it) instead of the 600 s default every command shared, which killed a slow but progressing pull of the community feed images (2026-12-07: `vs: docker timed out` twice on hnx-vuln-01, `JobLastRunFailed`). A pull that does run out of time now names the image. The unit's own start timeout still bounds the whole refresh. No allowlist count rises.
