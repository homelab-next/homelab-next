---
group: Added
---
Code Mode CM-8a: the runner as a service. `hnx codemode serve` runs the runner behind a Unix socket (mode 0660, the inbound login's group, peer uid checked) and `hnx codemode execute-client` is `codemode.execute`'s handler program (`examples/broker/handlers/codemode-execute.*`, `examples/broker/manifest.codemode.yml`); tokens list read actions only (an explicit allowlist or the read tier, no list no start); it refuses a loose state directory or broker socket path, and the test fake without `--test-only-fake`. New conformance target `codemode-runner-service`. Still no sandbox.
