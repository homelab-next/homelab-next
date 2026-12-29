---
group: Added
---

- A memory consolidation pass can now be counted (ADR-0050 step 7). `hnx agent run report` builds
  `agent.memory.consolidated` 1.0 when given `--passes-dir` or `--forwarder` (with
  `--events-state`), and `hnx status serve --memory-passes` shows each profile's last pass on the
  Agents page to a signed-in person. `make memory-replay` also replays a consolidation history.
  No deploy role sets these options.
