---
group: Fixed
---
Conformance, `agent-runner` 1.0.1: the progress checks (`progress-reads-any-json-spacing`, `stale-records-freeze-the-stall-timer`) no longer judge a body's start-up or pauses against a stall timeout, which is what failed them on a loaded host: the fake gateway's records are current only during a window it opens while it holds a call. The development launcher no longer loses a run's record when a stop arrives while its supervisor is still starting.
