---
group: Fixed
---
`agent-runner` conformance 1.0.2: a session that is expected to end cleanly has a 180 s ceiling, not 60 s, so a slow machine no longer fails a correct answer. The checks of the ceiling and the stall keep short limits.
