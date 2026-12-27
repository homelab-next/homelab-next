---
group: Added
---
ADR-0064, decisions 6 to 10: `hnx exercise score` gives each step of a run its verdict from the lake and stores it in `purple.exercise_run` and `purple.exercise_step` (scoring again replaces the rows); `hnx exercise rule` records a person's verdict beside it; `hnx exercise propose` writes a telemetry fix or a draft Sigma rule with fixtures for each missed or blind step and loads nothing; `hnx exercise run --notify` posts a notice at start and end. The risk scorer lists an expected host of `kind: exercise-target` with no score. Nothing is scheduled. See [docs/detection-checks.md](../docs/detection-checks.md).
