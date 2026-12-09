---
group: Added
---
orchestrator: the runner is chosen per profile (ADR-0051 decision 18). `runner.kind: profile` configures the exec runner and the agent runner in one controller; `runner.profiles` places each profile on one of them (an optional `default`; without it a profile nobody placed is refused at `check`, at `serve` and at a profile reload), and `runner.agent.model_roles` gives each backend's model role. The queue and the admission count stay one, the agent runner's bars hold as they do alone, and `controller agent-units` renders the agent runner's profiles only. `runner.kind: exec` and `runner.kind: agent` are unchanged. The orchestration conformance harness gains `--runner exec|profile` and a mixed probe (`make orchestration-conformance-kinds`; CI runs all three strict).
