---
type: deconfliction
title: Password spray against the range host
mode: purple
window_start: '2026-01-02T00:00:00Z'
window_end: '2026-01-02T06:00:00Z'
targets:
- guest:range-01
techniques:
- T1110.003
sources:
- guest:attacker-01
expected_telemetry:
- failed sign-ins on the range host
expected_detections:
- det:auth-failure-burst
blue_instruction: Record the detection and do not contain the host
blind: false
executed_by: profile:triage
requesting_agent: profile:triage
created: '2026-01-01T00:00:00Z'
---

Synthetic example body.
