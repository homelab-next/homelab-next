---
group: Added
---
- Agent-runner contract 1.1 (ADR-0068 step 6): the optional features `pack-input` (session spec 1.1
  names the run's recorded pack) and `report-file` (`usage_record` 1.2 may say whether a report file
  was written), with their conformance checks. The controller writes spec 1.1 only when
  `runner.agent.contract_version` is `1.1`; a 1.0 provider is handed what it was handed before.
