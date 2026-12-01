---
group: Added
---
role `thermal_guard` (control thermal-guard, ADR-0052): a hypervisor's thermal emergency guard. A timer (every minute, four cycles 15 s apart) reads CPU, NVMe, GPU and board-controller temperatures and answers an overheat in graduated steps: warn (notify), cool (the site's fan command and a lower GPU power cap), shed (stop the configured guests gracefully, one per cycle) and halt (stop the configured guests, then power the host off only when enabled), with consecutive-cycle confirmation, hysteresis, a dead-sensor fail-safe, a state file, an audit line per action and a textfile for the metrics service. Enforcement is off by default (dry-run); nothing that stops load is built in, and a guest is never rebooted.
