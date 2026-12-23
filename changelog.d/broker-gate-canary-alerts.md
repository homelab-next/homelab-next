---
group: Added
---
Broker role and metrics module: the risk gate's verdicts as metrics and alerts, both off by default. `broker_gate_metrics_dir` installs a timer that writes mode, policy, emergency switch, time of the last full set of test actions, *wired* and *enforcing* for the host exporter; it runs as the broker's user, sees the audit trail alone and may write that one file. `prometheus_alert_broker_gate` (`"off"`, `wired`, `enforcing`) switches the alerts on in two steps: missing metrics, no full set for 45 minutes and a gate that is not in the way; then also a wrong answer and a mode other than enforce.
