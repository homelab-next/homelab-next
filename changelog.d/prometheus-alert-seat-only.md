---
group: Added
---
modules/prometheus: `prometheus_alert_seat_only` (empty by default) lists alerts, optionally per `agent` pattern, that are never posted to the alert topic; they stay firing in the metrics service, routes and webhooks. Security alerts and the Watchdog are posted whatever is listed.
