---
group: Added
---
modules/prometheus: an alert route takes `hold: true`: its post then waits for what `prometheus_alert_hold` holds back, so a loud topic does not ring before the alert topic. Off by default (a route posts at once, as before); the route's webhook and the alert events never wait.
