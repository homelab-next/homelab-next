---
group: Added
---
modules/prometheus: a quiet topic (`prometheus_notify_quiet_topic`, empty by default). With it, planned work, a post that is only good news and the alerts listed in `prometheus_alert_quiet` go there at priority 2 at most instead of to the alert topic. Critical and security alerts, the Watchdog and "metrics service unreachable" are never quiet, and every doubt (a broken entry, a state that cannot be read or written, a quiet topic that takes no post for 15 minutes) goes to the alert topic. The forwarder script changes on the next apply; without a quiet topic it posts what it posted before. An `alert-state.json` that is valid JSON but no record no longer stops every run: it is taken as an unreadable file, and the journal says so.
