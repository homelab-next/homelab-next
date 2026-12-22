---
group: Added
---
modules/prometheus: planned work can be muted. `prometheus-alert-notify --mute <host, instance or service:name>... --minutes N --reason ... --who ...` keeps those alerts from the alert topic, the alert routes, their webhooks and the alert events for at most 60 minutes; they are recorded, announced once at minimum priority, and posted again if they still fire after the end. The Watchdog and security alerts cannot be muted, and a mute file that is not valid mutes nothing and fails the run.
