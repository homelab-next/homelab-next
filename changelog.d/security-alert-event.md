---
group: Added
---
Alert intake can now start a triage agent for a new security alert: with `alert_intake_event_intake_url` set it posts one `homelabnext.ops.alert.firing` event of source `svc:alert-intake` (ids, a severity and a time, never alert text) after the alert is recorded and paged, and the new StackStorm rule D03 (pack `security-alert-diagnose`, shadow) queues one `security-triage` job for it. Off by default.
