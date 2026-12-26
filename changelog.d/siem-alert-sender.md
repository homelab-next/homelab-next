---
group: Added
---
modules/wazuh, modules/prometheus: an alert sender for a manager release that starts no integration script (5.0). With `wazuh_alert_sender_enabled` (default false) a service follows the alert stream and posts the same events as the webhook, under the same ids; it keeps its place over a restart, holds every alert until the intake answered, and `SiemAlertSenderStopped`, `SiemAlertSenderRefused` and `SiemAlertSenderLoss` tell when it does not work.
