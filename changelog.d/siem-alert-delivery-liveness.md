---
group: Added
---
modules/wazuh, modules/prometheus: the SIEM liveness timer exports how long the alert webhook's undelivered alerts have waited (`siem_alert_outbox_files`, `siem_alert_outbox_oldest_age_seconds`, `siem_alert_last_delivery_age_seconds`), `SiemAlertDeliveryStalled` pages on a stall or on no measurement, and the webhook's entry script sets the CA bundle its Python lacks, so https delivery no longer fails silently.
